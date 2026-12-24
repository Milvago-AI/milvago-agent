fn release_launchd_historical(f:&Fixture,source:&Source,prepared:bool){
    fs::create_dir(launchd_path(f)).unwrap();fs::set_permissions(launchd_path(f),fs::Permissions::from_mode(0o755)).unwrap();
    let global=launchd_directory(f);let bundle=source.runtime_binding.service_jobs_data().unwrap();
    let preparation=if prepared{Some(source.installation.record_exact("installation-preparation.complete.json",16384,0o600).unwrap())}else{None};
    let published=files::service_launchd::publish(&source.public,&source.installation,&global,service_launchd::stamp(source),&bundle,
        files::service_launchd::Mode::Fresh(preparation.as_ref().map(Record::witness)),|_|source.check(),&||source.operation().check()).unwrap();
    published.close().unwrap();preparation.map(Record::close).transpose().unwrap();global.close().unwrap();
    // Model the older unpaired schema3 producer. The ordinary paired legacy
    // producer is exercised separately, including both private journal links.
    if !prepared{for name in ["service-launchd.prepared.json","service-launchd.receipt-ready.json"]{fs::remove_file(f.installation().join(name)).unwrap();}}
}
fn release_launchd_names(f:&Fixture)->[std::path::PathBuf;6]{[
    launchd_intent(f),launchd_path(f).join(crate::proxy::service_launchd::names()[0].1),launchd_path(f).join(crate::proxy::service_launchd::names()[1].1),
    f.installation().join("service-launchd.prepared.json"),launchd_receipt(f),f.installation().join("service-launchd.receipt-ready.json"),
]}
fn release_launchd_slots(f:&Fixture,next:bool)->[std::path::PathBuf;6]{
    let agent=if crate::extension_update::EDITION=="community"{".ai.milvago.community.agent"}else{".ai.milvago.commercial.agent"};
    let maintenance=if crate::extension_update::EDITION=="community"{".ai.milvago.community.tls-maintenance"}else{".ai.milvago.commercial.tls-maintenance"};
    let suffix=if next{"next"}else{"original"};[
        f.installation().join(format!(".release-launchd-intent.{suffix}")),launchd_path(f).join(format!("{agent}.release-{suffix}")),launchd_path(f).join(format!("{maintenance}.release-{suffix}")),
        f.installation().join(format!(".release-launchd-prepared.{suffix}")),f.path().join(format!(".release-launchd-receipt.{suffix}")),f.installation().join(format!(".release-launchd-ready.{suffix}")),
    ]
}
fn release_launchd_before(f:&Fixture)->Vec<(std::path::PathBuf,u64,Option<Vec<u8>>)>{
    release_launchd_names(f).into_iter().filter(|p|p.exists()).map(|p|{let inode=fs::metadata(&p).unwrap().ino();let bytes=fs::read(&p).unwrap();(p,inode,Some(bytes))}).collect()
}
fn release_launchd_ready(prepared:bool)->(Fixture,[File;2],release_runtime::RuntimeSwap){
    let(f,locks,mut swap)=release_ready_fixture_launchd(false,prepared,true);release_ready_observe(&f,&mut swap,false,"nonce-release-no-tls");
    swap.prepare_preparation_metadata(&||Ok(()),&||Ok(())).unwrap();swap.apply_preparation_metadata(&||Ok(()),&||Ok(())).unwrap();(f,locks,swap)
}
#[test]#[ignore="isolated actual global publication is rebound to current preparation without activation"]
fn macos_release_launchd_root_rebinds_complete_publication_to_current_preparation(){
    let(f,locks,mut swap)=release_launchd_ready(true);let before=release_launchd_before(&f);assert!(launchd_reader(&f).is_err());
    swap.prepare_launchd_metadata(&||Ok(()),&||Ok(())).unwrap();let next=release_launchd_slots(&f,true);let next_inodes=next.each_ref().map(|p|fs::metadata(p).unwrap().ino());
    swap.apply_launchd_metadata(&||Ok(()),&||Ok(())).unwrap();let witnesses=swap.launchd_witnesses(&||Ok(()),&||Ok(())).unwrap();assert_ne!(witnesses[0],[0;32]);
    let receipt=launchd_reader(&f).unwrap();let old=release_launchd_slots(&f,false);
    for(index,path)in release_launchd_names(&f).into_iter().enumerate(){assert_eq!(fs::metadata(path).unwrap().ino(),next_inodes[index]);assert!(!next[index].exists());}
    for(index,path)in release_launchd_names(&f).into_iter().enumerate(){let original=before.iter().find(|(p,_,_)|p==&path).unwrap();assert_eq!(fs::metadata(&old[index]).unwrap().ino(),original.1);assert_eq!(fs::read(&old[index]).unwrap(),*original.2.as_ref().unwrap());}
    let intent:serde_json::Value=serde_json::from_slice(&fs::read(launchd_intent(&f)).unwrap()).unwrap();assert_eq!(intent["schema"],4);assert_eq!(intent["preparation"],serde_json::json!(swap.preparation_witness(&||Ok(()),&||Ok(())).unwrap()));
    assert_eq!(receipt.intent_sha256,crate::sha256_hex(&fs::read(launchd_intent(&f)).unwrap()));assert!(f.source().is_err());assert!(!application_activation_clear(f.path()));
    swap.rollback(&||Ok(()),&||Ok(())).unwrap();release_binary_unchanged(&before);release_binary_close(swap,locks);
}
#[test]#[ignore="isolated legacy schema3 publication receives coordinated journals and restores their absence"]
fn macos_release_launchd_root_legacy_publication_can_restore_without_adopting_journals(){
    let(f,locks,mut swap)=release_launchd_ready(false);let before=release_launchd_before(&f);assert_eq!(before.len(),4);
    swap.prepare_launchd_metadata(&||Ok(()),&||Ok(())).unwrap();swap.apply_launchd_metadata(&||Ok(()),&||Ok(())).unwrap();assert!(launchd_reader(&f).is_ok());
    swap.rollback(&||Ok(()),&||Ok(())).unwrap();release_binary_unchanged(&before);let paths=release_launchd_names(&f);assert!(!paths[3].exists()&&!paths[5].exists());release_binary_close(swap,locks);
}
#[test]#[ignore="isolated each of twelve exclusive global publication moves can roll back"]
fn macos_release_launchd_root_each_interrupted_move_restores_original_inodes(){
    for phase in 0..12{
        let(f,locks,mut swap)=release_launchd_ready(true);let before=release_launchd_before(&f);swap.prepare_launchd_metadata(&||Ok(()),&||Ok(())).unwrap();let fired=Cell::new(false);
        let old=release_launchd_slots(&f,false);let next=release_launchd_slots(&f,true);
        let guard=||->Result<()>{let moves=old.iter().filter(|p|p.exists()).count()+next.iter().filter(|p|!p.exists()).count();if moves>phase{fired.set(true);Err(refused())}else{Ok(())}};
        assert!(swap.apply_launchd_metadata(&guard,&||Ok(())).is_err());assert!(fired.get(),"phase {phase}");
        swap.rollback(&||Ok(()),&||Ok(())).unwrap();release_binary_unchanged(&before);assert!(!application_activation_clear(f.path()));release_binary_close(swap,locks);
    }
}
#[test]#[ignore="isolated post-rename sync failure retains the true original receipt locator"]
fn macos_release_launchd_root_sync_failure_after_rename_preserves_rollback(){
    let(f,locks,mut swap)=release_launchd_ready(true);let before=release_launchd_before(&f);swap.prepare_launchd_metadata(&||Ok(()),&||Ok(())).unwrap();let metadata=fs::metadata(launchd_receipt(&f)).unwrap();let injected=Cell::new(false);
    let guard=||{if !injected.replace(true){files::inject_sync_fault(metadata.dev(),metadata.ino());}Ok(())};
    assert!(swap.apply_launchd_metadata(&guard,&||Ok(())).is_err());assert!(injected.get()&&files::sync_fault_consumed());swap.rollback(&||Ok(()),&||Ok(())).unwrap();release_binary_unchanged(&before);release_binary_close(swap,locks);
}
#[test]#[ignore="isolated partially written next publication stays inert and cannot be adopted"]
fn macos_release_launchd_root_partial_preparation_cannot_be_replayed(){
    let(f,locks,mut swap)=release_launchd_ready(true);let before=release_launchd_before(&f);let next=release_launchd_slots(&f,true);
    let guard=||{if next[1].exists(){Err(refused())}else{Ok(())}};
    assert!(swap.prepare_launchd_metadata(&guard,&||Ok(())).is_err());assert!(next[0].exists()&&next[1].exists());assert!(!next[2].exists());
    assert!(swap.prepare_launchd_metadata(&||Ok(()),&||Ok(())).is_err());assert!(swap.apply_launchd_metadata(&||Ok(()),&||Ok(())).is_err());
    swap.rollback(&||Ok(()),&||Ok(())).unwrap();release_binary_unchanged(&before);release_binary_close(swap,locks);
}
#[test]#[ignore="isolated equal-content global next inode substitution cannot replace owned jobs"]
fn macos_release_launchd_root_substituted_next_inode_cannot_publish(){
    let(f,locks,mut swap)=release_launchd_ready(true);let before=release_launchd_before(&f);swap.prepare_launchd_metadata(&||Ok(()),&||Ok(())).unwrap();let path=&release_launchd_slots(&f,true)[1];let bytes=fs::read(path).unwrap();
    fs::rename(path,launchd_path(&f).join("kept-next-job")).unwrap();fs::write(path,&bytes).unwrap();fs::set_permissions(path,fs::Permissions::from_mode(0o644)).unwrap();let inode=fs::metadata(path).unwrap().ino();
    assert!(swap.apply_launchd_metadata(&||Ok(()),&||Ok(())).is_err());release_binary_unchanged(&before);assert_eq!(fs::metadata(path).unwrap().ino(),inode);assert!(swap.close().is_err());for lock in locks{files::close(lock).unwrap();}
}
#[test]#[ignore="isolated foreign next and backup slots are rejected before a mutation fence"]
fn macos_release_launchd_root_capture_preserves_foreign_slots(){
    for which in 0..12{
        let f=launchd_fixture();publish_jobs(&f).unwrap();let path=release_launchd_slots(&f,which<6)[which%6].clone();fs::write(&path,b"foreign-preserve").unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(if matches!(which%6,0|3|5){0o600}else{0o644})).unwrap();let inode=fs::metadata(&path).unwrap().ino();
        let source=f.source().unwrap();assert!(files::service_launchd::release::Replacement::capture(&source.identity,launchd_directory(&f),&||source.check(),&||source.operation().check()).is_err());
        assert_eq!(fs::read(&path).unwrap(),b"foreign-preserve");assert_eq!(fs::metadata(path).unwrap().ino(),inode);assert!(!f.path().join(crate::proxy::service_launchd::RELEASE_MUTATION).exists());source.finish().unwrap();
    }
}
#[test]#[ignore="isolated historical publication must authenticate bytes and actual global identities"]
fn macos_release_launchd_root_capture_rejects_foreign_old_publication(){
    for which in 0..4{
        let f=launchd_fixture();publish_jobs(&f).unwrap();let paths=release_launchd_names(&f);
        match which{0=>fs::write(&paths[0],b"\x89PNG\r\n\x1a\n").unwrap(),1=>{let bytes=fs::read(&paths[1]).unwrap();fs::rename(&paths[1],launchd_path(&f).join("kept-old-job")).unwrap();fs::write(&paths[1],bytes).unwrap();fs::set_permissions(&paths[1],fs::Permissions::from_mode(0o644)).unwrap();},2=>fs::set_permissions(&paths[4],fs::Permissions::from_mode(0o664)).unwrap(),_=>{let mut value:serde_json::Value=serde_json::from_slice(&fs::read(&paths[0]).unwrap()).unwrap();value["source"]=serde_json::json!(vec![0u8;32]);fs::write(&paths[0],serde_json::to_vec(&value).unwrap()).unwrap();}}
        let before=release_launchd_before(&f);let source=f.source().unwrap();assert!(files::service_launchd::release::Replacement::capture(&source.identity,launchd_directory(&f),&||source.check(),&||source.operation().check()).is_err());release_binary_unchanged(&before);source.finish().unwrap();
    }
}
#[test]#[ignore="isolated actual paired legacy publications require both authenticated private journal links"]
fn macos_release_launchd_root_legacy_paired_publication_authenticates_both_journals(){
    for which in 0..5{
        let f=launchd_fixture();publish_jobs(&f).unwrap();let paths=release_launchd_names(&f);
        match which{
            1=>fs::remove_file(&paths[3]).unwrap(),2=>fs::remove_file(&paths[5]).unwrap(),
            3|4=>{let path=&paths[if which==3{3}else{5}];let mut value:serde_json::Value=serde_json::from_slice(&fs::read(path).unwrap()).unwrap();value[if which==3{"intent"}else{"pair"}]=serde_json::json!(vec![0u8;32]);fs::write(path,serde_json::to_vec(&value).unwrap()).unwrap();},_=>{},
        }
        let source=f.source().unwrap();let bundle=source.runtime_binding.service_jobs_data().unwrap();let global=launchd_directory(&f);
        let origin=files::service_launchd::reopen_origin(&source.public,&source.installation,&global,service_launchd::stamp(&source),[0;32],&bundle);
        if which==0{origin.unwrap().close().unwrap();}else{assert!(origin.is_err());}global.close().unwrap();
        let captured=files::service_launchd::release::Replacement::capture(&source.identity,launchd_directory(&f),&||source.check(),&||source.operation().check());
        if which==0{captured.unwrap().close(&source.public,&source.installation).unwrap();}else{assert!(captured.is_err());}source.finish().unwrap();
    }
}
#[test]#[ignore="isolated no global replacement is staged without current service and preparation"]
fn macos_release_launchd_root_requires_current_preparation_before_staging(){
    for observed in [false,true]{
        let(f,locks,mut swap)=release_ready_fixture_launchd(false,true,true);let before=release_launchd_before(&f);
        if observed{release_ready_observe(&f,&mut swap,false,"nonce-release-no-tls");swap.prepare_preparation_metadata(&||Ok(()),&||Ok(())).unwrap();}
        assert!(swap.prepare_launchd_metadata(&||Ok(()),&||Ok(())).is_err());for path in release_launchd_slots(&f,true){assert!(!path.exists());}release_binary_unchanged(&before);swap.rollback(&||Ok(()),&||Ok(())).unwrap();release_binary_close(swap,locks);
    }
}
#[test]#[ignore="isolated the original external lease applies to global publication and its witness"]
fn macos_release_launchd_root_expired_lease_cannot_publish_or_supply_witnesses(){
    let(f,locks,mut swap)=release_launchd_ready(true);let before=release_launchd_before(&f);swap.prepare_launchd_metadata(&||Ok(()),&||Ok(())).unwrap();
    assert!(swap.apply_launchd_metadata(&||Ok(()),&||Err(refused())).is_err());assert!(swap.launchd_witnesses(&||Ok(()),&||Ok(())).is_err());release_binary_unchanged(&before);swap.rollback(&||Ok(()),&||Ok(())).unwrap();release_binary_close(swap,locks);
}
