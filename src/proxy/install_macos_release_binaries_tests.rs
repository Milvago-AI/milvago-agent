// Real descriptor copies/moves and rollback; fixture bytes are never executed.
// Apple signature/process authorities remain explicit stand-ins in Linux.
fn release_binary_fixture()->(Fixture,[File;2],release_runtime::RuntimeSwap,files::release_store::Parts,uuid::Uuid){
    release_binary_fixture_with_review(false)
}
fn release_binary_fixture_with_review(with_review:bool)->(Fixture,[File;2],release_runtime::RuntimeSwap,files::release_store::Parts,uuid::Uuid){
    release_binary_fixture_components(with_review,false)
}
fn release_binary_fixture_components(with_review:bool,with_application:bool)->(Fixture,[File;2],release_runtime::RuntimeSwap,files::release_store::Parts,uuid::Uuid){
    release_binary_fixture_configuration(with_review,with_application,false)
}
fn release_binary_fixture_configuration(with_review:bool,with_application:bool,with_metadata:bool)->(Fixture,[File;2],release_runtime::RuntimeSwap,files::release_store::Parts,uuid::Uuid){
    release_binary_fixture_settings(with_review,with_application,with_metadata,false)
}
fn release_binary_fixture_settings(with_review:bool,with_application:bool,with_metadata:bool,with_components:bool)->(Fixture,[File;2],release_runtime::RuntimeSwap,files::release_store::Parts,uuid::Uuid){
    release_binary_fixture_ready(with_review,with_application,with_metadata,with_components,false,false,false)
}
fn release_binary_fixture_ready(with_review:bool,with_application:bool,with_metadata:bool,with_components:bool,with_service:bool,with_tls:bool,with_preparation:bool)->(Fixture,[File;2],release_runtime::RuntimeSwap,files::release_store::Parts,uuid::Uuid){
    release_binary_fixture_launchd(with_review,with_application,with_metadata,with_components,with_service,with_tls,with_preparation,false)
}
fn release_binary_fixture_launchd(with_review:bool,with_application:bool,with_metadata:bool,with_components:bool,with_service:bool,with_tls:bool,with_preparation:bool,with_launchd:bool)->(Fixture,[File;2],release_runtime::RuntimeSwap,files::release_store::Parts,uuid::Uuid){
    release_binary_fixture_start(with_review,with_application,with_metadata,with_components,with_service,with_tls,with_preparation,with_launchd,None)
}
fn release_binary_fixture_start(with_review:bool,with_application:bool,with_metadata:bool,with_components:bool,with_service:bool,with_tls:bool,with_preparation:bool,with_launchd:bool,start:Option<(usize,bool)>)->(Fixture,[File;2],release_runtime::RuntimeSwap,files::release_store::Parts,uuid::Uuid){
    release_binary_fixture_coordinator(with_review,with_application,with_metadata,with_components,with_service,with_tls,with_preparation,with_launchd,start,0)
}
fn release_binary_fixture_coordinator(with_review:bool,with_application:bool,with_metadata:bool,with_components:bool,with_service:bool,with_tls:bool,with_preparation:bool,with_launchd:bool,start:Option<(usize,bool)>,coordinator:u8)->(Fixture,[File;2],release_runtime::RuntimeSwap,files::release_store::Parts,uuid::Uuid){
    release_binary_fixture_coordinator_with(with_review,with_application,with_metadata,with_components,with_service,with_tls,with_preparation,with_launchd,start,coordinator,|_,_|{})
}
fn release_binary_fixture_coordinator_with(with_review:bool,with_application:bool,with_metadata:bool,with_components:bool,with_service:bool,with_tls:bool,with_preparation:bool,with_launchd:bool,start:Option<(usize,bool)>,coordinator:u8,before_swap:impl FnOnce(&Fixture,&Identity))->(Fixture,[File;2],release_runtime::RuntimeSwap,files::release_store::Parts,uuid::Uuid){
    release_binary_fixture_coordinator_observed(with_review,with_application,with_metadata,with_components,with_service,with_tls,with_preparation,with_launchd,start,coordinator,|f,i,_|before_swap(f,i),|_,_|{})
}
fn release_binary_fixture_coordinator_observed(with_review:bool,with_application:bool,with_metadata:bool,with_components:bool,with_service:bool,with_tls:bool,with_preparation:bool,with_launchd:bool,start:Option<(usize,bool)>,coordinator:u8,before_swap:impl FnOnce(&Fixture,&Identity,uuid::Uuid),prepared:impl FnOnce(&Fixture,&release_runtime::RuntimeSwap))->(Fixture,[File;2],release_runtime::RuntimeSwap,files::release_store::Parts,uuid::Uuid){
    release_binary_fixture_coordinator_budget(with_review,with_application,with_metadata,with_components,with_service,with_tls,with_preparation,with_launchd,start,coordinator,None,before_swap,prepared)
}
fn release_binary_fixture_enrolled(with_review:bool,with_application:bool,with_metadata:bool,with_components:bool,with_service:bool,with_tls:bool,with_preparation:bool,with_launchd:bool,start:Option<(usize,bool)>,coordinator:u8,budget:Option<BootstrapBudget>)->(Fixture,[File;2],Vec<u8>){
    use ed25519_dalek::Signer;
    let f=ab_fixture();f.publish().unwrap();install_binaries(&f).unwrap();
    if with_review||with_application{rb_prepare(&f,RbCtl::default(),ri_calls()).unwrap();if with_application{ab_prepare(&f,AbCtl::default()).unwrap();}
        if with_metadata{prepare_layout(&f).unwrap();prepare_review(&f,2000).unwrap();prepare_review(&f,2002).unwrap();prepare_jobs(&f).unwrap();}
        fs::write(f.path().join("Milvago Review.app/Contents/MacOS/milvago-macos-review"),vec![b'Q';4096]).unwrap();}
    if with_application{fs::write(ab_bundle(&f).join("Contents/MacOS/milvago-safari-app"),vec![b'P';4096]).unwrap();}
    let path=f.installation().join("runtime-bootstrap.json");let mut intent:serde_json::Value=serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    let current=intent["release_request"].as_str().unwrap().as_bytes().to_vec();let mut old:serde_json::Value=serde_json::from_slice(&current).unwrap();
    let mut manifest:serde_json::Value=serde_json::from_slice(&STANDARD.decode(old["release_manifest"]["payload"].as_str().unwrap()).unwrap()).unwrap();
    fs::write(jobs_agent(&f),vec![b'O';4096]).unwrap();
    manifest["release"]="0.0.0".into();manifest["agent"]["sha256"]=crate::sha256_hex(&vec![b'O';4096]).into();
    if with_review||with_application{manifest["helpers"]["review"]["sha256"]=crate::sha256_hex(&vec![b'Q';4096]).into();}
    if with_application{manifest["application"]["app"]["sha256"]=crate::sha256_hex(&vec![b'P';4096]).into();}
    manifest["expires_at"]=serde_json::json!((milvago_browser_agent::Timestamp::now()-time::Duration::hours(1)).rfc3339_seconds());
    let payload=serde_json::to_vec(&manifest).unwrap();let mut message=b"milvago.macos-runtime-release.v2\0".to_vec();message.extend_from_slice(&payload);
    old["release_manifest"]["payload"]=STANDARD.encode(&payload).into();old["release_manifest"]["signature"]=STANDARD.encode(ed25519_dalek::SigningKey::from_bytes(&[42;32]).sign(&message).to_bytes()).into();
    let runtime_path=f.path().join("runtime.json");let mut runtime:serde_json::Value=serde_json::from_slice(&fs::read(&runtime_path).unwrap()).unwrap();runtime["release"]="0.0.0".into();let runtime=serde_json::to_vec(&runtime).unwrap();
    intent["runtime_sha256"]=crate::sha256_hex(&runtime).into();intent["release_request"]=serde_json::to_string(&old).unwrap().into();fs::write(runtime_path,runtime).unwrap();fs::write(path,serde_json::to_vec(&intent).unwrap()).unwrap();
    let locks=successor_historical_locks(&f);let source=match budget{Some(budget)=>successor_historical_source_budget(&f,&current,&locks,budget),None=>successor_historical_source(&f,&current,&locks)}.unwrap();
    if with_application{let i=&source.identity;let stamp=super::super::digest(b"milvago.macos.application-bundle-source.v1",&[&i.runtime_binding.release_commitment(),i.runtime_record.bytes(),i.provision_record.bytes(),i.state_record.bytes(),i.account.user_record.as_bytes(),i.account.group_record.as_bytes(),i.machine.as_bytes()]);let input=i.runtime_binding.application_expected_input(stamp).unwrap();fs::write(f.path().join("application-runtime.expected"),input.bytes()).unwrap();}
    if with_metadata{release_metadata_historicalize(&f,&source);}
    if with_components{
        let data=components::prepared_record_data(&source.identity,uuid::Uuid::new_v4(),&||source.operation().check()).unwrap();
        for(name,bytes)in [files::components::INTENT,files::components::COMPLETE].into_iter().zip(data){let record=source.installation.create_leased(name,&bytes,0o600,&||source.operation().check()).unwrap();record.durable(&source.installation).unwrap();record.close().unwrap();}
    }
    if with_service{release_ready_historical_service(&f,&source,with_tls);}
    if with_preparation{release_ready_historical_preparation(&source,with_tls);}
    if with_launchd{release_launchd_historical(&f,&source,with_preparation);}
    if let Some((count,ready))=start{release_start_historical(&f,&source,count,ready);}
    if coordinator!=0{release_coordinator_historical(&f,&source.identity,coordinator);}
    origin_prepare(&source).close().unwrap();source.finish().unwrap();
    (f,locks,current)
}
fn release_binary_fixture_coordinator_budget(with_review:bool,with_application:bool,with_metadata:bool,with_components:bool,with_service:bool,with_tls:bool,with_preparation:bool,with_launchd:bool,start:Option<(usize,bool)>,coordinator:u8,budget:Option<BootstrapBudget>,before_swap:impl FnOnce(&Fixture,&Identity,uuid::Uuid),prepared:impl FnOnce(&Fixture,&release_runtime::RuntimeSwap))->(Fixture,[File;2],release_runtime::RuntimeSwap,files::release_store::Parts,uuid::Uuid){
    let (f,locks,current)=release_binary_fixture_enrolled(with_review,with_application,with_metadata,with_components,with_service,with_tls,with_preparation,with_launchd,start,coordinator,budget);
    let Source{identity,policy}=match budget{Some(budget)=>successor_historical_source_budget(&f,&current,&locks,budget),None=>successor_historical_source(&f,&current,&locks)}.unwrap();policy.close().unwrap();
    let operation=uuid::Uuid::new_v4();before_swap(&f,&identity,operation);
    let mut swap=if with_launchd{release_runtime::RuntimeSwap::prepare_with_launchd(identity,operation,launchd_directory(&f),&||Ok(()),&||Ok(()))}else{release_runtime::RuntimeSwap::prepare(identity,operation,&||Ok(()),&||Ok(()))}.unwrap();prepared(&f,&swap);swap.apply(&||Ok(()),&||Ok(())).unwrap();
    let i=swap.identity().unwrap();let expected=release_binary_artifacts(i,operation);
    let mut contents=vec![fs::read(binary_input(&f)).unwrap(),fs::read(f.installation().join("binary-source/milvago-code-verifier")).unwrap()];
    contents.extend(RI_FILES.iter().map(|name|fs::read(rb_source(&f).join(name)).unwrap()));
    let edition=if ab_edition()==0{milvago_macos_artifact_identity::Edition::Community}else{milvago_macos_artifact_identity::Edition::Commercial};
    contents.extend((0..53).map(|n|fs::read(ab_source(&f).join(ApplicationFile::from_index(n).unwrap().relative_path(edition).unwrap())).unwrap()));
    let parts=std::array::from_fn(|n|files::release_store::Part{bytes:contents[n].len()as u64,sha256:sha2::Sha256::digest(&contents[n]).into()});
    let layout=files::release_store::Layout::new(&expected,parts).unwrap();let root=f.installation().join("release-staging").join(operation.to_string());
    fs::create_dir_all(&root).unwrap();for path in [root.parent().unwrap(),&root]{fs::set_permissions(path,fs::Permissions::from_mode(0o700)).unwrap();}
    let mut paths:Vec<std::path::PathBuf>=Vec::new();for(parent,name,part)in layout.fixture_entries(){let path=parent.map_or_else(||root.join(&name),|p|paths[p].join(&name));
        if let Some(n)=part{fs::write(&path,&contents[n]).unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o600)).unwrap();}else{fs::create_dir(&path).unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o700)).unwrap();}paths.push(path);
    }
    (f,locks,swap,parts,operation)
}
fn release_binary_artifacts(i:&Identity,operation:uuid::Uuid)->release_transition::Artifacts{
    use milvago_macos_artifact_identity::{ReleaseLocation,ReleaseStage};
    release_transition::Artifacts{binaries:i.runtime_binding.installed_binaries().unwrap(),review:i.runtime_binding.installed_review().unwrap(),application:i.runtime_binding.installed_application().unwrap(),
        source:ReleaseLocation::new(&operation.to_string(),ReleaseStage::Source).unwrap(),staging:ReleaseLocation::new(&operation.to_string(),ReleaseStage::Staging).unwrap()}
}
fn release_binary_prepare(f:&Fixture,swap:&mut release_runtime::RuntimeSwap,parts:files::release_store::Parts,operation:uuid::Uuid,inspect:&impl Fn(&milvago_macos_artifact_identity::ExpectedInstalledBinary)->Result<()>,guard:&impl Fn()->Result<()>)->Result<()>{
    let installation=RootDirectory::fixture(&f.installation(),true)?;
    let expected=release_binary_artifacts(swap.identity()?,operation);let layout=files::release_store::Layout::new(&expected,parts)?;
    let tree=files::release_store::Tree::staged(&installation,operation,layout,&||Ok(()))?;
    let result=swap.prepare_binaries(&tree,inspect,guard,&||Ok(()));result.and(tree.close()).and(installation.close())
}
fn release_binary_originals(f:&Fixture)->Vec<(std::path::PathBuf,u64,Option<Vec<u8>>)>{
    [f.path().join("bin"),jobs_agent(f),f.path().join("bin/milvago-code-verifier"),binary_intent(f),binary_complete(f),f.registration().join("state.key"),f.registration().join("state.bin"),f.installation().join(release_origin::NAME)]
        .into_iter().map(|p|{let m=fs::metadata(&p).unwrap();let bytes=m.is_file().then(||fs::read(&p).unwrap());(p,m.ino(),bytes)}).collect()
}
fn release_binary_unchanged(before:&[(std::path::PathBuf,u64,Option<Vec<u8>>)]){
    for(p,ino,bytes)in before{assert_eq!(fs::metadata(p).unwrap().ino(),*ino,"{}",p.display());if let Some(bytes)=bytes{assert_eq!(fs::read(p).unwrap(),*bytes);}}
}
fn release_binary_close(swap:release_runtime::RuntimeSwap,locks:[File;2]){swap.close().unwrap();for lock in locks{files::close(lock).unwrap();}}
#[test]#[ignore="isolated actual binary replacement through original publisher under retained runtime fence"]
fn macos_release_binaries_root_replaces_real_pair_and_preserves_originals(){
    let(f,locks,mut swap,parts,operation)=release_binary_fixture();let before=release_binary_originals(&f);
    release_binary_prepare(&f,&mut swap,parts,operation,&|_|Ok(()),&||Ok(())).unwrap();release_binary_unchanged(&before);
    let inspected=Cell::new(0);swap.apply_binaries(&|e|{inspected.set(inspected.get()+1);assert_eq!(fs::read(f.path().join("bin").join(e.name())).unwrap().len()as u64,e.bytes());Ok(())},&||Ok(()),&||Ok(())).unwrap();assert_eq!(inspected.get(),2);
    assert_eq!(fs::read(jobs_agent(&f)).unwrap(),fs::read(binary_input(&f)).unwrap());assert_ne!(fs::metadata(jobs_agent(&f)).unwrap().ino(),before[1].1);
    assert_eq!(fs::metadata(f.path().join(".release-bin.original")).unwrap().ino(),before[0].1);assert_eq!(fs::read(f.path().join(".release-bin.original").join(jobs_agent(&f).file_name().unwrap())).unwrap(),before[1].2.as_ref().unwrap().clone());
    for(index,name)in [(3,".release-binaries-intent.original"),(4,".release-binaries-complete.original")]{assert_eq!(fs::metadata(f.installation().join(name)).unwrap().ino(),before[index].1);assert_eq!(fs::read(f.installation().join(name)).unwrap(),*before[index].2.as_ref().unwrap());}
    release_binary_unchanged(&before[5..]);assert!(f.path().join(crate::proxy::service_launchd::RELEASE_MUTATION).exists());assert!(f.source().is_err());release_binary_close(swap,locks);
}
#[test]#[ignore="isolated hot rollback restores exact binary and receipt inodes"]
fn macos_release_binaries_root_rollback_restores_exact_code_and_receipts(){
    let(f,locks,mut swap,parts,operation)=release_binary_fixture();let before=release_binary_originals(&f);
    release_binary_prepare(&f,&mut swap,parts,operation,&|_|Ok(()),&||Ok(())).unwrap();swap.apply_binaries(&|_|Ok(()),&||Ok(()),&||Ok(())).unwrap();
    swap.rollback(&||Ok(()),&||Ok(())).unwrap();release_binary_unchanged(&before);assert_eq!(swap.identity().unwrap().runtime_binding.version(),"0.0.0");
    assert!(f.path().join(".release-bin.next").exists());assert!(swap.apply_binaries(&|_|Ok(()),&||Ok(()),&||Ok(())).is_err());release_binary_close(swap,locks);
}
#[test]#[ignore="isolated interrupted runtime rollback continues with the same already restored binary objects"]
fn macos_release_binaries_root_interrupted_runtime_rollback_retains_restored_code(){
    let(f,locks,mut swap,parts,operation)=release_binary_fixture();let before=release_binary_originals(&f);
    release_binary_prepare(&f,&mut swap,parts,operation,&|_|Ok(()),&||Ok(())).unwrap();swap.apply_binaries(&|_|Ok(()),&||Ok(()),&||Ok(())).unwrap();let fired=Cell::new(false);
    assert!(swap.rollback(&||{if !f.path().join("runtime.json").exists(){fired.set(true);Err(refused())}else{Ok(())}},&||Ok(())).is_err());assert!(fired.get());release_binary_unchanged(&before);
    swap.rollback(&||Ok(()),&||Ok(())).unwrap();release_binary_unchanged(&before);assert_eq!(swap.identity().unwrap().runtime_binding.version(),"0.0.0");release_binary_close(swap,locks);
}
#[test]#[ignore="isolated failure after each exclusive code/receipt move remains rollbackable"]
fn macos_release_binaries_root_each_interrupted_move_restores_originals(){
    for phase in 0..6{
        let(f,locks,mut swap,parts,operation)=release_binary_fixture();let before=release_binary_originals(&f);release_binary_prepare(&f,&mut swap,parts,operation,&|_|Ok(()),&||Ok(())).unwrap();let fired=Cell::new(false);
        let guard=||{let a=f.installation().join(".release-binaries-intent.original").exists();let b=f.installation().join(".release-binaries-complete.original").exists();let c=f.path().join(".release-bin.original").exists();let d=f.path().join("bin").exists();
            let e=binary_intent(&f).exists();let g=binary_complete(&f).exists();let reached=match phase{0=>a&&!b,1=>b&&!c,2=>c&&!d,3=>c&&d&&!e,4=>c&&d&&e&&!g,_=>c&&d&&e&&g};
            if reached{fired.set(true);Err(refused())}else{Ok(())}};
        assert!(swap.apply_binaries(&|_|Ok(()),&guard,&||Ok(())).is_err(),"{phase}");assert!(fired.get());swap.rollback(&||Ok(()),&||Ok(())).unwrap();release_binary_unchanged(&before);release_binary_close(swap,locks);
    }
}
#[test]#[ignore="isolated existing fixed successor slots are preserved without adoption"]
fn macos_release_binaries_root_preserves_foreign_backup_and_next_objects(){
    for(private,name)in [(false,".release-bin.original"),(false,".release-bin.next"),(false,".bin.pending"),(true,".release-binaries-intent.original"),(true,".release-binaries-complete.original"),(true,".release-binaries-intent.next"),(true,".release-binaries-complete.next")]{
        let(f,locks,mut swap,parts,operation)=release_binary_fixture();let before=release_binary_originals(&f);let path=if private{f.installation().join(name)}else{f.path().join(name)};fs::write(&path,b"\x89PNG\r\n").unwrap();let ino=fs::metadata(&path).unwrap().ino();
        assert!(release_binary_prepare(&f,&mut swap,parts,operation,&|_|Ok(()),&||Ok(())).is_err());release_binary_unchanged(&before);assert_eq!(fs::read(&path).unwrap(),b"\x89PNG\r\n");assert_eq!(fs::metadata(path).unwrap().ino(),ino);swap.rollback(&||Ok(()),&||Ok(())).unwrap();release_binary_close(swap,locks);
    }
}
#[test]#[ignore="isolated native old/new observer refusal never grants successful replacement"]
fn macos_release_binaries_root_signature_failure_preserves_rollback(){
    for old in [true,false]{let(f,locks,mut swap,parts,operation)=release_binary_fixture();let before=release_binary_originals(&f);
        if old{assert!(release_binary_prepare(&f,&mut swap,parts,operation,&|_|Err(refused()),&||Ok(())).is_err());assert!(!f.path().join(".release-bin.next").exists());}
        else{release_binary_prepare(&f,&mut swap,parts,operation,&|_|Ok(()),&||Ok(())).unwrap();assert!(swap.apply_binaries(&|_|Err(refused()),&||Ok(()),&||Ok(())).is_err());}
        swap.rollback(&||Ok(()),&||Ok(())).unwrap();release_binary_unchanged(&before);release_binary_close(swap,locks);
    }
}
#[test]#[ignore="isolated prepared file substitution cannot be promoted even with identical bytes"]
fn macos_release_binaries_root_substituted_next_inode_is_refused(){
    let(f,locks,mut swap,parts,operation)=release_binary_fixture();let before=release_binary_originals(&f);release_binary_prepare(&f,&mut swap,parts,operation,&|_|Ok(()),&||Ok(())).unwrap();
    retire_replace(&f.path().join(".release-bin.next").join(jobs_agent(&f).file_name().unwrap()));
    assert!(swap.apply_binaries(&|_|Ok(()),&||Ok(()),&||Ok(())).is_err());release_binary_unchanged(&before);assert!(swap.rollback(&||Ok(()),&||Ok(())).is_err());assert!(swap.close().is_err());for lock in locks{files::close(lock).unwrap();}
}
#[test]#[ignore="isolated final native observer mutation is detected before success"]
fn macos_release_binaries_root_last_observer_cannot_change_installed_pair(){
    let(f,locks,mut swap,parts,operation)=release_binary_fixture();let before=release_binary_originals(&f);release_binary_prepare(&f,&mut swap,parts,operation,&|_|Ok(()),&||Ok(())).unwrap();let fired=Cell::new(false);
    assert!(swap.apply_binaries(&|_|{if !fired.replace(true){fs::write(jobs_agent(&f),b"changed").unwrap();}Ok(())},&||Ok(()),&||Ok(())).is_err());assert!(fired.get());
    assert_eq!(fs::metadata(f.path().join(".release-bin.original")).unwrap().ino(),before[0].1);assert!(f.path().join(crate::proxy::service_launchd::RELEASE_MUTATION).exists());assert!(swap.close().is_err());for lock in locks{files::close(lock).unwrap();}
}
#[test]#[ignore="isolated failed pure lease cannot move original code or be retried"]
fn macos_release_binaries_root_expired_lease_prevents_mutation_and_retry(){
    let(f,locks,mut swap,parts,operation)=release_binary_fixture();let before=release_binary_originals(&f);release_binary_prepare(&f,&mut swap,parts,operation,&|_|Ok(()),&||Ok(())).unwrap();
    assert!(swap.apply_binaries(&|_|Ok(()),&||Ok(()),&||Err(refused())).is_err());release_binary_unchanged(&before);assert!(swap.apply_binaries(&|_|Ok(()),&||Ok(()),&||Ok(())).is_err());
    swap.rollback(&||Ok(()),&||Ok(())).unwrap();release_binary_unchanged(&before);release_binary_close(swap,locks);
}
#[test]#[ignore="isolated copying failure leaves original code and receipts intact"]
fn macos_release_binaries_root_partial_preparation_cannot_replace_originals(){
    for point in [files::Fault::BinariesCopied,files::Fault::BinariesPrivatePublished,files::Fault::BinariesComplete]{
        let(f,locks,mut swap,parts,operation)=release_binary_fixture();let before=release_binary_originals(&f);files::inject(point);
        assert!(release_binary_prepare(&f,&mut swap,parts,operation,&|_|Ok(()),&||Ok(())).is_err());assert!(files::fault_consumed());release_binary_unchanged(&before);
        swap.rollback(&||Ok(()),&||Ok(())).unwrap();release_binary_unchanged(&before);release_binary_close(swap,locks);
    }
}
#[test]#[ignore="isolated tree adapter binds staging namespace, operation, installation and signed binary parts"]
fn macos_release_binaries_root_tree_input_requires_exact_staged_release(){
    let(f,locks,swap,parts,operation)=release_binary_fixture();let i=swap.identity().unwrap();let installation=RootDirectory::fixture(&f.installation(),true).unwrap();let expected=release_binary_artifacts(i,operation);
    let tree=files::release_store::Tree::staged(&installation,operation,files::release_store::Layout::new(&expected,parts).unwrap(),&||Ok(())).unwrap();
    assert!(tree.binary_input(&installation,uuid::Uuid::new_v4(),expected.binaries.clone()).is_err());
    let(foreign,foreign_locks,foreign_identity)=runtime_swap_fixture();foreign_identity.finish().unwrap();for lock in foreign_locks{files::close(lock).unwrap();}
    let wrong=RootDirectory::fixture(&foreign.installation(),true).unwrap();assert!(tree.binary_input(&wrong,operation,expected.binaries.clone()).is_err());wrong.close().unwrap();
    use binary_source::Input;let input=tree.binary_input(&installation,operation,expected.binaries).unwrap();assert_eq!(input.files().map(|(e,_)|e.bytes()),[4096,4096]);input.check().unwrap();
    tree.close().unwrap();installation.close().unwrap();release_binary_close(swap,locks);
}
