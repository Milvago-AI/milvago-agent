// Model historical acknowledgements as data. No old executable or native job
// is run; only the current isolated service reader executes during replacement.
fn release_start_names(f:&Fixture,old:bool)->[std::path::PathBuf;4]{
    (if old{[".release-start-agent-intent.original",".release-start-agent-accepted.original",".release-start-maintenance-intent.original",".release-start-maintenance-accepted.original"]}
    else{["service-start-agent.intent.json","service-start-agent.accepted.json","service-start-maintenance.intent.json","service-start-maintenance.accepted.json"]}).map(|n|f.installation().join(n))
}
fn release_start_historical(f:&Fixture,source:&Source,count:usize,ready:bool){
    assert!(count<=4);
    #[derive(serde::Serialize)]struct Intent{schema:u32,boot:uuid::Uuid,job:&'static str,preparation:[u8;32],publication:[[u8;32];2]}
    #[derive(serde::Serialize)]struct Accepted{schema:u32,intent:[u8;32]}
    #[derive(serde::Serialize)]struct Ready{schema:u32,intent:[u8;32],facts:[u8;32],process:[u8;32]}
    let preparation=preparation::RetirementEvidence::capture(source).unwrap().unwrap();let proof=preparation.witness();
    let global=launchd_directory(f);let bundle=source.runtime_binding.service_jobs_data().unwrap();
    let publication=files::service_launchd::reopen(&source.public,&source.installation,&global,service_launchd::stamp(source),proof,&bundle).unwrap();let witnesses=publication.witnesses();
    let boot=uuid::Uuid::new_v4();let names=release_start_names(f,false);let mut records:Vec<Record>=Vec::new();
    for index in 0..count{
        let bytes=if index%2==0{serde_json::to_vec(&Intent{schema:1,boot,job:if index==0{"agent"}else{"maintenance"},preparation:proof,publication:witnesses}).unwrap()}
            else if index==1&&ready{serde_json::to_vec(&Ready{schema:2,intent:records[index-1].witness(),facts:preparation.archived_service_facts(),process:[9;32]}).unwrap()}
            else{serde_json::to_vec(&Accepted{schema:1,intent:records[index-1].witness()}).unwrap()};
        let name=if index==0{"service-start-agent.intent.json"}else if index==1{"service-start-agent.accepted.json"}else if index==2{"service-start-maintenance.intent.json"}else{"service-start-maintenance.accepted.json"};
        records.push(source.installation.create_leased(name,&bytes,0o600,&||source.operation().check()).unwrap());assert!(names[index].exists());
    }
    for r in records{r.close().unwrap();}publication.close().unwrap();preparation.close().unwrap();global.close().unwrap();
}
fn release_start_before(f:&Fixture)->Vec<(std::path::PathBuf,u64,Option<Vec<u8>>)>{
    release_start_names(f,false).into_iter().filter(|p|p.exists()).map(|p|{let inode=fs::metadata(&p).unwrap().ino();let bytes=fs::read(&p).unwrap();(p,inode,Some(bytes))}).collect()
}
fn release_start_ready(count:usize,ready:bool)->(Fixture,[File;2],release_runtime::RuntimeSwap){
    let(f,locks,mut swap)=release_ready_fixture_start(false,true,true,Some((count,ready)));
    release_ready_observe(&f,&mut swap,false,"nonce-release-no-tls");
    swap.prepare_preparation_metadata(&||Ok(()),&||Ok(())).unwrap();swap.apply_preparation_metadata(&||Ok(()),&||Ok(())).unwrap();
    swap.prepare_launchd_metadata(&||Ok(()),&||Ok(())).unwrap();swap.apply_launchd_metadata(&||Ok(()),&||Ok(())).unwrap();(f,locks,swap)
}
fn release_start_restored(f:&Fixture,swap:&release_runtime::RuntimeSwap,before:&[(std::path::PathBuf,u64,Option<Vec<u8>>)]){
    release_binary_unchanged(before);let i=swap.identity().unwrap();let global=launchd_directory(f);let bundle=i.runtime_binding.service_jobs_data().unwrap();let preparation=preparation::RetirementEvidence::capture(i).unwrap().unwrap();
    let publication=files::service_launchd::reopen(&i.public,&i.installation,&global,service_launchd::stamp(i),preparation.witness(),&bundle).unwrap();
    let(records,_)=service_start::archive::capture(i,publication.witnesses(),&||i.operation().check()).unwrap();assert_eq!(records.len(),before.len());
    for(_,r)in records{r.close().unwrap();}publication.close().unwrap();preparation.close().unwrap();global.close().unwrap();
}
#[test]#[ignore="isolated old startup acknowledgements are retained without acknowledging a new bootstrap"]
fn macos_release_start_root_archives_original_acknowledgements_with_exact_inodes(){
    let(f,locks,mut swap)=release_start_ready(4,true);let before=release_start_before(&f);assert!(swap.start_archive_witness(&||Ok(()),&||Ok(())).is_err());
    swap.archive_start_records(&||Ok(()),&||Ok(())).unwrap();assert_ne!(swap.start_archive_witness(&||Ok(()),&||Ok(())).unwrap(),[0;32]);
    for(index,path)in release_start_names(&f,true).into_iter().enumerate(){assert_eq!(fs::metadata(&path).unwrap().ino(),before[index].1);assert_eq!(fs::read(path).unwrap(),*before[index].2.as_ref().unwrap());}
    assert!(release_start_names(&f,false).iter().all(|p|!p.exists()));assert!(f.source().is_err());assert!(!application_activation_clear(f.path()));assert!(swap.archive_start_records(&||Ok(()),&||Ok(())).is_err());
    swap.rollback(&||Ok(()),&||Ok(())).unwrap();release_start_restored(&f,&swap,&before);release_binary_close(swap,locks);
}
#[test]#[ignore="isolated every legal startup prefix and both agent acceptance formats remain historical data"]
fn macos_release_start_root_preserves_absence_and_each_uncertain_startup_prefix(){
    for count in 0..=4{for ready in [false,true]{
        let(f,locks,mut swap)=release_start_ready(count,ready);let before=release_start_before(&f);swap.archive_start_records(&||Ok(()),&||Ok(())).unwrap();
        assert!(release_start_names(&f,false).iter().all(|p|!p.exists()));assert_eq!(release_start_names(&f,true).iter().filter(|p|p.exists()).count(),count);
        swap.rollback(&||Ok(()),&||Ok(())).unwrap();release_start_restored(&f,&swap,&before);release_binary_close(swap,locks);
    }}
}
#[test]#[ignore="isolated each of four startup archive moves preserves full rollback lineage"]
fn macos_release_start_root_each_interrupted_archive_move_restores_originals(){
    for phase in 0..4{
        let(f,locks,mut swap)=release_start_ready(4,true);let before=release_start_before(&f);let old=release_start_names(&f,true);let fired=Cell::new(false);
        let guard=||{if old.iter().filter(|p|p.exists()).count()>phase{fired.set(true);Err(refused())}else{Ok(())}};
        assert!(swap.archive_start_records(&guard,&||Ok(())).is_err());assert!(fired.get());
        swap.rollback(&||Ok(()),&||Ok(())).unwrap();release_start_restored(&f,&swap,&before);release_binary_close(swap,locks);
    }
}
#[test]#[ignore="isolated sync failure after archive rename keeps the actual locator for rollback"]
fn macos_release_start_root_sync_failure_after_rename_preserves_originals(){
    let(f,locks,mut swap)=release_start_ready(4,true);let before=release_start_before(&f);let metadata=fs::metadata(&before[0].0).unwrap();let injected=Cell::new(false);
    let guard=||{if !injected.replace(true){files::inject_sync_fault(metadata.dev(),metadata.ino());}Ok(())};
    assert!(swap.archive_start_records(&guard,&||Ok(())).is_err());assert!(injected.get()&&files::sync_fault_consumed());swap.rollback(&||Ok(()),&||Ok(())).unwrap();release_start_restored(&f,&swap,&before);release_binary_close(swap,locks);
}
#[test]#[ignore="isolated equal-content active startup inode replacement cannot be adopted"]
fn macos_release_start_root_substituted_start_record_cannot_be_archived(){
    let(f,locks,mut swap)=release_start_ready(4,true);let path=&release_start_names(&f,false)[0];let bytes=fs::read(path).unwrap();
    fs::rename(path,f.installation().join("kept-start-inode")).unwrap();fs::write(path,&bytes).unwrap();fs::set_permissions(path,fs::Permissions::from_mode(0o600)).unwrap();let inode=fs::metadata(path).unwrap().ino();
    assert!(swap.archive_start_records(&||Ok(()),&||Ok(())).is_err());assert_eq!(fs::metadata(path).unwrap().ino(),inode);assert_eq!(fs::read(path).unwrap(),bytes);assert!(release_start_names(&f,true).iter().all(|p|!p.exists()));assert!(swap.close().is_err());for lock in locks{files::close(lock).unwrap();}
}
fn release_start_current_fixture()->Fixture{
    let f=start_fixture(true);let manager=StartManager::new(&f);start_fixture_run(&manager,||Ok((ACCOUNT,MACHINE.into()))).unwrap();f
}
fn release_start_capture(f:&Fixture)->Result<()>{
    let source=f.source()?;let global=files::service_launchd::release::Replacement::capture(&source.identity,launchd_directory(f),&||source.check(),&||source.operation().check())?;
    let result=files::release_start::Archive::capture(&source.identity,&global,uuid::Uuid::new_v4(),&||source.check(),&||source.operation().check()).and_then(|a|a.close(&source.installation));
    let closed=global.close(&source.public,&source.installation).and(source.finish());result.and(closed)
}
#[test]#[ignore="isolated foreign startup archive slots are rejected before a mutation fence"]
fn macos_release_start_root_capture_preserves_foreign_archive_slots(){
    for index in 0..4{let f=release_start_current_fixture();let before=release_start_before(&f);let path=&release_start_names(&f,true)[index];fs::write(path,b"foreign-preserve").unwrap();fs::set_permissions(path,fs::Permissions::from_mode(0o600)).unwrap();let inode=fs::metadata(path).unwrap().ino();
        assert!(release_start_capture(&f).is_err());release_binary_unchanged(&before);assert_eq!(fs::metadata(path).unwrap().ino(),inode);assert_eq!(fs::read(path).unwrap(),b"foreign-preserve");assert!(!f.path().join(crate::proxy::service_launchd::RELEASE_MUTATION).exists());}
}
#[test]#[ignore="isolated startup archive admission rejects altered context, linkage, health, metadata and partial order"]
fn macos_release_start_root_capture_rejects_invalid_historical_startup(){
    for case in 0..12{
        let f=release_start_current_fixture();let paths=release_start_names(&f,false);
        match case{
            0=>fs::remove_file(&paths[0]).unwrap(),1=>fs::remove_file(&paths[1]).unwrap(),
            2..=5=>{let path=&paths[if case==3{2}else{0}];let mut v:serde_json::Value=serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
                match case{2=>v["boot"]=uuid::Uuid::max().to_string().into(),3=>v["boot"]=uuid::Uuid::new_v4().to_string().into(),4=>v["preparation"]=serde_json::json!(vec![0u8;32]),_=>v["publication"]=serde_json::json!(vec![vec![0u8;32];2])};fs::write(path,serde_json::to_vec(&v).unwrap()).unwrap();},
            6=>{let mut v:serde_json::Value=serde_json::from_slice(&fs::read(&paths[1]).unwrap()).unwrap();v["intent"]=serde_json::json!(vec![0u8;32]);fs::write(&paths[1],serde_json::to_vec(&v).unwrap()).unwrap();},
            7|8=>{let source=f.source().unwrap();let intent=source.installation.record_exact("service-start-agent.intent.json",4096,0o600).unwrap();let evidence=preparation::RetirementEvidence::capture(&source).unwrap().unwrap();
                #[derive(serde::Serialize)]struct Health{schema:u32,intent:[u8;32],facts:[u8;32],process:[u8;32]}
                let correct=evidence.archived_service_facts();let mut wrong=correct;wrong[0]^=1;
                let bytes=serde_json::to_vec(&Health{schema:2,intent:intent.witness(),facts:if case==7{wrong}else{correct},process:if case==8{[0;32]}else{[9;32]}}).unwrap();intent.close().unwrap();evidence.close().unwrap();source.finish().unwrap();fs::write(&paths[1],bytes).unwrap();},
            9=>fs::write(&paths[0],b"\x89PNG\r\n\x1a\n").unwrap(),10=>fs::set_permissions(&paths[0],fs::Permissions::from_mode(0o644)).unwrap(),
            _=>fs::hard_link(&paths[1],f.installation().join("foreign-start-hardlink")).unwrap(),
        }
        let before=release_start_before(&f);assert!(release_start_capture(&f).is_err(),"case {case}");release_binary_unchanged(&before);assert!(!f.path().join(crate::proxy::service_launchd::RELEASE_MUTATION).exists());
    }
}
#[test]#[ignore="isolated startup records stay active until current global publication is applied"]
fn macos_release_start_root_requires_current_global_readiness_before_archiving(){
    let(f,locks,mut swap)=release_ready_fixture_start(false,true,true,Some((4,true)));let before=release_start_before(&f);
    assert!(swap.archive_start_records(&||Ok(()),&||Ok(())).is_err());release_binary_unchanged(&before);
    release_ready_observe(&f,&mut swap,false,"nonce-release-no-tls");swap.prepare_preparation_metadata(&||Ok(()),&||Ok(())).unwrap();swap.apply_preparation_metadata(&||Ok(()),&||Ok(())).unwrap();swap.prepare_launchd_metadata(&||Ok(()),&||Ok(())).unwrap();
    assert!(swap.archive_start_records(&||Ok(()),&||Ok(())).is_err());release_binary_unchanged(&before);assert!(release_start_names(&f,true).iter().all(|p|!p.exists()));
    swap.rollback(&||Ok(()),&||Ok(())).unwrap();release_start_restored(&f,&swap,&before);release_binary_close(swap,locks);
}
#[test]#[ignore="isolated original external lease cannot be renewed by archival or witness reads"]
fn macos_release_start_root_expired_lease_cannot_archive_or_supply_a_witness(){
    let(f,locks,mut swap)=release_start_ready(4,true);let before=release_start_before(&f);assert!(swap.archive_start_records(&||Ok(()),&||Err(refused())).is_err());release_binary_unchanged(&before);assert!(swap.start_archive_witness(&||Ok(()),&||Ok(())).is_err());
    swap.rollback(&||Ok(()),&||Ok(())).unwrap();release_start_restored(&f,&swap,&before);release_binary_close(swap,locks);
}
#[test]#[ignore="isolated synthetic commit leaves old receipts archived and ordinary startup needs fresh bootstrap"]
fn macos_release_start_root_ordinary_start_after_synthetic_commit_creates_new_acknowledgements(){
    let(f,locks,mut swap)=release_start_ready(4,true);swap.archive_start_records(&||Ok(()),&||Ok(())).unwrap();let old=release_start_names(&f,true).map(|p|fs::read(p).unwrap());release_binary_close(swap,locks);
    // Fixture-only commit. Product code still cannot remove any fence or
    // begin a native mutation/startup lifecycle in this source epoch.
    fs::remove_file(f.path().join(crate::proxy::service_launchd::RELEASE_MUTATION)).unwrap();
    let manager=StartManager::new(&f);start_fixture_run(&manager,||Ok((ACCOUNT,MACHINE.into()))).unwrap();assert_eq!(*manager.calls.borrow(),StartJob::ALL);
    for(index,path)in release_start_names(&f,true).into_iter().enumerate(){assert_eq!(fs::read(path).unwrap(),old[index]);}
    for(index,path)in release_start_names(&f,false).into_iter().enumerate(){assert_ne!(fs::read(path).unwrap(),old[index]);}
}
