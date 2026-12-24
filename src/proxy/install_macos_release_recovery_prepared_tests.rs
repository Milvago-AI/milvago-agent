fn recovery_prepared_fixture(jobs:bool,limit:std::time::Duration)->(Fixture,Identity,runtime::RecoveryRuntime){
    let(f,locks,parent,view,mut swap)=parent_code_fixture_metadata(None,true);if jobs{parent_jobs_apply(&mut swap);}swap.close().unwrap();view.close().unwrap();parent.finish().unwrap();for lock in locks{files::close(lock).unwrap();}
    let i=recovery_runtime_load(&f,BootstrapBudget::capture(limit).unwrap()).unwrap();let runtime=runtime::RecoveryRuntime::capture(&i,&||Ok(())).unwrap();(f,i,runtime)
}
fn recovery_prepared_default()->(Fixture,Identity,runtime::RecoveryRuntime){recovery_prepared_fixture(true,std::time::Duration::from_secs(30))}
#[test]#[ignore="isolated real current job producers and App expectations match the fresh recovery/code context"]
fn macos_recovery_prepared_root_real_current_jobs_app_context_and_closes(){
    let(f,i,runtime)=recovery_prepared_default();let snapshot=recovery_runtime_snapshot(&f);let ctl=ParentCodeControl::default();let mut code=release_parent::code::Recovered::open(&runtime,&i,|_|Ok(ParentCodeObservation::open(&f,ctl.clone())),&||Ok(())).unwrap();let fds=parent_jobs_fds(&f);
    let prepared=release_parent::recovery_metadata::Prepared::open(&mut code,&||Ok(())).unwrap();let witness=prepared.witnesses(&mut code,&||Ok(())).unwrap();assert!(witness.iter().all(|v|*v!=[0;32]));assert_eq!(prepared.witnesses(&mut code,&||Ok(())).unwrap(),witness);prepared.check(&code,&||Ok(())).unwrap();prepared.close(&mut code,&||Ok(())).unwrap();assert_eq!(parent_jobs_fds(&f),fds);
    code.close(&||Ok(())).unwrap();parent_code_closed(&ctl);runtime.close(&i,&||Ok(())).unwrap();i.finish().unwrap();runtime_swap_unchanged(&snapshot);assert!(f.source().is_err());
}
#[test]#[ignore="isolated old prepared jobs cannot stand for current metadata, and capture cannot be restarted"]
fn macos_recovery_prepared_root_old_jobs_and_repeated_capture_refuse(){
    for current in [false,true]{
        let(f,i,runtime)=recovery_prepared_fixture(current,std::time::Duration::from_secs(30));let ctl=ParentCodeControl::default();let mut code=release_parent::code::Recovered::open(&runtime,&i,|_|Ok(ParentCodeObservation::open(&f,ctl.clone())),&||Ok(())).unwrap();let fds=parent_jobs_fds(&f);let first=release_parent::recovery_metadata::Prepared::open(&mut code,&||Ok(()));
        if current{first.unwrap().close(&mut code,&||Ok(())).unwrap();}else{assert!(first.is_err());drop(first);}assert_eq!(parent_jobs_fds(&f),fds);
        assert!(release_parent::recovery_metadata::Prepared::open(&mut code,&||Ok(())).is_err());assert!(code.close(&||Ok(())).is_err());parent_code_closed(&ctl);runtime.close(&i,&||Ok(())).unwrap();i.finish().unwrap();
    }
}
#[test]#[ignore="isolated malformed, missing, symlink and FIFO operational leaves are rejected untouched"]
fn macos_recovery_prepared_root_hostile_app_context_is_not_repaired(){
    for mode in 0..4{
        let(f,i,runtime)=recovery_prepared_default();let path=f.path().join("application-runtime.expected");match mode{0=>fs::write(&path,b"\x89PNG\r\n").unwrap(),1=>fs::remove_file(&path).unwrap(),2=>{fs::remove_file(&path).unwrap();symlink("missing",&path).unwrap();},_=>{fs::remove_file(&path).unwrap();let name=std::ffi::CString::new(path.to_str().unwrap()).unwrap();assert_eq!(unsafe{libc::mkfifo(name.as_ptr(),0o644)},0);}}
        let ctl=ParentCodeControl::default();let mut code=release_parent::code::Recovered::open(&runtime,&i,|_|Ok(ParentCodeObservation::open(&f,ctl.clone())),&||Ok(())).unwrap();let before=parent_jobs_fds(&f);assert!(release_parent::recovery_metadata::Prepared::open(&mut code,&||Ok(())).is_err());assert_eq!(parent_jobs_fds(&f),before);
        match mode{0=>assert_eq!(fs::read(&path).unwrap(),b"\x89PNG\r\n"),1=>assert!(!path.exists()),2=>assert!(fs::symlink_metadata(&path).unwrap().is_symlink()),_=>{use std::os::unix::fs::FileTypeExt;assert!(fs::symlink_metadata(&path).unwrap().file_type().is_fifo());}}
        code.close(&||Ok(())).unwrap();parent_code_closed(&ctl);runtime.close(&i,&||Ok(())).unwrap();i.finish().unwrap();
    }
}
#[test]#[ignore="isolated pending current-role siblings make recovery metadata ambiguous without adoption"]
fn macos_recovery_prepared_root_pending_roles_are_preserved_and_refused(){
    for role in 0..5{
        let(f,i,runtime)=recovery_prepared_default();let path=match role{0=>f.path().join(".service-jobs.pending"),1=>f.path().join(".release-service-jobs.next"),2=>f.installation().join(".release-service-jobs-intent.next"),3=>f.path().join(".application-runtime.pending"),_=>f.path().join(".release-application-runtime.next")};fs::write(&path,b"foreign").unwrap();let node=fs::metadata(&path).unwrap().ino();
        let ctl=ParentCodeControl::default();let mut code=release_parent::code::Recovered::open(&runtime,&i,|_|Ok(ParentCodeObservation::open(&f,ctl.clone())),&||Ok(())).unwrap();let before=parent_jobs_fds(&f);assert!(release_parent::recovery_metadata::Prepared::open(&mut code,&||Ok(())).is_err());assert_eq!(parent_jobs_fds(&f),before);assert_eq!(fs::metadata(&path).unwrap().ino(),node);assert_eq!(fs::read(path).unwrap(),b"foreign");code.close(&||Ok(())).unwrap();parent_code_closed(&ctl);runtime.close(&i,&||Ok(())).unwrap();i.finish().unwrap();
    }
}
#[test]#[ignore="isolated same-byte current job, intent or App expectation cannot replace captured metadata"]
fn macos_recovery_prepared_root_foreign_metadata_nodes_are_terminal(){
    for role in 0..3{
        let(f,i,runtime)=recovery_prepared_default();let ctl=ParentCodeControl::default();let mut code=release_parent::code::Recovered::open(&runtime,&i,|_|Ok(ParentCodeObservation::open(&f,ctl.clone())),&||Ok(())).unwrap();let before=parent_jobs_fds(&f);let prepared=release_parent::recovery_metadata::Prepared::open(&mut code,&||Ok(())).unwrap();let path=match role{0=>jobs_output(&f).join("agent.plist"),1=>jobs_intent(&f),_=>f.path().join("application-runtime.expected")};retire_replace(&path);let node=fs::metadata(&path).unwrap().ino();let bytes=fs::read(&path).unwrap();
        assert!(prepared.check(&code,&||Ok(())).is_err());assert!(prepared.witnesses(&mut code,&||Ok(())).is_err());assert!(prepared.close(&mut code,&||Ok(())).is_err());assert_eq!(parent_jobs_fds(&f),before);assert_eq!(fs::metadata(&path).unwrap().ino(),node);assert_eq!(fs::read(path).unwrap(),bytes);code.close(&||Ok(())).unwrap();parent_code_closed(&ctl);runtime.close(&i,&||Ok(())).unwrap();i.finish().unwrap();
    }
}
#[test]#[ignore="isolated forged job receipt, source or unrecognized entry cannot become current metadata"]
fn macos_recovery_prepared_root_false_receipts_source_and_inventory_refuse(){
    for mode in 0..4{
        let(f,i,runtime)=recovery_prepared_default();let path=if mode==2{jobs_intent(&f)}else if mode==3{jobs_output(&f).join("unexpected")}else{jobs_output(&f).join("publication.json")};
        if mode==0||mode==3{fs::write(&path,b"\x89PNG\r\n").unwrap();}else{let mut v:serde_json::Value=serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();if mode==1{v["node"]["inode"]=serde_json::json!(u64::MAX);}else{v["source"]=serde_json::json!(vec![41u8;32]);}fs::write(&path,serde_json::to_vec(&v).unwrap()).unwrap();}
        let ctl=ParentCodeControl::default();let mut code=release_parent::code::Recovered::open(&runtime,&i,|_|Ok(ParentCodeObservation::open(&f,ctl.clone())),&||Ok(())).unwrap();let before=parent_jobs_fds(&f);let bytes=fs::read(&path).unwrap();assert!(release_parent::recovery_metadata::Prepared::open(&mut code,&||Ok(())).is_err());assert_eq!(parent_jobs_fds(&f),before);assert_eq!(fs::read(path).unwrap(),bytes);code.close(&||Ok(())).unwrap();parent_code_closed(&ctl);runtime.close(&i,&||Ok(())).unwrap();i.finish().unwrap();
    }
}
#[test]#[ignore="isolated code or external guard loss cannot be cleared into valid prepared metadata"]
fn macos_recovery_prepared_root_code_or_guard_loss_stays_failed(){
    for guard_loss in [false,true]{
        let(f,i,runtime)=recovery_prepared_default();let ctl=ParentCodeControl::default();let mut code=release_parent::code::Recovered::open(&runtime,&i,|_|Ok(ParentCodeObservation::open(&f,ctl.clone())),&||Ok(())).unwrap();let prepared=release_parent::recovery_metadata::Prepared::open(&mut code,&||Ok(())).unwrap();
        if guard_loss{assert!(prepared.witnesses(&mut code,&||Err(refused())).is_err());}else{ctl.bad.set(true);assert!(prepared.witnesses(&mut code,&||Ok(())).is_err());ctl.bad.set(false);}assert!(prepared.check(&code,&||Ok(())).is_err());assert!(prepared.close(&mut code,&||Ok(())).is_err());assert!(code.close(&||Ok(())).is_err());parent_code_closed(&ctl);assert_eq!(runtime.close(&i,&||Ok(())).is_err(),guard_loss);i.finish().unwrap();
    }
}
#[test]#[ignore="isolated final callback after metadata descriptor closes cannot change the runtime fence unnoticed"]
fn macos_recovery_prepared_root_changed_context_after_metadata_closes_refuses(){
    let(f,i,runtime)=recovery_prepared_default();let ctl=ParentCodeControl::default();let mut code=release_parent::code::Recovered::open(&runtime,&i,|_|Ok(ParentCodeObservation::open(&f,ctl.clone())),&||Ok(())).unwrap();let before=parent_jobs_fds(&f);let prepared=release_parent::recovery_metadata::Prepared::open(&mut code,&||Ok(())).unwrap();let changed=Cell::new(false);
    let guard=||->Result<()>{if parent_jobs_fds(&f)==before&&!changed.replace(true){retire_replace(&f.path().join(crate::proxy::service_launchd::RELEASE_MUTATION));}Ok(())};
    assert!(prepared.close(&mut code,&guard).is_err());assert!(changed.get());assert_eq!(parent_jobs_fds(&f),before);assert!(code.close(&||Ok(())).is_err());parent_code_closed(&ctl);assert!(runtime.close(&i,&||Ok(())).is_err());i.finish().unwrap();
}
#[test]#[ignore="isolated prepared recovery metadata never rearms its retained original deadline"]
fn macos_recovery_prepared_root_original_budget_survives_all_closes(){
    let(f,i,runtime)=recovery_prepared_fixture(true,std::time::Duration::from_secs(4));let ctl=ParentCodeControl::default();let mut code=release_parent::code::Recovered::open(&runtime,&i,|_|Ok(ParentCodeObservation::open(&f,ctl.clone())),&||Ok(())).unwrap();let before=parent_jobs_fds(&f);let prepared=release_parent::recovery_metadata::Prepared::open(&mut code,&||Ok(())).unwrap();std::thread::sleep(std::time::Duration::from_millis(4100));assert!(prepared.check(&code,&||Ok(())).is_err());assert!(prepared.close(&mut code,&||Ok(())).is_err());assert_eq!(parent_jobs_fds(&f),before);assert!(code.close(&||Ok(())).is_err());parent_code_closed(&ctl);assert!(runtime.close(&i,&||Ok(())).is_err());assert!(i.finish().is_err());
}
#[test]#[ignore="isolated valid code in a different real recovery cannot satisfy this metadata context"]
fn macos_recovery_prepared_root_foreign_code_context_refuses(){
    let(f,i,runtime)=recovery_prepared_default();let ctl=ParentCodeControl::default();let mut code=release_parent::code::Recovered::open(&runtime,&i,|_|Ok(ParentCodeObservation::open(&f,ctl.clone())),&||Ok(())).unwrap();let prepared=release_parent::recovery_metadata::Prepared::open(&mut code,&||Ok(())).unwrap();
    let(other,j,other_runtime)=recovery_prepared_default();let other_ctl=ParentCodeControl::default();let mut other_code=release_parent::code::Recovered::open(&other_runtime,&j,|_|Ok(ParentCodeObservation::open(&other,other_ctl.clone())),&||Ok(())).unwrap();assert!(prepared.witnesses(&mut other_code,&||Ok(())).is_err());assert!(prepared.close(&mut code,&||Ok(())).is_err());code.close(&||Ok(())).unwrap();parent_code_closed(&ctl);assert!(other_code.close(&||Ok(())).is_err());parent_code_closed(&other_ctl);runtime.close(&i,&||Ok(())).unwrap();other_runtime.close(&j,&||Ok(())).unwrap();i.finish().unwrap();j.finish().unwrap();
}
