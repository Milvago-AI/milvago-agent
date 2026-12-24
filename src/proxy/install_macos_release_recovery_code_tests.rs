// Real whole-code replacements, then close every live owner before recovery.
fn recovery_code_fixture(limit:std::time::Duration)->(Fixture,Identity,runtime::RecoveryRuntime){
    let(f,locks,parent,view,swap)=parent_code_fixture(None);swap.close().unwrap();view.close().unwrap();parent.finish().unwrap();for lock in locks{files::close(lock).unwrap();}
    let i=recovery_runtime_load(&f,BootstrapBudget::capture(limit).unwrap()).unwrap();let runtime=runtime::RecoveryRuntime::capture(&i,&||Ok(())).unwrap();(f,i,runtime)
}
fn recovery_code_default()->(Fixture,Identity,runtime::RecoveryRuntime){recovery_code_fixture(std::time::Duration::from_secs(30))}
#[test]#[ignore="isolated closed transaction code is reobserved under the fresh retained recovery context"]
fn macos_recovery_code_root_real_installed_pair_bundles_and_checked_close(){
    let(f,i,runtime)=recovery_code_default();let snapshot=recovery_runtime_snapshot(&f);let fds=parent_jobs_fds(&f);let ctl=ParentCodeControl::default();
    let mut code=release_parent::code::Recovered::open(&runtime,&i,|_|Ok(ParentCodeObservation::open(&f,ctl.clone())),&||Ok(())).unwrap();let witness=code.revalidate(&||Ok(())).unwrap();assert_ne!(witness,[0;32]);assert_eq!(code.revalidate(&||Ok(())).unwrap(),witness);code.check(&||Ok(())).unwrap();
    code.close(&||Ok(())).unwrap();parent_code_closed(&ctl);assert_eq!(parent_jobs_fds(&f),fds);runtime_swap_unchanged(&snapshot);runtime.close(&i,&||Ok(())).unwrap();assert!(Source::from_identity(i).is_err());assert!(f.source().is_err());runtime_swap_unchanged(&snapshot);
}
#[test]#[ignore="isolated changed runtime context is refused before any native observer factory"]
fn macos_recovery_code_root_invalid_runtime_precedes_factory(){
    let(f,i,runtime)=recovery_code_default();retire_replace(&f.path().join(crate::proxy::service_launchd::RELEASE_MUTATION));let fds=parent_jobs_fds(&f);let called=Cell::new(false);
    assert!(release_parent::code::Recovered::<ParentCodeObservation>::open(&runtime,&i,|_|{called.set(true);Err(refused())},&||Ok(())).is_err());assert!(!called.get());assert_eq!(parent_jobs_fds(&f),fds);assert!(runtime.close(&i,&||Ok(())).is_err());i.finish().unwrap();
}
#[test]#[ignore="isolated recovery cannot adopt a same-byte foreign Agent or Verifier after capture"]
fn macos_recovery_code_root_foreign_binary_inode_is_terminal(){
    for index in 0..2{
        let(f,i,runtime)=recovery_code_default();let fds=parent_jobs_fds(&f);let ctl=ParentCodeControl::default();let mut code=release_parent::code::Recovered::open(&runtime,&i,|_|Ok(ParentCodeObservation::open(&f,ctl.clone())),&||Ok(())).unwrap();
        let path=jobs_agent(&f).parent().unwrap().join(i.runtime_binding.installed_binaries().unwrap()[index].name());retire_replace(&path);let node=fs::metadata(&path).unwrap().ino();let bytes=fs::read(&path).unwrap();
        assert!(code.revalidate(&||Ok(())).is_err());assert!(code.check(&||Ok(())).is_err());assert!(code.close(&||Ok(())).is_err());parent_code_closed(&ctl);assert_eq!(parent_jobs_fds(&f),fds);assert_eq!(fs::metadata(&path).unwrap().ino(),node);assert_eq!(fs::read(path).unwrap(),bytes);runtime.close(&i,&||Ok(())).unwrap();i.finish().unwrap();
    }
}
#[test]#[ignore="isolated actual Review or App observation cannot replace its retained object"]
fn macos_recovery_code_root_foreign_bundle_inode_is_terminal(){
    for application in [false,true]{
        let(f,i,runtime)=recovery_code_default();let fds=parent_jobs_fds(&f);let ctl=ParentCodeControl::default();let mut code=release_parent::code::Recovered::open(&runtime,&i,|_|Ok(ParentCodeObservation::open(&f,ctl.clone())),&||Ok(())).unwrap();
        let path=if application{ab_bundle(&f).join("Contents/MacOS/milvago-safari-app")}else{f.path().join("Milvago Review.app/Contents/MacOS/milvago-macos-review")};retire_replace(&path);
        assert!(code.revalidate(&||Ok(())).is_err());assert!(code.close(&||Ok(())).is_err());parent_code_closed(&ctl);assert_eq!(parent_jobs_fds(&f),fds);runtime.close(&i,&||Ok(())).unwrap();i.finish().unwrap();
    }
}
#[test]#[ignore="isolated missing/symlink/PNG binaries and unexpected directory contents are never repaired"]
fn macos_recovery_code_root_hostile_binary_or_inventory_refuses_without_repair(){
    for mode in 0..4{
        let(f,i,runtime)=recovery_code_default();let path=jobs_agent(&f);let ctl=ParentCodeControl::default();
        match mode{0=>fs::write(&path,b"\x89PNG\r\n").unwrap(),1=>fs::remove_file(&path).unwrap(),2=>{fs::remove_file(&path).unwrap();symlink("missing",&path).unwrap();},_=>fs::write(path.parent().unwrap().join("unexpected"),b"foreign").unwrap()};
        let fds=parent_jobs_fds(&f);assert!(release_parent::code::Recovered::open(&runtime,&i,|_|Ok(ParentCodeObservation::open(&f,ctl.clone())),&||Ok(())).is_err());parent_code_closed(&ctl);assert_eq!(parent_jobs_fds(&f),fds);
        match mode{0=>assert_eq!(fs::read(&path).unwrap(),b"\x89PNG\r\n"),1=>assert!(!path.exists()),2=>assert!(fs::symlink_metadata(&path).unwrap().is_symlink()),_=>assert_eq!(fs::read(path.parent().unwrap().join("unexpected")).unwrap(),b"foreign")};runtime.close(&i,&||Ok(())).unwrap();i.finish().unwrap();
    }
}
#[test]#[ignore="isolated binary, bundle or witness failure cannot be restored into successful recovery code"]
fn macos_recovery_code_root_observer_failures_cannot_rearm(){
    for mode in 0..4{
        let(f,i,runtime)=recovery_code_default();let ctl=ParentCodeControl::default();let mut code=release_parent::code::Recovered::open(&runtime,&i,|_|Ok(ParentCodeObservation::open(&f,ctl.clone())),&||Ok(())).unwrap();
        match mode{0=>ctl.binary_bad.set(true),1=>ctl.bad.set(true),2=>ctl.zero.set(true),_=>{}};if mode==3{assert!(code.revalidate(&||Err(refused())).is_err());}else{assert!(code.revalidate(&||Ok(())).is_err());}ctl.binary_bad.set(false);ctl.bad.set(false);ctl.zero.set(false);assert!(code.revalidate(&||Ok(())).is_err());assert!(code.close(&||Ok(())).is_err());parent_code_closed(&ctl);assert_eq!(runtime.close(&i,&||Ok(())).is_err(),mode==3);i.finish().unwrap();
    }
}
#[test]#[ignore="isolated close failure and mutation by an observation close cannot claim a valid code snapshot"]
fn macos_recovery_code_root_close_failure_or_changed_final_context_refuses(){
    for replace in [false,true]{
        let(f,i,runtime)=recovery_code_default();let fds=parent_jobs_fds(&f);let ctl=ParentCodeControl::default();let code=release_parent::code::Recovered::open(&runtime,&i,|_|Ok(ParentCodeObservation::open(&f,ctl.clone())),&||Ok(())).unwrap();
        if replace{*ctl.replace_on_close.borrow_mut()=Some(f.path().join(crate::proxy::service_launchd::RELEASE_MUTATION));}else{ctl.close_bad.set(true);}
        assert!(code.close(&||Ok(())).is_err());parent_code_closed(&ctl);assert_eq!(parent_jobs_fds(&f),fds);assert_eq!(runtime.close(&i,&||Ok(())).is_err(),replace);i.finish().unwrap();
    }
}
#[test]#[ignore="isolated repeated code capture is refused before the observer even after checked close or factory refusal"]
fn macos_recovery_code_root_one_attempt_per_runtime_context(){
    for first_failure in [false,true]{
        let(f,i,runtime)=recovery_code_default();let ctl=ParentCodeControl::default();let first=release_parent::code::Recovered::open(&runtime,&i,|_|if first_failure{Err(refused())}else{Ok(ParentCodeObservation::open(&f,ctl.clone()))},&||Ok(()));
        if first_failure{assert!(first.is_err());drop(first);}else{first.unwrap().close(&||Ok(())).unwrap();parent_code_closed(&ctl);}
        let called=Cell::new(false);assert!(release_parent::code::Recovered::<ParentCodeObservation>::open(&runtime,&i,|_|{called.set(true);Err(refused())},&||Ok(())).is_err());assert!(!called.get());assert!(runtime.close(&i,&||Ok(())).is_err());i.finish().unwrap();
    }
}
#[test]#[ignore="isolated recovery code cannot select a fresh clock after its original context expires"]
fn macos_recovery_code_root_original_budget_expires_through_close(){
    let(f,i,runtime)=recovery_code_fixture(std::time::Duration::from_secs(4));let fds=parent_jobs_fds(&f);let ctl=ParentCodeControl::default();let mut code=release_parent::code::Recovered::open(&runtime,&i,|_|Ok(ParentCodeObservation::open(&f,ctl.clone())),&||Ok(())).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(4100));assert!(code.revalidate(&||Ok(())).is_err());assert!(code.close(&||Ok(())).is_err());parent_code_closed(&ctl);assert_eq!(parent_jobs_fds(&f),fds);assert!(runtime.close(&i,&||Ok(())).is_err());assert!(i.finish().is_err());
}
#[test]#[ignore="isolated another genuine signed recovery cannot be supplied to this runtime context"]
fn macos_recovery_code_root_foreign_identity_precedes_factory(){
    let(f,i,runtime)=recovery_code_default();let(_other,j,other)=recovery_code_default();let called=Cell::new(false);
    assert!(release_parent::code::Recovered::<ParentCodeObservation>::open(&runtime,&j,|_|{called.set(true);Err(refused())},&||Ok(())).is_err());assert!(!called.get());assert!(runtime.close(&i,&||Ok(())).is_err());i.finish().unwrap();other.close(&j,&||Ok(())).unwrap();j.finish().unwrap();assert!(f.path().join(crate::proxy::service_launchd::RELEASE_MUTATION).exists());
}
