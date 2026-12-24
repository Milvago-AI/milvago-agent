fn retained_retirement_ready()->(Fixture,RetireManager<'static>,Identity,RootDirectory){
    let(f,manager)=unpublish_ready();provider_request_run(&f,&manager).unwrap();let identity=f.identity().unwrap();let global=launchd_directory(&f);(f,manager,identity,global)
}
fn retained_retirement_request(inspector:&CoordinatorInspector,kind:lifecycle_wire::Kind,ticket:Option<uuid::Uuid>)->lifecycle_wire::Request{
    lifecycle_wire::Request::fixture(kind,(kind!=lifecycle_wire::Kind::Describe).then_some(inspector.audit.get()),ticket)
}
fn retained_retirement_run(identity:&Identity,global:&RootDirectory,manager:&RetireManager<'_>,inspector:&impl network_coordinator::Inspector,request:&lifecycle_wire::Request)->Result<lifecycle_wire::Reply>{
    network_coordinator::perform_retirement_retained(identity,global,identity.operation(),request,inspector,manager)
}
fn retained_retirement_state(f:&Fixture,identity:&Identity)->network_lifecycle::State{
    network_lifecycle::State::parse(&fs::read(lifecycle_path(f,false)).unwrap(),network_lifecycle::Context::capture(identity).unwrap()).unwrap()
}
fn retained_retirement_locks(f:&Fixture,busy:bool){
    for path in [f.installation().join("enrollment.lock"),f.registration().join("state.lock")]{
        let file=fs::OpenOptions::new().read(true).write(true).open(path).unwrap();assert_eq!(fs2::FileExt::try_lock_exclusive(&file).is_err(),busy);
    }
}
fn retained_retirement_close(f:&Fixture,identity:Identity,global:RootDirectory){global.close().unwrap();identity.finish().unwrap();retained_retirement_locks(f,false);}

#[test]#[ignore="isolated retirement exchange keeps the exact parent's two locked descriptions"]
fn macos_retained_retirement_root_round_trip_keeps_original_locks(){
    use lifecycle_wire::{Kind,Outcome};let(f,manager,identity,global)=retained_retirement_ready();let inspector=CoordinatorInspector::new();let ticket=uuid::Uuid::new_v4();let archive=provider_archive_snapshot(&f);
    let before=[files::identity(&identity._enrollment_lock.metadata().unwrap()),files::identity(&identity._state_lock.metadata().unwrap())];
    for kind in [Kind::Retire,Kind::Validate,Kind::ObserveRetirement]{
        retained_retirement_locks(&f,true);let reply=retained_retirement_run(&identity,&global,&manager,&inspector,&retained_retirement_request(&inspector,kind,Some(ticket))).unwrap();
        assert!(match kind{Kind::Retire=>matches!(reply.outcome,Outcome::Granted{retiring:true,..}),Kind::Validate=>matches!(reply.outcome,Outcome::Validated{retiring:true,..}),_=>matches!(reply.outcome,Outcome::Settled{retiring:true,..})});
        identity.check().unwrap();retained_retirement_locks(&f,true);assert_eq!(before,[files::identity(&identity._enrollment_lock.metadata().unwrap()),files::identity(&identity._state_lock.metadata().unwrap())]);
        if kind!=Kind::ObserveRetirement{let bytes=fs::read(lifecycle_path(&f,false)).unwrap();assert!(network_coordinator::seal_retirement_retained(&identity,&global,identity.operation(),&||Ok((ACCOUNT,MACHINE.into())),&manager).is_err());assert_eq!(fs::read(lifecycle_path(&f,false)).unwrap(),bytes);retained_retirement_locks(&f,true);}
    }
    retained_retirement_state(&f,&identity).require_retirement_observed(network_lifecycle::Context::capture(&identity).unwrap(),manager.boot.get()).unwrap();network_coordinator::seal_retirement_retained(&identity,&global,identity.operation(),&||Ok((ACCOUNT,MACHINE.into())),&manager).unwrap();assert!(retained_retirement_state(&f,&identity).sealed());retained_retirement_locks(&f,true);let sealed=fs::read(lifecycle_path(&f,false)).unwrap();network_coordinator::seal_retirement_retained(&identity,&global,identity.operation(),&||Ok((ACCOUNT,MACHINE.into())),&manager).unwrap();assert_eq!(fs::read(lifecycle_path(&f,false)).unwrap(),sealed);preparation_retry_unchanged(&archive);assert!(manager.calls.borrow().is_empty()&&manager.process_calls.borrow().is_empty());retained_retirement_close(&f,identity,global);
}
#[test]#[ignore="isolated retained retirement cannot authorize active or other privileged roles"]
fn macos_retained_retirement_root_rejects_activation_readiness_and_service_roles(){
    use lifecycle_wire::Kind;let(f,manager,identity,global)=retained_retirement_ready();let inspector=CoordinatorInspector::new();let path=lifecycle_path(&f,false);let before=fs::read(&path).unwrap();let inode=fs::metadata(&path).unwrap().ino();
    for kind in [Kind::Activate,Kind::RootAuthenticate,Kind::RootReadiness,Kind::ServiceAuthenticate]{
        let request=if kind==Kind::RootReadiness{lifecycle_wire::Request::fixture_readiness(inspector.audit.get(),[21;32])}else{retained_retirement_request(&inspector,kind,(kind==Kind::Activate).then(uuid::Uuid::new_v4))};
        assert!(retained_retirement_run(&identity,&global,&manager,&inspector,&request).is_err());identity.check().unwrap();retained_retirement_locks(&f,true);assert_eq!(fs::read(&path).unwrap(),before);assert_eq!(fs::metadata(&path).unwrap().ino(),inode);
    }assert_eq!(inspector.calls.get(),0);retained_retirement_close(&f,identity,global);
}
#[test]#[ignore="isolated an active pending ticket cannot create an active Source through a borrow"]
fn macos_retained_retirement_root_denies_active_validation_without_changing_owned_path(){
    use lifecycle_wire::{Kind,Outcome,NetworkOperation};let f=co_fixture();let manager=RetireManager::new();let inspector=CoordinatorInspector::new();let ticket=uuid::Uuid::new_v4();coordinator_run(&f,&manager,&inspector,&coordinator_request(Kind::Activate,Some(ticket))).unwrap();
    let identity=f.identity().unwrap();let global=launchd_directory(&f);let path=lifecycle_path(&f,false);let before=fs::read(&path).unwrap();let inode=fs::metadata(&path).unwrap().ino();
    assert!(retained_retirement_run(&identity,&global,&manager,&inspector,&retained_retirement_request(&inspector,Kind::Validate,Some(ticket))).is_err());assert_eq!(fs::read(&path).unwrap(),before);assert_eq!(fs::metadata(path).unwrap().ino(),inode);retained_retirement_locks(&f,true);retained_retirement_close(&f,identity,global);
    assert!(matches!(coordinator_run(&f,&manager,&inspector,&coordinator_request(Kind::Validate,Some(ticket))).unwrap().outcome,Outcome::Validated{operation:NetworkOperation::Activation,..}));
}
#[test]#[ignore="isolated settling an earlier activation preserves its owner and never implies retirement"]
fn macos_retained_retirement_root_settlement_keeps_old_activation_history(){
    use lifecycle_wire::{Kind,Outcome};let f=retire_fixture();let manager=RetireManager::new();let inspector=CoordinatorInspector::new();let ticket=uuid::Uuid::new_v4();coordinator_run(&f,&manager,&inspector,&coordinator_request(Kind::Activate,Some(ticket))).unwrap();retire_run(&f,&manager).unwrap();provider_request_run(&f,&manager).unwrap();
    let identity=f.identity().unwrap();let global=launchd_directory(&f);let before:serde_json::Value=serde_json::from_slice(&fs::read(lifecycle_path(&f,false)).unwrap()).unwrap();
    assert!(retained_retirement_run(&identity,&global,&manager,&inspector,&retained_retirement_request(&inspector,Kind::Validate,Some(ticket))).is_err());
    let reply=retained_retirement_run(&identity,&global,&manager,&inspector,&retained_retirement_request(&inspector,Kind::Status,None)).unwrap();assert!(matches!(reply.outcome,Outcome::Pending{retiring:true,..}));
    retained_retirement_run(&identity,&global,&manager,&inspector,&retained_retirement_request(&inspector,Kind::Settle,Some(ticket))).unwrap();let after:serde_json::Value=serde_json::from_slice(&fs::read(lifecycle_path(&f,false)).unwrap()).unwrap();assert_eq!(before["owners"],after["owners"]);assert_eq!(before["request"]["ticket"],after["request"]["ticket"]);assert_eq!(after["request"]["operation"],"activation");
    let state=retained_retirement_state(&f,&identity);assert!(state.retiring()&&!state.pending());assert!(state.require_retirement_observed(network_lifecycle::Context::capture(&identity).unwrap(),manager.boot.get()).is_err());retained_retirement_close(&f,identity,global);
}
#[test]#[ignore="isolated caller incarnation and boot remain bound with a retained parent"]
fn macos_retained_retirement_root_rejects_other_caller_owner_and_boot(){
    use lifecycle_wire::Kind;let(f,manager,identity,global)=retained_retirement_ready();let inspector=CoordinatorInspector::new();let ticket=uuid::Uuid::new_v4();retained_retirement_run(&identity,&global,&manager,&inspector,&retained_retirement_request(&inspector,Kind::Retire,Some(ticket))).unwrap();let path=lifecycle_path(&f,false);let before=fs::read(&path).unwrap();let inode=fs::metadata(&path).unwrap().ino();let boot=manager.boot.get();
    for case in 0..4{
        match case{0=>inspector.audit.set([9;8]),1=>inspector.process.set([10;32]),2=>inspector.owner_guid.set(uuid::Uuid::from_bytes([6;16])),_=>manager.boot.set(uuid::Uuid::new_v4())}
        assert!(retained_retirement_run(&identity,&global,&manager,&inspector,&retained_retirement_request(&inspector,Kind::Validate,Some(ticket))).is_err());assert_eq!(fs::read(&path).unwrap(),before);assert_eq!(fs::metadata(&path).unwrap().ino(),inode);retained_retirement_locks(&f,true);
        inspector.audit.set([7;8]);inspector.process.set([8;32]);inspector.owner_guid.set(uuid::Uuid::from_bytes([5;16]));manager.boot.set(boot);
    }retained_retirement_close(&f,identity,global);
}
#[test]#[ignore="isolated a foreign pending journal survives a failed retained request"]
fn macos_retained_retirement_root_preserves_foreign_stage(){
    use lifecycle_wire::Kind;let(f,manager,identity,global)=retained_retirement_ready();let inspector=CoordinatorInspector::new();let path=lifecycle_path(&f,true);fs::write(&path,b"\x89PNG\r\n\x1a\n").unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o600)).unwrap();let inode=fs::metadata(&path).unwrap().ino();let before=fs::read(lifecycle_path(&f,false)).unwrap();
    assert!(retained_retirement_run(&identity,&global,&manager,&inspector,&retained_retirement_request(&inspector,Kind::Retire,Some(uuid::Uuid::new_v4()))).is_err());assert_eq!(fs::read(&path).unwrap(),b"\x89PNG\r\n\x1a\n");assert_eq!(fs::metadata(path).unwrap().ino(),inode);assert_eq!(fs::read(lifecycle_path(&f,false)).unwrap(),before);retained_retirement_locks(&f,true);retained_retirement_close(&f,identity,global);
}
#[test]#[ignore="isolated a fresh request budget cannot renew the retained owner's expired operation"]
fn macos_retained_retirement_root_expired_owner_cannot_rearm(){
    use lifecycle_wire::Kind;let(f,manager,mut identity,global)=retained_retirement_ready();let inspector=CoordinatorInspector::new();let before=fs::read(lifecycle_path(&f,false)).unwrap();identity.operation_limit=std::time::Duration::from_nanos(1);
    assert!(network_coordinator::perform_retirement_retained(&identity,&global,BootstrapBudget::capture(std::time::Duration::from_secs(30)).unwrap(),&retained_retirement_request(&inspector,Kind::Describe,None),&inspector,&manager).is_err());assert!(network_coordinator::seal_retirement_retained(&identity,&global,BootstrapBudget::capture(std::time::Duration::from_secs(30)).unwrap(),&||Ok((ACCOUNT,MACHINE.into())),&manager).is_err());assert_eq!(inspector.calls.get(),0);assert_eq!(fs::read(lifecycle_path(&f,false)).unwrap(),before);retained_retirement_locks(&f,true);global.close().unwrap();assert!(identity.finish().is_err());retained_retirement_locks(&f,false);
}
#[test]#[ignore="isolated original input replacement after caller inspection refuses without closing parent locks"]
fn macos_retained_retirement_root_rejects_original_inode_substitution(){
    use lifecycle_wire::Kind;let(f,manager,identity,global)=retained_retirement_ready();let inspector=CoordinatorInspector::new();let path=f.registration().join("state.key");let bytes=fs::read(&path).unwrap();inspector.replace_at.set(1);*inspector.replace_path.borrow_mut()=Some(path.clone());let before=fs::read(lifecycle_path(&f,false)).unwrap();
    assert!(retained_retirement_run(&identity,&global,&manager,&inspector,&retained_retirement_request(&inspector,Kind::Retire,Some(uuid::Uuid::new_v4()))).is_err());assert!(inspector.replaced.get());assert_ne!(inspector.old_inode.get(),inspector.new_inode.get());assert_eq!(fs::read(path).unwrap(),bytes);assert_eq!(fs::read(lifecycle_path(&f,false)).unwrap(),before);retained_retirement_locks(&f,true);assert!(identity.check().is_err());global.close().unwrap();identity.finish().unwrap();retained_retirement_locks(&f,false);
}
#[test]#[ignore="isolated post-write observer failure preserves the uncertain request and original parent ownership"]
fn macos_retained_retirement_root_post_publication_failure_keeps_pending(){
    use lifecycle_wire::Kind;struct Observer<'a>{base:&'a CoordinatorInspector,path:std::path::PathBuf,armed:Cell<bool>,fired:Cell<bool>}
    impl network_coordinator::Inspector for Observer<'_>{
        fn inspect(&self,i:&Identity,p:&runtime::LifecyclePeers,r:&lifecycle_wire::Request,d:Instant)->Result<Option<network_lifecycle::Caller>>{
            let value:serde_json::Value=serde_json::from_slice(&fs::read(&self.path)?)?;if self.armed.get()&&value["request"]["phase"]=="pending"{self.fired.set(true);return Err(refused());}network_coordinator::Inspector::inspect(self.base,i,p,r,d)
        }
        fn observe(&self,uid:u32)->Result<(Account,String)>{network_coordinator::Inspector::observe(self.base,uid)}
    }
    let(f,manager,identity,global)=retained_retirement_ready();let inspector=CoordinatorInspector::new();let observer=Observer{base:&inspector,path:lifecycle_path(&f,false),armed:Cell::new(true),fired:Cell::new(false)};let ticket=uuid::Uuid::new_v4();
    assert!(retained_retirement_run(&identity,&global,&manager,&observer,&retained_retirement_request(&inspector,Kind::Retire,Some(ticket))).is_err());assert!(observer.fired.get());assert!(retained_retirement_state(&f,&identity).pending());let before=fs::read(lifecycle_path(&f,false)).unwrap();retained_retirement_locks(&f,true);observer.armed.set(false);
    assert!(retained_retirement_run(&identity,&global,&manager,&observer,&retained_retirement_request(&inspector,Kind::Retire,Some(uuid::Uuid::new_v4()))).is_err());assert_eq!(fs::read(lifecycle_path(&f,false)).unwrap(),before);retained_retirement_close(&f,identity,global);
}
#[test]#[ignore="isolated freeze admission remains closed while the original owner stays live"]
fn macos_retained_retirement_root_respects_existing_coordinator_freeze(){
    use lifecycle_wire::Kind;let(f,manager,identity,global)=retained_retirement_ready();let inspector=CoordinatorInspector::new();let path=f.installation().join(files::coordinator_freeze::FENCE);fs::write(&path,b"foreign-freeze-preserve").unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o600)).unwrap();let inode=fs::metadata(&path).unwrap().ino();let before=fs::read(lifecycle_path(&f,false)).unwrap();
    assert!(retained_retirement_run(&identity,&global,&manager,&inspector,&retained_retirement_request(&inspector,Kind::Retire,Some(uuid::Uuid::new_v4()))).is_err());assert_eq!(fs::read(&path).unwrap(),b"foreign-freeze-preserve");assert_eq!(fs::metadata(path).unwrap().ino(),inode);assert_eq!(fs::read(lifecycle_path(&f,false)).unwrap(),before);retained_retirement_close(&f,identity,global);
}
#[test]#[ignore="isolated observing one owner cannot erase another retained account incarnation"]
fn macos_retained_retirement_root_preserves_multiple_owner_history(){
    use lifecycle_wire::Kind;let f=retire_fixture();let manager=RetireManager::new();let inspector=CoordinatorInspector::new();coordinator_activate_owner(&f,&manager,&inspector);coordinator_owner(&inspector,502,6);coordinator_activate_owner(&f,&manager,&inspector);retire_run(&f,&manager).unwrap();provider_request_run(&f,&manager).unwrap();let identity=f.identity().unwrap();let global=launchd_directory(&f);
    for(uid,guid,remaining)in [(501,5,1),(502,6,0)]{
        coordinator_owner(&inspector,uid,guid);let ticket=uuid::Uuid::new_v4();for kind in [Kind::Retire,Kind::Validate,Kind::ObserveRetirement]{retained_retirement_run(&identity,&global,&manager,&inspector,&retained_retirement_request(&inspector,kind,Some(ticket))).unwrap();}
        let value:serde_json::Value=serde_json::from_slice(&fs::read(lifecycle_path(&f,false)).unwrap()).unwrap();assert_eq!(value["owners"]["known"].as_array().unwrap().len(),remaining);assert_eq!(value["owners"]["untracked_history"],false);let checked=retained_retirement_state(&f,&identity).require_retirement_observed(network_lifecycle::Context::capture(&identity).unwrap(),manager.boot.get());assert_eq!(checked.is_ok(),remaining==0);let before=fs::read(lifecycle_path(&f,false)).unwrap();let sealed=network_coordinator::seal_retirement_retained(&identity,&global,identity.operation(),&||Ok((ACCOUNT,MACHINE.into())),&manager);assert_eq!(sealed.is_ok(),remaining==0);if remaining>0{assert_eq!(fs::read(lifecycle_path(&f,false)).unwrap(),before);}else{assert!(retained_retirement_state(&f,&identity).sealed());}retained_retirement_locks(&f,true);
    }retained_retirement_close(&f,identity,global);
}
