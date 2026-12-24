// Real private bindings, journal writes and Root32 producer; only native peer,
// machine and launchd observations are substituted in the offline Root fixture.
use crate::proxy::lifecycle_service as lifecycle_wire;
struct ServiceInspector<'a>{calls:Cell<u32>,uid:Cell<u32>,audit:Cell<[u32;8]>,process:Cell<[u8;32]>,drift:u8,hook:Option<&'a dyn Fn()>}
impl ServiceInspector<'_>{fn new()->Self{Self{calls:Cell::new(0),uid:Cell::new(ACCOUNT.uid),audit:Cell::new([7;8]),process:Cell::new([19;32]),drift:0,hook:None}}}
impl network_coordinator::Inspector for ServiceInspector<'_>{
    fn inspect(&self,_:&Identity,_:&runtime::LifecyclePeers,_:&lifecycle_wire::Request,_:Instant)->Result<Option<network_lifecycle::Caller>>{panic!("service peer entered App or Root lifecycle authentication")}
    fn inspect_service(&self,_:&Identity,_:&runtime::LifecyclePeers,request:&lifecycle_wire::Request,_:Instant)->Result<network_coordinator::ServicePeer>{
        assert_eq!(request.kind(),lifecycle_wire::Kind::ServiceAuthenticate);let count=self.calls.get()+1;self.calls.set(count);
        if count==2{if let Some(hook)=self.hook{hook();}match self.drift{1=>self.uid.set(ACCOUNT.uid+1),2=>self.audit.set([8;8]),3=>self.process.set([20;32]),4=>return Err(refused()),_=>{}}}
        Ok(network_coordinator::ServicePeer::fixture(self.uid.get(),self.audit.get(),self.process.get()))
    }
    fn observe(&self,_:u32)->Result<(Account,String)>{Ok((ACCOUNT,MACHINE.into()))}
}
fn service_authentication(f:&Fixture,manager:&RetireManager<'_>,inspector:&ServiceInspector<'_>)->Result<lifecycle_wire::Reply>{
    network_coordinator::perform(f.identity()?,None,BootstrapBudget::capture(std::time::Duration::from_secs(30))?,&coordinator_request(lifecycle_wire::Kind::ServiceAuthenticate,None),inspector,manager)
}
#[test]#[ignore="isolated service observation cannot enter lifecycle grants"]
fn macos_network_coordinator_root_service_authentication_is_distinct_and_observational(){
    let f=co_fixture();let manager=RetireManager::new();let inspector=ServiceInspector::new();
    f.identity().unwrap().finish().unwrap();
    let names=||fs::read_dir(f.installation()).unwrap().map(|r|r.unwrap().file_name()).collect::<std::collections::BTreeSet<_>>();let before=names();
    let reply=service_authentication(&f,&manager,&inspector).unwrap();assert_eq!(reply.outcome,lifecycle_wire::Outcome::ServiceAuthenticated{uid:ACCOUNT.uid});assert!(reply.wire().is_err());assert!(inspector.calls.get()>=2);
    assert_eq!(names(),before);assert!(!lifecycle_path(&f,false).exists()&&!lifecycle_path(&f,true).exists());f.identity().unwrap().finish().unwrap();
}
#[test]#[ignore="isolated installed UID, original audit and selected process"]
fn macos_network_coordinator_root_service_authentication_refuses_wrong_and_changed_peers(){
    for uid in [0,ACCOUNT.uid+1,i32::MAX as u32+1,u32::MAX]{let f=co_fixture();let manager=RetireManager::new();let inspector=ServiceInspector::new();inspector.uid.set(uid);assert!(service_authentication(&f,&manager,&inspector).is_err());assert!(!lifecycle_path(&f,false).exists());}
    for audit in [[0;8],[u32::MAX;8],[8;8]]{let f=co_fixture();let manager=RetireManager::new();let inspector=ServiceInspector::new();inspector.audit.set(audit);assert!(service_authentication(&f,&manager,&inspector).is_err());}
    for process in [[0;32],[u8::MAX;32]]{let f=co_fixture();let manager=RetireManager::new();let inspector=ServiceInspector::new();inspector.process.set(process);assert!(service_authentication(&f,&manager,&inspector).is_err());}
    for drift in 1..=4{let f=co_fixture();let manager=RetireManager::new();let mut inspector=ServiceInspector::new();inspector.drift=drift;assert!(service_authentication(&f,&manager,&inspector).is_err(),"SERVICE_PEER_DRIFT_REFUSED:{drift}");assert_eq!(inspector.calls.get(),2);f.identity().unwrap().finish().unwrap();}
}
#[test]#[ignore="isolated retirement and staged journal refuse service observation"]
fn macos_network_coordinator_root_service_authentication_refuses_retirement_and_staging(){
    for mode in ["public","provider-pending","private","retiring","staged","sealed"]{
        let f=co_fixture();let manager=RetireManager::new();let inspector=ServiceInspector::new();
        match mode{
            "public"=>{fs::write(f.path().join(crate::proxy::service_launchd::RETIREMENT),b"fixture").unwrap();},
            "provider-pending"=>{fs::write(f.path().join(crate::proxy::service_launchd::PROVIDER_RETIREMENT_STAGE),b"fixture").unwrap();},
            "private"=>{fs::write(f.installation().join("service-retirement.intent.json"),b"fixture").unwrap();},
            "staged"=>{fs::write(lifecycle_path(&f,true),b"fixture").unwrap();fs::set_permissions(lifecycle_path(&f,true),fs::Permissions::from_mode(0o600)).unwrap();},
            _=>{let context=lifecycle_context(&f);let caller=network_lifecycle::Caller::fixture([7;8],[19;32]);let ticket=uuid::Uuid::new_v4();
                let state=network_lifecycle::State::initial(context).unwrap().fence(context).unwrap().grant(context,network_lifecycle::Operation::Retirement,caller,ticket,manager.boot.get()).unwrap();
                let state=if mode=="sealed"{state.observe_retirement(context,caller,ticket,manager.boot.get()).unwrap().seal(context,manager.boot.get()).unwrap()}else{state};
                fs::write(lifecycle_path(&f,false),state.encode(context).unwrap()).unwrap();fs::set_permissions(lifecycle_path(&f,false),fs::Permissions::from_mode(0o600)).unwrap();},
        }
        let before=fs::read(lifecycle_path(&f,false)).ok();let staged=fs::read(lifecycle_path(&f,true)).ok();assert!(service_authentication(&f,&manager,&inspector).is_err(),"SERVICE_PEER_RETIRING_REFUSED:{mode}");
        assert_eq!(fs::read(lifecycle_path(&f,false)).ok(),before);assert_eq!(fs::read(lifecycle_path(&f,true)).ok(),staged);f.identity().unwrap().finish().unwrap();
    }
}
#[test]#[ignore="isolated final observer cannot replace retained inputs"]
fn macos_network_coordinator_root_service_authentication_refuses_final_source_and_host_drift(){
    for mode in ["runtime","retirement","journal","boot"]{let f=co_fixture();let manager=RetireManager::new();let hook=||{match mode{
        "runtime"=>{let path=f.path().join("runtime.json");let bytes=fs::read(&path).unwrap();fs::rename(&path,path.with_extension("service-peer-prior")).unwrap();fs::write(&path,bytes).unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o644)).unwrap();},
        "retirement"=>{fs::write(f.installation().join("service-retirement.intent.json"),b"fixture").unwrap();},
        "journal"=>{fs::write(lifecycle_path(&f,true),b"fixture").unwrap();fs::set_permissions(lifecycle_path(&f,true),fs::Permissions::from_mode(0o600)).unwrap();},
        _=>manager.boot.set(uuid::Uuid::new_v4()),
    }};let mut inspector=ServiceInspector::new();inspector.hook=Some(&hook);assert!(service_authentication(&f,&manager,&inspector).is_err(),"{mode}");assert_eq!(inspector.calls.get(),2);}
}
#[test]#[ignore="isolated original budget and unrelated resource admission"]
fn macos_network_coordinator_root_service_authentication_refuses_expiry_and_foreign_resources(){
    let f=co_fixture();let manager=RetireManager::new();let inspector=ServiceInspector::new();let request=coordinator_request(lifecycle_wire::Kind::ServiceAuthenticate,None);
    let started=Instant::now()-std::time::Duration::from_secs(1);assert!(network_coordinator::perform(f.identity().unwrap(),None,BootstrapBudget{started,deadline:started},&request,&inspector,&manager).is_err());assert_eq!(inspector.calls.get(),0);
    let hook=||std::thread::sleep(std::time::Duration::from_millis(600));let mut late=ServiceInspector::new();late.hook=Some(&hook);
    assert!(network_coordinator::perform(f.identity().unwrap(),None,BootstrapBudget::capture(std::time::Duration::from_millis(500)).unwrap(),&request,&late,&manager).is_err());assert_eq!(late.calls.get(),2);
    assert!(network_coordinator::perform(f.identity().unwrap(),Some(launchd_directory(&f)),BootstrapBudget::capture(std::time::Duration::from_secs(30)).unwrap(),&request,&inspector,&manager).is_err());f.identity().unwrap().finish().unwrap();
}
struct CoordinatorInspector{audit:Cell<[u32;8]>,process:Cell<[u8;32]>,owner_uid:Cell<u32>,owner_guid:Cell<uuid::Uuid>,owner_drift_after_publish:Cell<bool>,bad_account:Cell<bool>,fail_published:Cell<bool>,calls:Cell<usize>,replace_at:Cell<usize>,replace_path:RefCell<Option<std::path::PathBuf>>,replaced:Cell<bool>,old_inode:Cell<u64>,new_inode:Cell<u64>}
impl CoordinatorInspector{fn new()->Self{Self{audit:Cell::new([7;8]),process:Cell::new([8;32]),owner_uid:Cell::new(501),owner_guid:Cell::new(uuid::Uuid::from_bytes([5;16])),owner_drift_after_publish:Cell::new(false),bad_account:Cell::new(false),fail_published:Cell::new(false),calls:Cell::new(0),replace_at:Cell::new(0),replace_path:RefCell::new(None),replaced:Cell::new(false),old_inode:Cell::new(0),new_inode:Cell::new(0)}}}
impl network_coordinator::Inspector for CoordinatorInspector{
    fn inspect(&self,identity:&Identity,_:&runtime::LifecyclePeers,request:&lifecycle_wire::Request,_:Instant)->Result<Option<network_lifecycle::Caller>>{
        self.calls.set(self.calls.get()+1);
        if self.replace_at.get()==self.calls.get(){
            let path=self.replace_path.borrow().clone().ok_or_else(refused)?;let bytes=fs::read(&path)?;self.old_inode.set(fs::metadata(&path)?.ino());
            fs::rename(&path,path.with_extension("prior-fixture"))?;fs::write(&path,&bytes)?;fs::set_permissions(&path,fs::Permissions::from_mode(0o600))?;
            self.new_inode.set(fs::metadata(&path)?.ino());self.replaced.set(true);self.replace_at.set(0);
        }
        if self.fail_published.get()&&identity.installation.has_entry("network-lifecycle.json")?{return Err(refused());}
        if self.owner_drift_after_publish.get()&&identity.installation.has_entry("network-lifecycle.json")?{self.owner_guid.set(uuid::Uuid::from_bytes([99;16]));}
        Ok((request.kind()!=lifecycle_wire::Kind::Describe).then(||network_lifecycle::Caller::fixture_owner(self.audit.get(),self.process.get(),self.owner_uid.get(),self.owner_guid.get())))
    }
    fn observe(&self,_:u32)->Result<(Account,String)>{if self.bad_account.get(){Err(refused())}else{Ok((ACCOUNT,MACHINE.into()))}}
}
fn coordinator_request(kind:lifecycle_wire::Kind,ticket:Option<uuid::Uuid>)->lifecycle_wire::Request{
    lifecycle_wire::Request::fixture(kind,(kind!=lifecycle_wire::Kind::Describe).then_some([7;8]),ticket)
}
fn coordinator_run(f:&Fixture,manager:&RetireManager<'_>,inspector:&CoordinatorInspector,request:&lifecycle_wire::Request)->Result<lifecycle_wire::Reply>{
    let global=matches!(request.kind(),lifecycle_wire::Kind::Retire|lifecycle_wire::Kind::Validate|lifecycle_wire::Kind::ObserveRetirement).then(||launchd_directory(f));
    network_coordinator::perform(f.identity()?,global,BootstrapBudget::capture(std::time::Duration::from_secs(30))?,request,inspector,manager)
}
fn coordinator_state(f:&Fixture)->network_lifecycle::State{network_lifecycle::State::parse(&fs::read(lifecycle_path(f,false)).unwrap(),lifecycle_context(f)).unwrap()}
fn coordinator_readiness_request(f:&Fixture,boot:uuid::Uuid)->lifecycle_wire::Request{
    let identity=f.identity().unwrap();
    let peers=identity.runtime_binding.lifecycle_peers().unwrap();let(team,_,agent)=peers.agent().worker_parts();let(_,_,app)=peers.app().worker_parts();
    let pins=lifecycle_wire::Pins{team:team.into(),edition:crate::extension_update::EDITION.into(),agent:agent[0],app:app[0],context:network_lifecycle::Context::capture(&identity).unwrap().digest()};
    let facts=lifecycle_wire::readiness_facts(&pins,boot).unwrap();identity.finish().unwrap();
    lifecycle_wire::Request::fixture_readiness([7;8],facts)
}

#[test]#[ignore="isolated Root readiness never mutates App lifecycle state"]
fn macos_network_coordinator_root_readiness_is_observational_before_and_after_app_grant(){
    use lifecycle_wire::{Kind,Outcome};let f=co_fixture();let manager=RetireManager::new();let inspector=CoordinatorInspector::new();
    let auth=coordinator_request(Kind::RootAuthenticate,None);
    assert!(matches!(coordinator_run(&f,&manager,&inspector,&auth).unwrap().outcome,Outcome::RootAuthenticated));
    let ready=coordinator_readiness_request(&f,manager.boot.get());
    assert!(matches!(coordinator_run(&f,&manager,&inspector,&ready).unwrap().outcome,Outcome::RootReady{boot}if boot==manager.boot.get()));
    assert!(!lifecycle_path(&f,false).exists()&&!lifecycle_path(&f,true).exists());
    let ticket=uuid::Uuid::new_v4();coordinator_run(&f,&manager,&inspector,&coordinator_request(Kind::Activate,Some(ticket))).unwrap();
    let path=lifecycle_path(&f,false);let bytes=fs::read(&path).unwrap();let inode=fs::metadata(&path).unwrap().ino();
    for request in [&auth,&ready]{coordinator_run(&f,&manager,&inspector,request).unwrap();assert_eq!(fs::read(&path).unwrap(),bytes);assert_eq!(fs::metadata(&path).unwrap().ino(),inode);}
    assert!(coordinator_state(&f).pending());
}
#[test]#[ignore="isolated Root readiness binds historical context and current boot"]
fn macos_network_coordinator_root_readiness_refuses_foreign_boot_context_and_legacy_binding(){
    use lifecycle_wire::{Kind,Outcome};let manager=RetireManager::new();let inspector=CoordinatorInspector::new();
    let f=co_fixture();let ready=coordinator_readiness_request(&f,manager.boot.get());
    manager.boot.set(uuid::Uuid::new_v4());assert!(coordinator_run(&f,&manager,&inspector,&ready).is_err());
    for facts in [[5;32],[0;32],[255;32]]{let request=lifecycle_wire::Request::fixture_readiness([7;8],facts);assert!(coordinator_run(&f,&manager,&inspector,&request).is_err());}
    assert!(!lifecycle_path(&f,false).exists());
    ab_expiry(&f,-1);let request=coordinator_readiness_request(&f,manager.boot.get());
    assert!(matches!(coordinator_run(&f,&manager,&inspector,&request).unwrap().outcome,Outcome::RootReady{..}));
    let legacy=fixture();assert!(coordinator_run(&legacy,&manager,&inspector,&coordinator_request(Kind::RootAuthenticate,None)).is_err());
}
#[test]#[ignore="isolated exact Source lock-release boundary before Root IPC"]
fn macos_network_coordinator_root_probe_releases_locks_and_keeps_original_witnesses(){
    let f=co_fixture();let reached=Cell::new(false);let boot=uuid::Uuid::new_v4();
    let identity=f.identity().unwrap();assert!(f.identity().is_err());
    let value=network_coordinator::probe_retained(identity,BootstrapBudget::capture(std::time::Duration::from_secs(30)).unwrap(),
        ||Ok((ACCOUNT,MACHINE.into())),||Ok(boot),|pins,expected,deadline|{
            assert_eq!(expected,boot);assert!(deadline>Instant::now());lifecycle_wire::readiness_facts(pins,boot).unwrap();
            let independent=f.identity().unwrap();independent.finish().unwrap();reached.set(true);Ok([23;32])
        }).unwrap();
    assert!(reached.get());assert_eq!(value,[23;32]);let identity=f.identity().unwrap();identity.finish().unwrap();
    assert!(!lifecycle_path(&f,false).exists());
}
#[test]#[ignore="isolated lock-free Root probe rejects original inode and host drift"]
fn macos_network_coordinator_root_probe_refuses_replacement_expiry_and_unconfirmed_process(){
    for target in ["runtime.json","provision.json","state.key","state.bin","runtime-bootstrap.json"]{
        let f=co_fixture();let path=match target{"runtime.json"=>f.path().join(target),"state.key"|"state.bin"=>f.registration().join(target),_=>f.installation().join(target)};
        let identity=f.identity().unwrap();let budget=BootstrapBudget::capture(std::time::Duration::from_secs(30)).unwrap();let boot=uuid::Uuid::new_v4();
        assert!(network_coordinator::probe_retained(identity,budget,||Ok((ACCOUNT,MACHINE.into())),||Ok(boot),|_,_,_|{
            let before=fs::metadata(&path).unwrap();let bytes=fs::read(&path).unwrap();fs::rename(&path,path.with_extension("prior-readiness")).unwrap();
            fs::write(&path,&bytes).unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(before.mode()&0o7777)).unwrap();
            assert_ne!(fs::metadata(&path).unwrap().ino(),before.ino());Ok([23;32])
        }).is_err(),"{target}");
    }
    for process in [[0;32],[255;32]]{let f=co_fixture();let boot=uuid::Uuid::new_v4();
        assert!(network_coordinator::probe_retained(f.identity().unwrap(),BootstrapBudget::capture(std::time::Duration::from_secs(30)).unwrap(),||Ok((ACCOUNT,MACHINE.into())),||Ok(boot),|_,_,_|Ok(process)).is_err());
    }
    for changed_host in [false,true]{let f=co_fixture();let drift=Cell::new(false);let boot=uuid::Uuid::new_v4();let other=uuid::Uuid::new_v4();
        assert!(network_coordinator::probe_retained(f.identity().unwrap(),BootstrapBudget::capture(std::time::Duration::from_secs(30)).unwrap(),
            ||Ok((ACCOUNT,if drift.get()&&changed_host{"other-machine".into()}else{MACHINE.into()})),
            ||Ok(if drift.get()&&!changed_host{other}else{boot}),|_,_,_|{drift.set(true);Ok([23;32])}).is_err());
    }
    let f=co_fixture();let identity=f.identity().unwrap();let reached=Cell::new(false);let before=Instant::now()-std::time::Duration::from_secs(1);
    assert!(network_coordinator::probe_retained(identity,BootstrapBudget{started:before,deadline:before},||Ok((ACCOUNT,MACHINE.into())),||Ok(uuid::Uuid::new_v4()),|_,_,_|{reached.set(true);Ok([23;32])}).is_err());
    assert!(!reached.get());let identity=f.identity().unwrap();identity.finish().unwrap();
}

#[test]#[ignore="isolated selected Agent/App historical projection"]
fn macos_network_coordinator_root_selected_pins_are_not_provider_union(){
    for expired in [false,true]{let f=ab_fixture();if expired{ab_expiry(&f,-1);}
        let identity=f.identity().unwrap();let peers=identity.runtime_binding.lifecycle_peers().unwrap();
        assert_eq!(peers.agent().worker_parts().2,&[[7;20]]);assert_eq!(peers.app().worker_parts().2,&[[12;20]]);
        assert_eq!(peers.agent().worker_parts().1,format!("ai.milvago.{}.agent",crate::extension_update::EDITION));identity.finish().unwrap();
    }
    let f=fixture();let identity=f.identity().unwrap();assert!(identity.runtime_binding.lifecycle_peers().is_err());identity.finish().unwrap();
}
#[test]#[ignore="isolated durable grant, observation and settlement"]
fn macos_network_coordinator_root_grant_status_validate_settle_are_distinct(){
    use lifecycle_wire::{Kind,Outcome};let f=co_fixture();let manager=RetireManager::new();let inspector=CoordinatorInspector::new();let ticket=uuid::Uuid::new_v4();
    let request=coordinator_request(Kind::Activate,Some(ticket));let reply=coordinator_run(&f,&manager,&inspector,&request).unwrap();
    assert!(matches!(reply.outcome,Outcome::Granted{ticket:t,retiring:false,..}if t==ticket));assert_eq!(reply.wire().unwrap()[2],1);
    let path=lifecycle_path(&f,false);let before=fs::read(&path).unwrap();let meta=fs::metadata(&path).unwrap();
    assert_eq!((meta.uid(),meta.gid(),meta.mode()&0o7777,meta.nlink()),(0,0,0o600,1));assert!(!lifecycle_path(&f,true).exists());
    assert!(coordinator_run(&f,&manager,&inspector,&request).is_err());
    let status=coordinator_run(&f,&manager,&inspector,&coordinator_request(Kind::Status,None)).unwrap();assert_eq!(status.wire().unwrap()[2],2);
    assert!(matches!(status.outcome,Outcome::Pending{ticket:t,..}if t==ticket));
    let valid=coordinator_run(&f,&manager,&inspector,&coordinator_request(Kind::Validate,Some(ticket))).unwrap();assert_eq!(valid.wire().unwrap()[2],6);
    assert_eq!(fs::read(&path).unwrap(),before);assert_eq!(fs::metadata(&path).unwrap().ino(),meta.ino());
    // The private fence alone must deny activation validation, even without
    // public retirement markers or archives to make Source reject first.
    let identity=f.identity().unwrap();let context=network_lifecycle::Context::capture(&identity).unwrap();
    let fence=files::network_lifecycle::fence(&identity.installation,&identity._enrollment_lock,context,&||Ok(())).unwrap();fence.close().unwrap();identity.finish().unwrap();
    Source::from_identity(f.identity().unwrap()).unwrap().finish().unwrap();
    assert!(coordinator_run(&f,&manager,&inspector,&coordinator_request(Kind::Validate,Some(ticket))).is_err());
    let settle=coordinator_request(Kind::Settle,Some(ticket));coordinator_run(&f,&manager,&inspector,&settle).unwrap();assert!(!coordinator_state(&f).pending());
    let settled=fs::read(&path).unwrap();let inode=fs::metadata(&path).unwrap().ino();coordinator_run(&f,&manager,&inspector,&settle).unwrap();
    assert_eq!(fs::read(&path).unwrap(),settled);assert_eq!(fs::metadata(path).unwrap().ino(),inode);
    assert!(coordinator_run(&f,&manager,&inspector,&coordinator_request(Kind::Validate,Some(ticket))).is_err());
}
#[test]#[ignore="isolated expired delivery and independently capped same-ticket validation"]
fn macos_network_coordinator_root_fresh_validation_does_not_rearm_expired_delivery(){
    use lifecycle_wire::{Kind,Outcome};
    let f=co_fixture();let manager=RetireManager::new();let inspector=CoordinatorInspector::new();let ticket=uuid::Uuid::new_v4();
    let granted=coordinator_run(&f,&manager,&inspector,&coordinator_request(Kind::Activate,Some(ticket))).unwrap();
    let path=lifecycle_path(&f,false);let bytes=fs::read(&path).unwrap();let inode=fs::metadata(&path).unwrap().ino();
    let(capture,old_clock)=crate::proxy::clock::Capture::fixture(1).unwrap();
    let old=granted.delivery(Instant::now(),std::time::SystemTime::now(),Some(capture)).unwrap();
    assert!(old.check().is_ok());old_clock.set(31_000_000_001);assert!(old.check().is_err());
    let valid=coordinator_run(&f,&manager,&inspector,&coordinator_request(Kind::Validate,Some(ticket))).unwrap();
    assert!(matches!(valid.outcome,Outcome::Validated{ticket:t,retiring:false,..}if t==ticket));
    let(capture,new_clock)=crate::proxy::clock::Capture::fixture(100_000_000_001).unwrap();
    let new=valid.delivery(Instant::now(),std::time::SystemTime::now(),Some(capture)).unwrap();
    assert!(new.check().is_ok());assert_eq!(new.wire().unwrap()[2],6);
    assert_eq!(fs::read(&path).unwrap(),bytes);assert_eq!(fs::metadata(&path).unwrap().ino(),inode);
    old_clock.set(2);assert!(old.check().is_err());
    new_clock.set(131_000_000_001);assert!(new.check().is_err());
    assert!(coordinator_run(&f,&manager,&inspector,&coordinator_request(Kind::Activate,Some(uuid::Uuid::new_v4()))).is_err());
    assert_eq!(fs::read(path).unwrap(),bytes);
}
#[test]#[ignore="isolated real retirement fence denies active validation"]
fn macos_network_coordinator_root_retirement_preserves_pending_and_denies_reboot_replay(){
    use lifecycle_wire::{Kind,Outcome};let f=retire_fixture();let manager=RetireManager::new();let inspector=CoordinatorInspector::new();let ticket=uuid::Uuid::new_v4();
    coordinator_run(&f,&manager,&inspector,&coordinator_request(Kind::Activate,Some(ticket))).unwrap();
    retire_run(&f,&manager).unwrap();provider_request_run(&f,&manager).unwrap();assert!(coordinator_state(&f).pending()&&coordinator_state(&f).retiring());
    assert!(coordinator_run(&f,&manager,&inspector,&coordinator_request(Kind::Validate,Some(ticket))).is_err());
    assert!(matches!(coordinator_run(&f,&manager,&inspector,&coordinator_request(Kind::Status,None)).unwrap().outcome,Outcome::Pending{retiring:true,..}));
    coordinator_run(&f,&manager,&inspector,&coordinator_request(Kind::Settle,Some(ticket))).unwrap();
    let ticket=uuid::Uuid::new_v4();coordinator_run(&f,&manager,&inspector,&coordinator_request(Kind::Retire,Some(ticket))).unwrap();
    coordinator_run(&f,&manager,&inspector,&coordinator_request(Kind::Validate,Some(ticket))).unwrap();
    let bytes=fs::read(lifecycle_path(&f,false)).unwrap();manager.boot.set(uuid::Uuid::new_v4());
    assert!(matches!(coordinator_run(&f,&manager,&inspector,&coordinator_request(Kind::Status,None)).unwrap().outcome,Outcome::Busy{retiring:true}));
    for kind in [Kind::Validate,Kind::Settle,Kind::Retire]{assert!(coordinator_run(&f,&manager,&inspector,&coordinator_request(kind,Some(ticket))).is_err());}
    assert_eq!(fs::read(lifecycle_path(&f,false)).unwrap(),bytes);
    let owners=coordinator_known_owners(&f);assert_eq!(owners.len(),1);
    files::inject(files::Fault::LifecycleFenceStaged);assert!(provider_request_run(&f,&manager).is_err());assert!(files::fault_consumed());
    manager.boot.set(uuid::Uuid::new_v4());
    provider_request_run(&f,&manager).unwrap();assert!(!coordinator_state(&f).pending());assert_eq!(coordinator_known_owners(&f),owners);
    let path=lifecycle_path(&f,false);let interrupted=fs::read(&path).unwrap();let inode=fs::metadata(&path).unwrap().ino();
    for kind in [Kind::Validate,Kind::Settle,Kind::ObserveRetirement]{
        assert!(coordinator_run(&f,&manager,&inspector,&coordinator_request(kind,Some(ticket))).is_err());
        assert_eq!(fs::read(&path).unwrap(),interrupted);assert_eq!(fs::metadata(&path).unwrap().ino(),inode);
    }
    coordinator_owner(&inspector,502,6);inspector.audit.set([9;8]);inspector.process.set([10;32]);
    let fresh=uuid::Uuid::new_v4();let granted=coordinator_run(&f,&manager,&inspector,&coordinator_request(Kind::Retire,Some(fresh))).unwrap();
    assert!(matches!(granted.outcome,Outcome::Granted{ticket:t,retiring:true,..}if t==fresh));
    coordinator_run(&f,&manager,&inspector,&coordinator_request(Kind::Validate,Some(fresh))).unwrap();
    coordinator_run(&f,&manager,&inspector,&coordinator_request(Kind::ObserveRetirement,Some(fresh))).unwrap();
    assert_eq!(coordinator_known_owners(&f),owners);
    assert!(coordinator_state(&f).require_retirement_observed(lifecycle_context(&f),manager.boot.get()).is_err());
    // A new process for the original account can withdraw its own retained
    // history. The other account's observation cannot do that on its behalf.
    coordinator_owner(&inspector,501,5);inspector.audit.set([11;8]);inspector.process.set([12;32]);
    coordinator_observe_owner(&f,&manager,&inspector);assert!(coordinator_known_owners(&f).is_empty());
    coordinator_state(&f).require_retirement_observed(lifecycle_context(&f),manager.boot.get()).unwrap();
}
#[test]#[ignore="isolated ambiguous grant publication is never automatically replaced"]
fn macos_network_coordinator_root_faults_preserve_pending_and_foreign_stage(){
    use lifecycle_wire::Kind;
    for fault in [files::Fault::LifecycleFenceStaged,files::Fault::LifecycleFenceBeforeRename,files::Fault::LifecycleFencePublished]{
        let f=co_fixture();let manager=RetireManager::new();let inspector=CoordinatorInspector::new();let ticket=uuid::Uuid::new_v4();
        files::inject(fault);assert!(coordinator_run(&f,&manager,&inspector,&coordinator_request(Kind::Activate,Some(ticket))).is_err());assert!(files::fault_consumed());
        let staged=!matches!(fault,files::Fault::LifecycleFencePublished);let path=lifecycle_path(&f,staged);let bytes=fs::read(&path).unwrap();let inode=fs::metadata(&path).unwrap().ino();
        assert!(network_lifecycle::State::parse(&bytes,lifecycle_context(&f)).unwrap().pending());
        assert!(coordinator_run(&f,&manager,&inspector,&coordinator_request(Kind::Activate,Some(uuid::Uuid::new_v4()))).is_err());
        let status=coordinator_run(&f,&manager,&inspector,&coordinator_request(Kind::Status,None));assert_eq!(status.is_err(),staged);
        assert_eq!(fs::read(&path).unwrap(),bytes);assert_eq!(fs::metadata(path).unwrap().ino(),inode);
    }
}
#[test]#[ignore="isolated post-commit peer loss leaves the durable pending request"]
fn macos_network_coordinator_root_no_reply_when_peer_guard_fails_after_commit(){
    use lifecycle_wire::{Kind,Outcome};let f=co_fixture();let manager=RetireManager::new();let inspector=CoordinatorInspector::new();inspector.fail_published.set(true);
    let ticket=uuid::Uuid::new_v4();assert!(coordinator_run(&f,&manager,&inspector,&coordinator_request(Kind::Activate,Some(ticket))).is_err());
    assert!(coordinator_state(&f).pending());inspector.fail_published.set(false);
    assert!(matches!(coordinator_run(&f,&manager,&inspector,&coordinator_request(Kind::Status,None)).unwrap().outcome,Outcome::Pending{ticket:t,..}if t==ticket));
    assert!(coordinator_run(&f,&manager,&inspector,&coordinator_request(Kind::Activate,Some(uuid::Uuid::new_v4()))).is_err());
    for(kind,after_selection)in [(Kind::Status,false),(Kind::Validate,false),(Kind::Activate,false),(Kind::Settle,false),(Kind::Validate,true)]{
        let baseline=co_fixture();let changed=co_fixture();let manager=RetireManager::new();let ticket=uuid::Uuid::new_v4();
        for fixture in [&baseline,&changed]{if kind!=Kind::Activate{coordinator_run(fixture,&manager,&CoordinatorInspector::new(),&coordinator_request(Kind::Activate,Some(ticket))).unwrap();}}
        let request=coordinator_request(kind,(kind!=Kind::Status).then_some(ticket));let counter=CoordinatorInspector::new();
        coordinator_run(&baseline,&manager,&counter,&request).unwrap();let last=counter.calls.get();assert!(last>=2);
        let inspector=CoordinatorInspector::new();inspector.replace_at.set(if after_selection{2}else{last});*inspector.replace_path.borrow_mut()=Some(lifecycle_path(&changed,false));
        let result=coordinator_run(&changed,&manager,&inspector,&request);
        assert!(inspector.replaced.get());assert_ne!(inspector.old_inode.get(),inspector.new_inode.get());
        assert!(result.is_err(),"replacement accepted for {kind:?}, after_selection={after_selection}");
        // The replacement itself is valid. Refusal must come from continuity
        // with the retained original, not invalid bytes/permissions or a miss.
        let path=lifecycle_path(&changed,false);let meta=fs::metadata(&path).unwrap();assert_eq!((meta.uid(),meta.gid(),meta.mode()&0o7777),(0,0,0o600));
        let state=coordinator_state(&changed);assert_eq!(state.pending(),kind!=Kind::Settle);
        let reply=coordinator_run(&changed,&manager,&CoordinatorInspector::new(),&coordinator_request(Kind::Status,None)).unwrap();assert_eq!(reply.wire().unwrap()[2],if kind==Kind::Settle{3}else{2});
    }
}
#[test]#[ignore="isolated exact caller account deadline and current boot checks"]
fn macos_network_coordinator_root_caller_account_budget_and_boot_are_bound(){
    use lifecycle_wire::Kind;let f=co_fixture();let manager=RetireManager::new();let inspector=CoordinatorInspector::new();let ticket=uuid::Uuid::new_v4();
    let grant=coordinator_request(Kind::Activate,Some(ticket));inspector.bad_account.set(true);assert!(coordinator_run(&f,&manager,&inspector,&grant).is_err());assert!(!lifecycle_path(&f,false).exists());inspector.bad_account.set(false);
    let started=Instant::now()-std::time::Duration::from_secs(1);let budget=BootstrapBudget{started,deadline:started};
    assert!(network_coordinator::perform(f.identity().unwrap(),None,budget,&grant,&inspector,&manager).is_err());assert!(!lifecycle_path(&f,false).exists());
    let granted=coordinator_run(&f,&manager,&inspector,&grant).unwrap();
    let source=f.source().unwrap();let active=tls_policy::current_budget(source.current_state()).unwrap();source.finish().unwrap();
    assert!(network_coordinator::completed(Ok(granted),Ok(()),BootstrapBudget::capture(std::time::Duration::from_secs(30)).unwrap(),Some(active.elapsed_for_test())).is_err());
    assert!(coordinator_state(&f).pending());
    assert!(network_coordinator::completed(Ok(()),Ok(()),BootstrapBudget::capture(std::time::Duration::from_secs(30)).unwrap(),None).is_ok());
    let settle=coordinator_request(Kind::Settle,Some(ticket));
    for i in 0..8{let mut audit=[7;8];audit[i]^=1;inspector.audit.set(audit);assert!(coordinator_run(&f,&manager,&inspector,&settle).is_err());}inspector.audit.set([7;8]);
    inspector.process.set([9;32]);assert!(coordinator_run(&f,&manager,&inspector,&settle).is_err());inspector.process.set([8;32]);
    let boot=manager.boot.get();manager.boot.set(uuid::Uuid::new_v4());assert!(coordinator_run(&f,&manager,&inspector,&settle).is_err());manager.boot.set(boot);
    coordinator_run(&f,&manager,&inspector,&settle).unwrap();
}
#[test]#[ignore="isolated illegal journal reset and transition preservation"]
fn macos_network_coordinator_root_store_refuses_reset_revision_and_actor_drift(){
    use network_lifecycle::{State,Operation,Caller};let f=co_fixture();let context=lifecycle_context(&f);let caller=Caller::fixture([7;8],[8;32]);let ticket=uuid::Uuid::new_v4();let boot=uuid::Uuid::new_v4();
    let initial=State::initial(context).unwrap();let pending=initial.grant(context,Operation::Activation,caller,ticket,boot).unwrap();lifecycle_seed(&f,&pending.encode(context).unwrap(),false);
    let original=fs::read(lifecycle_path(&f,false)).unwrap();let inode=fs::metadata(lifecycle_path(&f,false)).unwrap().ino();
    let mut changed:serde_json::Value=serde_json::from_slice(&original).unwrap();changed["revision"]=99.into();
    // JSON field order is canonical only after decoding through the state type.
    let revision:State=serde_json::from_value(changed).unwrap();
    for next in [initial,revision,State::initial(context).unwrap().grant(context,Operation::Activation,Caller::fixture([9;8],[8;32]),ticket,boot).unwrap()]{
        let identity=f.identity().unwrap();let before=files::network_lifecycle::capture(&identity.installation,&identity._enrollment_lock,context,&||Ok(())).unwrap();
        assert!(files::network_lifecycle::commit(&identity.installation,&identity._enrollment_lock,context,before,next,&||Ok(())).is_err());identity.finish().unwrap();
        assert_eq!(fs::read(lifecycle_path(&f,false)).unwrap(),original);assert_eq!(fs::metadata(lifecycle_path(&f,false)).unwrap().ino(),inode);assert!(!lifecycle_path(&f,true).exists());
    }
}
#[test]#[ignore="isolated GUI cannot create administrative retirement authority"]
fn macos_network_coordinator_root_retire_requires_existing_current_admin_request(){
    use lifecycle_wire::Kind;let(f,manager)=unpublish_ready();let inspector=CoordinatorInspector::new();let archive=provider_archive_snapshot(&f);
    let current=f.path().join("provider-retirement.json");assert!(!current.exists());
    assert!(coordinator_run(&f,&manager,&inspector,&coordinator_request(Kind::Retire,Some(uuid::Uuid::new_v4()))).is_err());
    assert!(!current.exists()&&!f.path().join(".provider-retirement.pending").exists()&&!lifecycle_path(&f,false).exists());preparation_retry_unchanged(&archive);
    assert!(manager.calls.borrow().is_empty()&&manager.process_calls.borrow().is_empty());
}

#[test]#[ignore="isolated Root authenticates only the App's local retirement observation"]
fn macos_network_coordinator_root_observed_retirement_commits_exact_owner_and_is_idempotent(){
    use lifecycle_wire::{Kind,Outcome};let(f,manager)=unpublish_ready();provider_request_run(&f,&manager).unwrap();
    let inspector=CoordinatorInspector::new();let ticket=uuid::Uuid::new_v4();
    coordinator_run(&f,&manager,&inspector,&coordinator_request(Kind::Retire,Some(ticket))).unwrap();
    let before=coordinator_state(&f);let signal=coordinator_request(Kind::ObserveRetirement,Some(ticket));
    let reply=coordinator_run(&f,&manager,&inspector,&signal).unwrap();
    assert!(matches!(reply.outcome,Outcome::Settled{operation:lifecycle_wire::NetworkOperation::Retirement,ticket:t,retiring:true,..}if t==ticket));
    let observed=coordinator_state(&f);observed.require_retirement_observed(lifecycle_context(&f),manager.boot.get()).unwrap();
    before.succeeds(&observed,lifecycle_context(&f)).unwrap();assert!(!observed.pending());
    let path=lifecycle_path(&f,false);let bytes=fs::read(&path).unwrap();let inode=fs::metadata(&path).unwrap().ino();
    for kind in [Kind::ObserveRetirement,Kind::Settle]{coordinator_run(&f,&manager,&inspector,&coordinator_request(kind,Some(ticket))).unwrap();assert_eq!(fs::read(&path).unwrap(),bytes);assert_eq!(fs::metadata(&path).unwrap().ino(),inode);}
    let next=uuid::Uuid::new_v4();coordinator_run(&f,&manager,&inspector,&coordinator_request(Kind::Retire,Some(next))).unwrap();
    assert!(coordinator_state(&f).require_retirement_observed(lifecycle_context(&f),manager.boot.get()).is_err());
    assert!(coordinator_run(&f,&manager,&inspector,&signal).is_err());
}
#[test]#[ignore="isolated Root never upgrades failed settlement or missing administrative authority"]
fn macos_network_coordinator_root_observed_retirement_refuses_failed_settlement_and_missing_request(){
    use lifecycle_wire::Kind;
    for failed in [false,true]{let(f,manager)=unpublish_ready();provider_request_run(&f,&manager).unwrap();let inspector=CoordinatorInspector::new();let ticket=uuid::Uuid::new_v4();
        coordinator_run(&f,&manager,&inspector,&coordinator_request(Kind::Retire,Some(ticket))).unwrap();
        if failed{coordinator_run(&f,&manager,&inspector,&coordinator_request(Kind::Settle,Some(ticket))).unwrap();}
        else{fs::rename(f.path().join("provider-retirement.json"),f.path().join("prior-provider-retirement.json")).unwrap();}
        let path=lifecycle_path(&f,false);let bytes=fs::read(&path).unwrap();let inode=fs::metadata(&path).unwrap().ino();
        assert!(coordinator_run(&f,&manager,&inspector,&coordinator_request(Kind::ObserveRetirement,Some(ticket))).is_err());
        assert_eq!(fs::read(&path).unwrap(),bytes);assert_eq!(fs::metadata(&path).unwrap().ino(),inode);
    }
    use network_lifecycle::{State,Caller,Operation};let c=network_lifecycle::Context::fixture([2;32]);let who=Caller::fixture([3;8],[4;32]);let t=uuid::Uuid::new_v4();let b=uuid::Uuid::new_v4();
    let activation=State::initial(c).unwrap().grant(c,Operation::Activation,who,t,b).unwrap();assert!(activation.observe_retirement(c,who,t,b).is_err());
    let mut bytes=String::from_utf8(activation.encode(c).unwrap()).unwrap();bytes=bytes.replace("\"pending\"","\"observed\"");assert!(State::parse(bytes.as_bytes(),c).is_err());
}
#[test]#[ignore="isolated Root observation cannot move across caller ticket or boot"]
fn macos_network_coordinator_root_observed_retirement_refuses_foreign_actor_ticket_and_boot(){
    use lifecycle_wire::Kind;for mode in 0..4{let(f,manager)=unpublish_ready();provider_request_run(&f,&manager).unwrap();let inspector=CoordinatorInspector::new();let ticket=uuid::Uuid::new_v4();
        coordinator_run(&f,&manager,&inspector,&coordinator_request(Kind::Retire,Some(ticket))).unwrap();
        let path=lifecycle_path(&f,false);let bytes=fs::read(&path).unwrap();let inode=fs::metadata(&path).unwrap().ino();
        let mut sent=ticket;match mode{0=>inspector.audit.set([9;8]),1=>inspector.process.set([9;32]),2=>sent=uuid::Uuid::new_v4(),_=>manager.boot.set(uuid::Uuid::new_v4())};
        assert!(coordinator_run(&f,&manager,&inspector,&coordinator_request(Kind::ObserveRetirement,Some(sent))).is_err());
        assert_eq!(fs::read(&path).unwrap(),bytes);assert_eq!(fs::metadata(&path).unwrap().ino(),inode);
    }
}

fn coordinator_owner(inspector:&CoordinatorInspector,uid:u32,guid:u8){
    inspector.owner_uid.set(uid);inspector.owner_guid.set(uuid::Uuid::from_bytes([guid;16]));inspector.audit.set([guid as u32;8]);inspector.process.set([guid;32]);
}
fn coordinator_known_owners(f:&Fixture)->Vec<serde_json::Value>{
    serde_json::from_slice::<serde_json::Value>(&fs::read(lifecycle_path(f,false)).unwrap()).unwrap()["owners"]["known"].as_array().unwrap().clone()
}
fn coordinator_activate_owner(f:&Fixture,manager:&RetireManager<'_>,inspector:&CoordinatorInspector){
    let ticket=uuid::Uuid::new_v4();coordinator_run(f,manager,inspector,&coordinator_request(lifecycle_wire::Kind::Activate,Some(ticket))).unwrap();
    assert!(coordinator_known_owners(f).iter().any(|v|v["uid"].as_u64()==Some(inspector.owner_uid.get()as u64)&&v["guid"].as_str()==Some(inspector.owner_guid.get().to_string().as_str())));
    coordinator_run(f,manager,inspector,&coordinator_request(lifecycle_wire::Kind::Settle,Some(ticket))).unwrap();
}
fn coordinator_observe_owner(f:&Fixture,manager:&RetireManager<'_>,inspector:&CoordinatorInspector){
    let ticket=uuid::Uuid::new_v4();coordinator_run(f,manager,inspector,&coordinator_request(lifecycle_wire::Kind::Retire,Some(ticket))).unwrap();
    coordinator_run(f,manager,inspector,&coordinator_request(lifecycle_wire::Kind::ObserveRetirement,Some(ticket))).unwrap();
}
#[test]#[ignore="isolated Root tracks every known activation owner before grant"]
fn macos_network_coordinator_root_owners_other_uid_survives_last_observation_and_blocks_process_check(){
    let f=retire_fixture();let manager=RetireManager::new();let inspector=CoordinatorInspector::new();
    for(uid,guid)in [(501,11),(502,12)]{coordinator_owner(&inspector,uid,guid);coordinator_activate_owner(&f,&manager,&inspector);}
    assert_eq!(coordinator_known_owners(&f).len(),2);
    retire_run(&f,&manager).unwrap();provider_request_run(&f,&manager).unwrap();
    coordinator_observe_owner(&f,&manager,&inspector);let left=coordinator_known_owners(&f);assert_eq!(left.len(),1);assert_eq!(left[0]["uid"],501);
    let process=RetiredProcessManager::new(&f,manager.boot.get());assert!(retired_process_run(&f,&process,&manager,BootstrapBudget::capture(Duration::from_secs(30)).unwrap()).is_err());assert_eq!(process.calls.get(),0);
    coordinator_owner(&inspector,501,11);coordinator_observe_owner(&f,&manager,&inspector);
    assert!(coordinator_known_owners(&f).is_empty());retired_process_run(&f,&process,&manager,BootstrapBudget::capture(Duration::from_secs(30)).unwrap()).unwrap();assert_eq!(process.calls.get(),1);
}
#[test]#[ignore="isolated Root numeric UID reuse retains the old local account GUID"]
fn macos_network_coordinator_root_owners_same_uid_new_guid_cannot_clear_old_activation(){
    let f=retire_fixture();let manager=RetireManager::new();let inspector=CoordinatorInspector::new();
    for guid in [11,12]{coordinator_owner(&inspector,501,guid);coordinator_activate_owner(&f,&manager,&inspector);}
    assert_eq!(coordinator_known_owners(&f).len(),2);retire_run(&f,&manager).unwrap();provider_request_run(&f,&manager).unwrap();coordinator_observe_owner(&f,&manager,&inspector);
    let left=coordinator_known_owners(&f);assert_eq!(left.len(),1);assert_eq!(left[0]["guid"],uuid::Uuid::from_bytes([11;16]).to_string());
    let process=RetiredProcessManager::new(&f,manager.boot.get());assert!(retired_process_run(&f,&process,&manager,BootstrapBudget::capture(Duration::from_secs(30)).unwrap()).is_err());assert_eq!(process.calls.get(),0);
}
#[test]#[ignore="isolated Root no grant reply after native owner identity drift"]
fn macos_network_coordinator_root_owners_guid_change_after_commit_refuses_delivery_and_retains_original(){
    let f=co_fixture();let manager=RetireManager::new();let inspector=CoordinatorInspector::new();assert!(!lifecycle_path(&f,false).exists());
    inspector.owner_drift_after_publish.set(true);
    assert!(coordinator_run(&f,&manager,&inspector,&coordinator_request(lifecycle_wire::Kind::Activate,Some(uuid::Uuid::new_v4()))).is_err());
    let owners=coordinator_known_owners(&f);assert_eq!(owners.len(),1);assert_eq!(owners[0]["guid"],uuid::Uuid::from_bytes([5;16]).to_string());assert!(coordinator_state(&f).pending());
}
#[test]#[ignore="isolated Root preserves untracked legacy history across App observation"]
fn macos_network_coordinator_root_owners_legacy_journal_never_becomes_an_empty_complete_inventory(){
    let(f,manager)=unpublish_ready();provider_request_run(&f,&manager).unwrap();let path=lifecycle_path(&f,false);
    let text=String::from_utf8(fs::read(&path).unwrap()).unwrap();let at=text.rfind(",\"owners\":").unwrap();
    let legacy=format!("{}}}",text[..at].replacen("\"schema\":2","\"schema\":1",1));lifecycle_seed(&f,legacy.as_bytes(),false);
    coordinator_state(&f);let inspector=CoordinatorInspector::new();coordinator_observe_owner(&f,&manager,&inspector);
    let value:serde_json::Value=serde_json::from_slice(&fs::read(path).unwrap()).unwrap();assert_eq!(value["owners"]["untracked_history"],true);assert!(coordinator_known_owners(&f).is_empty());
    let process=RetiredProcessManager::new(&f,manager.boot.get());assert!(retired_process_run(&f,&process,&manager,BootstrapBudget::capture(Duration::from_secs(30)).unwrap()).is_err());assert_eq!(process.calls.get(),0);
}
#[test]#[ignore="isolated Root exact pending owner incarnation is not a numeric UID claim"]
fn macos_network_coordinator_root_owners_pending_observation_refuses_changed_guid_with_same_audit(){
    let(f,manager)=unpublish_ready();provider_request_run(&f,&manager).unwrap();let inspector=CoordinatorInspector::new();let ticket=uuid::Uuid::new_v4();
    coordinator_run(&f,&manager,&inspector,&coordinator_request(lifecycle_wire::Kind::Retire,Some(ticket))).unwrap();let path=lifecycle_path(&f,false);let bytes=fs::read(&path).unwrap();let inode=fs::metadata(&path).unwrap().ino();
    inspector.owner_guid.set(uuid::Uuid::from_bytes([33;16]));assert!(coordinator_run(&f,&manager,&inspector,&coordinator_request(lifecycle_wire::Kind::ObserveRetirement,Some(ticket))).is_err());
    assert_eq!(fs::read(&path).unwrap(),bytes);assert_eq!(fs::metadata(&path).unwrap().ino(),inode);
}

fn coordinator_seal_ready()->(Fixture,RetireManager<'static>,uuid::Uuid){
    let(f,manager)=unpublish_ready();provider_request_run(&f,&manager).unwrap();let ticket=uuid::Uuid::new_v4();let inspector=CoordinatorInspector::new();
    coordinator_run(&f,&manager,&inspector,&coordinator_request(lifecycle_wire::Kind::Retire,Some(ticket))).unwrap();
    coordinator_run(&f,&manager,&inspector,&coordinator_request(lifecycle_wire::Kind::ObserveRetirement,Some(ticket))).unwrap();(f,manager,ticket)
}
fn coordinator_seal_run(f:&Fixture,manager:&RetireManager<'_>)->Result<()>{
    network_coordinator::seal_retirement(f.identity()?,launchd_directory(f),BootstrapBudget::capture(std::time::Duration::from_secs(30))?,||Ok((ACCOUNT,MACHINE.into())),manager)
}
#[test]#[ignore="isolated Root administrative seal and real App ingress"]
fn macos_network_coordinator_root_seal_durable_terminal_and_ingress_refuses_mutations(){
    use lifecycle_wire::{Kind,Outcome};let(f,manager,ticket)=coordinator_seal_ready();let archive=provider_archive_snapshot(&f);let before=coordinator_state(&f);
    coordinator_seal_run(&f,&manager).unwrap();let state=coordinator_state(&f);assert!(state.sealed());assert_eq!(state,before.seal(lifecycle_context(&f),manager.boot.get()).unwrap());
    let path=lifecycle_path(&f,false);let bytes=fs::read(&path).unwrap();let inode=fs::metadata(&path).unwrap().ino();let inspector=CoordinatorInspector::new();
    for t in [ticket,uuid::Uuid::new_v4()]{for kind in [Kind::Activate,Kind::Retire,Kind::Validate,Kind::Settle,Kind::ObserveRetirement]{
        assert!(coordinator_run(&f,&manager,&inspector,&coordinator_request(kind,Some(t))).is_err(),"{kind:?}");assert_eq!(fs::read(&path).unwrap(),bytes);
    }}
    assert!(matches!(coordinator_run(&f,&manager,&inspector,&coordinator_request(Kind::Status,None)).unwrap().outcome,Outcome::Idle{retiring:true}));
    for kind in [Kind::Describe,Kind::Authenticate,Kind::RootAuthenticate]{coordinator_run(&f,&manager,&inspector,&coordinator_request(kind,None)).unwrap();}
    coordinator_run(&f,&manager,&inspector,&coordinator_readiness_request(&f,manager.boot.get())).unwrap();
    coordinator_seal_run(&f,&manager).unwrap();assert_eq!(fs::read(&path).unwrap(),bytes);assert_eq!(fs::metadata(&path).unwrap().ino(),inode);
    assert!(!lifecycle_path(&f,true).exists());preparation_retry_unchanged(&archive);
    let survey=RetiredProcessManager::new(&f,manager.boot.get());
    assert_eq!(retired_process_run(&f,&survey,&manager,BootstrapBudget::capture(Duration::from_secs(30)).unwrap()).unwrap(),[93;32]);
    assert_eq!(survey.calls.get(),1);assert_eq!(fs::read(&path).unwrap(),bytes);
}
#[test]#[ignore="isolated seal never promotes pending failed or incomplete history"]
fn macos_network_coordinator_root_seal_refuses_pending_failed_and_remaining_owners(){
    use lifecycle_wire::Kind;
    for n in 0..5{let(f,manager)=unpublish_ready();provider_request_run(&f,&manager).unwrap();let inspector=CoordinatorInspector::new();let t=uuid::Uuid::new_v4();
        if n>0{coordinator_run(&f,&manager,&inspector,&coordinator_request(Kind::Retire,Some(t))).unwrap();}
        if n==2{coordinator_run(&f,&manager,&inspector,&coordinator_request(Kind::Settle,Some(t))).unwrap();}
        if n>=3{coordinator_run(&f,&manager,&inspector,&coordinator_request(Kind::ObserveRetirement,Some(t))).unwrap();
            // Preserve the production canonical field order through the parser.
            let text=String::from_utf8(fs::read(lifecycle_path(&f,false)).unwrap()).unwrap();
            let bytes=if n==3{text.replace("\"untracked_history\":false","\"untracked_history\":true").into_bytes()}else{text.replace("\"known\":[]","\"known\":[{\"uid\":502,\"guid\":\"09090909-0909-0909-0909-090909090909\"}]").into_bytes()};
            lifecycle_seed(&f,&bytes,false);assert!(coordinator_state(&f).retiring());
        }
        let path=lifecycle_path(&f,false);let bytes=fs::read(&path).unwrap();assert!(coordinator_seal_run(&f,&manager).is_err(),"{n}");assert_eq!(fs::read(path).unwrap(),bytes);assert!(!lifecycle_path(&f,true).exists());
    }
}
#[test]#[ignore="isolated exact staged terminal transition resumes after failure"]
fn macos_network_coordinator_root_seal_faults_resume_original_stage_or_current_inode(){
    for fault in [files::Fault::LifecycleFenceStaged,files::Fault::LifecycleFenceBeforeRename,files::Fault::LifecycleFencePublished]{
        let(f,manager,_)=coordinator_seal_ready();files::inject(fault);assert!(coordinator_seal_run(&f,&manager).is_err());assert!(files::fault_consumed());
        let staged=!matches!(fault,files::Fault::LifecycleFencePublished);let path=lifecycle_path(&f,staged);let held=fs::File::open(&path).unwrap();let inode=held.metadata().unwrap().ino();let bytes=fs::read(&path).unwrap();
        assert!(network_lifecycle::State::parse(&bytes,lifecycle_context(&f)).unwrap().sealed());coordinator_seal_run(&f,&manager).unwrap();
        assert_eq!(fs::read(lifecycle_path(&f,false)).unwrap(),bytes);assert_eq!(fs::metadata(lifecycle_path(&f,false)).unwrap().ino(),inode);assert!(!lifecycle_path(&f,true).exists());
    }
}
#[test]#[ignore="isolated Root seal retains original account boot budget and administrative request"]
fn macos_network_coordinator_root_seal_refuses_host_budget_and_request_drift(){
    for n in 0..4{let(f,manager,_)=coordinator_seal_ready();let original=fs::read(lifecycle_path(&f,false)).unwrap();let calls=Cell::new(0);
        let budget=if n==2{let t=Instant::now()-std::time::Duration::from_secs(1);BootstrapBudget{started:t,deadline:t}}else{BootstrapBudget::capture(std::time::Duration::from_secs(30)).unwrap()};
        if n==3{fs::remove_file(provider_request_path(&f,false)).unwrap();}
        let result=network_coordinator::seal_retirement(f.identity().unwrap(),launchd_directory(&f),budget,||{
            calls.set(calls.get()+1);if n==1{manager.boot.set(uuid::Uuid::new_v4());}
            Ok((ACCOUNT,if n==0{"changed-machine".into()}else{MACHINE.into()}))
        },&manager);
        assert!(result.is_err(),"{n}");assert_eq!(fs::read(lifecycle_path(&f,false)).unwrap(),original);assert!(!lifecycle_path(&f,true).exists());
    }
}
#[test]#[ignore="isolated Root seal must reject same-byte source replacement after original capture"]
fn macos_network_coordinator_root_seal_refuses_original_inode_replacement(){
    for name in ["network-lifecycle.json","runtime.json","state.bin"]{
        let(f,manager,_)=coordinator_seal_ready();let path=match name{"network-lifecycle.json"=>lifecycle_path(&f,false),"state.bin"=>f.registration().join(name),_=>f.path().join(name)};
        let bytes=fs::read(lifecycle_path(&f,false)).unwrap();let calls=Cell::new(0);let reached=Cell::new(false);
        let result=network_coordinator::seal_retirement(f.identity().unwrap(),launchd_directory(&f),BootstrapBudget::capture(std::time::Duration::from_secs(30)).unwrap(),||{
            calls.set(calls.get()+1);if calls.get()==3{retire_replace(&path);reached.set(true);}Ok((ACCOUNT,MACHINE.into()))
        },&manager);
        assert!(reached.get());assert!(result.is_err(),"{name}");assert_eq!(fs::read(lifecycle_path(&f,false)).unwrap(),bytes);assert!(!lifecycle_path(&f,true).exists());
    }
}
#[test]#[ignore="isolated reboot retains terminal closure without renewing App observation"]
fn macos_network_coordinator_root_seal_reboot_never_reopens_or_refreshes_observation(){
    use lifecycle_wire::Kind;let(f,manager,ticket)=coordinator_seal_ready();coordinator_seal_run(&f,&manager).unwrap();let bytes=fs::read(lifecycle_path(&f,false)).unwrap();
    manager.boot.set(uuid::Uuid::new_v4());provider_request_run(&f,&manager).unwrap();assert_eq!(fs::read(lifecycle_path(&f,false)).unwrap(),bytes);
    assert!(coordinator_seal_run(&f,&manager).is_err());assert!(coordinator_state(&f).require_retirement_observed(lifecycle_context(&f),manager.boot.get()).is_err());
    let inspector=CoordinatorInspector::new();for kind in [Kind::Retire,Kind::Settle,Kind::Validate,Kind::ObserveRetirement]{assert!(coordinator_run(&f,&manager,&inspector,&coordinator_request(kind,Some(ticket))).is_err());}
    assert_eq!(fs::read(lifecycle_path(&f,false)).unwrap(),bytes);
}
#[test]#[ignore="isolated foreign or prior-boot staged seal is preserved for explicit reconciliation"]
fn macos_network_coordinator_root_seal_foreign_stages_are_never_adopted_or_removed(){
    for n in 0..3{let(f,manager,_)=coordinator_seal_ready();let before=coordinator_state(&f);let context=lifecycle_context(&f);
        let bytes=if n==0{b"\x89PNG\r\n".to_vec()}else{let mut bytes=before.seal(context,manager.boot.get()).unwrap().encode(context).unwrap();if n==1{let old=String::from_utf8(bytes).unwrap();let value:serde_json::Value=serde_json::from_str(&old).unwrap();let revision=value["revision"].as_u64().unwrap();bytes=old.replace(&format!("\"revision\":{revision}"),&format!("\"revision\":{}",revision+1)).into_bytes();}bytes};
        lifecycle_seed(&f,&bytes,true);let inode=fs::metadata(lifecycle_path(&f,true)).unwrap().ino();let current=fs::read(lifecycle_path(&f,false)).unwrap();
        if n==2{manager.boot.set(uuid::Uuid::new_v4());}
        assert!(coordinator_seal_run(&f,&manager).is_err());assert_eq!(fs::read(lifecycle_path(&f,true)).unwrap(),bytes);assert_eq!(fs::metadata(lifecycle_path(&f,true)).unwrap().ino(),inode);assert_eq!(fs::read(lifecycle_path(&f,false)).unwrap(),current);
    }
}

#[test]#[ignore="isolated final observer cannot replace either original journal name"]
fn macos_network_coordinator_root_seal_last_observer_cannot_adopt_or_overwrite_replacement(){
    for staged in [false,true]{
        let(f,manager,_)=coordinator_seal_ready();let context=lifecycle_context(&f);let before=coordinator_state(&f);
        lifecycle_seed(&f,&before.seal(context,manager.boot.get()).unwrap().encode(context).unwrap(),true);
        let count=Cell::new(0);files::inject(files::Fault::LifecycleFenceBeforeRename);
        assert!(network_coordinator::seal_retirement(f.identity().unwrap(),launchd_directory(&f),BootstrapBudget::capture(Duration::from_secs(30)).unwrap(),||{
            count.set(count.get()+1);Ok((ACCOUNT,MACHINE.into()))
        },&manager).is_err());assert!(files::fault_consumed());let last=count.get()+1;assert!(last>3);count.set(0);
        let current=fs::read(lifecycle_path(&f,false)).unwrap();let pending=fs::read(lifecycle_path(&f,true)).unwrap();let replaced=Cell::new(false);let inode=Cell::new(0);
        let result=network_coordinator::seal_retirement(f.identity().unwrap(),launchd_directory(&f),BootstrapBudget::capture(Duration::from_secs(30)).unwrap(),||{
            count.set(count.get()+1);if count.get()==last{let path=lifecycle_path(&f,staged);retire_replace(&path);inode.set(fs::metadata(path).unwrap().ino());replaced.set(true);}Ok((ACCOUNT,MACHINE.into()))
        },&manager);
        assert!(replaced.get());assert!(result.is_err());
        assert!(lifecycle_path(&f,true).exists(),"replacement was renamed despite original inode mismatch");
        assert_eq!(fs::metadata(lifecycle_path(&f,staged)).unwrap().ino(),inode.get());
        assert_eq!(fs::read(lifecycle_path(&f,false)).unwrap(),current);assert_eq!(fs::read(lifecycle_path(&f,true)).unwrap(),pending);
    }
}
