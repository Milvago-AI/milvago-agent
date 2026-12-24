// Original Root retirement/current-boot admin journals are real. Native process
// inventory/signature/host observations alone are stand-ins on Linux.
struct RetiredProcessManager<'a>{clock:Option<crate::proxy::clock::Cap>,fixture:&'a Fixture,boot:std::rc::Rc<Cell<uuid::Uuid>>,calls:Cell<usize>,registry_calls:Cell<usize>,registry_fail_at:Cell<usize>,registry_hook:RefCell<Option<Box<dyn FnOnce()>>>,wrong_host:Cell<bool>,sentinel:Cell<bool>,hook:RefCell<Option<Box<dyn FnOnce()>>>}
impl<'a> RetiredProcessManager<'a>{fn new(fixture:&'a Fixture,boot:uuid::Uuid)->Self{Self{clock:None,fixture,boot:std::rc::Rc::new(Cell::new(boot)),calls:Cell::new(0),registry_calls:Cell::new(0),registry_fail_at:Cell::new(0),registry_hook:RefCell::new(None),wrong_host:Cell::new(false),sentinel:Cell::new(false),hook:RefCell::new(None)}}}
impl retired_processes::Manager for RetiredProcessManager<'_>{
    fn lease(&self)->Result<()>{if let Some(clock)=&self.clock{clock.remaining()?;}Ok(())}
    fn boot_session(&self)->Result<uuid::Uuid>{Ok(self.boot.get())}
    fn observe(&self,uid:u32)->Result<(Account,String)>{assert_eq!(uid,ACCOUNT.uid);Ok((ACCOUNT,if self.wrong_host.get(){"other-host".into()}else{MACHINE.into()}))}
    fn inspect(&self,_:&milvago_macos_artifact_identity::ExpectedInstalledBinary)->Result<()>{Ok(())}
    fn registry_absent(&self,pins:&lifecycle_wire::Pins,boot:uuid::Uuid,deadline:Instant,check:&dyn Fn()->Result<()>)->Result<()>{
        self.fixture.identity()?.finish()?;self.lease()?;check()?;pins.validate()?;
        assert_eq!(boot,self.boot.get());assert!(deadline>Instant::now());
        self.registry_calls.set(self.registry_calls.get()+1);
        if let Some(hook)=self.registry_hook.borrow_mut().take(){hook();}
        if self.registry_fail_at.get()==self.registry_calls.get(){return Err(refused());}
        check()?;self.lease()
    }
    fn survey(&self,pins:&lifecycle_wire::Pins,boot:uuid::Uuid,uid:u32,deadline:Instant,check:&dyn Fn()->Result<()>)->Result<[u8;32]>{
        // Actual independent historical Identity acquisition proves both old
        // locks closed before any readiness/inventory work could begin.
        self.fixture.identity()?.finish()?;check()?;pins.validate()?;
        assert_eq!(boot,self.boot.get());assert_eq!(uid,ACCOUNT.uid);assert!(deadline>Instant::now());
        self.calls.set(self.calls.get()+1);if let Some(hook)=self.hook.borrow_mut().take(){hook();}check()?;
        Ok(if self.sentinel.get(){[0;32]}else{[93;32]})
    }
}
fn retired_process_fixture()->(Fixture,RetireManager<'static>){
    let(f,manager)=unpublish_ready();provider_request_run(&f,&manager).unwrap();
    let inspector=CoordinatorInspector::new();let ticket=uuid::Uuid::new_v4();
    coordinator_run(&f,&manager,&inspector,&coordinator_request(lifecycle_wire::Kind::Retire,Some(ticket))).unwrap();
    coordinator_run(&f,&manager,&inspector,&coordinator_request(lifecycle_wire::Kind::ObserveRetirement,Some(ticket))).unwrap();
    (f,manager)
}
fn retired_process_run(f:&Fixture,manager:&RetiredProcessManager<'_>,retire:&RetireManager<'_>,budget:BootstrapBudget)->Result<[u8;32]>{
    retired_processes::perform(f.identity()?,launchd_directory(f),budget,manager,retire)
}
#[test]#[ignore="isolated Root retired observation does not mutate/stop/clean"]
fn macos_retired_processes_root_releases_locks_and_keeps_all_original_journals(){
    let(f,retire)=retired_process_fixture();let manager=RetiredProcessManager::new(&f,retire.boot.get());
    let before=network_root_snapshot(&f);let journal=fs::read(lifecycle_path(&f,false)).unwrap();
    for _ in 0..2{assert_eq!(retired_process_run(&f,&manager,&retire,BootstrapBudget::capture(Duration::from_secs(30)).unwrap()).unwrap(),[93;32]);}
    assert_eq!(manager.calls.get(),2);network_root_unchanged(&before);assert_eq!(fs::read(lifecycle_path(&f,false)).unwrap(),journal);
    assert!(launchd_path(&f).join(crate::proxy::service_jobs::CoordinatorJob::names().1).exists());
}
#[test]#[ignore="isolated Root fence alone is never Retirement Settled"]
fn macos_retired_processes_root_fence_without_retirement_settlement_refuses_inventory(){
    let(f,retire)=unpublish_ready();provider_request_run(&f,&retire).unwrap();let manager=RetiredProcessManager::new(&f,retire.boot.get());
    assert!(retired_process_run(&f,&manager,&retire,BootstrapBudget::capture(Duration::from_secs(30)).unwrap()).is_err());assert_eq!(manager.calls.get(),0);
}
#[test]#[ignore="isolated Root pending retirement never means quiescence"]
fn macos_retired_processes_root_pending_retirement_refuses_before_native_survey(){
    let(f,retire)=unpublish_ready();provider_request_run(&f,&retire).unwrap();let ticket=uuid::Uuid::new_v4();
    coordinator_run(&f,&retire,&CoordinatorInspector::new(),&coordinator_request(lifecycle_wire::Kind::Retire,Some(ticket))).unwrap();
    let manager=RetiredProcessManager::new(&f,retire.boot.get());assert!(retired_process_run(&f,&manager,&retire,BootstrapBudget::capture(Duration::from_secs(30)).unwrap()).is_err());assert_eq!(manager.calls.get(),0);
}
#[test]#[ignore="isolated Root original witnesses survive inventory callback"]
fn macos_retired_processes_root_equal_bytes_substitution_during_inventory_is_refused(){
    for name in ["network-lifecycle.json","service-retirement.accepted.json","network-job.published.json","provision.json"]{
        let(f,retire)=retired_process_fixture();let manager=RetiredProcessManager::new(&f,retire.boot.get());let p=f.installation().join(name);
        *manager.hook.borrow_mut()=Some(Box::new(move||{retire_replace(&p);}));
        assert!(retired_process_run(&f,&manager,&retire,BootstrapBudget::capture(Duration::from_secs(30)).unwrap()).is_err(),"{name}");assert_eq!(manager.calls.get(),1);
    }
}
#[test]#[ignore="isolated Root boot host and sentinel are never accepted"]
fn macos_retired_processes_root_boot_host_and_zero_survey_are_refused(){
    for mode in 0..3{let(f,retire)=retired_process_fixture();let manager=RetiredProcessManager::new(&f,retire.boot.get());
        match mode{0=>manager.boot.set(uuid::Uuid::new_v4()),1=>manager.wrong_host.set(true),_=>manager.sentinel.set(true)};
        assert!(retired_process_run(&f,&manager,&retire,BootstrapBudget::capture(Duration::from_secs(30)).unwrap()).is_err());assert_eq!(manager.calls.get(),if mode==2{1}else{0});
    }
}
#[test]#[ignore="isolated Root inherited expiry has no native effects"]
fn macos_retired_processes_root_expired_original_budget_never_rearms(){
    let(f,retire)=retired_process_fixture();let manager=RetiredProcessManager::new(&f,retire.boot.get());
    let budget=BootstrapBudget{started:Instant::now()-Duration::from_secs(31),deadline:Instant::now()-Duration::from_secs(1)};
    assert!(retired_process_run(&f,&manager,&retire,budget).is_err());assert_eq!(manager.calls.get(),0);
}
#[test]#[ignore="isolated explicit settled operation and original boot"]
fn macos_retired_processes_root_settled_activation_or_other_boot_is_not_retirement(){
    use network_lifecycle::{State,Operation,Caller};let context=network_lifecycle::Context::fixture([7;32]);let caller=Caller::fixture([8;8],[9;32]);let boot=uuid::Uuid::new_v4();let ticket=uuid::Uuid::new_v4();
    let activation=State::initial(context).unwrap().grant(context,Operation::Activation,caller,ticket,boot).unwrap().settle(context,caller,ticket,boot).unwrap().fence(context).unwrap();
    assert!(activation.retiring()&&!activation.pending());assert!(activation.require_retirement_settled(context,boot).is_err());
    let t=uuid::Uuid::new_v4();let retirement=activation.grant(context,Operation::Retirement,caller,t,boot).unwrap().settle(context,caller,t,boot).unwrap();
    retirement.require_retirement_settled(context,boot).unwrap();assert!(retirement.require_retirement_settled(context,uuid::Uuid::new_v4()).is_err());assert!(retirement.require_retirement_settled(network_lifecycle::Context::fixture([8;32]),boot).is_err());
}

#[test]#[ignore="isolated Root continuous and UTC caps survive final closes"]
fn macos_retired_processes_root_continuous_expiry_during_closes_refuses_final_ack(){
    let(f,retire)=retired_process_fixture();let mut manager=RetiredProcessManager::new(&f,retire.boot.get());
    let(capture,clock)=crate::proxy::clock::Capture::fixture(1).unwrap();manager.clock=Some(capture.cap(Duration::from_secs(30)).unwrap());
    retired_processes::closing_hook(move||clock.set(30_000_000_001));
    assert!(retired_process_run(&f,&manager,&retire,BootstrapBudget::capture(Duration::from_secs(30)).unwrap()).is_err());assert_eq!(manager.calls.get(),1);
    let start=std::time::UNIX_EPOCH+Duration::from_secs(100);
    retired_processes::wall_lease(start,start+Duration::from_nanos(29_999_999_999)).unwrap();
    assert!(retired_processes::wall_lease(start,start+Duration::from_secs(30)).is_err());assert!(retired_processes::wall_lease(start,start-Duration::from_nanos(1)).is_err());
}

#[test]#[ignore="isolated failed App settlement is not a positive retirement observation"]
fn macos_retired_processes_root_failed_settlement_refuses_before_native_survey(){
    let(f,retire)=unpublish_ready();provider_request_run(&f,&retire).unwrap();let inspector=CoordinatorInspector::new();let ticket=uuid::Uuid::new_v4();
    coordinator_run(&f,&retire,&inspector,&coordinator_request(lifecycle_wire::Kind::Retire,Some(ticket))).unwrap();
    coordinator_run(&f,&retire,&inspector,&coordinator_request(lifecycle_wire::Kind::Settle,Some(ticket))).unwrap();
    let manager=RetiredProcessManager::new(&f,retire.boot.get());let before=network_root_snapshot(&f);
    assert!(retired_process_run(&f,&manager,&retire,BootstrapBudget::capture(Duration::from_secs(30)).unwrap()).is_err());
    assert_eq!(manager.calls.get(),0);network_root_unchanged(&before);
}

#[test]#[ignore="isolated Root calls independent registry observations around process survey"]
fn macos_retired_processes_root_registry_is_checked_twice_without_mutation(){
    let(f,retire)=retired_process_fixture();let manager=RetiredProcessManager::new(&f,retire.boot.get());let before=network_root_snapshot(&f);
    assert_eq!(retired_process_run(&f,&manager,&retire,BootstrapBudget::capture(Duration::from_secs(30)).unwrap()).unwrap(),[93;32]);
    assert_eq!(manager.registry_calls.get(),2);assert_eq!(manager.calls.get(),1);network_root_unchanged(&before);
}
#[test]#[ignore="isolated missing entitlement timeout or presence is never absence"]
fn macos_retired_processes_root_registry_failure_before_or_after_survey_refuses(){
    for at in [1,2]{let(f,retire)=retired_process_fixture();let manager=RetiredProcessManager::new(&f,retire.boot.get());manager.registry_fail_at.set(at);let before=network_root_snapshot(&f);
        assert!(retired_process_run(&f,&manager,&retire,BootstrapBudget::capture(Duration::from_secs(30)).unwrap()).is_err());assert_eq!(manager.registry_calls.get(),at);assert_eq!(manager.calls.get(),at-1);network_root_unchanged(&before);
    }
}
#[test]#[ignore="isolated Root registry callback cannot adopt replacement source records"]
fn macos_retired_processes_root_registry_original_file_replacement_refuses(){
    for name in ["network-lifecycle.json","network-job.published.json"]{let(f,retire)=retired_process_fixture();let manager=RetiredProcessManager::new(&f,retire.boot.get());let path=f.installation().join(name);
        *manager.registry_hook.borrow_mut()=Some(Box::new(move||retire_replace(&path)));
        assert!(retired_process_run(&f,&manager,&retire,BootstrapBudget::capture(Duration::from_secs(30)).unwrap()).is_err());assert_eq!(manager.registry_calls.get(),1);assert_eq!(manager.calls.get(),0);
    }
}
#[test]#[ignore="isolated Root registry callback cannot refresh boot or continuous budget"]
fn macos_retired_processes_root_registry_boot_and_clock_drift_refuse(){
    let(f,retire)=retired_process_fixture();let mut manager=RetiredProcessManager::new(&f,retire.boot.get());let(capture,clock)=crate::proxy::clock::Capture::fixture(1).unwrap();manager.clock=Some(capture.cap(Duration::from_secs(30)).unwrap());
    *manager.registry_hook.borrow_mut()=Some(Box::new(move||clock.set(30_000_000_001)));
    assert!(retired_process_run(&f,&manager,&retire,BootstrapBudget::capture(Duration::from_secs(30)).unwrap()).is_err());assert_eq!(manager.registry_calls.get(),1);assert_eq!(manager.calls.get(),0);
    let(f,retire)=retired_process_fixture();let manager=RetiredProcessManager::new(&f,retire.boot.get());let boot=manager.boot.clone();*manager.registry_hook.borrow_mut()=Some(Box::new(move||boot.set(uuid::Uuid::new_v4())));
    assert!(retired_process_run(&f,&manager,&retire,BootstrapBudget::capture(Duration::from_secs(30)).unwrap()).is_err());assert_eq!(manager.registry_calls.get(),1);assert_eq!(manager.calls.get(),0);
}
