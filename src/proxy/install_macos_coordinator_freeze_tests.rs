use files::coordinator_freeze as freeze_files;
struct FreezeManager{
    survey_hook:RefCell<Option<(usize,Box<dyn FnOnce()>)>>,
    path:std::path::PathBuf,boot:Cell<uuid::Uuid>,loaded:Cell<bool>,calls:Cell<usize>,surveys:Cell<usize>,
    inspections:Cell<usize>,pre_withdraw:RefCell<Vec<usize>>,inspect_hook:RefCell<Option<(usize,Box<dyn FnOnce()>)>>,
    uncertain:Cell<bool>,keep_loaded:Cell<bool>,survey_error:Cell<bool>,hook:RefCell<Option<Box<dyn FnOnce()>>>,
}
impl FreezeManager{
    fn new(f:&Fixture)->Self{Self{survey_hook:RefCell::new(None),path:f.path().to_path_buf(),boot:Cell::new(uuid::Uuid::new_v4()),loaded:Cell::new(true),calls:Cell::new(0),surveys:Cell::new(0),
        inspections:Cell::new(0),pre_withdraw:RefCell::new(vec![]),inspect_hook:RefCell::new(None),uncertain:Cell::new(false),keep_loaded:Cell::new(false),survey_error:Cell::new(false),hook:RefCell::new(None)}}
}
impl coordinator_freeze::Manager for FreezeManager{
    fn lease(&self)->Result<()>{Ok(())}
    fn boot_session(&self)->Result<uuid::Uuid>{Ok(self.boot.get())}
    fn observe(&self,uid:u32)->Result<(Account,String)>{assert_eq!(uid,ACCOUNT.uid);Ok((ACCOUNT,MACHINE.into()))}
    fn inspect(&self,_:&milvago_macos_artifact_identity::ExpectedInstalledBinary)->Result<()>{
        let n=self.inspections.get()+1;self.inspections.set(n);
        if self.path.join("installation").join(freeze_files::FENCE).exists()&&!self.path.join("installation").join(freeze_files::ARCHIVE).exists(){self.pre_withdraw.borrow_mut().push(n);}
        let fire=self.inspect_hook.borrow().as_ref().is_some_and(|(at,_)|*at==n);
        if fire{let(_,hook)=self.inspect_hook.borrow_mut().take().unwrap();hook();}Ok(())
    }
    fn loaded(&self,_:&lifecycle_wire::Pins,deadline:Instant)->Result<bool>{assert!(deadline>Instant::now());Ok(self.loaded.get())}
    fn unregister(&self,check:&dyn Fn()->Result<()>)->Result<()>{
        check()?;assert!(self.path.join("installation").join(freeze_files::FENCE).is_file());
        assert!(self.path.join("installation").join(freeze_files::ARCHIVE).is_file());
        assert!(self.path.join("installation/network-freeze.stop.json").is_file());
        self.calls.set(self.calls.get()+1);if !self.keep_loaded.get(){self.loaded.set(false);}
        if let Some(hook)=self.hook.borrow_mut().take(){hook();}
        if self.uncertain.get(){return Err("synthetic uncertain unregister".into());}check()
    }
    fn processes(&self,_:&lifecycle_wire::Pins,uid:u32,deadline:Instant,check:&dyn Fn()->Result<()>)->Result<[u8;32]>{
        check()?;assert_eq!(uid,ACCOUNT.uid);assert!(deadline>Instant::now());assert!(!self.loaded.get());
        self.surveys.set(self.surveys.get()+1);
        let fire=self.survey_hook.borrow().as_ref().is_some_and(|(n,_)|*n==self.surveys.get());
        if fire{let(_,hook)=self.survey_hook.borrow_mut().take().unwrap();hook();}
        if self.survey_error.get(){return Err(refused());}check()?;Ok([88;32])
    }
}
fn freeze_run(f:&Fixture,m:&FreezeManager)->Result<[u8;32]>{
    coordinator_freeze::perform(f.identity()?,launchd_directory(f),BootstrapBudget::capture(std::time::Duration::from_secs(2))?,m)
}
#[test]#[ignore="isolated retained coordinator withdrawal and quota verification share the original Root identity"]
fn macos_release_stop_root_retained_freeze_and_clear_quota_keep_originals(){
    use std::os::fd::AsRawFd;
    let f=metadata_fixture();let manager=FreezeManager::new(&f);let identity=f.identity().unwrap();let budget=identity.operation();let before=freeze_preserved(&f);
    let descriptors=[identity._enrollment_lock.as_raw_fd(),identity._state_lock.as_raw_fd()];let clock=QuotaClock::new();
    assert_eq!(coordinator_freeze::perform_retained(&identity,launchd_directory(&f),budget,&manager).unwrap(),[88;32]);assert!(f.identity().is_err());identity.check().unwrap();
    assert_eq!(coordinator_freeze::reconcile_retained(&identity,launchd_directory(&f),budget,&manager,&clock).unwrap(),freeze_files::QuotaRecovery::Clear);assert!(f.identity().is_err());identity.check().unwrap();
    assert_eq!(coordinator_freeze::perform_retained(&identity,launchd_directory(&f),budget,&manager).unwrap(),[88;32]);assert_eq!(manager.calls.get(),1);
    assert_eq!([identity._enrollment_lock.as_raw_fd(),identity._state_lock.as_raw_fd()],descriptors);network_root_unchanged(&before);
    identity.finish().unwrap();f.identity().unwrap().finish().unwrap();
}
#[test]#[ignore="isolated retained quota recovery preserves initialization and records the same interrupted attempt"]
fn macos_release_stop_root_retained_quota_recovery_does_not_reinitialize(){
    let f=metadata_fixture();let clock=QuotaClock::new();let(initial,run)=interrupted_installed_quota(&f,&clock,"stage",true);
    let pending=fs::read(f.installation().join(dq::STAGE)).unwrap();let manager=FreezeManager::new(&f);let identity=f.identity().unwrap();let budget=identity.operation();
    coordinator_freeze::perform_retained(&identity,launchd_directory(&f),budget,&manager).unwrap();
    assert_eq!(coordinator_freeze::reconcile_retained(&identity,launchd_directory(&f),budget,&manager,&clock).unwrap(),freeze_files::QuotaRecovery::Recovered);
    assert_eq!(fs::read(f.installation().join(dq::CURRENT)).unwrap(),pending);assert!(!f.installation().join(dq::REQUEST).exists()&&!f.installation().join(dq::STAGE).exists());
    let data=quota_plain(&f,&identity,&initial);assert_eq!(data["initialization"],initial.id().to_string());assert!(data["ledger"]["used_runs"].get(&run).is_some());assert!(f.identity().is_err());
    let ciphertext=fs::read(f.installation().join(dq::CURRENT)).unwrap();assert_eq!(coordinator_freeze::reconcile_retained(&identity,launchd_directory(&f),budget,&manager,&clock).unwrap(),freeze_files::QuotaRecovery::Clear);
    assert_eq!(fs::read(f.installation().join(dq::CURRENT)).unwrap(),ciphertext);assert_eq!(manager.calls.get(),1);identity.finish().unwrap();
}
#[test]#[ignore="isolated final external lease cannot replace caller data after borrowed phase handles close"]
fn macos_release_stop_root_retained_freeze_checks_data_after_final_external_lease(){
    // Deliberately violate the pure-lease contract before the retained data check.
    struct LastPulse<'a>{base:&'a FreezeManager,f:&'a Fixture,seen_locked:Cell<bool>,unlocked:Cell<usize>,changed:Cell<bool>}
    impl coordinator_freeze::Manager for LastPulse<'_>{
        fn lease(&self)->Result<()>{
            let file=fs::OpenOptions::new().read(true).write(true).open(self.f.installation().join("network-coordinator-start.lock"))?;
            let free=fs2::FileExt::try_lock_exclusive(&file).is_ok();if free{fs2::FileExt::unlock(&file)?;}else{self.seen_locked.set(true);}
            if free&&self.seen_locked.get()&&self.f.installation().join("network-freeze.observed.json").exists(){
                self.unlocked.set(self.unlocked.get()+1);
                if self.unlocked.get()==2&&!self.changed.replace(true){retire_replace(&self.f.registration().join("state.key"));}
            }Ok(())
        }
        fn boot_session(&self)->Result<uuid::Uuid>{coordinator_freeze::Manager::boot_session(self.base)}
        fn observe(&self,uid:u32)->Result<(Account,String)>{coordinator_freeze::Manager::observe(self.base,uid)}
        fn inspect(&self,e:&milvago_macos_artifact_identity::ExpectedInstalledBinary)->Result<()>{coordinator_freeze::Manager::inspect(self.base,e)}
        fn loaded(&self,p:&lifecycle_wire::Pins,d:Instant)->Result<bool>{coordinator_freeze::Manager::loaded(self.base,p,d)}
        fn unregister(&self,c:&dyn Fn()->Result<()>)->Result<()>{coordinator_freeze::Manager::unregister(self.base,c)}
        fn processes(&self,p:&lifecycle_wire::Pins,u:u32,d:Instant,c:&dyn Fn()->Result<()>)->Result<[u8;32]>{coordinator_freeze::Manager::processes(self.base,p,u,d,c)}
    }
    for reconcile in [false,true]{
        let f=metadata_fixture();let base=FreezeManager::new(&f);if reconcile{freeze_run(&f,&base).unwrap();}
        let identity=f.identity().unwrap();let manager=LastPulse{base:&base,f:&f,seen_locked:Cell::new(false),unlocked:Cell::new(0),changed:Cell::new(false)};let budget=identity.operation();
        let result=if reconcile{coordinator_freeze::reconcile_retained(&identity,launchd_directory(&f),budget,&manager,&QuotaClock::new()).map(|_|())}
            else{coordinator_freeze::perform_retained(&identity,launchd_directory(&f),budget,&manager).map(|_|())};
        assert!(manager.changed.get()&&manager.unlocked.get()==2);assert!(result.is_err());assert!(identity.check().is_err());assert!(f.identity().is_err());identity.finish().unwrap();
    }
}
fn freeze_preserved(f:&Fixture)->Vec<(std::path::PathBuf,u64,Vec<u8>)>{
    ["network-job.intent.json","network-job.prepared.json","network-job.published.json",dq::CURRENT,dq::MARKER,"network-start.intent.json","network-start.accepted.json","network-start.ready.json"]
        .iter().filter_map(|name|{let p=f.installation().join(name);p.exists().then(||(p.clone(),fs::metadata(&p).unwrap().ino(),fs::read(p).unwrap()))}).collect()
}
#[test]#[ignore="isolated administrative stop preserves quotas and requires fresh observations"]
fn macos_network_job_root_freeze_preserves_originals_and_does_not_retire_service(){
    let f=metadata_fixture();let m=FreezeManager::new(&f);let before=freeze_preserved(&f);
    let job=launchd_path(&f).join(crate::proxy::service_jobs::CoordinatorJob::names().1);let bytes=fs::read(&job).unwrap();let ino=fs::metadata(&job).unwrap().ino();
    assert_eq!(freeze_run(&f,&m).unwrap(),[88;32]);assert_eq!(m.calls.get(),1);assert_eq!(m.surveys.get(),2);assert!(!job.exists());
    let archived=f.installation().join(freeze_files::ARCHIVE);assert_eq!(fs::metadata(&archived).unwrap().ino(),ino);assert_eq!(fs::read(archived).unwrap(),bytes);
    network_root_unchanged(&before);launchd_reader(&f).unwrap();
    m.boot.set(uuid::Uuid::new_v4());freeze_run(&f,&m).unwrap();assert_eq!(m.calls.get(),1);assert_eq!(m.surveys.get(),4);network_root_unchanged(&before);
}
#[derive(serde::Serialize,serde::Deserialize)]#[serde(deny_unknown_fields)]
struct FreezeIntent{schema:u32,operation:uuid::Uuid,context:files::network_job::Context,quota:files::discovery_quota::Initialization}
#[derive(serde::Serialize)]
struct FreezeWitness{node:crate::proxy::service_launchd::Node,modified:[i64;2]}
#[derive(serde::Serialize)]
struct FreezePrepared{schema:u32,intent:[u8;32],file:FreezeWitness,#[serde(skip_serializing_if="Option::is_none")]quota:Option<[u8;32]>}
#[derive(serde::Serialize)]
struct FreezeReceipt{schema:u32,prepared:[u8;32],job:[u8;32]}
#[derive(serde::Serialize,serde::Deserialize)]
struct FreezeMarker{schema:u32,initialization:uuid::Uuid,binding:[u8;32],intent:[u8;32],initial:[u8;32]}
fn historical_freeze_fixture(f:&Fixture,schema:u32){
    let i=f.identity().unwrap();let root=&i.installation;let peers=i.runtime_binding.lifecycle_peers().unwrap();
    let pins=network_coordinator::pins(&peers,network_lifecycle::Context::capture(&i).unwrap()).unwrap();
    let job=crate::proxy::service_jobs::CoordinatorJob::legacy(&pins).unwrap();
    let path=launchd_path(f).join(crate::proxy::service_jobs::CoordinatorJob::names().1);fs::write(&path,job.bytes()).unwrap();
    let mut intent:FreezeIntent=serde_json::from_slice(&fs::read(f.installation().join("network-job.intent.json")).unwrap()).unwrap();intent.context.job=job.commitment();
    let bytes=if schema==1{
        serde_json::to_vec(&LegacyQuotaJobIntent{schema:1,operation:intent.operation,context:intent.context.clone()}).unwrap()
    }else{serde_json::to_vec(&intent).unwrap()};
    fs::write(f.installation().join("network-job.intent.json"),bytes).unwrap();
    let witness=root.record_exact("network-job.intent.json",4096,0o600).unwrap();
    let quota=if schema==1{for name in [dq::CURRENT,dq::MARKER]{fs::remove_file(f.installation().join(name)).unwrap();}None}else{
        let marker_path=f.installation().join(dq::MARKER);let mut value:FreezeMarker=serde_json::from_slice(&fs::read(&marker_path).unwrap()).unwrap();
        value.intent=witness.witness();fs::write(marker_path,serde_json::to_vec(&value).unwrap()).unwrap();
        let marker=root.record_exact(dq::MARKER,4096,0o600).unwrap();let digest=marker.witness();marker.close().unwrap();Some(digest)
    };
    let metadata=fs::metadata(&path).unwrap();
    fs::write(f.installation().join("network-job.prepared.json"),serde_json::to_vec(&FreezePrepared{schema,intent:witness.witness(),file:FreezeWitness{
        node:crate::proxy::service_launchd::Node::of_file(&File::open(path).unwrap()).unwrap(),modified:[metadata.mtime(),metadata.mtime_nsec()]},quota}).unwrap()).unwrap();witness.close().unwrap();
    let prepared=root.record_exact("network-job.prepared.json",4096,0o600).unwrap();
    fs::write(f.installation().join("network-job.published.json"),serde_json::to_vec(&FreezeReceipt{schema:1,prepared:prepared.witness(),job:job.commitment()}).unwrap()).unwrap();prepared.close().unwrap();i.finish().unwrap();
}
#[test]#[ignore="isolated old schemas admitted only by explicit administrative freeze"]
fn macos_network_job_root_freeze_admits_exact_legacy_without_initializing_quota(){
    for schema in [1,2]{let f=metadata_fixture();historical_freeze_fixture(&f,schema);let before=freeze_preserved(&f);
        let start=StartManager::new(&f);assert!(start_fixture_run(&start,||Ok((ACCOUNT,MACHINE.into()))).is_err());assert_eq!(start.root.calls.get(),0);
        let m=FreezeManager::new(&f);freeze_run(&f,&m).unwrap();network_root_unchanged(&before);assert_eq!(m.calls.get(),1);
        assert_eq!(f.installation().join(dq::CURRENT).exists(),schema==2);assert_eq!(f.installation().join(dq::MARKER).exists(),schema==2);
    }
}
#[test]#[ignore="isolated exact-inode withdrawal resumes without copying or replacing"]
fn macos_network_job_root_freeze_resumes_after_withdrawal(){
    let f=metadata_fixture();let m=FreezeManager::new(&f);let before=freeze_preserved(&f);
    files::inject(files::Fault::CoordinatorWithdrawn);assert!(freeze_run(&f,&m).is_err());assert!(files::fault_consumed());assert_eq!(m.calls.get(),0);
    let path=f.installation().join(freeze_files::ARCHIVE);let ino=fs::metadata(&path).unwrap().ino();
    freeze_run(&f,&m).unwrap();assert_eq!(fs::metadata(path).unwrap().ino(),ino);assert_eq!(m.calls.get(),1);network_root_unchanged(&before);
}
#[test]#[ignore="isolated uncertain unregister is probe-only and never repeats effect"]
fn macos_network_job_root_freeze_uncertain_stop_is_never_replayed(){
    let f=metadata_fixture();let m=FreezeManager::new(&f);m.uncertain.set(true);
    assert!(freeze_run(&f,&m).is_err());assert_eq!(m.calls.get(),1);assert!(!f.installation().join("network-freeze.accepted.json").exists());
    freeze_run(&f,&m).unwrap();assert_eq!(m.calls.get(),1);assert!(f.installation().join("network-freeze.observed.json").is_file());
    assert!(!f.installation().join("network-freeze.accepted.json").exists());
}
#[test]#[ignore="isolated crash before native call cannot turn retry into a second effect"]
fn macos_network_job_root_freeze_stop_intention_requires_real_absence_on_retry(){
    let f=metadata_fixture();let m=FreezeManager::new(&f);files::inject(files::Fault::CoordinatorStopIntended);
    assert!(freeze_run(&f,&m).is_err());assert!(files::fault_consumed());assert_eq!(m.calls.get(),0);
    let result=coordinator_freeze::perform(f.identity().unwrap(),launchd_directory(&f),BootstrapBudget::capture(std::time::Duration::from_millis(150)).unwrap(),&m);
    assert!(result.is_err());assert_eq!(m.calls.get(),0);assert!(!f.installation().join("network-freeze.observed.json").exists());
    m.loaded.set(false);freeze_run(&f,&m).unwrap();assert_eq!(m.calls.get(),0);
}
#[test]#[ignore="isolated corrupt or orphan freeze records never create authority"]
fn macos_network_job_root_freeze_refuses_corrupt_or_orphan_records(){
    for name in [freeze_files::FENCE,"network-freeze.stop.json","network-freeze.accepted.json","network-freeze.observed.json",freeze_files::ARCHIVE]{
        let f=metadata_fixture();let p=f.installation().join(name);fs::write(&p,b"\x89PNG\r\n").unwrap();fs::set_permissions(&p,fs::Permissions::from_mode(0o600)).unwrap();
        let m=FreezeManager::new(&f);assert!(freeze_run(&f,&m).is_err(),"FREEZE_CORRUPT:{name}");assert_eq!(m.calls.get(),0);assert_eq!(fs::read(p).unwrap(),b"\x89PNG\r\n");
    }
}
#[test]#[ignore="isolated original publication replacement after unregister is detected"]
fn macos_network_job_root_freeze_last_callback_cannot_adopt_replacement(){
    for name in ["network-job.intent.json","network-job.prepared.json",dq::MARKER,freeze_files::FENCE]{
        let f=metadata_fixture();let m=FreezeManager::new(&f);let p=f.installation().join(name);
        *m.hook.borrow_mut()=Some(Box::new(move||{let bytes=fs::read(&p).unwrap();fs::rename(&p,p.with_extension("prior")).unwrap();fs::write(&p,bytes).unwrap();fs::set_permissions(&p,fs::Permissions::from_mode(0o600)).unwrap();}));
        assert!(freeze_run(&f,&m).is_err(),"FREEZE_ORIGINAL:{name}");assert_eq!(m.calls.get(),1);assert!(!f.installation().join("network-freeze.observed.json").exists());
    }
}
#[test]#[ignore="isolated cached stop observation cannot replace a fresh process survey"]
fn macos_network_job_root_freeze_completed_retry_still_probes_processes(){
    let f=metadata_fixture();let m=FreezeManager::new(&f);freeze_run(&f,&m).unwrap();m.survey_error.set(true);
    assert!(freeze_run(&f,&m).is_err(),"FREEZE_MUST_REOBSERVE_PROCESSES");assert_eq!(m.calls.get(),1);assert_eq!(m.surveys.get(),3);
}
#[test]#[ignore="isolated freeze fences startup, application mutation and host scanning"]
fn macos_network_job_root_freeze_blocks_real_startup_and_host_quota(){
    let f=metadata_fixture();let clock=QuotaClock::new();let request=metadata_request(&f,&clock,true);
    let p=f.installation().join(freeze_files::FENCE);fs::write(&p,b"invalid-but-present-fence").unwrap();fs::set_permissions(p,fs::Permissions::from_mode(0o600)).unwrap();
    let start=StartManager::new(&f);assert!(start_fixture_run(&start,||Ok((ACCOUNT,MACHINE.into()))).is_err(),"FREEZE_STARTUP_MUST_REFUSE");assert_eq!(start.root.calls.get(),0);
    let called=Cell::new(false);assert!(coordinator_freeze::startup(RootDirectory::fixture(&f.installation(),true).unwrap(),BootstrapBudget::capture(std::time::Duration::from_secs(2)).unwrap(),|_|{called.set(true);Ok(())}).is_err());assert!(!called.get());
    let scan=MetadataScan(Cell::new(0));assert!(metadata_run(&f,&request,&clock,&ServiceInspector::new(),&scan).is_err(),"FREEZE_QUOTA_MUST_REFUSE");assert_eq!(scan.0.get(),0);
    let mut request=coordinator_request(lifecycle_wire::Kind::Activate,None);let inspector=CoordinatorInspector::new();
    assert!(network_coordinator::perform(f.identity().unwrap(),None,BootstrapBudget::capture(std::time::Duration::from_secs(2)).unwrap(),&request,&inspector,&RetireManager::new()).is_err(),"FREEZE_APP_MUTATION_MUST_REFUSE");
    request=coordinator_request(lifecycle_wire::Kind::Describe,None);
    assert!(network_coordinator::perform(f.identity().unwrap(),None,BootstrapBudget::capture(std::time::Duration::from_secs(2)).unwrap(),&request,&inspector,&RetireManager::new()).is_ok());
}
#[test]#[ignore="isolated daemon entry and administrative stop cannot overlap"]
fn macos_network_job_root_freeze_entry_lock_serializes_native_start(){
    let f=metadata_fixture();let m=FreezeManager::new(&f);let root=RootDirectory::fixture(&f.installation(),true).unwrap();
    coordinator_freeze::startup(root,BootstrapBudget::capture(std::time::Duration::from_secs(2)).unwrap(),|check|{
        check()?;assert!(freeze_run(&f,&m).is_err());assert!(!f.installation().join(freeze_files::FENCE).exists());check()
    }).unwrap();
    freeze_run(&f,&m).unwrap();assert_eq!(m.calls.get(),1);
}
#[test]#[ignore="isolated coordinator-only survey permits service but refuses remaining Root worker"]
fn macos_network_job_root_freeze_process_observer_has_exact_two_root_exclusions(){
    use crate::proxy::process_inventory as pi;
    struct Survey{root:bool,error:bool}
    impl pi::Inspector for Survey{
        fn list(&self)->Result<Vec<i32>>{if self.error{return Err(refused());}Ok(vec![1,10,11,20])}
        fn inspect(&self,pid:u32)->Result<pi::Entry>{Ok(pi::Entry{pid,uid:if pid==20&&!self.root{ACCOUNT.uid}else{0},ruid:if pid==20&&!self.root{ACCOUNT.uid}else{0},
            audit:[pid;8],namespace:pid!=1,agent:Some([pid as u8;32]),platform:pid==1})}
    }
    let excluded=[10,11].map(|pid|pi::Exclusion{pid,audit:[pid;8],agent:[pid as u8;32]});
    assert!(pi::stopped_coordinator(&Survey{root:false,error:false},&excluded,ACCOUNT.uid,||Ok(())).is_ok());
    assert!(pi::stopped_coordinator(&Survey{root:true,error:false},&excluded,ACCOUNT.uid,||Ok(())).is_err(),"FREEZE_ROOT_WORKER_MUST_BE_ABSENT");
    assert!(pi::stopped_coordinator(&Survey{root:false,error:true},&excluded,ACCOUNT.uid,||Ok(())).is_err());
}

#[test]#[ignore="isolated last pre-rename observer cannot move a replacement inode"]
fn macos_network_job_root_freeze_last_observer_before_rename_is_checked(){
    let at={let f=metadata_fixture();let m=FreezeManager::new(&f);freeze_run(&f,&m).unwrap();let at=*m.pre_withdraw.borrow().last().unwrap();at};
    let f=metadata_fixture();let m=FreezeManager::new(&f);let p=launchd_path(&f).join(crate::proxy::service_jobs::CoordinatorJob::names().1);
    let saved=p.clone();let fired=std::rc::Rc::new(Cell::new(false));let observed=fired.clone();
    *m.inspect_hook.borrow_mut()=Some((at,Box::new(move||{let bytes=fs::read(&p).unwrap();fs::rename(&p,p.with_extension("prior")).unwrap();fs::write(&p,bytes).unwrap();fs::set_permissions(&p,fs::Permissions::from_mode(0o644)).unwrap();observed.set(true);})));
    assert!(freeze_run(&f,&m).is_err());assert!(fired.get());assert_eq!(m.calls.get(),0);
    assert!(saved.exists(),"FREEZE_REPLACEMENT_MUST_NOT_BE_MOVED");assert!(!f.installation().join(freeze_files::ARCHIVE).exists(),"FREEZE_ARCHIVE_MUST_RETAIN_ORIGINAL_ONLY");
}

fn frozen_quota_reconcile(f:&Fixture,m:&FreezeManager,clock:&impl dq::Clock)->Result<freeze_files::QuotaRecovery>{
    coordinator_freeze::reconcile(f.identity()?,launchd_directory(f),BootstrapBudget::capture(std::time::Duration::from_secs(5))?,m,clock)
}
fn installed_quota_initial(f:&Fixture)->dq::Initialization{
    let value:serde_json::Value=serde_json::from_slice(&fs::read(f.installation().join("network-job.intent.json")).unwrap()).unwrap();
    serde_json::from_value(value["quota"].clone()).unwrap()
}
fn interrupted_installed_quota(f:&Fixture,clock:&QuotaClock<'_>,phase:&str,valid:bool)->(dq::Initialization,String){
    let identity=f.identity().unwrap();let initial=installed_quota_initial(f);let run=uuid::Uuid::new_v4().to_string();
    let envelope=if valid{quota_signed(&identity,clock,100,true,Some(&run))}else{crate::Envelope{payload:STANDARD.encode(b"\x89PNG\r\n"),signature:STANDARD.encode([0;64])}};
    let original=fs::read(f.installation().join(dq::CURRENT)).unwrap();let seen=Cell::new(0);let fired=Cell::new(false);
    assert!(quota_consume::<()>(&identity,&initial,&envelope,clock,true,&||quota_stop_after(f,phase,&seen,&fired,&original),|_,_|panic!("interrupted setup must not scan")).is_err());assert!(fired.get());
    identity.finish().unwrap();(initial,run)
}
#[test]#[ignore="isolated quota reconciliation requires prior completed freeze, never stops implicitly"]
fn macos_network_job_root_freeze_reconcile_requires_existing_observed_freeze(){
    let f=metadata_fixture();let m=FreezeManager::new(&f);let clock=QuotaClock::new();let before=freeze_preserved(&f);
    assert!(frozen_quota_reconcile(&f,&m,&clock).is_err(),"FROZEN_QUOTA_NEEDS_PRIOR_FREEZE");assert_eq!(m.calls.get(),0);assert!(!f.installation().join(freeze_files::FENCE).exists());network_root_unchanged(&before);
    freeze_run(&f,&m).unwrap();fs::remove_file(f.installation().join("network-freeze.observed.json")).unwrap();
    assert!(frozen_quota_reconcile(&f,&m,&clock).is_err());assert_eq!(m.calls.get(),1);network_root_unchanged(&before);
}
#[test]#[ignore="isolated frozen recovery finishes exact historical attempt without collection or new run"]
fn macos_network_job_root_freeze_reconcile_recovers_request_stage_and_applied_state(){
    for phase in ["request","stage","promoted"]{
        let f=metadata_fixture();let clock=QuotaClock::new();let(initial,run)=interrupted_installed_quota(&f,&clock,phase,true);
        let staged=fs::read(f.installation().join(dq::STAGE)).ok();let marker=fs::read(f.installation().join(dq::MARKER)).unwrap();
        let intent=fs::read(f.installation().join("network-job.intent.json")).unwrap();let m=FreezeManager::new(&f);freeze_run(&f,&m).unwrap();
        clock.advance(600_000_000_000,600);
        assert_eq!(frozen_quota_reconcile(&f,&m,&clock).unwrap(),freeze_files::QuotaRecovery::Recovered);
        assert_eq!(m.calls.get(),1);assert!(!f.installation().join(dq::REQUEST).exists());assert!(!f.installation().join(dq::STAGE).exists());
        if let Some(bytes)=staged{assert_eq!(fs::read(f.installation().join(dq::CURRENT)).unwrap(),bytes);}
        let i=f.identity().unwrap();let value=quota_plain(&f,&i,&initial);assert_eq!(value["revision"],1);assert!(value["ledger"]["used_runs"].get(&run).is_some());i.finish().unwrap();
        assert_eq!(fs::read(f.installation().join(dq::MARKER)).unwrap(),marker);assert_eq!(fs::read(f.installation().join("network-job.intent.json")).unwrap(),intent);
        let current=fs::read(f.installation().join(dq::CURRENT)).unwrap();assert_eq!(frozen_quota_reconcile(&f,&m,&clock).unwrap(),freeze_files::QuotaRecovery::Clear);assert_eq!(fs::read(f.installation().join(dq::CURRENT)).unwrap(),current);
    }
}
#[test]#[ignore="isolated no-op recovery never initializes missing quota or changes a clear ledger"]
fn macos_network_job_root_freeze_reconcile_clear_and_legacy_do_not_initialize(){
    let f=metadata_fixture();let m=FreezeManager::new(&f);freeze_run(&f,&m).unwrap();let before=freeze_preserved(&f);let clock=QuotaClock::new();
    assert_eq!(frozen_quota_reconcile(&f,&m,&clock).unwrap(),freeze_files::QuotaRecovery::Clear);network_root_unchanged(&before);
    fs::remove_file(f.installation().join(dq::CURRENT)).unwrap();assert!(frozen_quota_reconcile(&f,&m,&clock).is_err());assert!(!f.installation().join(dq::CURRENT).exists());
    let f=metadata_fixture();historical_freeze_fixture(&f,1);let m=FreezeManager::new(&f);freeze_run(&f,&m).unwrap();
    assert_eq!(frozen_quota_reconcile(&f,&m,&clock).unwrap(),freeze_files::QuotaRecovery::NotInitialized);
    assert!(!f.installation().join(dq::CURRENT).exists()&&!f.installation().join(dq::MARKER).exists());
}
#[test]#[ignore="isolated malformed frozen request and stage are preserved for explicit reconciliation"]
fn macos_network_job_root_freeze_reconcile_preserves_corrupt_evidence(){
    for mode in ["request-image","request-mac","stage-mac"]{
        let f=metadata_fixture();let clock=QuotaClock::new();interrupted_installed_quota(&f,&clock,if mode=="stage-mac"{"stage"}else{"request"},true);
        let path=f.installation().join(if mode=="stage-mac"{dq::STAGE}else{dq::REQUEST});
        if mode=="request-image"{fs::write(&path,b"\x89PNG\r\n").unwrap();}else{let mut bytes=fs::read(&path).unwrap();bytes[14]^=1;fs::write(&path,bytes).unwrap();}
        let before=[dq::CURRENT,dq::REQUEST,dq::STAGE,dq::MARKER].map(|n|(n,fs::read(f.installation().join(n)).ok()));
        let m=FreezeManager::new(&f);freeze_run(&f,&m).unwrap();assert!(frozen_quota_reconcile(&f,&m,&clock).is_err(),"FROZEN_QUOTA_CORRUPTION_REFUSED:{mode}");
        for(n,bytes)in before{assert_eq!(fs::read(f.installation().join(n)).ok(),bytes);}assert_eq!(m.calls.get(),1);
    }
}
#[test]#[ignore="isolated invalid historical authorization is discarded without consuming quota"]
fn macos_network_job_root_freeze_reconcile_invalid_authorization_cannot_burn(){
    let f=metadata_fixture();let clock=QuotaClock::new();interrupted_installed_quota(&f,&clock,"request",false);
    let before=fs::read(f.installation().join(dq::CURRENT)).unwrap();let m=FreezeManager::new(&f);freeze_run(&f,&m).unwrap();
    assert_eq!(frozen_quota_reconcile(&f,&m,&clock).unwrap(),freeze_files::QuotaRecovery::Recovered);
    assert_eq!(fs::read(f.installation().join(dq::CURRENT)).unwrap(),before);assert!(!f.installation().join(dq::REQUEST).exists());assert!(!f.installation().join(dq::STAGE).exists());
}
#[test]#[ignore="isolated final process observer cannot replace the held recovered quota inode"]
fn macos_network_job_root_freeze_reconcile_retains_current_through_final_processes(){
    let f=metadata_fixture();let clock=QuotaClock::new();interrupted_installed_quota(&f,&clock,"request",true);let m=FreezeManager::new(&f);freeze_run(&f,&m).unwrap();
    let path=f.installation().join(dq::CURRENT);let fired=std::rc::Rc::new(Cell::new(false));let changed=fired.clone();
    *m.survey_hook.borrow_mut()=Some((m.surveys.get()+3,Box::new(move||{let bytes=fs::read(&path).unwrap();fs::rename(&path,path.with_extension("old-recovered")).unwrap();fs::write(&path,bytes).unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o600)).unwrap();changed.set(true);})));
    assert!(frozen_quota_reconcile(&f,&m,&clock).is_err(),"FROZEN_QUOTA_CURRENT_MUST_REMAIN_ORIGINAL");assert!(fired.get());assert_eq!(m.calls.get(),1);
}
#[test]#[ignore="isolated changed boot during frozen recovery preserves the pending request"]
fn macos_network_job_root_freeze_reconcile_original_window_cannot_be_renewed(){
    let f=metadata_fixture();let clock=QuotaClock::new();interrupted_installed_quota(&f,&clock,"request",true);let m=FreezeManager::new(&f);freeze_run(&f,&m).unwrap();
    let before=fs::read(f.installation().join(dq::REQUEST)).unwrap();
    struct ChangedBoot{stamp:RefCell<dq::Stamp>,calls:Cell<usize>}
    impl dq::Clock for ChangedBoot{
        fn observe(&self)->Result<dq::Stamp>{self.calls.set(self.calls.get()+1);if self.calls.get()==2{self.stamp.borrow_mut().boot=uuid::Uuid::new_v4();}Ok(self.stamp.borrow().clone())}
        fn clock_only(&self)->Result<dq::Stamp>{Ok(self.stamp.borrow().clone())}
    }
    let changed=ChangedBoot{stamp:RefCell::new(clock.stamp.borrow().clone()),calls:Cell::new(0)};
    assert!(frozen_quota_reconcile(&f,&m,&changed).is_err(),"FROZEN_QUOTA_WINDOW_MUST_NOT_RENEW");assert!(changed.calls.get()>=2);assert_eq!(fs::read(f.installation().join(dq::REQUEST)).unwrap(),before);
}
