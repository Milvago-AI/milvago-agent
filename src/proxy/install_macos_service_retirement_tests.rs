// Actual preparation/publication/startup precede the retirement tests. Only the
// native service manager and Apple identity observations are substituted.
struct RetireManager<'a> {
    process_calls: RefCell<Vec<u32>>, process_effect: RefCell<Option<Box<dyn FnMut()->Result<()>+'a>>>,
    calls: RefCell<Vec<StartJob>>, boot: std::rc::Rc<Cell<uuid::Uuid>>,
    effect: RefCell<Option<Box<dyn FnMut(StartJob)->Result<()>+'a>>>,
}
impl<'a> RetireManager<'a> {
    fn new()->Self { Self{process_calls:RefCell::new(Vec::new()),process_effect:RefCell::new(None),calls:RefCell::new(Vec::new()),boot:std::rc::Rc::new(Cell::new(uuid::Uuid::new_v4())),effect:RefCell::new(None)} }
}
impl retirement::Manager for RetireManager<'_> {
    fn boot_session(&self)->Result<uuid::Uuid>{Ok(self.boot.get())}
    fn service_processes_absent(&self,uid:u32,lease:&dyn Fn()->Result<()>)->Result<()> {
        self.process_calls.borrow_mut().push(uid);
        retirement::service_process_probes(uid,lease,|_,query_uid|if query_uid==0{(4,0,0)}else{(0,0,-1)})?;
        if let Some(effect)=self.process_effect.borrow_mut().as_mut(){effect()?;}
        lease()
    }
    fn unregister(&self,job:StartJob,lease:&dyn Fn()->Result<()>)->Result<()> {
        lease()?; self.calls.borrow_mut().push(job);
        if let Some(effect)=self.effect.borrow_mut().as_mut(){effect(job)?;}
        lease()
    }
}
fn retire_fixture()->Fixture {
    let f=co_fixture();bp_oracle_paths(&f);
    let manager=StartManager::new(&f);
    finish_fixture_run(&manager,&preparation_input(false),false,CoCtl::default(),FlowChecks::default(),||Ok((ACCOUNT,MACHINE.into()))).unwrap();
    f
}
fn retire_run(f:&Fixture,manager:&RetireManager<'_>)->Result<()> {
    retire_observe(f,manager,BootstrapBudget::capture(std::time::Duration::from_secs(30))?,||Ok((ACCOUNT,MACHINE.into())))
}
fn retire_observe(f:&Fixture,manager:&RetireManager<'_>,budget:BootstrapBudget,observe:impl FnMut()->Result<(Account,String)>)->Result<()> {
    struct Borrowed<'a,'b>(&'a RetireManager<'b>);
    impl retirement::Manager for Borrowed<'_,'_>{
        fn boot_session(&self)->Result<uuid::Uuid>{retirement::Manager::boot_session(self.0)}
        fn unregister(&self,j:StartJob,l:&dyn Fn()->Result<()>)->Result<()>{retirement::Manager::unregister(self.0,j,l)}
        fn service_processes_absent(&self,u:u32,l:&dyn Fn()->Result<()>)->Result<()>{retirement::Manager::service_processes_absent(self.0,u,l)}
    }
    retirement::perform(f.identity()?,launchd_directory(f),budget,observe,Borrowed(manager))
}
fn retire_record(f:&Fixture,name:&str)->std::path::PathBuf{f.installation().join(name)}
fn retire_marker(f:&Fixture)->std::path::PathBuf{f.path().join("service-retirement.json")}
#[test]#[ignore="isolated release retirement retains both original locks through provider fencing and job withdrawal"]
fn macos_release_stop_root_retained_identity_spans_retirement_provider_and_unpublish(){
    use std::os::fd::AsRawFd;
    let f=retire_fixture();let identity=f.identity().unwrap();let global=launchd_directory(&f);let manager=RetireManager::new();let budget=identity.operation();
    let descriptors=[identity._enrollment_lock.as_raw_fd(),identity._state_lock.as_raw_fd()];
    let before=finish_snapshot(&f).into_iter().filter(|(path,_,_)|!StartJob::ALL.iter().any(|job|*path==unpublish_payload(&f,*job,false))).collect::<Vec<_>>();
    let old_jobs=StartJob::ALL.map(|job|{let p=unpublish_payload(&f,job,false);(fs::metadata(&p).unwrap().ino(),fs::read(p).unwrap())});
    let observe=||Ok((ACCOUNT,MACHINE.into()));
    retirement::perform_retained(&identity,&global,budget,observe,&manager).unwrap();assert!(f.identity().is_err());identity.check().unwrap();
    retirement::perform_retained(&identity,&global,budget,observe,&manager).unwrap();assert_eq!(*manager.calls.borrow(),[StartJob::Maintenance,StartJob::Agent]);
    provider_retirement::perform_retained(&identity,&global,budget,observe,&manager).unwrap();assert!(f.identity().is_err());identity.check().unwrap();
    unpublish::perform_retained(&identity,&global,budget,observe,&manager).unwrap();assert!(f.identity().is_err());identity.check().unwrap();
    assert_eq!([identity._enrollment_lock.as_raw_fd(),identity._state_lock.as_raw_fd()],descriptors);
    for(index,job)in StartJob::ALL.into_iter().enumerate(){assert!(!unpublish_payload(&f,job,false).exists());let p=unpublish_payload(&f,job,true);assert_eq!((fs::metadata(&p).unwrap().ino(),fs::read(p).unwrap()),old_jobs[index]);}
    preparation_retry_unchanged(&before);assert!(manager.process_calls.borrow().iter().all(|uid|*uid==ACCOUNT.uid));
    global.close().unwrap();assert!(f.identity().is_err());identity.finish().unwrap();f.identity().unwrap().finish().unwrap();
}
#[test]#[ignore="isolated retained phases cannot replace an expired original identity with a fresh caller budget"]
fn macos_release_stop_root_retained_phases_keep_original_and_caller_deadlines(){
    for phase in ["retire","provider","unpublish"]{for original in [false,true]{
        let(f,manager)=if phase=="retire"{(retire_fixture(),RetireManager::new())}else{unpublish_ready()};let mut identity=f.identity().unwrap();let global=launchd_directory(&f);
        let now=Instant::now();let budget=if original{identity.started=now-std::time::Duration::from_secs(31);BootstrapBudget::capture(std::time::Duration::from_secs(30)).unwrap()}
            else{BootstrapBudget{started:now-std::time::Duration::from_secs(2),deadline:now-std::time::Duration::from_secs(1)}};
        let before=finish_snapshot(&f);let observe=||Ok((ACCOUNT,MACHINE.into()));
        let result=match phase{"retire"=>retirement::perform_retained(&identity,&global,budget,observe,&manager),"provider"=>provider_retirement::perform_retained(&identity,&global,budget,observe,&manager),_=>unpublish::perform_retained(&identity,&global,budget,observe,&manager)};
        assert!(result.is_err(),"{phase}:{original}");assert!(f.identity().is_err());assert!(manager.calls.borrow().is_empty()&&manager.process_calls.borrow().is_empty());preparation_retry_unchanged(&before);
        global.close().unwrap();let closed=identity.finish();assert_eq!(closed.is_err(),original);f.identity().unwrap().finish().unwrap();
    }}
}
#[test]#[ignore="isolated uncertain retirement keeps caller locks and cannot replay a pending native request"]
fn macos_release_stop_root_retained_failure_keeps_original_locks_without_replay(){
    let f=retire_fixture();let identity=f.identity().unwrap();let global=launchd_directory(&f);let manager=RetireManager::new();let budget=identity.operation();
    *manager.effect.borrow_mut()=Some(Box::new(|_|Err(refused())));let observe=||Ok((ACCOUNT,MACHINE.into()));
    assert!(retirement::perform_retained(&identity,&global,budget,observe,&manager).is_err());assert!(f.identity().is_err());identity.check().unwrap();
    assert_eq!(*manager.calls.borrow(),[StartJob::Maintenance]);manager.effect.borrow_mut().take();manager.calls.borrow_mut().clear();
    assert!(retirement::perform_retained(&identity,&global,budget,observe,&manager).is_err());assert!(manager.calls.borrow().is_empty());assert!(!retire_done(&f).exists());assert!(f.identity().is_err());
    global.close().unwrap();identity.finish().unwrap();f.identity().unwrap().finish().unwrap();
}
fn retire_done(f:&Fixture)->std::path::PathBuf{retire_record(f,"service-retirement.accepted.json")}
fn retire_ack(f:&Fixture,job:StartJob)->std::path::PathBuf{retire_record(f,if job==StartJob::Maintenance{"service-retire-maintenance.accepted.json"}else{"service-retire-agent.accepted.json"})}
fn retire_intent(f:&Fixture,job:StartJob)->std::path::PathBuf{retire_record(f,if job==StartJob::Maintenance{"service-retire-maintenance.intent.json"}else{"service-retire-agent.intent.json"})}
fn retire_replace(path:&std::path::Path){
    let metadata=fs::metadata(path).unwrap();let bytes=fs::read(path).unwrap();let old=path.with_extension("original-retirement-fixture");fs::rename(path,&old).unwrap();
    fs::write(path,bytes).unwrap();fs::set_permissions(path,fs::Permissions::from_mode(metadata.mode()&0o7777)).unwrap();
}

#[test]#[ignore="isolated real producer and service-UID fixture"]
fn macos_service_retirement_root_unregisters_only_maintenance_then_agent_and_preserves_payloads(){
    let f=retire_fixture();let before=finish_snapshot(&f);let manager=RetireManager::new();
    retire_run(&f,&manager).unwrap();assert_eq!(*manager.calls.borrow(),[StartJob::Maintenance,StartJob::Agent]);
    preparation_retry_unchanged(&before);assert!(retire_done(&f).exists()&&retire_marker(&f).exists());
    assert!(f.source().is_err());f.identity().unwrap().finish().unwrap();
}
#[test]#[ignore="isolated authenticated expired overlay without Store mutation"]
fn macos_service_retirement_root_accepts_expired_signed_policy_without_new_manufacture_authority(){
    let f=retire_fixture();let before=finish_snapshot(&f);let expiry=milvago_browser_agent::Timestamp::now()+time::Duration::seconds(1);
    let request=change_policy_request(&f.policy_request(8,4),"policy",|v|v["expires_at"]=serde_json::json!(expiry));
    f.refresh_policy(&request).unwrap();f.source().unwrap().finish().unwrap();
    let deadline=Instant::now()+std::time::Duration::from_secs(3);
    while milvago_browser_agent::Timestamp::now()<=expiry{assert!(Instant::now()<deadline);std::thread::sleep(std::time::Duration::from_millis(10));}
    assert!(f.source().is_err());let manager=RetireManager::new();retire_run(&f,&manager).unwrap();
    assert_eq!(manager.calls.borrow().len(),2);preparation_retry_unchanged(&before);
}
#[test]#[ignore="isolated lost final acknowledgement with original receipts"]
fn macos_service_retirement_root_completed_retry_reuses_acks_without_replaying_native_requests(){
    let f=retire_fixture();let manager=RetireManager::new();retire_run(&f,&manager).unwrap();
    let original=fs::read(retire_done(&f)).unwrap();let inode=fs::metadata(retire_done(&f)).unwrap().ino();
    manager.calls.borrow_mut().clear();retire_run(&f,&manager).unwrap();
    assert!(manager.calls.borrow().is_empty());assert_eq!(fs::read(retire_done(&f)).unwrap(),original);assert_eq!(fs::metadata(retire_done(&f)).unwrap().ino(),inode);
}
#[test]#[ignore="isolated continuation after the first durable native acknowledgement"]
fn macos_service_retirement_root_resumes_after_first_ack_without_reissuing_maintenance(){
    let f=retire_fixture();let manager=RetireManager::new();
    assert!(retire_observe(&f,&manager,BootstrapBudget::capture(std::time::Duration::from_secs(30)).unwrap(),||{
        if retire_ack(&f,StartJob::Maintenance).exists(){return Err("interrupted after acknowledgement".into());}Ok((ACCOUNT,MACHINE.into()))
    }).is_err());
    assert_eq!(*manager.calls.borrow(),[StartJob::Maintenance]);assert!(!retire_intent(&f,StartJob::Agent).exists());
    manager.calls.borrow_mut().clear();retire_run(&f,&manager).unwrap();assert_eq!(*manager.calls.borrow(),[StartJob::Agent]);
}
#[test]#[ignore="isolated ambiguous native failure cannot become an absence receipt"]
fn macos_service_retirement_root_pending_first_request_is_not_replayed_or_called_absent(){
    let f=retire_fixture();let manager=RetireManager::new();*manager.effect.borrow_mut()=Some(Box::new(|_|Err("unknown native result".into())));
    assert!(retire_run(&f,&manager).is_err());assert_eq!(*manager.calls.borrow(),[StartJob::Maintenance]);assert!(!retire_ack(&f,StartJob::Maintenance).exists());
    manager.calls.borrow_mut().clear();manager.effect.borrow_mut().take();assert!(retire_run(&f,&manager).is_err());assert!(manager.calls.borrow().is_empty());assert!(!retire_done(&f).exists());
}
#[test]#[ignore="isolated second-job failure retains the earlier acknowledgement"]
fn macos_service_retirement_root_pending_agent_never_replays_either_job(){
    let f=retire_fixture();let manager=RetireManager::new();*manager.effect.borrow_mut()=Some(Box::new(|job|if job==StartJob::Agent{Err("unknown native result".into())}else{Ok(())}));
    assert!(retire_run(&f,&manager).is_err());assert!(retire_ack(&f,StartJob::Maintenance).exists());assert!(!retire_ack(&f,StartJob::Agent).exists());
    manager.calls.borrow_mut().clear();manager.effect.borrow_mut().take();assert!(retire_run(&f,&manager).is_err());assert!(manager.calls.borrow().is_empty());
}
#[test]#[ignore="isolated boot binding; no old acknowledgement for reloaded jobs"]
fn macos_service_retirement_root_previous_boot_receipts_do_not_authorize_reuse(){
    let f=retire_fixture();let manager=RetireManager::new();retire_run(&f,&manager).unwrap();let original=fs::read(retire_done(&f)).unwrap();
    manager.calls.borrow_mut().clear();manager.boot.set(uuid::Uuid::new_v4());assert!(retire_run(&f,&manager).is_err());assert!(manager.calls.borrow().is_empty());assert_eq!(fs::read(retire_done(&f)).unwrap(),original);
}
#[test]#[ignore="isolated native boot observation changes across an effect"]
fn macos_service_retirement_root_changed_boot_during_native_request_refuses_ack(){
    let f=retire_fixture();let manager=RetireManager::new();let boot=manager.boot.clone();
    *manager.effect.borrow_mut()=Some(Box::new(move |_|{boot.set(uuid::Uuid::new_v4());Ok(())}));
    assert!(retire_run(&f,&manager).is_err());assert_eq!(manager.calls.borrow().len(),1);assert!(!retire_ack(&f,StartJob::Maintenance).exists());
}
#[test]#[ignore="isolated original record custody across the native callback"]
fn macos_service_retirement_root_same_bytes_replacements_refuse_late_acknowledgement(){
    for target in ["key","state","header","marker","preparation","job","publication"]{
        let f=retire_fixture();let path=match target{
            "key"=>f.registration().join("state.key"),"state"=>f.registration().join("state.bin"),
            "header"=>retire_record(&f,"service-retirement.intent.json"),"marker"=>retire_marker(&f),
            "preparation"=>f.installation().join("installation-preparation.complete.json"),
            "job"=>launchd_path(&f).join(crate::proxy::service_launchd::names()[0].1),_=>launchd_receipt(&f),
        };
        let manager=RetireManager::new();*manager.effect.borrow_mut()=Some(Box::new(move |_|{retire_replace(&path);Ok(())}));
        assert!(retire_run(&f,&manager).is_err(),"{target}");assert_eq!(manager.calls.borrow().len(),1,"callback must execute: {target}");assert!(!retire_ack(&f,StartJob::Maintenance).exists(),"{target}");
    }
}
#[test]#[ignore="isolated changed native identity before any retirement effect"]
fn macos_service_retirement_root_changed_account_or_machine_creates_no_retirement_intent(){
    for changed in 0..3{
        let f=retire_fixture();let manager=RetireManager::new();let budget=BootstrapBudget::capture(std::time::Duration::from_secs(30)).unwrap();
        assert!(retire_observe(&f,&manager,budget,||Ok(if changed<2{(changed_record(changed==1),MACHINE.into())}else{(ACCOUNT,"macos|cd123456-1234-4321-abcd-0123456789ab".into())})).is_err());
        assert!(manager.calls.borrow().is_empty());assert!(!retire_record(&f,"service-retirement.intent.json").exists()&&!retire_marker(&f).exists());
    }
}
#[test]#[ignore="isolated expired original operation budget"]
fn macos_service_retirement_root_expired_budget_creates_no_intent_or_native_request(){
    let f=retire_fixture();let manager=RetireManager::new();let now=Instant::now();let budget=BootstrapBudget{started:now-std::time::Duration::from_secs(31),deadline:now};
    assert!(retire_observe(&f,&manager,budget,||Ok((ACCOUNT,MACHINE.into()))).is_err());assert!(manager.calls.borrow().is_empty());assert!(!retire_marker(&f).exists());
}
#[test]#[ignore="isolated short inherited budget; no late native acknowledgement"]
fn macos_service_retirement_root_native_callback_cannot_rearm_the_original_budget(){
    let f=retire_fixture();let manager=RetireManager::new();*manager.effect.borrow_mut()=Some(Box::new(|_|{std::thread::sleep(std::time::Duration::from_millis(3100));Ok(())}));
    let budget=BootstrapBudget::capture(std::time::Duration::from_secs(3)).unwrap();
    assert!(retire_observe(&f,&manager,budget,||Ok((ACCOUNT,MACHINE.into()))).is_err());assert_eq!(manager.calls.borrow().len(),1);assert!(!retire_ack(&f,StartJob::Maintenance).exists());
}
#[test]#[ignore="isolated corruption never causes fallback to native requests"]
fn macos_service_retirement_root_corrupt_final_or_job_ack_is_preserved_without_fallback(){
    for final_record in [true,false]{
        let f=retire_fixture();let manager=RetireManager::new();retire_run(&f,&manager).unwrap();
        let path=if final_record{retire_done(&f)}else{retire_ack(&f,StartJob::Maintenance)};fs::write(&path,b"{\"image\":true}").unwrap();let bytes=fs::read(&path).unwrap();
        manager.calls.borrow_mut().clear();assert!(retire_run(&f,&manager).is_err());assert!(manager.calls.borrow().is_empty());assert_eq!(fs::read(path).unwrap(),bytes);
    }
}
#[test]#[ignore="isolated orphan progress does not create or adopt an authority journal"]
fn macos_service_retirement_root_orphan_progress_is_refused_before_new_effects(){
    for marker in [true,false]{
        let f=retire_fixture();let path=if marker{retire_marker(&f)}else{retire_intent(&f,StartJob::Agent)};
        fs::write(&path,b"{}").unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(if marker{0o644}else{0o600})).unwrap();
        let manager=RetireManager::new();assert!(retire_run(&f,&manager).is_err());assert!(manager.calls.borrow().is_empty());assert!(!retire_record(&f,"service-retirement.intent.json").exists());assert_eq!(fs::read(path).unwrap(),b"{}");
    }
}
#[test]#[ignore="isolated publication and state locks remain held across every observer"]
fn macos_service_retirement_root_no_observer_runs_after_original_locks_close(){
    let f=retire_fixture();let manager=RetireManager::new();let count=Cell::new(0);
    retire_observe(&f,&manager,BootstrapBudget::capture(std::time::Duration::from_secs(30)).unwrap(),||{
        for path in [f.installation().join("enrollment.lock"),f.registration().join("state.lock")]{let file=fs::File::open(path).unwrap();assert!(fs2::FileExt::try_lock_exclusive(&file).is_err());}
        count.set(count.get()+1);Ok((ACCOUNT,MACHINE.into()))
    }).unwrap();assert!(count.get()>3);f.identity().unwrap().finish().unwrap();
}
#[test]#[ignore="isolated final durable receipt can outlive a refused acknowledgement"]
fn macos_service_retirement_root_expired_final_ack_can_resume_without_new_native_effects(){
    let f=retire_fixture();let manager=RetireManager::new();let reached=Cell::new(false);let budget=BootstrapBudget::capture(std::time::Duration::from_secs(3)).unwrap();
    assert!(retire_observe(&f,&manager,budget,||{
        if retire_done(&f).exists()&&!reached.replace(true){std::thread::sleep(std::time::Duration::from_millis(3100));}
        Ok((ACCOUNT,MACHINE.into()))
    }).is_err());assert!(reached.get()&&retire_done(&f).exists());assert_eq!(manager.calls.borrow().len(),2);
    manager.calls.borrow_mut().clear();retire_run(&f,&manager).unwrap();assert!(manager.calls.borrow().is_empty());
}
#[test]#[ignore="isolated closed seven-name Root filesystem category"]
fn macos_service_retirement_root_record_namespace_keeps_parent_modes_and_gid_closed(){
    let f=fixture();let public=RootDirectory::fixture(f.path(),false).unwrap();let private=RootDirectory::fixture(&f.installation(),true).unwrap();
    let names=["service-retirement.intent.json","service-retirement.accepted.json","service-retire-maintenance.intent.json","service-retire-maintenance.accepted.json","service-retire-agent.intent.json","service-retire-agent.accepted.json","service-retirement.json"];
    for name in names{
        let marker=name=="service-retirement.json";let (proper,wrong)=if marker{(&public,&private)}else{(&private,&public)};let mode=if marker{0o644}else{0o600};
        assert!(wrong.create_leased(name,b"{}",mode,&||Ok(())).is_err());assert!(proper.create_leased(name,b"{}",if marker{0o600}else{0o644},&||Ok(())).is_err());
        assert!(proper.create_leased(name,&vec![b'x';4097],mode,&||Ok(())).is_err());
        struct FsGid(libc::gid_t);impl Drop for FsGid{fn drop(&mut self){unsafe{libc::setfsgid(self.0);}}}
        let reset=FsGid(unsafe{libc::setfsgid(80)} as libc::gid_t);assert_eq!(unsafe{libc::setfsgid(!0)},80);
        let record=proper.create_leased(name,b"{}",mode,&||Ok(())).unwrap();record.close().unwrap();drop(reset);
        let path=if marker{f.path().join(name)}else{f.installation().join(name)};let m=fs::metadata(path).unwrap();assert_eq!(m.uid(),0);assert_eq!(m.gid(),0);assert_eq!(m.mode()&0o7777,mode);
    }
    public.close().unwrap();private.close().unwrap();
}


#[test]#[ignore="isolated exact portable production process probe sequence"]
fn macos_service_retirement_root_process_probe_queries_only_closed_owner_families_and_uids(){
    use retirement::ProcessOwner::{Effective,Real};
    let calls=RefCell::new(Vec::new());let guards=Cell::new(0);
    retirement::service_process_probes(ACCOUNT.uid,&||{guards.set(guards.get()+1);Ok(())},|owner,uid|{
        calls.borrow_mut().push((owner,uid));if uid==0{(4,0,0)}else{(0,0,-1)}
    }).unwrap();
    assert_eq!(*calls.borrow(),[(Effective,0),(Effective,ACCOUNT.uid),(Real,0),(Real,ACCOUNT.uid),(Effective,0),(Effective,ACCOUNT.uid),(Real,0),(Real,ACCOUNT.uid)]);
    assert_eq!(Effective.flavor(),4);assert_eq!(Real.flavor(),5);assert_eq!(guards.get(),17);
}
#[test]#[ignore="isolated native return/errno/sentinel boundary"]
fn macos_service_retirement_root_process_probe_never_converts_errors_or_presence_into_absence(){
    let controls=[(0,0,-1),(4,libc::EPERM,0),(3,0,0),(8,0,0),(-1,0,-1),(4,0,-1)];
    let targets=[(4,0,73),(0,libc::EACCES,-1),(0,0,0),(1,0,-1),(8,0,73),(-1,0,-1)];
    for position in 0..8 {
        for poison in if position%2==0{&controls}else{&targets}{
            let calls=Cell::new(0);let result=retirement::service_process_probes(ACCOUNT.uid,&||Ok(()),|_,uid|{
                let n=calls.get();calls.set(n+1);if n==position{*poison}else if uid==0{(4,0,0)}else{(0,0,-1)}
            });
            assert!(result.is_err(),"position {position}, reply {poison:?}");assert_eq!(calls.get(),position+1);
        }
    }
}
#[test]#[ignore="isolated every original guard edge"]
fn macos_service_retirement_root_process_probe_guard_failure_stops_at_each_original_edge(){
    let expected=[0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8];
    for edge in 1..=17 {
        let guards=Cell::new(0);let calls=Cell::new(0);
        let result=retirement::service_process_probes(ACCOUNT.uid,&||{let n=guards.get()+1;guards.set(n);if n==edge{Err("original lease refused".into())}else{Ok(())}},|_,uid|{
            calls.set(calls.get()+1);if uid==0{(4,0,0)}else{(0,0,-1)}
        });
        assert!(result.is_err());assert_eq!(guards.get(),edge);assert_eq!(calls.get(),expected[edge-1]);
    }
}
#[test]#[ignore="isolated reserved and oversized UID inputs"]
fn macos_service_retirement_root_process_probe_invalid_uid_starts_no_observer(){
    for uid in [0,u32::MAX,i32::MAX as u32+1] {
        let calls=Cell::new(0);let guards=Cell::new(0);
        assert!(retirement::service_process_probes(uid,&||{guards.set(guards.get()+1);Ok(())},|_,_|{calls.set(calls.get()+1);(0,0,-1)}).is_err());
        assert_eq!(calls.get(),0);assert_eq!(guards.get(),0);
    }
}
#[test]#[ignore="isolated PID0 is a legitimate positive control only"]
fn macos_service_retirement_root_process_probe_accepts_any_nonnegative_root_control_pid(){
    for pid in [0,1,73,i32::MAX] {
        retirement::service_process_probes(ACCOUNT.uid,&||Ok(()),|_,uid|if uid==0{(4,0,pid)}else{(0,0,-1)}).unwrap();
    }
}
#[test]#[ignore="isolated late guard revocation after a valid final reply"]
fn macos_service_retirement_root_process_probe_cannot_outlive_the_final_lease(){
    let revoked=Cell::new(false);let calls=Cell::new(0);
    let result=retirement::service_process_probes(ACCOUNT.uid,&||if revoked.get(){Err("late revocation".into())}else{Ok(())},|_,uid|{
        calls.set(calls.get()+1);if calls.get()==8{revoked.set(true);}if uid==0{(4,0,0)}else{(0,0,-1)}
    });
    assert!(result.is_err());assert_eq!(calls.get(),8);
}
#[test]#[ignore="isolated real producer with fresh pre/post completion probes"]
fn macos_service_retirement_root_checks_service_processes_before_and_after_completion(){
    let f=retire_fixture();let completed=RefCell::new(Vec::new());let manager=RetireManager::new();
    *manager.process_effect.borrow_mut()=Some(Box::new(||{completed.borrow_mut().push(retire_done(&f).exists());Ok(())}));
    retire_run(&f,&manager).unwrap();assert_eq!(*manager.process_calls.borrow(),[ACCOUNT.uid,ACCOUNT.uid]);assert_eq!(*completed.borrow(),[false,true]);
    assert_eq!(*manager.calls.borrow(),[StartJob::Maintenance,StartJob::Agent]);
}
#[test]#[ignore="isolated observed remaining process preserves ACKs and permits fresh recheck"]
fn macos_service_retirement_root_process_failure_preserves_job_acks_without_completing(){
    let f=retire_fixture();let manager=RetireManager::new();*manager.process_effect.borrow_mut()=Some(Box::new(||Err("service process observed".into())));
    assert!(retire_run(&f,&manager).is_err());assert_eq!(manager.calls.borrow().len(),2);assert_eq!(*manager.process_calls.borrow(),[ACCOUNT.uid]);
    assert!(retire_ack(&f,StartJob::Maintenance).exists()&&retire_ack(&f,StartJob::Agent).exists());assert!(!retire_done(&f).exists());
    let first=fs::metadata(retire_ack(&f,StartJob::Maintenance)).unwrap().ino();let second=fs::metadata(retire_ack(&f,StartJob::Agent)).unwrap().ino();
    manager.process_effect.borrow_mut().take();manager.calls.borrow_mut().clear();manager.process_calls.borrow_mut().clear();retire_run(&f,&manager).unwrap();
    assert!(manager.calls.borrow().is_empty());assert_eq!(*manager.process_calls.borrow(),[ACCOUNT.uid,ACCOUNT.uid]);
    assert_eq!(fs::metadata(retire_ack(&f,StartJob::Maintenance)).unwrap().ino(),first);assert_eq!(fs::metadata(retire_ack(&f,StartJob::Agent)).unwrap().ino(),second);
}
#[test]#[ignore="isolated old completion cannot cache process absence"]
fn macos_service_retirement_root_completed_retry_always_rechecks_processes_without_replay(){
    let f=retire_fixture();let manager=RetireManager::new();retire_run(&f,&manager).unwrap();let inode=fs::metadata(retire_done(&f)).unwrap().ino();
    manager.calls.borrow_mut().clear();manager.process_calls.borrow_mut().clear();*manager.process_effect.borrow_mut()=Some(Box::new(||Err("new process observed".into())));
    assert!(retire_run(&f,&manager).is_err());assert!(manager.calls.borrow().is_empty());assert_eq!(*manager.process_calls.borrow(),[ACCOUNT.uid]);assert_eq!(fs::metadata(retire_done(&f)).unwrap().ino(),inode);
    manager.process_effect.borrow_mut().take();manager.process_calls.borrow_mut().clear();retire_run(&f,&manager).unwrap();
    assert!(manager.calls.borrow().is_empty());assert_eq!(*manager.process_calls.borrow(),[ACCOUNT.uid,ACCOUNT.uid]);
}
#[test]#[ignore="isolated late process observation after durable completion"]
fn macos_service_retirement_root_late_process_refuses_success_without_discarding_receipt(){
    let f=retire_fixture();let manager=RetireManager::new();*manager.process_effect.borrow_mut()=Some(Box::new(||if retire_done(&f).exists(){Err("late process observed".into())}else{Ok(())}));
    assert!(retire_run(&f,&manager).is_err());assert_eq!(*manager.process_calls.borrow(),[ACCOUNT.uid,ACCOUNT.uid]);assert!(retire_done(&f).exists());
    let inode=fs::metadata(retire_done(&f)).unwrap().ino();manager.process_effect.borrow_mut().take();manager.calls.borrow_mut().clear();retire_run(&f,&manager).unwrap();
    assert!(manager.calls.borrow().is_empty());assert_eq!(fs::metadata(retire_done(&f)).unwrap().ino(),inode);
}
#[test]#[ignore="isolated original record custody across process observation"]
fn macos_service_retirement_root_process_observer_cannot_substitute_original_records(){
    for target in ["key","state","marker","header","job","completion"] {
        let f=retire_fixture();let path=match target{"key"=>f.registration().join("state.key"),"state"=>f.registration().join("state.bin"),"marker"=>retire_marker(&f),"header"=>retire_record(&f,"service-retirement.intent.json"),"job"=>launchd_path(&f).join(crate::proxy::service_launchd::names()[0].1),_=>retire_done(&f)};
        let reached=std::rc::Rc::new(Cell::new(false));let changed=reached.clone();let manager=RetireManager::new();
        *manager.process_effect.borrow_mut()=Some(Box::new(move||{if path.exists(){retire_replace(&path);changed.set(true);}Ok(())}));
        assert!(retire_observe(&f,&manager,BootstrapBudget::capture(std::time::Duration::from_secs(30)).unwrap(),||Ok((ACCOUNT,MACHINE.into()))).is_err(),"{target}");
        assert!(reached.get(),"substitution must actually execute: {target}");
        assert_eq!(manager.process_calls.borrow().len(),if target=="completion"{2}else{1},"{target}");
    }
}
#[test]#[ignore="isolated native boot and account drift after process probe"]
fn macos_service_retirement_root_process_observer_cannot_change_boot_or_account(){
    for changed in 0..2 {
        let f=retire_fixture();let drift=std::rc::Rc::new(Cell::new(false));let account_seen=Cell::new(false);let manager=RetireManager::new();
        let original_boot=manager.boot.get();let boot=manager.boot.clone();let observed=drift.clone();
        *manager.process_effect.borrow_mut()=Some(Box::new(move||{if changed==0{boot.set(uuid::Uuid::new_v4());}observed.set(true);Ok(())}));
        assert!(retire_observe(&f,&manager,BootstrapBudget::capture(std::time::Duration::from_secs(30)).unwrap(),||{
            let account=if drift.get()&&changed==1{let value=changed_record(false);account_seen.set(true);value}else{ACCOUNT};Ok((account,MACHINE.into()))
        }).is_err());
        assert!(drift.get(),"process callback must mutate the observed identity");
        if changed==0{assert_ne!(manager.boot.get(),original_boot);}else{assert!(account_seen.get(),"changed account must actually be observed");}
        assert_eq!(manager.process_calls.borrow().len(),1);assert!(!retire_done(&f).exists());
    }
}
#[test]#[ignore="isolated process callback cannot renew original operation budget"]
fn macos_service_retirement_root_process_observer_preserves_the_original_deadline(){
    let f=retire_fixture();let manager=RetireManager::new();*manager.process_effect.borrow_mut()=Some(Box::new(||{std::thread::sleep(std::time::Duration::from_millis(3100));Ok(())}));
    assert!(retire_observe(&f,&manager,BootstrapBudget::capture(std::time::Duration::from_secs(3)).unwrap(),||Ok((ACCOUNT,MACHINE.into()))).is_err());
    assert_eq!(manager.process_calls.borrow().len(),1);assert!(!retire_done(&f).exists());
}
#[test]#[ignore="isolated process observers retain the original private locks"]
fn macos_service_retirement_root_process_observer_never_runs_after_locks_close(){
    let f=retire_fixture();let calls=Cell::new(0);let manager=RetireManager::new();
    *manager.process_effect.borrow_mut()=Some(Box::new(||{
        for path in [f.installation().join("enrollment.lock"),f.registration().join("state.lock")] {
            let file=fs::File::open(path).unwrap();assert!(fs2::FileExt::try_lock_exclusive(&file).is_err());
        }
        calls.set(calls.get()+1);Ok(())
    }));
    retire_run(&f,&manager).unwrap();assert_eq!(calls.get(),2);manager.process_effect.borrow_mut().take();f.identity().unwrap().finish().unwrap();
}
