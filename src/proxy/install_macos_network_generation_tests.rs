// Real Root filesystem protocol. The administrative activation/identity
// handoff is intentionally not inferred from these storage fixtures.
use files::{network_generation as ng,network_quota as nq};
include!("install_macos_selector_repair_tests.rs");
fn generation_plan(f:&Fixture,i:&Identity,global:&RootDirectory)->ng::Plan{
    let peers=i.runtime_binding.lifecycle_peers().unwrap();let pins=network_coordinator::pins(&peers,network_lifecycle::Context::capture(i).unwrap()).unwrap();
    let mut context:files::network_job::Context=serde_json::from_value(serde_json::from_slice::<serde_json::Value>(&fs::read(f.installation().join("network-job.intent.json")).unwrap()).unwrap()["context"].clone()).unwrap();
    context.job=crate::proxy::service_jobs::CoordinatorJob::new(&pins).unwrap().commitment();
    let seed=dq::Seed::capture(i).unwrap();let origin=freeze_files::Origin::open(&i.installation,global,context,&pins,&seed).unwrap();
    let journal=freeze_files::Journal::begin(&i.installation,global,origin,&||i.check()).unwrap();
    let plan=journal.generation_plan(i,global).unwrap();journal.close().unwrap();plan
}
fn generation_quota(i:&Identity,plan:&ng::Plan)->nq::QuotaOrigin{
    match &plan.quota{
        ng::QuotaPlan::Existing{source}=>nq::QuotaOrigin::open(&i.installation,source.clone()).unwrap(),
        ng::QuotaPlan::Initialize{initialization,legacy,freeze}=>{
            let seed=dq::Seed::capture(i).unwrap();
            nq::QuotaOrigin::initialize(&i.installation,&seed,initialization,*legacy,*freeze,plan.context.installation,&||Ok(true),&||i.check()).unwrap()
        },
    }
}
fn generation_file(f:&Fixture,global:&RootDirectory,plan:&ng::Plan)->Record{
    let job=crate::proxy::service_jobs::CoordinatorJob::new(&plan.pins).unwrap();let name=crate::proxy::service_jobs::CoordinatorJob::names().1;
    fs::write(launchd_path(f).join(name),job.bytes()).unwrap();fs::set_permissions(launchd_path(f).join(name),fs::Permissions::from_mode(0o644)).unwrap();
    global.record_exact(name,crate::proxy::service_jobs::LIMIT,0o644).unwrap()
}
fn generation_candidate(i:&Identity,global:&RootDirectory,file:&Record,plan:ng::Plan,quota:&nq::QuotaOrigin)->ng::Candidate{
    let root=&i.installation;
    let store=if root.has_entry(ng::STORE).unwrap(){ng::Store::open(root).unwrap()}else{ng::Store::create(root,&||i.check(),&||Ok(())).unwrap()};
    let stage=ng::Staging::begin(root,store,plan,&||i.check(),&||Ok(())).unwrap();let mut value=stage.prepare(root,global,file,quota,&||i.check(),&||Ok(())).unwrap();
    value.published(root,global,file,quota,&||i.check(),&||Ok(())).unwrap();value
}
fn generation_fixture(legacy:bool)->Fixture{
    let f=metadata_fixture();if legacy{historical_freeze_fixture(&f,1);}let m=FreezeManager::new(&f);freeze_run(&f,&m).unwrap();f
}
#[test]#[ignore="isolated publisher refuses expiry after its last record verification"]
fn macos_network_job_root_generation_publish_expired_promotion_keeps_stage(){
    let f=generation_fixture(false);let i=f.identity().unwrap();let global=launchd_directory(&f);
    let plan=generation_plan(&f,&i,&global);let job=crate::proxy::service_jobs::CoordinatorJob::new(&plan.pins).unwrap();
    let record=files::network_job::entry(&global,&job,&||i.check()).unwrap();let witness=record.witness();
    let lease_seen=Cell::new(false);let pure_seen=Cell::new(false);
    let result=files::network_job::promote(&global,record,&||{i.check()?;lease_seen.set(true);Ok(())},&||{
        assert!(lease_seen.get());pure_seen.set(true);Err("expired original publication budget".into())
    });
    assert!(result.is_err(),"GENERATION_PUBLISH_FINAL_CLOCK_REQUIRED");assert!(pure_seen.get());
    let(stage,final_name)=crate::proxy::service_jobs::CoordinatorJob::names();
    assert!(!global.has_entry(final_name).unwrap());
    let retained=global.record_exact(stage,crate::proxy::service_jobs::LIMIT,0o644).unwrap();
    assert_eq!(retained.witness(),witness);assert_eq!(retained.bytes(),job.bytes());
    retained.close().unwrap();global.close().unwrap();i.finish().unwrap();
}
fn generation_selected(f:&Fixture,i:&Identity,global:&RootDirectory)->(ng::Plan,nq::QuotaOrigin,Record,ng::Selection){
    let plan=generation_plan(f,i,global);let quota=generation_quota(i,&plan);let file=generation_file(f,global,&plan);
    let selected=generation_candidate(i,global,&file,plan.clone(),&quota).select(&i.installation,global,&file,&quota,None,&||i.check(),&||Ok(())).unwrap();
    (plan,quota,file,selected)
}
#[test]#[ignore="isolated runtime uses verified legacy ancestry, permanent quota and generation startup"]
fn macos_network_job_root_generation_runtime_reopens_both_legacy_origins(){
    for legacy in [false,true]{
        let f=generation_fixture(legacy);let i=f.identity().unwrap();let global=launchd_directory(&f);let(plan,quota,file,selected)=generation_selected(&f,&i,&global);
        let job=crate::proxy::service_jobs::CoordinatorJob::new(&plan.pins).unwrap();
        let published=files::network_job::reopen(&i.installation,&global,plan.context.clone(),&job).unwrap();
        assert_eq!(published.witness(),selected.witness());assert_ne!(published.startup_directory(&i.installation).directory().object_identity().unwrap(),i.installation.directory().object_identity().unwrap());
        freeze_files::require_unfrozen(&i.installation).unwrap();
        let clock=QuotaClock::new();let envelope=quota_signed(&i,&clock,100,true,None);
        let pending=published.with_host_quota(&i,&global,&envelope,&clock,true,&||i.check(),&||Ok(()),|_,check|{check()?;Ok(23)}).unwrap();
        published.close().unwrap();selected.close().unwrap();file.close().unwrap();quota.close().unwrap();global.close().unwrap();i.finish().unwrap();
        assert!(matches!(pending.finish().unwrap(),dq::Outcome::Collected(23)));
    }
}
#[test]#[ignore="isolated runtime retains original legacy freeze and archive handles"]
fn macos_network_job_root_generation_runtime_rejects_replaced_legacy_witness(){
    for name in [freeze_files::FENCE,freeze_files::ARCHIVE,"network-freeze.observed.json"]{
        let f=generation_fixture(false);let i=f.identity().unwrap();let global=launchd_directory(&f);let(plan,quota,file,selected)=generation_selected(&f,&i,&global);
        let job=crate::proxy::service_jobs::CoordinatorJob::new(&plan.pins).unwrap();let published=files::network_job::reopen(&i.installation,&global,plan.context,&job).unwrap();
        let path=f.installation().join(name);let bytes=fs::read(&path).unwrap();let mode=fs::metadata(&path).unwrap().permissions().mode();fs::rename(&path,path.with_extension("previous")).unwrap();fs::write(&path,bytes).unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(mode)).unwrap();
        assert!(published.check(&i.installation,&global).is_err(),"GENERATION_LEGACY_ORIGINAL_REQUIRED {name}");
        published.close().unwrap();selected.close().unwrap();file.close().unwrap();quota.close().unwrap();global.close().unwrap();i.finish().unwrap();
    }
}
#[test]#[ignore="isolated partial generation names forbid fallback to the valid legacy publication"]
fn macos_network_job_root_generation_runtime_partial_namespace_never_falls_back(){
    for name in [ng::STORE,ng::CURRENT,ng::CURRENT_STAGE,ng::REQUEST]{
        let f=co_fixture();quota_direct_publication(&f,&||Ok(())).unwrap();let i=f.identity().unwrap();let global=launchd_directory(&f);
        let peers=i.runtime_binding.lifecycle_peers().unwrap();let pins=network_coordinator::pins(&peers,network_lifecycle::Context::capture(&i).unwrap()).unwrap();let job=crate::proxy::service_jobs::CoordinatorJob::new(&pins).unwrap();
        let value:serde_json::Value=serde_json::from_slice(&fs::read(f.installation().join("network-job.intent.json")).unwrap()).unwrap();let context=serde_json::from_value(value["context"].clone()).unwrap();
        let path=f.installation().join(name);fs::write(&path,b"incomplete-generation").unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o600)).unwrap();
        assert!(files::network_job::reopen(&i.installation,&global,context,&job).is_err(),"GENERATION_NO_LEGACY_FALLBACK {name}");
        assert!(freeze_files::require_unfrozen(&i.installation).is_err());assert_eq!(fs::read(&path).unwrap(),b"incomplete-generation");global.close().unwrap();i.finish().unwrap();
    }
}
#[test]#[ignore="isolated current generation freeze blocks runtime despite valid ancestor freeze"]
fn macos_network_job_root_generation_runtime_current_freeze_remains_blocking(){
    let f=generation_fixture(false);let i=f.identity().unwrap();let global=launchd_directory(&f);let(plan,quota,file,selected)=generation_selected(&f,&i,&global);
    let job=crate::proxy::service_jobs::CoordinatorJob::new(&plan.pins).unwrap();let published=files::network_job::reopen(&i.installation,&global,plan.context,&job).unwrap();
    let path=f.installation().join(ng::STORE).join(plan.id.to_string()).join(freeze_files::FENCE);fs::write(&path,b"new-generation-freeze").unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o600)).unwrap();
    assert!(published.check(&i.installation,&global).is_err());assert!(freeze_files::require_unfrozen(&i.installation).is_err());
    published.close().unwrap();selected.close().unwrap();file.close().unwrap();quota.close().unwrap();global.close().unwrap();i.finish().unwrap();
}
#[test]#[ignore="isolated runtime retains a complete generation predecessor and refuses forged freeze links"]
fn macos_network_job_root_generation_runtime_checks_complete_ancestor_chain(){
    struct Limit(libc::rlimit);impl Drop for Limit{fn drop(&mut self){assert_eq!(unsafe{libc::setrlimit(libc::RLIMIT_NOFILE,&self.0)},0);}}
    for extra_stop in [false,true]{
        let f=generation_fixture(false);let i=f.identity().unwrap();let global=launchd_directory(&f);let(mut plan,quota,mut file,mut current)=generation_selected(&f,&i,&global);
        let mut old=libc::rlimit{rlim_cur:0,rlim_max:0};assert_eq!(unsafe{libc::getrlimit(libc::RLIMIT_NOFILE,&mut old)},0);assert!(old.rlim_cur>=128);
        let limit=Limit(old);let restricted=libc::rlimit{rlim_cur:128,rlim_max:limit.0.rlim_max};assert_eq!(unsafe{libc::setrlimit(libc::RLIMIT_NOFILE,&restricted)},0);
        for sequence in 2..=24{
            let(freeze,observed)=freeze_files::generation_freeze_fixture(&current,&global,&file).unwrap();file.close().unwrap();
            plan.id=uuid::Uuid::new_v4();plan.sequence=sequence;plan.predecessor=ng::Predecessor::Generation{reference:current.reference(),head:current.head_witness(),freeze,observed};plan.quota=ng::QuotaPlan::Existing{source:quota.descriptor()};
            file=generation_file(&f,&global,&plan);current=generation_candidate(&i,&global,&file,plan.clone(),&quota).select(&i.installation,&global,&file,&quota,Some(current),&||i.check(),&||Ok(())).unwrap();
        }
        let job=crate::proxy::service_jobs::CoordinatorJob::new(&plan.pins).unwrap();let published=files::network_job::reopen(&i.installation,&global,plan.context,&job).unwrap();
        published.check(&i.installation,&global).unwrap();freeze_files::require_unfrozen(&i.installation).unwrap();
        let ng::Predecessor::Generation{reference,freeze,..}=plan.predecessor else{unreachable!()};let directory=f.installation().join(ng::STORE).join(reference.id.to_string());
        if extra_stop{
            #[derive(serde::Serialize)]struct StopFixture{schema:u32,fence:[u8;32],boot:uuid::Uuid}
            let path=directory.join("network-freeze.stop.json");fs::write(&path,serde_json::to_vec(&StopFixture{schema:1,fence:freeze,boot:uuid::Uuid::new_v4()}).unwrap()).unwrap();fs::set_permissions(path,fs::Permissions::from_mode(0o600)).unwrap();
        }else{
            let path=directory.join("network-freeze.observed.json");let bytes=fs::read(&path).unwrap();fs::rename(&path,path.with_extension("previous")).unwrap();fs::write(&path,bytes).unwrap();fs::set_permissions(path,fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert!(published.check(&i.installation,&global).is_err(),"GENERATION_ANCESTOR_ORIGINAL_REQUIRED");
        published.close().unwrap();current.close().unwrap();file.close().unwrap();quota.close().unwrap();global.close().unwrap();i.finish().unwrap();drop(limit);
    }
}
#[test]#[ignore="isolated daemon startup retains the selected Head across callback replacement"]
fn macos_network_job_root_generation_runtime_startup_keeps_original_selection(){
    let f=generation_fixture(false);let i=f.identity().unwrap();let global=launchd_directory(&f);let(_,quota,file,selected)=generation_selected(&f,&i,&global);
    let changed=Cell::new(false);let root=i.installation.reopen().unwrap();
    let result=coordinator_freeze::startup(root,BootstrapBudget::capture(std::time::Duration::from_secs(5)).unwrap(),|check|{
        check()?;let path=f.installation().join(ng::CURRENT);let bytes=fs::read(&path)?;fs::rename(&path,path.with_extension("previous"))?;fs::write(&path,bytes)?;fs::set_permissions(&path,fs::Permissions::from_mode(0o600))?;changed.set(true);check()
    });
    assert!(changed.get()&&result.is_err(),"GENERATION_STARTUP_ORIGINAL_HEAD_REQUIRED");
    assert!(freeze_files::require_unfrozen(&i.installation).is_err(),"replaced selected Head must also refuse a fresh runtime read");
    selected.close().unwrap();file.close().unwrap();quota.close().unwrap();global.close().unwrap();i.finish().unwrap();
}
#[test]#[ignore="isolated optional ancestor journal cannot appear outside the captured record set"]
fn macos_network_job_root_generation_runtime_optional_capture_is_atomic(){
    let f=metadata_fixture();let manager=FreezeManager::new(&f);manager.loaded.set(false);freeze_run(&f,&manager).unwrap();
    let i=f.identity().unwrap();let global=launchd_directory(&f);let(plan,quota,file,selected)=generation_selected(&f,&i,&global);
    let path=f.installation().join("network-freeze.stop.json");assert!(!path.exists());let target=path.clone();
    freeze_files::history_capture_hook(move||{fs::write(&target,b"not-a-stop-record").unwrap();fs::set_permissions(target,fs::Permissions::from_mode(0o600)).unwrap();});
    let job=crate::proxy::service_jobs::CoordinatorJob::new(&plan.pins).unwrap();
    assert!(files::network_job::reopen(&i.installation,&global,plan.context,&job).is_err(),"GENERATION_OPTIONAL_CAPTURE_MUST_RETAIN_RECORD");assert!(path.exists());
    selected.close().unwrap();file.close().unwrap();quota.close().unwrap();global.close().unwrap();i.finish().unwrap();
}

struct GenerationFreezeManager{inner:FreezeManager,scope:std::path::PathBuf}
impl coordinator_freeze::Manager for GenerationFreezeManager{
    fn lease(&self)->Result<()>{coordinator_freeze::Manager::lease(&self.inner)}
    fn boot_session(&self)->Result<uuid::Uuid>{coordinator_freeze::Manager::boot_session(&self.inner)}
    fn observe(&self,uid:u32)->Result<(Account,String)>{coordinator_freeze::Manager::observe(&self.inner,uid)}
    fn inspect(&self,expected:&milvago_macos_artifact_identity::ExpectedInstalledBinary)->Result<()>{coordinator_freeze::Manager::inspect(&self.inner,expected)}
    fn loaded(&self,pins:&lifecycle_wire::Pins,deadline:Instant)->Result<bool>{coordinator_freeze::Manager::loaded(&self.inner,pins,deadline)}
    fn unregister(&self,check:&dyn Fn()->Result<()>)->Result<()>{
        check()?;for name in [freeze_files::FENCE,freeze_files::ARCHIVE,"network-freeze.stop.json"]{assert!(self.scope.join(name).is_file(),"selected generation journal before stop");}
        coordinator_freeze::Manager::unregister(&self.inner,check)
    }
    fn processes(&self,pins:&lifecycle_wire::Pins,uid:u32,deadline:Instant,check:&dyn Fn()->Result<()>)->Result<[u8;32]>{coordinator_freeze::Manager::processes(&self.inner,pins,uid,deadline,check)}
}
fn generation_for_freeze(legacy:bool)->(Fixture,ng::Plan,GenerationFreezeManager){
    let f=generation_fixture(legacy);let i=f.identity().unwrap();let global=launchd_directory(&f);let(plan,quota,file,selected)=generation_selected(&f,&i,&global);
    selected.close().unwrap();file.close().unwrap();quota.close().unwrap();global.close().unwrap();i.finish().unwrap();
    let scope=f.installation().join(ng::STORE).join(plan.id.to_string());let inner=FreezeManager::new(&f);(f,plan,GenerationFreezeManager{inner,scope})
}
fn generation_freeze_run(f:&Fixture,m:&GenerationFreezeManager)->Result<[u8;32]>{
    coordinator_freeze::perform(f.identity()?,launchd_directory(f),BootstrapBudget::capture(std::time::Duration::from_secs(5))?,m)
}
fn publisher_journal(f:&Fixture,i:&Identity,global:&RootDirectory)->freeze_files::Journal{
    let pins=network_coordinator::pins(&i.runtime_binding.lifecycle_peers().unwrap(),network_lifecycle::Context::capture(i).unwrap()).unwrap();
    let context=if ng::namespace_present(&i.installation).unwrap(){
        let selected=ng::RetiringSelection::open(&i.installation).unwrap();let context=selected.plan().context.clone();selected.close().unwrap();context
    }else{
        let value:serde_json::Value=serde_json::from_slice(&fs::read(f.installation().join("network-job.intent.json")).unwrap()).unwrap();
        let mut context:files::network_job::Context=serde_json::from_value(value["context"].clone()).unwrap();context.job=crate::proxy::service_jobs::CoordinatorJob::new(&pins).unwrap().commitment();context
    };
    let origin=freeze_files::Origin::open(&i.installation,global,context,&pins,&dq::Seed::capture(i).unwrap()).unwrap();
    freeze_files::Journal::begin(&i.installation,global,origin,&||i.check()).unwrap()
}
struct GenerationStartManager{inner:NetworkRootManager,scope:Option<std::path::PathBuf>}
impl GenerationStartManager{
    fn scope(&self)->Result<std::path::PathBuf>{
        let root=if let Some(scope)=&self.scope{scope.clone()}else{
            let root=self.inner.path.join("installation");let value:serde_json::Value=serde_json::from_slice(&fs::read(root.join(ng::CURRENT))?)?;
            let id=uuid::Uuid::parse_str(value["generation"]["id"].as_str().ok_or_else(refused)?)?;
            root.join(ng::STORE).join(id.to_string())
        };
        if let Ok(bytes)=fs::read(root.join("network-start.intent.json")){
            if let Ok(value)=serde_json::from_slice::<serde_json::Value>(&bytes){
                if value["boot"].as_str().is_some_and(|b|b!=self.inner.boot.get().to_string()){
                    return Ok(root.join(format!("boot-{}",self.inner.boot.get())));
                }
            }
        }Ok(root)
    }
}
impl network_job::Manager for GenerationStartManager{
    fn boot_session(&self)->Result<uuid::Uuid>{network_job::Manager::boot_session(&self.inner)}
    fn observe(&self,uid:u32)->Result<(Account,String)>{network_job::Manager::observe(&self.inner,uid)}
    fn inspect(&self,_:&milvago_macos_artifact_identity::ExpectedInstalledBinary)->Result<()>{
        if self.scope()?.join("network-start.ready.json").exists(){if let Some(hook)=self.inner.control.after_ready.borrow_mut().take(){hook();}}Ok(())
    }
    fn authorization(&self)->Result<StartAuthorization>{
        if let Some(hook)=self.inner.control.authorization_hook.borrow_mut().take(){hook();}
        network_job::Manager::authorization(&self.inner)
    }
    fn bootstrap(&self,lease:&dyn Fn()->Result<()>)->Result<()>{
        lease()?;self.inner.unlocked()?;
        let root=RootDirectory::fixture(&self.inner.path.join("installation"),true)?;
        assert!(files::network_job::Lock::acquire(&root,&||Ok(())).is_err(),"startup lock must remain held");
        files::network_job::Lock::acquire_entry(&root,&||Ok(()))?.close()?;root.close()?;
        let scope=self.scope()?;assert!(scope.join("network-start.intent.json").is_file());assert!(!scope.join("network-start.accepted.json").exists());
        self.inner.control.calls.set(self.inner.control.calls.get()+1);self.inner.control.enabled.set(true);
        if self.inner.control.uncertain.replace(false){return Err("uncertain replacement bootstrap".into());}lease()
    }
    fn readiness(&self,pins:&lifecycle_wire::Pins,boot:uuid::Uuid,deadline:Instant)->Result<[u8;32]>{
        self.inner.unlocked()?;pins.validate()?;assert_eq!(boot,self.inner.boot.get());assert!(deadline>Instant::now());assert!(self.inner.control.enabled.get());
        self.inner.control.probes.set(self.inner.control.probes.get()+1);
        if let Some(hook)=self.inner.control.hook.borrow_mut().take(){hook();}Ok([71;32])
    }
}
fn generation_start_manager(f:&Fixture,scope:std::path::PathBuf,control:std::rc::Rc<NetworkRootCtl>,boot:uuid::Uuid)->Box<dyn network_job::Manager>{
    Box::new(GenerationStartManager{inner:NetworkRootManager{path:f.path().to_path_buf(),boot:std::rc::Rc::new(Cell::new(boot)),control},scope:Some(scope)})
}
fn generation_start_old(source:&Source,global:&RootDirectory,evidence:&preparation::PreparedEvidence)->Result<files::service_launchd::Published>{
    let pins=crate::proxy::runtime::read_client(source.public.directory())?;let(team,_,_)=pins.agent().worker_parts();
    let bundle=crate::proxy::service_jobs::Bundle::new(pins.digest(),team,source.account.uid,source.account.gid)?;
    files::service_launchd::reopen(&source.public,&source.installation,global,service_launchd::stamp(source),evidence.witness(),&bundle)
}
fn generation_start_ready<'a>(f:&Fixture,clock:&'a QuotaClock,control:std::rc::Rc<NetworkRootCtl>,boot:uuid::Uuid,wrong_lock:bool,expired:Option<std::rc::Rc<Cell<bool>>>,probe:Option<std::rc::Rc<dyn Fn()->Result<()>>>)->Result<(network_job::Replacement<'a>,std::path::PathBuf)>{
    let source=f.source()?;let global=launchd_directory(f);let evidence=preparation::PreparedEvidence::capture(&source)?;
    let budget=ObservationBudget::capture(&source)?.with_tls(evidence.tls_budget(&source)?);
    let lock=files::network_job::Lock::acquire(&source.installation,&||source.check())?;
    let entry=files::network_job::Lock::acquire_entry(&source.installation,&||source.check())?;
    let mut history=publisher_journal(f,&source,&global);let plan=history.generation_plan(&source,&global)?;
    let scope=f.installation().join(ng::STORE).join(plan.id.to_string());
    let generation=ng::publish_successor(&source,&global,&mut history,plan,clock,&||source.check(),move||{if expired.as_ref().is_some_and(|v|v.get()){return Err("expired original deadline".into());}budget.check()?;if let Some(probe)=&probe{probe()?;}budget.check()})?;
    let old=generation_start_old(&source,&global,&evidence)?;
    let(lock,entry)=if wrong_lock{(entry,lock)}else{(lock,entry)};
    let captured=network_job::Replacement::capture(&source,&global,&evidence,old,budget,None,generation_start_manager(f,scope.clone(),control,boot),lock,generation,history);
    let closed=evidence.close().and(entry.close()).and(global.close()).and(source.finish());
    let held=captured?;closed?;held.check()?;Ok((held,scope))
}
#[test]#[ignore="isolated owned startup preserves quota and releases only installation and entry locks"]
fn macos_network_job_root_generation_startup_owned_publication_releases_locks(){
    for legacy in [false,true]{
        let f=generation_fixture(legacy);let old=freeze_preserved(&f);let clock=QuotaClock::new();let control=std::rc::Rc::new(NetworkRootCtl::default());
        let(held,scope)=generation_start_ready(&f,&clock,control.clone(),uuid::Uuid::new_v4(),false,None,None).unwrap();
        held.finish().unwrap();assert_eq!(control.calls.get(),1);assert_eq!(control.probes.get(),1);
        assert!(scope.join("network-start.ready.json").is_file());network_root_unchanged(&old);f.source().unwrap().finish().unwrap();
    }
}
#[test]#[ignore="isolated retained quota and retired history reject same-byte substitutions during readiness"]
fn macos_network_job_root_generation_startup_rejects_replaced_originals(){
    for name in [ng::CURRENT,dq::CURRENT,freeze_files::FENCE]{
        let f=generation_fixture(false);let clock=QuotaClock::new();let control=std::rc::Rc::new(NetworkRootCtl::default());
        let(held,scope)=generation_start_ready(&f,&clock,control.clone(),uuid::Uuid::new_v4(),false,None,None).unwrap();let path=f.installation().join(name);
        *control.hook.borrow_mut()=Some(Box::new(move||replace_root_record(&path)));
        assert!(held.finish().is_err(),"GENERATION_STARTUP_RETAINED_ORIGINAL_REQUIRED {name}");
        assert_eq!(control.calls.get(),1);assert_eq!(control.probes.get(),1);assert!(!scope.join("network-start.ready.json").exists());
    }
}
#[test]#[ignore="isolated expired original operation never bootstraps the selected replacement"]
fn macos_network_job_root_generation_startup_original_deadline_blocks_bootstrap(){
    let f=generation_fixture(false);let clock=QuotaClock::new();let control=std::rc::Rc::new(NetworkRootCtl::default());
    let expired=std::rc::Rc::new(Cell::new(false));
    let(held,scope)=generation_start_ready(&f,&clock,control.clone(),uuid::Uuid::new_v4(),false,Some(expired.clone()),None).unwrap();
    expired.set(true);
    assert!(held.finish().is_err(),"GENERATION_STARTUP_ORIGINAL_CLOCK_REQUIRED");
    assert_eq!(control.calls.get(),0);assert!(!scope.join("network-start.intent.json").exists());
}
#[test]#[ignore="isolated entry lock cannot substitute the retained startup lock"]
fn macos_network_job_root_generation_startup_rejects_wrong_lock_role(){
    let f=generation_fixture(false);let clock=QuotaClock::new();let control=std::rc::Rc::new(NetworkRootCtl::default());
    assert!(generation_start_ready(&f,&clock,control.clone(),uuid::Uuid::new_v4(),true,None,None).is_err(),"GENERATION_STARTUP_LOCK_ROLE_REQUIRED");
    assert_eq!(control.calls.get(),0);
}
#[test]#[ignore="isolated uncertain replacement bootstrap resumes through fresh readiness without another bootstrap"]
fn macos_network_job_root_generation_startup_uncertain_bootstrap_is_not_repeated(){
    let f=generation_fixture(false);let clock=QuotaClock::new();let control=std::rc::Rc::new(NetworkRootCtl::default());let boot=uuid::Uuid::new_v4();control.uncertain.set(true);
    let(held,scope)=generation_start_ready(&f,&clock,control.clone(),boot,false,None,None).unwrap();assert!(held.finish().is_err());
    assert_eq!(control.calls.get(),1);assert!(scope.join("network-start.intent.json").is_file());assert!(!scope.join("network-start.ready.json").exists());
    let before=fs::read(scope.join("network-start.intent.json")).unwrap();let current=fs::read(f.installation().join(dq::CURRENT)).unwrap();
    let source=f.source().unwrap();let global=launchd_directory(&f);let evidence=preparation::PreparedEvidence::capture(&source).unwrap();let budget=ObservationBudget::capture(&source).unwrap().with_tls(evidence.tls_budget(&source).unwrap());
    let old=generation_start_old(&source,&global,&evidence).unwrap();
    let pending=network_job::Pending::capture(&source,&global,&evidence,old,budget,None,generation_start_manager(&f,scope.clone(),control.clone(),boot)).unwrap();
    evidence.close().unwrap();global.close().unwrap();source.finish().unwrap();pending.finish().unwrap();
    assert_eq!(control.calls.get(),1);assert_eq!(control.probes.get(),1);assert_eq!(fs::read(scope.join("network-start.intent.json")).unwrap(),before);
    assert_eq!(fs::read(f.installation().join(dq::CURRENT)).unwrap(),current);assert!(scope.join("network-start.ready.json").is_file());
}
fn generation_metadata_attempt(f:&Fixture,clock:&QuotaClock,scans:&Cell<usize>)->Result<()>{
    let i=f.identity()?;let global=launchd_directory(f);let selected=ng::VerifiedSelection::open(&i.installation)?;
    let plan=selected.plan().clone();selected.close()?;let job=crate::proxy::service_jobs::CoordinatorJob::new(&plan.pins)?;
    let published=files::network_job::reopen(&i.installation,&global,plan.context,&job)?;
    let envelope=quota_signed(&i,clock,100,true,None);
    let result=published.with_host_quota(&i,&global,&envelope,clock,true,&||i.check(),&||Ok(()),|_,check|{check()?;scans.set(scans.get()+1);Ok(7u8)});
    let closed=published.close().and(global.close()).and(i.finish());let pending=result?;closed?;
    assert!(matches!(pending.finish()?,dq::Outcome::Collected(7)));Ok(())
}
#[test]#[ignore="isolated metadata waits for the original startup owner and never creates a missing lock"]
fn macos_network_job_root_generation_startup_serializes_metadata_quota(){
    let f=generation_fixture(false);let clock=QuotaClock::new();let control=std::rc::Rc::new(NetworkRootCtl::default());let scans=Cell::new(0);
    let(held,_)=generation_start_ready(&f,&clock,control,uuid::Uuid::new_v4(),false,None,None).unwrap();
    let before=fs::read(f.installation().join(dq::CURRENT)).unwrap();
    assert!(generation_metadata_attempt(&f,&clock,&scans).is_err(),"GENERATION_STARTUP_METADATA_LOCK_REQUIRED");
    assert_eq!(scans.get(),0);assert_eq!(fs::read(f.installation().join(dq::CURRENT)).unwrap(),before);
    held.finish().unwrap();generation_metadata_attempt(&f,&clock,&scans).unwrap();assert_eq!(scans.get(),1);
    let path=f.installation().join("network-coordinator-start.lock");fs::remove_file(&path).unwrap();
    let root=RootDirectory::fixture(&f.installation(),true).unwrap();
    assert!(files::network_job::Lock::acquire_metadata(&root,&||Ok(())).is_err());assert!(!path.exists());root.close().unwrap();
}
#[test]#[ignore="isolated lock remains held through final Current and history checks, then releases exactly once"]
fn macos_network_job_root_generation_startup_lock_outlives_final_quota_checks(){
    let f=generation_fixture(false);let clock=QuotaClock::new();let control=std::rc::Rc::new(NetworkRootCtl::default());
    let scope=std::rc::Rc::new(RefCell::new(None::<std::path::PathBuf>));let observed_scope=scope.clone();let path=f.installation();
    let unlocked=std::rc::Rc::new(Cell::new(0usize));let seen_unlocked=unlocked.clone();let locked=std::rc::Rc::new(Cell::new(0usize));let seen_locked=locked.clone();
    // This injected fixture observer probes the interleaving at cap-check
    // boundaries. Production caps perform clock checks only.
    let probe=std::rc::Rc::new(move||->Result<()>{
        if observed_scope.borrow().as_ref().is_some_and(|p|p.join("network-start.ready.json").exists()){
            let root=RootDirectory::fixture(&path,true)?;
            match files::network_job::Lock::acquire_metadata(&root,&||Ok(())){
                Ok(lock)=>{seen_unlocked.set(seen_unlocked.get()+1);lock.close()?;},
                Err(_)=>seen_locked.set(seen_locked.get()+1),
            }
            root.close()?;
        }Ok(())
    });
    let(held,directory)=generation_start_ready(&f,&clock,control,uuid::Uuid::new_v4(),false,None,Some(probe)).unwrap();*scope.borrow_mut()=Some(directory);
    held.finish().unwrap();assert!(locked.get()>0);
    assert_eq!(unlocked.get(),1,"GENERATION_STARTUP_LOCK_THROUGH_FINAL_CURRENT_REQUIRED");
}
fn migration_run(f:&Fixture,manager:&impl coordinator_freeze::Manager,control:std::rc::Rc<NetworkRootCtl>)->Result<()>{
    migration_run_clock(f,manager,control,&QuotaClock::new())
}
fn migration_run_clock(f:&Fixture,manager:&impl coordinator_freeze::Manager,control:std::rc::Rc<NetworkRootCtl>,clock:&QuotaClock)->Result<()>{
    let source=f.source()?;let budget=BootstrapBudget::from_started(source.started,std::time::Duration::from_secs(10))?;
    let start=Box::new(GenerationStartManager{inner:NetworkRootManager{path:f.path().to_path_buf(),boot:std::rc::Rc::new(Cell::new(manager.boot_session()?)),control},scope:None});
    coordinator_freeze::migrate(source,launchd_directory(f),budget,manager,clock,start)
}
fn pending_interrupted(f:&Fixture,manager:&impl coordinator_freeze::Manager,control:std::rc::Rc<NetworkRootCtl>,clock:&QuotaClock,fault:files::Fault)->ng::Plan{
    files::inject(fault);assert!(migration_run_clock(f,manager,control,clock).is_err());assert!(files::fault_consumed());
    let i=f.identity().unwrap();let global=launchd_directory(f);let pending=ng::PendingPublication::capture(&i.installation,&global).unwrap();
    let plan=pending.plan().clone();pending.close().unwrap();global.close().unwrap();i.finish().unwrap();plan
}
fn pending_stages(legacy:bool){
    for fault in [files::Fault::GenerationPlanned,files::Fault::GenerationPrepared,files::Fault::GenerationPromoted,files::Fault::GenerationPublished,
        files::Fault::GenerationRequestArchived,files::Fault::GenerationHeadArchived,files::Fault::GenerationBeforeHead]{
        let f=metadata_fixture();if legacy{historical_freeze_fixture(&f,1);}
        let manager=FreezeManager::new(&f);let control=std::rc::Rc::new(NetworkRootCtl::default());let clock=QuotaClock::new();
        let plan=pending_interrupted(&f,&manager,control.clone(),&clock,fault);let original=freeze_preserved(&f);
        assert_eq!(control.calls.get(),0);assert_eq!(manager.calls.get(),1);
        assert!(migration_run_clock(&f,&manager,control.clone(),&clock).is_ok(),"PENDING_JOURNALED_STAGE_MUST_RESUME {fault:?}");
        assert_eq!(manager.calls.get(),1);assert_eq!(control.calls.get(),1);assert_eq!(control.probes.get(),1);network_root_unchanged(&original);
        let root=RootDirectory::fixture(&f.installation(),true).unwrap();let selected=ng::VerifiedSelection::open(&root).unwrap();
        assert_eq!(selected.plan().id,plan.id);assert_eq!(selected.plan().sequence,plan.sequence);
        assert!(selected.directory().has_entry("network-start.ready.json").unwrap());selected.close().unwrap();root.close().unwrap();
        assert!(!f.installation().join(ng::REQUEST).exists());assert!(!f.installation().join(ng::CURRENT_STAGE).exists());
    }
}
#[test]#[ignore="isolated legacy v2 pending publication resumes each journaled boundary"]
fn macos_network_job_root_generation_pending_legacy_v2_stages(){pending_stages(false);}
#[test]#[ignore="isolated legacy v1 pending publication reuses its exact encrypted initialization"]
fn macos_network_job_root_generation_pending_legacy_v1_stages(){pending_stages(true);}
#[test]#[ignore="isolated ambiguous global files refuse before any recovery side effect"]
fn macos_network_job_root_generation_pending_ambiguous_global_refused(){
    for kind in 0..5{
        let f=metadata_fixture();let manager=FreezeManager::new(&f);let control=std::rc::Rc::new(NetworkRootCtl::default());let clock=QuotaClock::new();
        let plan=pending_interrupted(&f,&manager,control.clone(),&clock,files::Fault::GenerationPrepared);
        let(stage,last)=crate::proxy::service_jobs::CoordinatorJob::names();let path=launchd_path(&f).join(stage);
        let scope=f.installation().join(ng::STORE).join(plan.id.to_string());
        match kind{
            0=>{let bytes=fs::read(&path).unwrap();fs::rename(&path,path.with_extension("previous")).unwrap();fs::write(&path,bytes).unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o644)).unwrap();},
            1=>fs::remove_file(scope.join(ng::PREPARED)).unwrap(),
            2=>{fs::copy(&path,launchd_path(&f).join(last)).unwrap();fs::set_permissions(launchd_path(&f).join(last),fs::Permissions::from_mode(0o644)).unwrap();},
            3=>fs::remove_file(&path).unwrap(),
            _=>fs::write(scope.join(ng::PREPARED),b"\x89PNG\r\n").unwrap(),
        }
        let original=freeze_preserved(&f);let surveys=manager.surveys.get();
        assert!(migration_run_clock(&f,&manager,control.clone(),&clock).is_err(),"PENDING_GLOBAL_EXACT_PROOF_REQUIRED {kind}");
        assert_eq!(control.calls.get(),0);assert_eq!(manager.surveys.get(),surveys);network_root_unchanged(&original);assert!(!f.installation().join(ng::CURRENT).exists());
    }
}
#[test]#[ignore="isolated pending recovery keeps captured records through identity callbacks"]
fn macos_network_job_root_generation_pending_captured_files_are_not_adopted(){
    for name in [ng::REQUEST,ng::PREPARED,ng::PUBLISHED]{
        let f=metadata_fixture();let manager=FreezeManager::new(&f);let control=std::rc::Rc::new(NetworkRootCtl::default());let clock=QuotaClock::new();
        let plan=pending_interrupted(&f,&manager,control.clone(),&clock,files::Fault::GenerationPublished);
        let path=if name==ng::REQUEST{f.installation().join(name)}else{f.installation().join(ng::STORE).join(plan.id.to_string()).join(name)};
        let at=manager.inspections.get()+1;*manager.inspect_hook.borrow_mut()=Some((at,Box::new(move||replace_root_record(&path))));
        let original=freeze_preserved(&f);
        assert!(migration_run_clock(&f,&manager,control.clone(),&clock).is_err(),"PENDING_CAPTURED_RECORD_REQUIRED {name}");
        assert_eq!(control.calls.get(),0);network_root_unchanged(&original);assert!(!f.installation().join(ng::CURRENT).exists());
    }
}
#[test]#[ignore="isolated pending selector proof must survive process restart unchanged"]
fn macos_network_job_root_generation_pending_selector_proof_required(){
    for missing in [false,true]{
        let f=metadata_fixture();let manager=FreezeManager::new(&f);let control=std::rc::Rc::new(NetworkRootCtl::default());let clock=QuotaClock::new();
        let plan=pending_interrupted(&f,&manager,control.clone(),&clock,files::Fault::GenerationBeforeHead);
        if missing{fs::remove_file(f.installation().join(ng::STORE).join(plan.id.to_string()).join("generation.selection.json")).unwrap();}
        else{replace_root_record(&f.installation().join(ng::CURRENT_STAGE));}
        let original=freeze_preserved(&f);let surveys=manager.surveys.get();
        assert!(migration_run_clock(&f,&manager,control.clone(),&clock).is_err(),"PENDING_HEAD_RECEIPT_REQUIRED");
        assert_eq!(manager.surveys.get(),surveys);assert_eq!(control.calls.get(),0);network_root_unchanged(&original);assert!(!f.installation().join(ng::CURRENT).exists());
    }
}
#[test]#[ignore="isolated pending generation predecessor remains the sole archived Head owner"]
fn macos_network_job_root_generation_pending_generation_predecessor(){
    let(f,first,previous)=generation_for_freeze(false);generation_freeze_run(&f,&previous).unwrap();
    let original_head=fs::metadata(f.installation().join(ng::CURRENT)).unwrap().ino();
    let i=f.identity().unwrap();let global=launchd_directory(&f);let mut journal=publisher_journal(&f,&i,&global);let plan=journal.generation_plan(&i,&global).unwrap();
    let clock=QuotaClock::new();files::inject(files::Fault::GenerationPrepared);
    assert!(ng::publish_successor(&i,&global,&mut journal,plan.clone(),&clock,&||i.check(),||Ok(())).is_err());assert!(files::fault_consumed());
    journal.close().unwrap();global.close().unwrap();i.finish().unwrap();
    let manager=FreezeManager::new(&f);manager.loaded.set(false);let control=std::rc::Rc::new(NetworkRootCtl::default());let original=freeze_preserved(&f);
    assert!(migration_run_clock(&f,&manager,control.clone(),&clock).is_ok(),"PENDING_GENERATION_PREDECESSOR_MUST_RESUME");
    assert_eq!(control.calls.get(),1);assert_eq!(manager.calls.get(),0);network_root_unchanged(&original);
    assert_eq!(fs::metadata(f.installation().join(ng::STORE).join(first.id.to_string()).join(ng::CURRENT)).unwrap().ino(),original_head);
}
fn pending_quota_request(f:&Fixture,plan:&ng::Plan,clock:&QuotaClock){
    let i=f.identity().unwrap();let quota=plan.open_quota(&i.installation).unwrap();let original=fs::read(f.installation().join(dq::CURRENT)).unwrap();let seen=Cell::new(0);let fired=Cell::new(false);
    let envelope=quota_signed(&i,clock,100,true,None);let pure=||Ok(());
    assert!(quota.consume::<()>(&i,&envelope,clock,true,&||quota_stop_after(f,"request",&seen,&fired,&original),&||i.check(),&pure,|_,_|panic!("pending fixture must not scan")).is_err());
    assert!(fired.get());quota.close().unwrap();i.finish().unwrap();
}
#[test]#[ignore="isolated pending publication reconciles the same quota request without a scanner"]
fn macos_network_job_root_generation_pending_quota_request_recovered(){
    let f=metadata_fixture();let manager=FreezeManager::new(&f);let control=std::rc::Rc::new(NetworkRootCtl::default());let clock=QuotaClock::new();
    let plan=pending_interrupted(&f,&manager,control.clone(),&clock,files::Fault::GenerationPublished);pending_quota_request(&f,&plan,&clock);
    let marker=fs::read(f.installation().join(dq::MARKER)).unwrap();
    assert!(migration_run_clock(&f,&manager,control.clone(),&clock).is_ok(),"PENDING_QUOTA_REQUEST_MUST_RECOVER");
    assert!(!f.installation().join(dq::REQUEST).exists());assert_eq!(fs::read(f.installation().join(dq::MARKER)).unwrap(),marker);assert_eq!(control.calls.get(),1);
}
#[test]#[ignore="isolated prepared quota mismatch refuses before consuming an existing quota request"]
fn macos_network_job_root_generation_pending_quota_mismatch_before_effects(){
    let f=metadata_fixture();let manager=FreezeManager::new(&f);let control=std::rc::Rc::new(NetworkRootCtl::default());let clock=QuotaClock::new();
    let plan=pending_interrupted(&f,&manager,control.clone(),&clock,files::Fault::GenerationPrepared);pending_quota_request(&f,&plan,&clock);
    let path=f.installation().join(ng::STORE).join(plan.id.to_string()).join(ng::PREPARED);let text=String::from_utf8(fs::read(&path).unwrap()).unwrap();
    let value:serde_json::Value=serde_json::from_str(&text).unwrap();let old=serde_json::to_string(&value["quota"]).unwrap();assert_eq!(text.matches(&old).count(),1);
    fs::write(&path,text.replacen(&old,&serde_json::to_string(&[7u8;32]).unwrap(),1)).unwrap();
    let current=fs::read(f.installation().join(dq::CURRENT)).unwrap();let request=fs::read(f.installation().join(dq::REQUEST)).unwrap();let global=fs::read(launchd_path(&f).join(crate::proxy::service_jobs::CoordinatorJob::names().0)).unwrap();
    assert!(migration_run_clock(&f,&manager,control.clone(),&clock).is_err(),"PENDING_PREPARED_QUOTA_CHECK_BEFORE_RECOVERY");
    assert_eq!(fs::read(f.installation().join(dq::CURRENT)).unwrap(),current);assert_eq!(fs::read(f.installation().join(dq::REQUEST)).unwrap(),request);
    assert_eq!(fs::read(launchd_path(&f).join(crate::proxy::service_jobs::CoordinatorJob::names().0)).unwrap(),global);assert_eq!(control.calls.get(),0);
}
struct PendingForeignPublication{inner:FreezeManager,path:std::path::PathBuf,fired:Cell<bool>}
impl coordinator_freeze::Manager for PendingForeignPublication{
    fn lease(&self)->Result<()>{coordinator_freeze::Manager::lease(&self.inner)}
    fn boot_session(&self)->Result<uuid::Uuid>{coordinator_freeze::Manager::boot_session(&self.inner)}
    fn observe(&self,u:u32)->Result<(Account,String)>{coordinator_freeze::Manager::observe(&self.inner,u)}
    fn inspect(&self,e:&milvago_macos_artifact_identity::ExpectedInstalledBinary)->Result<()>{
        coordinator_freeze::Manager::inspect(&self.inner,e)?;
        let global=self.inner.path.join("LaunchDaemons").join(crate::proxy::service_jobs::CoordinatorJob::names().0);
        if global.exists()&&!self.fired.replace(true){fs::write(&self.path,b"foreign publication")?;fs::set_permissions(&self.path,fs::Permissions::from_mode(0o600))?;}Ok(())
    }
    fn loaded(&self,p:&lifecycle_wire::Pins,d:Instant)->Result<bool>{coordinator_freeze::Manager::loaded(&self.inner,p,d)}
    fn unregister(&self,c:&dyn Fn()->Result<()>)->Result<()>{coordinator_freeze::Manager::unregister(&self.inner,c)}
    fn processes(&self,p:&lifecycle_wire::Pins,u:u32,d:Instant,c:&dyn Fn()->Result<()>)->Result<[u8;32]>{coordinator_freeze::Manager::processes(&self.inner,p,u,d,c)}
}
#[test]#[ignore="isolated unexpected publication during stage creation blocks preparation and promotion"]
fn macos_network_job_root_generation_pending_foreign_publication_before_prepare(){
    let f=metadata_fixture();let inner=FreezeManager::new(&f);let control=std::rc::Rc::new(NetworkRootCtl::default());let clock=QuotaClock::new();
    let plan=pending_interrupted(&f,&inner,control.clone(),&clock,files::Fault::GenerationPlanned);
    let scope=f.installation().join(ng::STORE).join(plan.id.to_string());let manager=PendingForeignPublication{inner,path:scope.join(ng::PUBLISHED),fired:Cell::new(false)};
    assert!(migration_run_clock(&f,&manager,control.clone(),&clock).is_err(),"PENDING_FOREIGN_PUBLICATION_BEFORE_PREPARE");
    assert!(manager.fired.get());assert!(!scope.join(ng::PREPARED).exists());assert!(!launchd_path(&f).join(crate::proxy::service_jobs::CoordinatorJob::names().1).exists());assert_eq!(control.calls.get(),0);
}
#[test]#[ignore="isolated real migration flow freezes, publishes and starts the selected successor"]
fn macos_network_job_root_generation_migrate_legacy_origins_through_startup(){
    for legacy in [false,true]{
        let f=metadata_fixture();if legacy{historical_freeze_fixture(&f,1);}let before=freeze_preserved(&f);
        let manager=FreezeManager::new(&f);let control=std::rc::Rc::new(NetworkRootCtl::default());migration_run(&f,&manager,control.clone()).unwrap();
        assert_eq!(manager.calls.get(),1);assert!(manager.surveys.get()>=4);assert_eq!(control.calls.get(),1);assert_eq!(control.probes.get(),1);network_root_unchanged(&before);
        let root=RootDirectory::fixture(&f.installation(),true).unwrap();let selected=ng::VerifiedSelection::open(&root).unwrap();
        assert!(selected.directory().has_entry("network-start.ready.json").unwrap());assert_eq!(selected.plan().sequence,1);selected.close().unwrap();root.close().unwrap();
    }
}
#[test]#[ignore="isolated pending namespaces refuse before freeze or publication effects"]
fn macos_network_job_root_generation_migrate_refuses_pending_before_effects(){
    for name in [ng::REQUEST,ng::CURRENT_STAGE,ng::CURRENT,ng::STORE,"network-generations.store.json"]{
        let f=metadata_fixture();let before=freeze_preserved(&f);let path=f.installation().join(name);
        if name==ng::STORE{fs::create_dir(&path).unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o700)).unwrap();}
        else{fs::write(&path,b"\x89PNG\r\n").unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o600)).unwrap();}
        let manager=FreezeManager::new(&f);let control=std::rc::Rc::new(NetworkRootCtl::default());
        assert!(migration_run(&f,&manager,control.clone()).is_err(),"MIGRATION_PENDING_BEFORE_EFFECT_REQUIRED {name}");
        assert_eq!(manager.calls.get(),0);assert_eq!(manager.surveys.get(),0);assert_eq!(control.calls.get(),0);
        assert!(!f.installation().join(freeze_files::FENCE).exists());network_root_unchanged(&before);assert!(path.exists());
    }
    let f=metadata_fixture();let before=freeze_preserved(&f);let manager=FreezeManager::new(&f);let control=std::rc::Rc::new(NetworkRootCtl::default());let path=f.installation().join(ng::REQUEST);
    *manager.inspect_hook.borrow_mut()=Some((1,Box::new(move||{fs::write(&path,b"late pending").unwrap();fs::set_permissions(path,fs::Permissions::from_mode(0o600)).unwrap();})));
    assert!(migration_run(&f,&manager,control.clone()).is_err(),"MIGRATION_LATE_PENDING_MUST_REFUSE");
    assert_eq!(manager.calls.get(),0);assert_eq!(control.calls.get(),0);assert!(!f.installation().join(freeze_files::FENCE).exists());network_root_unchanged(&before);
}
#[test]#[ignore="isolated repeated migration does not retire a selected successor"]
fn macos_network_job_root_generation_migrate_retry_preserves_selected_successor(){
    let f=metadata_fixture();let manager=FreezeManager::new(&f);let control=std::rc::Rc::new(NetworkRootCtl::default());
    migration_run(&f,&manager,control.clone()).unwrap();let path=f.installation().join(ng::CURRENT);let before=(fs::metadata(&path).unwrap().ino(),fs::read(&path).unwrap());let surveys=manager.surveys.get();
    manager.loaded.set(true);
    assert!(migration_run(&f,&manager,control.clone()).is_ok(),"MIGRATION_SELECTED_RETRY_MUST_RESUME");assert_eq!(manager.calls.get(),1);assert_eq!(manager.surveys.get(),surveys);assert_eq!(control.calls.get(),1);assert_eq!(control.probes.get(),2);
    assert_eq!((fs::metadata(&path).unwrap().ino(),fs::read(path).unwrap()),before);assert_eq!(fs::read_dir(f.installation().join(ng::STORE)).unwrap().count(),1);
}
#[test]#[ignore="isolated selected retry resumes uncertain bootstrap without freezing or starting again"]
fn macos_network_job_root_generation_recover_uncertain_startup_once(){
    for legacy in [false,true]{
        let f=metadata_fixture();if legacy{historical_freeze_fixture(&f,1);}
        let manager=FreezeManager::new(&f);let control=std::rc::Rc::new(NetworkRootCtl::default());control.uncertain.set(true);
        assert!(migration_run(&f,&manager,control.clone()).is_err());assert_eq!(control.calls.get(),1);
        let root=RootDirectory::fixture(&f.installation(),true).unwrap();let selected=ng::VerifiedSelection::open(&root).unwrap();
        let scope=f.installation().join(ng::STORE).join(selected.plan().id.to_string());selected.close().unwrap();root.close().unwrap();
        let intent=fs::read(scope.join("network-start.intent.json")).unwrap();let quota=fs::read(f.installation().join(dq::CURRENT)).unwrap();
        let head=fs::read(f.installation().join(ng::CURRENT)).unwrap();let surveys=manager.surveys.get();manager.loaded.set(true);
        assert!(migration_run(&f,&manager,control.clone()).is_ok(),"RECOVERY_SELECTED_UNCERTAIN_MUST_RESUME");
        assert_eq!(manager.calls.get(),1);assert_eq!(manager.surveys.get(),surveys);assert_eq!(control.calls.get(),1);assert_eq!(control.probes.get(),1);
        assert_eq!(fs::read(scope.join("network-start.intent.json")).unwrap(),intent);assert!(scope.join("network-start.ready.json").is_file());
        assert_eq!(fs::read(f.installation().join(dq::CURRENT)).unwrap(),quota);assert_eq!(fs::read(f.installation().join(ng::CURRENT)).unwrap(),head);
    }
}
#[test]#[ignore="isolated selected retry retains current and predecessor through fresh readiness"]
fn macos_network_job_root_generation_recover_retains_originals(){
    for name in [ng::CURRENT,dq::CURRENT,freeze_files::FENCE]{
        let f=metadata_fixture();let manager=FreezeManager::new(&f);let control=std::rc::Rc::new(NetworkRootCtl::default());
        migration_run(&f,&manager,control.clone()).unwrap();let path=f.installation().join(name);let surveys=manager.surveys.get();
        *control.hook.borrow_mut()=Some(Box::new(move||replace_root_record(&path)));
        assert!(migration_run(&f,&manager,control.clone()).is_err(),"RECOVERY_SELECTED_ORIGINAL_REQUIRED {name}");
        assert_eq!(manager.calls.get(),1);assert_eq!(manager.surveys.get(),surveys);assert_eq!(control.calls.get(),1);assert_eq!(control.probes.get(),2);
    }
}
#[test]#[ignore="isolated selected retry records a new boot without rewriting or repeating its original start"]
fn macos_network_job_root_generation_recover_new_boot_preserves_old_start(){
    let f=metadata_fixture();let manager=FreezeManager::new(&f);let control=std::rc::Rc::new(NetworkRootCtl::default());
    migration_run(&f,&manager,control.clone()).unwrap();let root=RootDirectory::fixture(&f.installation(),true).unwrap();
    let selected=ng::VerifiedSelection::open(&root).unwrap();let scope=f.installation().join(ng::STORE).join(selected.plan().id.to_string());selected.close().unwrap();root.close().unwrap();
    let start=scope.join("network-start.intent.json");let before=(fs::metadata(&start).unwrap().ino(),fs::read(&start).unwrap());
    let boot=uuid::Uuid::new_v4();manager.boot.set(boot);
    assert!(migration_run(&f,&manager,control.clone()).is_ok(),"RECOVERY_SELECTED_NEW_BOOT_MUST_PROBE");
    assert_eq!(control.calls.get(),1);assert_eq!(control.probes.get(),2);assert_eq!((fs::metadata(&start).unwrap().ino(),fs::read(start).unwrap()),before);
    assert!(scope.join(format!("boot-{boot}")).join("network-start.ready.json").is_file());
}
fn epoch_parent(f:&Fixture)->std::path::PathBuf{
    let root=RootDirectory::fixture(&f.installation(),true).unwrap();let selected=ng::VerifiedSelection::open(&root).unwrap();
    let path=f.installation().join(ng::STORE).join(selected.plan().id.to_string());selected.close().unwrap();root.close().unwrap();path
}
fn epoch_snapshot(path:&std::path::Path)->Vec<(std::path::PathBuf,u64,Vec<u8>)>{
    ["network-start.intent.json","network-start.accepted.json","network-start.ready.json","network-start.epoch.json"].iter().filter_map(|n|{
        let p=path.join(n);p.exists().then(||(p.clone(),fs::metadata(&p).unwrap().ino(),fs::read(p).unwrap()))
    }).collect()
}
#[test]#[ignore="isolated fresh startup accepts only a start created by its retained owner"]
fn macos_network_job_root_generation_epoch_fresh_start_requires_owner(){
    let f=metadata_fixture();let identity=f.identity().unwrap();
    let pins=network_coordinator::pins(&identity.runtime_binding.lifecycle_peers().unwrap(),network_lifecycle::Context::capture(&identity).unwrap()).unwrap();
    for authorized in [false,true]{
        let path=f.path().join(if authorized{"owned-start"}else{"appeared-start"});fs::create_dir(&path).unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o700)).unwrap();
        let root=RootDirectory::fixture(&path,true).unwrap();let boot=uuid::Uuid::new_v4();let publication=[42;32];
        let state=files::boot_epoch::State::prepare(&root,publication,&pins,boot,&||Ok(()),&||Err(refused()),&||Ok(())).unwrap();
        if authorized{state.begin_start().unwrap();}
        let bytes=serde_json::to_vec(&files::boot_epoch::Start{schema:1,boot,publication,facts:crate::proxy::lifecycle_service::readiness_facts(&pins,boot).unwrap()}).unwrap();
        let record=root.create_leased(files::boot_epoch::START,&bytes,0o600,&||Ok(())).unwrap();
        assert_eq!(state.track(&record).is_ok(),authorized,"EPOCH_FRESH_START_REQUIRES_OWNER");
        record.close().unwrap();state.close().unwrap();root.close().unwrap();
    }identity.finish().unwrap();
}
#[test]#[ignore="isolated fresh startup retains the absence of prior epochs across authorization callbacks"]
fn macos_network_job_root_generation_epoch_fresh_retains_absence(){
    let f=generation_fixture(false);let clock=QuotaClock::new();let control=std::rc::Rc::new(NetworkRootCtl::default());
    let(held,scope)=generation_start_ready(&f,&clock,control.clone(),uuid::Uuid::new_v4(),false,None,None).unwrap();
    let path=scope.join(format!("boot-{}",uuid::Uuid::new_v4()));let observed=path.clone();let fired=std::rc::Rc::new(Cell::new(false));let seen=fired.clone();
    *control.authorization_hook.borrow_mut()=Some(Box::new(move||{fs::create_dir(&path).unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o700)).unwrap();seen.set(true);}));
    assert!(held.finish().is_err(),"EPOCH_FRESH_ABSENCE_MUST_SURVIVE_CALLBACK");
    assert!(fired.get());assert!(observed.is_dir());assert_eq!(control.calls.get(),0);assert_eq!(control.probes.get(),0);
    assert!(!scope.join("network-start.intent.json").exists());assert!(!scope.join("network-start.ready.json").exists());
}
#[test]#[ignore="isolated same-boot retry retains its original uncertain start across authorization callbacks"]
fn macos_network_job_root_generation_epoch_current_retains_start(){
    let f=generation_fixture(false);let clock=QuotaClock::new();let control=std::rc::Rc::new(NetworkRootCtl::default());let boot=uuid::Uuid::new_v4();control.uncertain.set(true);
    let(held,scope)=generation_start_ready(&f,&clock,control.clone(),boot,false,None,None).unwrap();assert!(held.finish().is_err());assert_eq!(control.calls.get(),1);
    let source=f.source().unwrap();let global=launchd_directory(&f);let evidence=preparation::PreparedEvidence::capture(&source).unwrap();
    let budget=ObservationBudget::capture(&source).unwrap().with_tls(evidence.tls_budget(&source).unwrap());let old=generation_start_old(&source,&global,&evidence).unwrap();
    let pending=network_job::Pending::capture(&source,&global,&evidence,old,budget,None,generation_start_manager(&f,scope.clone(),control.clone(),boot)).unwrap();
    evidence.close().unwrap();global.close().unwrap();source.finish().unwrap();let path=scope.join("network-start.intent.json");let saved=fs::read(&path).unwrap();let inode=fs::metadata(&path).unwrap().ino();
    let fired=std::rc::Rc::new(Cell::new(false));let seen=fired.clone();let changed=path.clone();
    *control.authorization_hook.borrow_mut()=Some(Box::new(move||{replace_root_record(&changed);seen.set(true);}));
    assert!(pending.finish().is_err(),"EPOCH_CURRENT_START_MUST_SURVIVE_CALLBACK");
    assert!(fired.get());assert_eq!(fs::read(&path).unwrap(),saved);assert_ne!(fs::metadata(&path).unwrap().ino(),inode);
    assert_eq!(control.calls.get(),1);assert_eq!(control.probes.get(),0);assert!(!scope.join("network-start.ready.json").exists());
}
#[test]#[ignore="isolated repeated boots retain prior start records and only probe the new epoch"]
fn macos_network_job_root_generation_epoch_reboots_preserve_history(){
    for legacy in [false,true]{
        let f=metadata_fixture();if legacy{historical_freeze_fixture(&f,1);}
        let manager=FreezeManager::new(&f);let control=std::rc::Rc::new(NetworkRootCtl::default());
        migration_run(&f,&manager,control.clone()).unwrap();let parent=epoch_parent(&f);let old=epoch_snapshot(&parent);let quota=freeze_preserved(&f);
        let second=uuid::Uuid::new_v4();manager.boot.set(second);assert!(migration_run(&f,&manager,control.clone()).is_ok(),"EPOCH_NEW_BOOT_MUST_PROBE");
        let path=parent.join(format!("boot-{second}"));let saved=epoch_snapshot(&path);assert_eq!(saved.len(),3);assert!(!path.join("network-start.accepted.json").exists());
        assert!(migration_run(&f,&manager,control.clone()).is_ok());network_root_unchanged(&saved);
        let third=uuid::Uuid::new_v4();manager.boot.set(third);assert!(migration_run(&f,&manager,control.clone()).is_ok());
        assert!(parent.join(format!("boot-{third}")).join("network-start.ready.json").is_file());
        network_root_unchanged(&old);network_root_unchanged(&saved);network_root_unchanged(&quota);assert_eq!(control.calls.get(),1);assert_eq!(control.probes.get(),4);assert_eq!(manager.calls.get(),1);
    }
}
#[test]#[ignore="isolated reboot of an uncertain first start cannot register the job again"]
fn macos_network_job_root_generation_epoch_uncertain_base_is_probe_only(){
    let f=metadata_fixture();let manager=FreezeManager::new(&f);let control=std::rc::Rc::new(NetworkRootCtl::default());control.uncertain.set(true);
    assert!(migration_run(&f,&manager,control.clone()).is_err());let parent=epoch_parent(&f);let old=epoch_snapshot(&parent);assert_eq!(old.len(),1);
    let boot=uuid::Uuid::new_v4();manager.boot.set(boot);
    assert!(migration_run(&f,&manager,control.clone()).is_ok(),"EPOCH_UNCERTAIN_BASE_MUST_PROBE");
    assert_eq!(control.calls.get(),1);assert_eq!(control.probes.get(),1);network_root_unchanged(&old);
    assert!(!parent.join("network-start.accepted.json").exists());assert!(!parent.join("network-start.ready.json").exists());
    let epoch=parent.join(format!("boot-{boot}"));assert!(epoch.join("network-start.ready.json").is_file());assert!(!epoch.join("network-start.accepted.json").exists());
}
#[test]#[ignore="isolated reboot respects disabled or unregistered service authorization before creating an epoch"]
fn macos_network_job_root_generation_epoch_requires_enabled_authorization(){
    for approval in [false,true]{
        let f=metadata_fixture();let manager=FreezeManager::new(&f);let control=std::rc::Rc::new(NetworkRootCtl::default());migration_run(&f,&manager,control.clone()).unwrap();
        let parent=epoch_parent(&f);let old=epoch_snapshot(&parent);let boot=uuid::Uuid::new_v4();manager.boot.set(boot);
        if approval{control.approval.set(true);}else{control.enabled.set(false);}
        assert!(migration_run(&f,&manager,control.clone()).is_err(),"EPOCH_REBOOT_AUTHORIZATION_REQUIRED");
        assert!(!parent.join(format!("boot-{boot}")).exists());assert_eq!(control.calls.get(),1);assert_eq!(control.probes.get(),1);network_root_unchanged(&old);
        control.approval.set(false);control.enabled.set(true);migration_run(&f,&manager,control.clone()).unwrap();assert_eq!(control.calls.get(),1);assert_eq!(control.probes.get(),2);
    }
}
#[test]#[ignore="isolated reboot keeps original base and epoch witnesses through fresh readiness"]
fn macos_network_job_root_generation_epoch_rejects_replaced_originals(){
    for base in [false,true]{
        let f=metadata_fixture();let manager=FreezeManager::new(&f);let control=std::rc::Rc::new(NetworkRootCtl::default());migration_run(&f,&manager,control.clone()).unwrap();
        let parent=epoch_parent(&f);let boot=uuid::Uuid::new_v4();manager.boot.set(boot);migration_run(&f,&manager,control.clone()).unwrap();
        let path=if base{parent.join("network-start.intent.json")}else{parent.join(format!("boot-{boot}")).join("network-start.epoch.json")};
        *control.hook.borrow_mut()=Some(Box::new(move||replace_root_record(&path)));
        assert!(migration_run(&f,&manager,control.clone()).is_err(),"EPOCH_RETAINED_ORIGINAL_REQUIRED");assert_eq!(control.calls.get(),1);assert_eq!(control.probes.get(),3);
    }
}
#[test]#[ignore="isolated epoch directory gaps, links and replaced directories are never adopted"]
fn macos_network_job_root_generation_epoch_refuses_ambiguous_directories(){
    for kind in 0..3{
        let f=metadata_fixture();let manager=FreezeManager::new(&f);let control=std::rc::Rc::new(NetworkRootCtl::default());migration_run(&f,&manager,control.clone()).unwrap();
        let parent=epoch_parent(&f);let boot=uuid::Uuid::new_v4();manager.boot.set(boot);let path=parent.join(format!("boot-{boot}"));
        match kind{
            0=>{fs::create_dir(&path).unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o700)).unwrap();},
            1=>{let other=parent.join("unrelated");fs::create_dir(&other).unwrap();std::os::unix::fs::symlink(&other,&path).unwrap();},
            _=>{
                migration_run(&f,&manager,control.clone()).unwrap();let old=parent.join("original-epoch");fs::rename(&path,&old).unwrap();fs::create_dir(&path).unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o700)).unwrap();
                for name in ["network-start.epoch.json","network-start.intent.json","network-start.ready.json"]{fs::copy(old.join(name),path.join(name)).unwrap();fs::set_permissions(path.join(name),fs::Permissions::from_mode(0o600)).unwrap();}
            },
        }
        let before=epoch_snapshot(&parent);let probes=control.probes.get();
        assert!(migration_run(&f,&manager,control.clone()).is_err(),"EPOCH_DIRECTORY_IDENTITY_REQUIRED {kind}");
        assert_eq!(control.calls.get(),1);assert_eq!(control.probes.get(),probes);network_root_unchanged(&before);
        if kind==0{assert!(!path.join("network-start.epoch.json").exists());}
    }
}
#[test]#[ignore="isolated epoch history is bounded and never removes old records to make room"]
fn macos_network_job_root_generation_epoch_history_limit_is_closed(){
    let f=metadata_fixture();let manager=FreezeManager::new(&f);let control=std::rc::Rc::new(NetworkRootCtl::default());migration_run(&f,&manager,control.clone()).unwrap();
    let parent=epoch_parent(&f);for _ in 0..256{let path=parent.join(format!("boot-{}",uuid::Uuid::new_v4()));fs::create_dir(&path).unwrap();fs::set_permissions(path,fs::Permissions::from_mode(0o700)).unwrap();}
    let boot=uuid::Uuid::new_v4();manager.boot.set(boot);let old=epoch_snapshot(&parent);
    assert!(migration_run(&f,&manager,control.clone()).is_err(),"EPOCH_HISTORY_BOUND_REQUIRED");
    assert!(!parent.join(format!("boot-{boot}")).exists());assert_eq!(control.calls.get(),1);network_root_unchanged(&old);
}
#[test]#[ignore="isolated lost base start cannot fall back to fresh bootstrap when epoch history exists"]
fn macos_network_job_root_generation_epoch_missing_base_never_bootstraps(){
    let f=metadata_fixture();let manager=FreezeManager::new(&f);let control=std::rc::Rc::new(NetworkRootCtl::default());migration_run(&f,&manager,control.clone()).unwrap();
    let parent=epoch_parent(&f);manager.boot.set(uuid::Uuid::new_v4());migration_run(&f,&manager,control.clone()).unwrap();
    for name in ["network-start.intent.json","network-start.accepted.json","network-start.ready.json"]{fs::remove_file(parent.join(name)).unwrap();}
    manager.boot.set(uuid::Uuid::new_v4());let probes=control.probes.get();
    assert!(migration_run(&f,&manager,control.clone()).is_err(),"EPOCH_MISSING_BASE_MUST_NOT_BOOTSTRAP");
    assert_eq!(control.calls.get(),1);assert_eq!(control.probes.get(),probes);assert!(!parent.join("network-start.intent.json").exists());
}
#[test]#[ignore="isolated original cap remains active after reboot readiness and before final closes"]
fn macos_network_job_root_generation_epoch_original_cap_survives_readiness(){
    let f=metadata_fixture();let expired=std::rc::Rc::new(Cell::new(false));let manager=ExpiringMigrationManager{inner:FreezeManager::new(&f),expired:expired.clone()};let control=std::rc::Rc::new(NetworkRootCtl::default());
    migration_run(&f,&manager,control.clone()).unwrap();let parent=epoch_parent(&f);let old=epoch_snapshot(&parent);let boot=uuid::Uuid::new_v4();manager.inner.boot.set(boot);
    *control.after_ready.borrow_mut()=Some(Box::new(move||expired.set(true)));
    assert!(migration_run(&f,&manager,control.clone()).is_err(),"EPOCH_ORIGINAL_CAP_REQUIRED_AFTER_READY");assert!(manager.expired.get());assert_eq!(control.calls.get(),1);
    assert!(parent.join(format!("boot-{boot}")).join("network-start.ready.json").exists());network_root_unchanged(&old);
}
fn epoch_final_close_case(inject_at:Option<usize>)->(Result<()>,usize,bool){
    let f=generation_fixture(false);let clock=QuotaClock::new();let control=std::rc::Rc::new(NetworkRootCtl::default());
    let scope=std::rc::Rc::new(RefCell::new(None::<std::path::PathBuf>));let observed=scope.clone();let installation=f.installation();
    let locked=std::rc::Rc::new(Cell::new(0usize));let seen=locked.clone();let changed=std::rc::Rc::new(Cell::new(false));let fired=changed.clone();
    let probe=std::rc::Rc::new(move||->Result<()>{
        if let Some(path)=observed.borrow().as_ref(){if path.join("network-start.ready.json").is_file(){
            let root=RootDirectory::fixture(&installation,true)?;
            match files::network_job::Lock::acquire_metadata(&root,&||Ok(())){
                Ok(lock)=>lock.close()?,
                Err(_)=>{let n=seen.get()+1;seen.set(n);if inject_at==Some(n){replace_root_record(&path.join("network-start.intent.json"));fired.set(true);}},
            }root.close()?;
        }}Ok(())
    });
    let(held,path)=generation_start_ready(&f,&clock,control,uuid::Uuid::new_v4(),false,None,Some(probe)).unwrap();*scope.borrow_mut()=Some(path);
    let result=held.finish();(result,locked.get(),changed.get())
}
#[test]#[ignore="isolated startup witnesses survive the last replacement guard before unlocking"]
fn macos_network_job_root_generation_epoch_retains_through_replacement_close(){
    let(result,last,changed)=epoch_final_close_case(None);result.unwrap();assert!(last>0);assert!(!changed);
    let(result,observed,changed)=epoch_final_close_case(Some(last));
    assert!(changed);assert_eq!(observed,last);assert!(result.is_err(),"EPOCH_ORIGINAL_THROUGH_FINAL_REPLACEMENT_REQUIRED");
}
#[test]#[ignore="isolated selected retry follows an archived generation predecessor and starts only the successor"]
fn macos_network_job_root_generation_recover_generation_predecessor(){
    let(f,_,previous)=generation_for_freeze(false);generation_freeze_run(&f,&previous).unwrap();
    let i=f.identity().unwrap();let global=launchd_directory(&f);let mut journal=publisher_journal(&f,&i,&global);
    let plan=journal.generation_plan(&i,&global).unwrap();assert_eq!(plan.sequence,2);let id=plan.id;let clock=QuotaClock::new();
    let held=ng::publish_successor(&i,&global,&mut journal,plan,&clock,&||i.check(),||Ok(())).unwrap();held.finish(&i.installation,&global).unwrap().close().unwrap();
    journal.close().unwrap();global.close().unwrap();i.finish().unwrap();
    let current=fs::read(f.installation().join(ng::CURRENT)).unwrap();let quota=fs::read(f.installation().join(dq::CURRENT)).unwrap();
    let manager=FreezeManager::new(&f);let control=std::rc::Rc::new(NetworkRootCtl::default());
    assert!(migration_run(&f,&manager,control.clone()).is_ok(),"RECOVERY_SELECTED_PREDECESSOR_MUST_RESUME");
    assert_eq!(manager.calls.get(),0);assert_eq!(manager.surveys.get(),0);assert_eq!(control.calls.get(),1);assert_eq!(control.probes.get(),1);
    assert!(f.installation().join(ng::STORE).join(id.to_string()).join("network-start.ready.json").exists());
    assert_eq!(fs::read(f.installation().join(ng::CURRENT)).unwrap(),current);assert_eq!(fs::read(f.installation().join(dq::CURRENT)).unwrap(),quota);
}
#[test]#[ignore="isolated replacement of Source during retirement forbids successor publication"]
fn macos_network_job_root_generation_migrate_source_replacement_refuses_publication(){
    let f=metadata_fixture();let manager=FreezeManager::new(&f);let control=std::rc::Rc::new(NetworkRootCtl::default());let path=f.installation().join("registration/state.bin");
    *manager.survey_hook.borrow_mut()=Some((1,Box::new(move||replace_root_record(&path))));
    assert!(migration_run(&f,&manager,control.clone()).is_err(),"MIGRATION_ORIGINAL_SOURCE_REQUIRED");assert_eq!(manager.calls.get(),1);assert_eq!(control.calls.get(),0);
    assert!(!f.installation().join(ng::CURRENT).exists());assert!(!f.installation().join(ng::STORE).exists());
}
struct ExpiringMigrationManager{inner:FreezeManager,expired:std::rc::Rc<Cell<bool>>}
impl coordinator_freeze::Manager for ExpiringMigrationManager{
    fn lease(&self)->Result<()>{if self.expired.get(){Err(refused())}else{Ok(())}}
    fn boot_session(&self)->Result<uuid::Uuid>{coordinator_freeze::Manager::boot_session(&self.inner)}
    fn observe(&self,uid:u32)->Result<(Account,String)>{coordinator_freeze::Manager::observe(&self.inner,uid)}
    fn inspect(&self,e:&milvago_macos_artifact_identity::ExpectedInstalledBinary)->Result<()>{coordinator_freeze::Manager::inspect(&self.inner,e)}
    fn loaded(&self,p:&lifecycle_wire::Pins,d:Instant)->Result<bool>{coordinator_freeze::Manager::loaded(&self.inner,p,d)}
    fn unregister(&self,c:&dyn Fn()->Result<()>)->Result<()>{coordinator_freeze::Manager::unregister(&self.inner,c)}
    fn processes(&self,p:&lifecycle_wire::Pins,u:u32,d:Instant,c:&dyn Fn()->Result<()>)->Result<[u8;32]>{coordinator_freeze::Manager::processes(&self.inner,p,u,d,c)}
}
#[test]#[ignore="isolated original administrative cap remains live after Source closes and readiness arrives"]
fn macos_network_job_root_generation_migrate_original_cap_survives_readiness(){
    let f=metadata_fixture();let expired=std::rc::Rc::new(Cell::new(false));let manager=ExpiringMigrationManager{inner:FreezeManager::new(&f),expired:expired.clone()};
    let control=std::rc::Rc::new(NetworkRootCtl::default());*control.after_ready.borrow_mut()=Some(Box::new(move||expired.set(true)));
    assert!(migration_run(&f,&manager,control.clone()).is_err(),"MIGRATION_ORIGINAL_CAP_REQUIRED_AFTER_READY");assert!(manager.expired.get());assert_eq!(control.calls.get(),1);
    let root=RootDirectory::fixture(&f.installation(),true).unwrap();let selected=ng::VerifiedSelection::open(&root).unwrap();assert!(selected.directory().has_entry("network-start.ready.json").unwrap());selected.close().unwrap();root.close().unwrap();
}
#[test]#[ignore="isolated actual replacement writer publishes legacy v1/v2 with Current retained through closes"]
fn macos_network_job_root_generation_publish_legacy_keeps_quota_through_handoff(){
    for legacy in [false,true]{
        let f=generation_fixture(legacy);let old_intent=fs::read(f.installation().join("network-job.intent.json")).unwrap();let i=f.identity().unwrap();let global=launchd_directory(&f);
        let mut journal=publisher_journal(&f,&i,&global);let plan=journal.generation_plan(&i,&global).unwrap();let clock=QuotaClock::new();
        let ready=ng::publish_successor(&i,&global,&mut journal,plan,&clock,&||i.check(),||Ok(())).unwrap();ready.check(&i.installation,&global).unwrap();
        assert_eq!(fs::read(f.installation().join("network-job.intent.json")).unwrap(),old_intent);assert!(f.installation().join(ng::CURRENT).is_file());
        let root=i.installation.reopen().unwrap();let(published,current,pure)=ready.into_parts();journal.close().unwrap();i.finish().unwrap();
        current.finish(&root).unwrap();published.check(&root,&global).unwrap();published.close().unwrap();root.close().unwrap();global.close().unwrap();pure().unwrap();
    }
}
#[test]#[ignore="isolated actual replacement writer moves the original predecessor Head and verifies history"]
fn macos_network_job_root_generation_publish_selected_uses_journal_head_owner(){
    let(f,first,manager)=generation_for_freeze(false);let head=f.installation().join(ng::CURRENT);let original=fs::metadata(&head).unwrap().ino();generation_freeze_run(&f,&manager).unwrap();
    let i=f.identity().unwrap();let global=launchd_directory(&f);let mut journal=publisher_journal(&f,&i,&global);let plan=journal.generation_plan(&i,&global).unwrap();let next=plan.id;
    let clock=QuotaClock::new();let ready=ng::publish_successor(&i,&global,&mut journal,plan,&clock,&||i.check(),||Ok(())).unwrap();
    assert_eq!(fs::metadata(f.installation().join(ng::STORE).join(first.id.to_string()).join(ng::CURRENT)).unwrap().ino(),original);
    ready.check(&i.installation,&global).unwrap();let published=ready.finish(&i.installation,&global).unwrap();
    let expected=RootDirectory::fixture(&f.installation().join(ng::STORE).join(next.to_string()),true).unwrap();
    assert_eq!(published.startup_directory(&i.installation).directory().object_identity().unwrap(),expected.directory().object_identity().unwrap());expected.close().unwrap();
    published.close().unwrap();journal.close().unwrap();global.close().unwrap();i.finish().unwrap();
}
#[test]#[ignore="isolated last replacement callback cannot substitute the archived predecessor"]
fn macos_network_job_root_generation_publish_rejects_archived_head_replacement(){
    let(f,first,manager)=generation_for_freeze(false);generation_freeze_run(&f,&manager).unwrap();let i=f.identity().unwrap();let global=launchd_directory(&f);
    let mut journal=publisher_journal(&f,&i,&global);let plan=journal.generation_plan(&i,&global).unwrap();let clock=QuotaClock::new();let changed=Cell::new(false);
    let path=f.installation().join(ng::STORE).join(first.id.to_string()).join(ng::CURRENT);
    let guard=||->Result<()>{i.check()?;if path.exists()&&!changed.replace(true){let bytes=fs::read(&path)?;fs::rename(&path,path.with_extension("previous"))?;fs::write(&path,bytes)?;fs::set_permissions(&path,fs::Permissions::from_mode(0o600))?;}Ok(())};
    assert!(ng::publish_successor(&i,&global,&mut journal,plan,&clock,&guard,||Ok(())).is_err(),"PUBLISH_RETIRED_HEAD_ORIGINAL_REQUIRED");assert!(changed.get());
    assert!(!f.installation().join(ng::CURRENT).exists());journal.close().unwrap();global.close().unwrap();i.finish().unwrap();
}
#[test]#[ignore="isolated committed replacement retains quota Current through final observer"]
fn macos_network_job_root_generation_publish_rejects_current_replacement_after_selection(){
    let f=generation_fixture(false);let i=f.identity().unwrap();let global=launchd_directory(&f);let mut journal=publisher_journal(&f,&i,&global);let plan=journal.generation_plan(&i,&global).unwrap();
    let clock=QuotaClock::new();let changed=Cell::new(false);let path=f.installation().join(dq::CURRENT);
    let guard=||->Result<()>{i.check()?;if f.installation().join(ng::CURRENT).exists()&&!changed.replace(true){let bytes=fs::read(&path)?;fs::rename(&path,path.with_extension("previous"))?;fs::write(&path,bytes)?;fs::set_permissions(&path,fs::Permissions::from_mode(0o600))?;}Ok(())};
    assert!(ng::publish_successor(&i,&global,&mut journal,plan,&clock,&guard,||Ok(())).is_err(),"PUBLISH_CURRENT_ORIGINAL_REQUIRED");assert!(changed.get());
    journal.close().unwrap();global.close().unwrap();i.finish().unwrap();
}
#[test]#[ignore="isolated actual selected-generation freeze retains quota and publishes usable successor history"]
fn macos_network_job_root_generation_freeze_preserves_origin_and_next_history(){
    for legacy in [false,true]{
        let(f,first,m)=generation_for_freeze(legacy);let before=freeze_preserved(&f);let old=fs::metadata(launchd_path(&f).join(crate::proxy::service_jobs::CoordinatorJob::names().1)).unwrap().ino();
        generation_freeze_run(&f,&m).unwrap();assert_eq!(m.inner.calls.get(),1);assert_eq!(fs::metadata(m.scope.join(freeze_files::ARCHIVE)).unwrap().ino(),old);network_root_unchanged(&before);
        generation_freeze_run(&f,&m).unwrap();assert_eq!(m.inner.calls.get(),1);
        let i=f.identity().unwrap();let global=launchd_directory(&f);assert!(freeze_files::require_unfrozen(&i.installation).is_err());
        let seed=dq::Seed::capture(&i).unwrap();let origin=freeze_files::Origin::open(&i.installation,&global,first.context.clone(),&first.pins,&seed).unwrap();
        let journal=freeze_files::Journal::begin(&i.installation,&global,origin,&||i.check()).unwrap();let next=journal.generation_plan(&i,&global).unwrap();assert_eq!(next.sequence,2);journal.close().unwrap();
        let previous=ng::Selection::open(&i.installation).unwrap();let quota=generation_quota(&i,&next);let file=generation_file(&f,&global,&next);
        let current=generation_candidate(&i,&global,&file,next.clone(),&quota).select(&i.installation,&global,&file,&quota,Some(previous),&||i.check(),&||Ok(())).unwrap();
        let job=crate::proxy::service_jobs::CoordinatorJob::new(&next.pins).unwrap();let live=files::network_job::reopen(&i.installation,&global,next.context,&job).unwrap();
        live.check(&i.installation,&global).unwrap();network_root_unchanged(&before);
        live.close().unwrap();current.close().unwrap();file.close().unwrap();quota.close().unwrap();global.close().unwrap();i.finish().unwrap();
    }
}
#[test]#[ignore="isolated selected-generation recovery reconciles the permanent quota without reset or scan"]
fn macos_network_job_root_generation_freeze_reconciles_permanent_quota(){
    let(f,plan,m)=generation_for_freeze(false);let clock=QuotaClock::new();let i=f.identity().unwrap();let global=launchd_directory(&f);
    let job=crate::proxy::service_jobs::CoordinatorJob::new(&plan.pins).unwrap();let published=files::network_job::reopen(&i.installation,&global,plan.context,&job).unwrap();
    let original=fs::read(f.installation().join(dq::CURRENT)).unwrap();let seen=Cell::new(0);let fired=Cell::new(false);let envelope=quota_signed(&i,&clock,100,true,None);
    assert!(published.with_host_quota::<()>(&i,&global,&envelope,&clock,true,&||quota_stop_after(&f,"request",&seen,&fired,&original),&||Ok(()),|_,_|panic!("interrupted must not scan")).is_err());assert!(fired.get());
    published.close().unwrap();global.close().unwrap();i.finish().unwrap();generation_freeze_run(&f,&m).unwrap();let marker=fs::read(f.installation().join(dq::MARKER)).unwrap();
    clock.advance(600_000_000_000,600);
    assert_eq!(coordinator_freeze::reconcile(f.identity().unwrap(),launchd_directory(&f),BootstrapBudget::capture(std::time::Duration::from_secs(5)).unwrap(),&m,&clock).unwrap(),freeze_files::QuotaRecovery::Recovered);
    assert!(!f.installation().join(dq::REQUEST).exists());assert_eq!(fs::read(f.installation().join(dq::MARKER)).unwrap(),marker);assert_eq!(m.inner.calls.get(),1);
    let current=fs::read(f.installation().join(dq::CURRENT)).unwrap();
    assert_eq!(coordinator_freeze::reconcile(f.identity().unwrap(),launchd_directory(&f),BootstrapBudget::capture(std::time::Duration::from_secs(5)).unwrap(),&m,&clock).unwrap(),freeze_files::QuotaRecovery::Clear);
    assert_eq!(fs::read(f.installation().join(dq::CURRENT)).unwrap(),current);
}
#[test]#[ignore="isolated selected-generation freeze refuses changed archive and Head during callbacks"]
fn macos_network_job_root_generation_freeze_rejects_changed_selected_originals(){
    for head in [false,true]{
        let(f,_,m)=generation_for_freeze(false);
        let path=if head{f.installation().join(ng::CURRENT)}else{m.scope.join(freeze_files::ARCHIVE)};let mode=if head{0o600}else{0o644};
        let hook=Box::new(move||{let bytes=fs::read(&path).unwrap();fs::rename(&path,path.with_extension("previous")).unwrap();fs::write(&path,bytes).unwrap();fs::set_permissions(path,fs::Permissions::from_mode(mode)).unwrap();});
        if head{*m.inner.hook.borrow_mut()=Some(hook);}else{*m.inner.survey_hook.borrow_mut()=Some((2,hook));}
        assert!(generation_freeze_run(&f,&m).is_err(),"GENERATION_FREEZE_ORIGINAL_REQUIRED head={head}");assert_eq!(m.inner.calls.get(),1);
        assert!(generation_freeze_run(&f,&m).is_err(),"GENERATION_FREEZE_RETRY_ORIGINAL_REQUIRED head={head}");assert_eq!(m.inner.calls.get(),1);
    }
}
#[test]#[ignore="isolated immutable generation selection retains real legacy quota origin"]
fn macos_network_job_root_generation_selects_bound_directory_without_quota_reset(){
    let f=generation_fixture(false);let before=freeze_preserved(&f);let i=f.identity().unwrap();let global=launchd_directory(&f);
    let plan=generation_plan(&f,&i,&global);let quota=generation_quota(&i,&plan);let file=generation_file(&f,&global,&plan);
    let next=generation_candidate(&i,&global,&file,plan,&quota).select(&i.installation,&global,&file,&quota,None,&||i.check(),&||Ok(())).unwrap();
    next.check_file(&i.installation,&global,&file).unwrap();assert_ne!(next.directory().directory().object_identity().unwrap(),i.installation.directory().object_identity().unwrap());
    assert!(!i.installation.has_entry(ng::REQUEST).unwrap()&&!i.installation.has_entry(ng::CURRENT_STAGE).unwrap());
    network_root_unchanged(&before);next.close().unwrap();file.close().unwrap();quota.close().unwrap();global.close().unwrap();i.finish().unwrap();
}
#[test]#[ignore="isolated schema1 first initialization uses a new permanent quota anchor once"]
fn macos_network_job_root_generation_legacy_initialization_has_permanent_anchor(){
    let f=generation_fixture(true);let original=fs::read(f.installation().join("network-job.intent.json")).unwrap();let i=f.identity().unwrap();let global=launchd_directory(&f);
    let plan=generation_plan(&f,&i,&global);let quota=generation_quota(&i,&plan);let snapshot=[dq::CURRENT,dq::MARKER,"network-quota.intent.json"].map(|n|{let p=f.installation().join(n);(p.clone(),fs::metadata(&p).unwrap().ino(),fs::read(p).unwrap())});
    let file=generation_file(&f,&global,&plan);let next=generation_candidate(&i,&global,&file,plan.clone(),&quota).select(&i.installation,&global,&file,&quota,None,&||i.check(),&||Ok(())).unwrap();
    let again=generation_quota(&i,&plan);network_root_unchanged(&snapshot);assert_eq!(fs::read(f.installation().join("network-job.intent.json")).unwrap(),original);
    again.close().unwrap();next.close().unwrap();file.close().unwrap();quota.close().unwrap();global.close().unwrap();i.finish().unwrap();
}
#[test]#[ignore="isolated generation plans reject zero identities, scope drift and quota reinitialization"]
fn macos_network_job_root_generation_plan_is_closed_and_quota_cannot_restart(){
    let f=generation_fixture(false);let i=f.identity().unwrap();let global=launchd_directory(&f);let plan=generation_plan(&f,&i,&global);
    for mode in 0..5{let mut bad=plan.clone();match mode{0=>bad.id=uuid::Uuid::nil(),1=>bad.sequence=0,2=>bad.sequence=257,3=>bad.context.installation=[0;32],_=>bad.context.job=[1;32]};assert!(bad.validate().is_err());}
    let mut bad=plan.clone();bad.sequence=2;bad.predecessor=ng::Predecessor::Generation{reference:ng::Reference{id:uuid::Uuid::new_v4(),sequence:1,directory:plan.context.directory,published:[5;32]},head:[6;32],freeze:[7;32],observed:[8;32]};
    let seed=dq::Seed::capture(&i).unwrap();bad.quota=ng::QuotaPlan::Initialize{initialization:dq::Initialization::new(&seed,bad.id).unwrap(),legacy:[1;32],freeze:[2;32]};
    assert!(bad.validate().is_err(),"GENERATION_MUST_NOT_REINITIALIZE_QUOTA");global.close().unwrap();i.finish().unwrap();
}
#[test]#[ignore="isolated unjournaled or replaced generation directories are never adopted"]
fn macos_network_job_root_generation_unknown_or_replaced_directory_refuses(){
    let f=generation_fixture(false);let i=f.identity().unwrap();let global=launchd_directory(&f);let plan=generation_plan(&f,&i,&global);
    let store=ng::Store::create(&i.installation,&||i.check(),&||Ok(())).unwrap();let stage=ng::Staging::begin(&i.installation,store,plan.clone(),&||i.check(),&||Ok(())).unwrap();stage.close().unwrap();
    let path=f.installation().join(ng::STORE).join(plan.id.to_string());let old=path.with_extension("old");fs::rename(&path,&old).unwrap();fs::create_dir(&path).unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o700)).unwrap();
    let name=ng::INTENT;fs::copy(old.join(name),path.join(name)).unwrap();fs::set_permissions(path.join(name),fs::Permissions::from_mode(0o600)).unwrap();
    assert!(ng::Staging::reopen(&i.installation).is_err(),"GENERATION_ORIGINAL_DIRECTORY_REQUIRED");assert!(path.join(name).exists());
    global.close().unwrap();i.finish().unwrap();
}
#[test]#[ignore="isolated interrupted head publication resumes original archived request"]
fn macos_network_job_root_generation_request_archive_recovery_is_exact(){
    for fault in [files::Fault::GenerationRequestArchived,files::Fault::GenerationBeforeHead]{
        let f=generation_fixture(false);let i=f.identity().unwrap();let global=launchd_directory(&f);let plan=generation_plan(&f,&i,&global);let quota=generation_quota(&i,&plan);let file=generation_file(&f,&global,&plan);
        let candidate=generation_candidate(&i,&global,&file,plan,&quota);files::inject(fault);
        assert!(candidate.select(&i.installation,&global,&file,&quota,None,&||i.check(),&||Ok(())).is_err());assert!(files::fault_consumed());
        assert!(!i.installation.has_entry(ng::CURRENT).unwrap());assert!(i.installation.has_entry(ng::CURRENT_STAGE).unwrap());
        let resumed=ng::Candidate::reopen(&i.installation,&global,&file,&quota).unwrap().select(&i.installation,&global,&file,&quota,None,&||i.check(),&||Ok(())).unwrap();
        resumed.check_file(&i.installation,&global,&file).unwrap();resumed.close().unwrap();file.close().unwrap();quota.close().unwrap();global.close().unwrap();i.finish().unwrap();
    }
}
#[test]#[ignore="isolated cold reader requires the persisted original selector identity"]
fn macos_network_job_root_generation_selection_cold_rejects_replaced_head(){
    for legacy in [false,true]{
        let f=generation_fixture(legacy);let i=f.identity().unwrap();let global=launchd_directory(&f);
        let(_,quota,file,selected)=generation_selected(&f,&i,&global);
        assert!(selected.selection_witness().is_some());selected.close().unwrap();
        let path=f.installation().join(ng::CURRENT);let before=fs::read(&path).unwrap();replace_root_record(&path);
        assert_eq!(fs::read(&path).unwrap(),before);
        assert!(ng::VerifiedSelection::open(&i.installation).is_err(),"SELECTION_COLD_HEAD_IDENTITY_REQUIRED");
        assert_eq!(fs::read(&path).unwrap(),before);
        file.close().unwrap();quota.close().unwrap();global.close().unwrap();i.finish().unwrap();
    }
}
#[test]#[ignore="isolated cold stage retry preserves and refuses missing or mismatched selector proof"]
fn macos_network_job_root_generation_selection_stage_requires_original_receipt(){
    for missing in [false,true]{
        let f=generation_fixture(false);let i=f.identity().unwrap();let global=launchd_directory(&f);
        let plan=generation_plan(&f,&i,&global);let quota=generation_quota(&i,&plan);let file=generation_file(&f,&global,&plan);
        let candidate=generation_candidate(&i,&global,&file,plan.clone(),&quota);files::inject(files::Fault::GenerationBeforeHead);
        assert!(candidate.select(&i.installation,&global,&file,&quota,None,&||i.check(),&||Ok(())).is_err());assert!(files::fault_consumed());
        let path=f.installation().join(ng::CURRENT_STAGE);let before=fs::read(&path).unwrap();
        let receipt=f.installation().join(ng::STORE).join(plan.id.to_string()).join("generation.selection.json");
        if missing{fs::remove_file(&receipt).unwrap();}else{replace_root_record(&path);}
        let result=ng::Candidate::reopen(&i.installation,&global,&file,&quota).unwrap().select(&i.installation,&global,&file,&quota,None,&||i.check(),&||Ok(()));
        assert!(result.is_err(),"SELECTION_COLD_STAGE_PROOF_REQUIRED missing={missing}");
        assert_eq!(fs::read(&path).unwrap(),before);assert!(!i.installation.has_entry(ng::CURRENT).unwrap());assert_eq!(receipt.exists(),!missing);
        file.close().unwrap();quota.close().unwrap();global.close().unwrap();i.finish().unwrap();
    }
}
#[test]#[ignore="isolated runtime retains the original selector receipt across callbacks"]
fn macos_network_job_root_generation_selection_runtime_retains_receipt(){
    let f=generation_fixture(false);let i=f.identity().unwrap();let global=launchd_directory(&f);
    let(plan,quota,file,selected)=generation_selected(&f,&i,&global);
    let job=crate::proxy::service_jobs::CoordinatorJob::new(&plan.pins).unwrap();
    let published=files::network_job::reopen(&i.installation,&global,plan.context.clone(),&job).unwrap();
    let receipt=f.installation().join(ng::STORE).join(plan.id.to_string()).join("generation.selection.json");replace_root_record(&receipt);
    assert!(selected.check(&i.installation).is_err(),"SELECTION_RETAINED_RECEIPT_REQUIRED");
    assert!(published.check(&i.installation,&global).is_err(),"SELECTION_RUNTIME_RECEIPT_REQUIRED");
    published.close().unwrap();selected.close().unwrap();file.close().unwrap();quota.close().unwrap();global.close().unwrap();i.finish().unwrap();
}
#[test]#[ignore="isolated legacy generation format stays readable without claiming a selector receipt"]
fn macos_network_job_root_generation_selection_legacy_format_is_explicit(){
    let f=generation_fixture(false);let i=f.identity().unwrap();let global=launchd_directory(&f);
    let(plan,quota,file,selected)=generation_selected(&f,&i,&global);let old=selected.reference().published;
    let scope=selected.directory().reopen().unwrap();selected.close().unwrap();
    let path=f.installation().join(ng::STORE).join(plan.id.to_string()).join(ng::PUBLISHED);
    let bytes=String::from_utf8(fs::read(&path).unwrap()).unwrap();assert_eq!(bytes.matches("\"schema\":2").count(),1);
    fs::write(&path,bytes.replacen("\"schema\":2","\"schema\":1",1)).unwrap();
    let record=scope.record_exact(ng::PUBLISHED,16384,0o600).unwrap();let next=record.witness();record.close().unwrap();scope.close().unwrap();
    let head_path=f.installation().join(ng::CURRENT);let head=String::from_utf8(fs::read(&head_path).unwrap()).unwrap();
    let old=serde_json::to_string(&old).unwrap();assert_eq!(head.matches(&old).count(),1);
    fs::write(&head_path,head.replacen(&old,&serde_json::to_string(&next).unwrap(),1)).unwrap();
    let receipt=f.installation().join(ng::STORE).join(plan.id.to_string()).join("generation.selection.json");let receipt_bytes=fs::read(&receipt).unwrap();fs::remove_file(&receipt).unwrap();
    let historical=ng::VerifiedSelection::open(&i.installation).unwrap();assert!(historical.selection_witness().is_none());historical.close().unwrap();
    fs::write(&receipt,receipt_bytes).unwrap();fs::set_permissions(&receipt,fs::Permissions::from_mode(0o600)).unwrap();
    assert!(ng::VerifiedSelection::open(&i.installation).is_err(),"SELECTION_LEGACY_MUST_NOT_ADOPT_NEW_PROOF");
    file.close().unwrap();quota.close().unwrap();global.close().unwrap();i.finish().unwrap();
}
#[test]#[ignore="isolated last observer cannot replace the staged selection or archived predecessor"]
fn macos_network_job_root_generation_last_callback_refuses_head_replacement(){
    for archived_predecessor in [false,true]{
        let f=generation_fixture(false);let i=f.identity().unwrap();let global=launchd_directory(&f);let mut plan=generation_plan(&f,&i,&global);let quota=generation_quota(&i,&plan);let file=generation_file(&f,&global,&plan);
        let (previous,path)=if archived_predecessor{
            let selected=generation_candidate(&i,&global,&file,plan.clone(),&quota).select(&i.installation,&global,&file,&quota,None,&||i.check(),&||Ok(())).unwrap();
            let path=f.installation().join(ng::STORE).join(selected.reference().id.to_string()).join(ng::CURRENT);
            plan.id=uuid::Uuid::new_v4();plan.sequence=2;plan.predecessor=ng::Predecessor::Generation{reference:selected.reference(),head:selected.head_witness(),freeze:[4;32],observed:[5;32]};
            plan.quota=ng::QuotaPlan::Existing{source:quota.descriptor()};(Some(selected),path)
        }else{(None,f.installation().join(ng::CURRENT_STAGE))};
        let candidate=generation_candidate(&i,&global,&file,plan,&quota);let changed=Cell::new(false);
        let guard=||->Result<()>{i.check()?;if path.exists()&&!i.installation.has_entry(ng::REQUEST)?&&!changed.replace(true){let bytes=fs::read(&path)?;fs::rename(&path,path.with_extension("old"))?;fs::write(&path,bytes)?;fs::set_permissions(&path,fs::Permissions::from_mode(0o600))?;}Ok(())};
        assert!(candidate.select(&i.installation,&global,&file,&quota,previous,&guard,&||Ok(())).is_err(),"GENERATION_HEAD_ORIGINAL_REQUIRED archived_predecessor={archived_predecessor}");assert!(changed.get());assert!(!i.installation.has_entry(ng::CURRENT).unwrap());
        file.close().unwrap();quota.close().unwrap();global.close().unwrap();i.finish().unwrap();
    }
}
#[test]#[ignore="isolated successor keeps quota and separates generation startup records"]
fn macos_network_job_root_generation_successor_cannot_adopt_previous_ready(){
    let f=generation_fixture(false);let i=f.identity().unwrap();let global=launchd_directory(&f);let first=generation_plan(&f,&i,&global);let quota=generation_quota(&i,&first);let file=generation_file(&f,&global,&first);
    let selected=generation_candidate(&i,&global,&file,first.clone(),&quota).select(&i.installation,&global,&file,&quota,None,&||i.check(),&||Ok(())).unwrap();
    let ready=selected.directory().create_leased("network-start.ready.json",b"previous-generation-ready",0o600,&||i.check()).unwrap();ready.close().unwrap();
    let mut next=first;next.id=uuid::Uuid::new_v4();next.sequence=2;next.predecessor=ng::Predecessor::Generation{reference:selected.reference(),head:selected.head_witness(),freeze:[4;32],observed:[5;32]};
    next.quota=ng::QuotaPlan::Existing{source:quota.descriptor()};let snapshot=freeze_preserved(&f);
    let advanced=generation_candidate(&i,&global,&file,next,&quota).select(&i.installation,&global,&file,&quota,Some(selected),&||i.check(),&||Ok(())).unwrap();
    assert_eq!(advanced.reference().sequence,2);assert!(!advanced.directory().has_entry("network-start.ready.json").unwrap());network_root_unchanged(&snapshot);
    advanced.close().unwrap();file.close().unwrap();quota.close().unwrap();global.close().unwrap();i.finish().unwrap();
}
