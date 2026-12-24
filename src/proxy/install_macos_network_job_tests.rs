// Real Linux protected filesystem and transaction boundaries. Only native
// launchctl, Security, host identity and Mach are fixture substitutions.
use base64::Engine as _;
include!("install_macos_discovery_quota_tests.rs");
#[derive(serde::Serialize,serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyQuotaJobIntent{schema:u32,operation:uuid::Uuid,context:files::network_job::Context}
fn quota_direct_publication(f:&Fixture,hook:&impl Fn()->Result<()>)->Result<()>{
    let identity=f.identity()?;let global=launchd_directory(f);let startup=files::network_job::Lock::acquire(&identity.installation,&||identity.check())?;let seed=files::discovery_quota::Seed::capture(&identity)?;
    let peers=identity.runtime_binding.lifecycle_peers()?;let(team,_,agent)=peers.agent().worker_parts();let(_,_,app)=peers.app().worker_parts();
    assert_eq!(agent.len(),1);assert_eq!(app.len(),1);let installation=network_lifecycle::Context::capture(&identity)?.digest();
    let pins=crate::proxy::lifecycle_service::Pins{team:team.into(),edition:crate::extension_update::EDITION.into(),agent:agent[0],app:app[0],context:installation};
    let job=crate::proxy::service_jobs::CoordinatorJob::new(&pins)?;
    let context=files::network_job::Context{installation,release:identity.runtime_binding.release_commitment(),preparation:[3;32],publication:[[4;32],[5;32]],job:job.commitment(),directory:global.directory().persistent_identity()?};
    let result=files::network_job::publish(&identity.installation,&global,context,&job,&seed,&||{hook()?;identity.check()},&||Ok(()));
    let result=match result{Ok(value)=>value.close(),Err(error)=>Err(error)};result.and(startup.close()).and(global.close()).and(identity.finish())
}
#[test]#[ignore="isolated exact final publisher callback cannot introduce pending quota"]
fn macos_network_job_root_quota_last_publication_callback_checks_pending_stage(){
    let total={let f=co_fixture();let calls=Cell::new(0usize);quota_direct_publication(&f,&||{calls.set(calls.get()+1);Ok(())}).unwrap();calls.get()};assert!(total>1);
    let f=co_fixture();let calls=Cell::new(0usize);let consumed=Cell::new(false);let path=f.installation().join(files::discovery_quota::STAGE);
    let hook=||->Result<()>{let n=calls.get()+1;calls.set(n);if n==total{fs::write(&path,b"last-callback-pending")?;fs::set_permissions(&path,fs::Permissions::from_mode(0o600))?;consumed.set(true);}Ok(())};
    assert!(quota_direct_publication(&f,&hook).is_err(),"QUOTA_FINAL_PUBLICATION_STAGE_MUST_REFUSE");assert!(consumed.get());assert_eq!(calls.get(),total);assert_eq!(fs::read(path).unwrap(),b"last-callback-pending");
}

fn quota_setup(f:&Fixture)->(Identity,files::discovery_quota::Initialization){
    let identity=f.identity().unwrap();let seed=files::discovery_quota::Seed::capture(&identity).unwrap();
    let initial=files::discovery_quota::Initialization::new(&seed,uuid::Uuid::new_v4()).unwrap();
    let bytes=serde_json::to_vec(&serde_json::json!({"schema":2,"operation":initial.id(),"quota":initial})).unwrap();
    let path=f.installation().join("network-job.intent.json");fs::write(&path,bytes).unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o600)).unwrap();
    (identity,initial)
}
fn quota_initialize(identity:&Identity,initial:&files::discovery_quota::Initialization,may:bool,lease:&impl Fn()->Result<()>)->Result<Record>{
    let seed=files::discovery_quota::Seed::capture(identity)?;let intent=identity.installation.record_exact("network-job.intent.json",4096,0o600)?;
    let value=files::discovery_quota::initialize(&identity.installation,&seed,initial,&intent,&||Ok(may),lease);let closed=intent.close();match value{Ok(marker)=>{closed?;Ok(marker)},Err(e)=>{closed?;Err(e)}}
}
fn quota_initial_bytes(initial:&files::discovery_quota::Initialization)->Vec<u8>{
    let value=serde_json::to_value(initial).unwrap();base64::engine::general_purpose::STANDARD.decode(value["encrypted"].as_str().unwrap()).unwrap()
}
#[test]#[ignore="isolated Root quota initialized before job publication and retained on retry"]
fn macos_network_job_root_quota_initialization_is_bound_and_retry_exact(){
    let f=start_fixture(true);let manager=StartManager::new(&f);start_fixture_run(&manager,||Ok((ACCOUNT,MACHINE.into()))).unwrap();
    let intent=fs::read(f.installation().join("network-job.intent.json")).unwrap();let value:serde_json::Value=serde_json::from_slice(&intent).unwrap();assert_eq!(value["schema"],2);assert_eq!(value["operation"],value["quota"]["initialization"]);
    let initial:files::discovery_quota::Initialization=serde_json::from_value(value["quota"].clone()).unwrap();assert_eq!(fs::read(f.installation().join(files::discovery_quota::CURRENT)).unwrap(),quota_initial_bytes(&initial));
    let snapshots=[files::discovery_quota::CURRENT,files::discovery_quota::MARKER].map(|n|{let path=f.installation().join(n);let m=fs::metadata(&path).unwrap();assert_eq!(m.mode()&0o7777,0o600);assert_eq!(m.gid(),0);(path.clone(),m.ino(),fs::read(path).unwrap())});
    start_fixture_run(&manager,||Ok((ACCOUNT,MACHINE.into()))).unwrap();network_root_unchanged(&snapshots);assert_eq!(fs::read(f.installation().join("network-job.intent.json")).unwrap(),intent);
}
#[test]#[ignore="isolated intent-only and Current-only pre-publication replay uses frozen ciphertext"]
fn macos_network_job_root_quota_partial_initialization_never_reencrypts(){
    let mut nonces=Vec::new();
    for existing in [false,true]{let f=co_fixture();let(identity,initial)=quota_setup(&f);let bytes=quota_initial_bytes(&initial);nonces.push(bytes[1..13].to_vec());
        if existing{let path=f.installation().join(files::discovery_quota::CURRENT);fs::write(&path,&bytes).unwrap();fs::set_permissions(path,fs::Permissions::from_mode(0o600)).unwrap();}
        quota_initialize(&identity,&initial,true,&||identity.check()).unwrap().close().unwrap();
        let before=fs::metadata(f.installation().join(files::discovery_quota::CURRENT)).unwrap().ino();
        let saved:files::discovery_quota::Initialization=serde_json::from_slice(&serde_json::to_vec(&initial).unwrap()).unwrap();quota_initialize(&identity,&saved,false,&||identity.check()).unwrap().close().unwrap();
        assert_eq!(fs::read(f.installation().join(files::discovery_quota::CURRENT)).unwrap(),bytes);assert_eq!(fs::metadata(f.installation().join(files::discovery_quota::CURRENT)).unwrap().ino(),before);identity.finish().unwrap();
    }assert_ne!(nonces[0],nonces[1]);
}
#[test]#[ignore="isolated initialized quota absence, corruption and indirection cannot reset budget"]
fn macos_network_job_root_quota_missing_or_corrupt_current_never_resets(){
    for mode in ["missing","png","bit","symlink","mode"]{let f=co_fixture();let(identity,initial)=quota_setup(&f);quota_initialize(&identity,&initial,true,&||identity.check()).unwrap().close().unwrap();
        let current=f.installation().join(files::discovery_quota::CURRENT);let marker=f.installation().join(files::discovery_quota::MARKER);let marker_before=(fs::metadata(&marker).unwrap().ino(),fs::read(&marker).unwrap());
        match mode{"missing"=>fs::remove_file(&current).unwrap(),"png"=>fs::write(&current,b"\x89PNG\r\n").unwrap(),"bit"=>{let mut bytes=fs::read(&current).unwrap();bytes[14]^=1;fs::write(&current,bytes).unwrap();},"symlink"=>{fs::remove_file(&current).unwrap();symlink("foreign-missing",&current).unwrap();},_=>fs::set_permissions(&current,fs::Permissions::from_mode(0o644)).unwrap()}
        let before=fs::symlink_metadata(&current).ok().map(|m|(m.ino(),m.mode(),fs::read(&current).ok(),fs::read_link(&current).ok()));
        assert!(quota_initialize(&identity,&initial,true,&||identity.check()).is_err(),"QUOTA_CURRENT_REFUSAL:{mode}");
        assert_eq!(fs::symlink_metadata(&current).ok().map(|m|(m.ino(),m.mode(),fs::read(&current).ok(),fs::read_link(&current).ok())),before);assert_eq!((fs::metadata(&marker).unwrap().ino(),fs::read(&marker).unwrap()),marker_before);identity.finish().unwrap();
    }
}
#[test]#[ignore="isolated missing or replaced marker cannot be adopted by startup"]
fn macos_network_job_root_quota_marker_loss_and_last_callback_replacement_refuse(){
    for replaced in [false,true]{let f=start_fixture(true);let manager=StartManager::new(&f);let path=f.installation().join(files::discovery_quota::MARKER);
        if replaced{let consumed=std::rc::Rc::new(Cell::new(false));let fired=consumed.clone();let changed=path.clone();*manager.root.after_ready.borrow_mut()=Some(Box::new(move||{fired.set(true);let bytes=fs::read(&changed).unwrap();fs::rename(&changed,changed.with_extension("prior-quota-marker")).unwrap();fs::write(&changed,bytes).unwrap();fs::set_permissions(changed,fs::Permissions::from_mode(0o600)).unwrap();}));
            assert!(start_fixture_run(&manager,||Ok((ACCOUNT,MACHINE.into()))).is_err(),"QUOTA_MARKER_ORIGINAL_REQUIRED");assert!(consumed.get());assert!(f.installation().join("network-start.ready.json").exists());
        }else{start_fixture_run(&manager,||Ok((ACCOUNT,MACHINE.into()))).unwrap();fs::remove_file(&path).unwrap();assert!(start_fixture_run(&manager,||Ok((ACCOUNT,MACHINE.into()))).is_err());assert!(!path.exists());}
    }
}
#[test]#[ignore="isolated late pending quota remains untouched and forbids publication"]
fn macos_network_job_root_quota_pending_appearing_in_callback_refuses_initialization(){
    let f=co_fixture();let(identity,initial)=quota_setup(&f);let stage=f.installation().join(files::discovery_quota::STAGE);let current=f.installation().join(files::discovery_quota::CURRENT);let consumed=Cell::new(false);
    let hook=||->Result<()>{identity.check()?;if fs::metadata(&current).is_ok_and(|m|m.len()>0)&&!consumed.replace(true){fs::write(&stage,b"foreign-pending")?;fs::set_permissions(&stage,fs::Permissions::from_mode(0o600))?;}Ok(())};
    assert!(quota_initialize(&identity,&initial,true,&hook).is_err(),"QUOTA_LATE_PENDING_MUST_REFUSE");assert!(consumed.get());assert_eq!(fs::read(&stage).unwrap(),b"foreign-pending");assert!(!f.installation().join(files::discovery_quota::MARKER).exists());identity.finish().unwrap();
}
#[test]#[ignore="isolated schema1 intent and orphan quota never cause implicit migration"]
fn macos_network_job_root_quota_legacy_intent_and_orphan_current_are_preserved(){
    for legacy in [true,false]{let f=start_fixture(true);let manager=StartManager::new(&f);
        if legacy{files::inject(files::Fault::NetworkJobIntent);assert!(start_fixture_run(&manager,||Ok((ACCOUNT,MACHINE.into()))).is_err());assert!(files::fault_consumed());
            let path=f.installation().join("network-job.intent.json");let mut value:serde_json::Value=serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();value["schema"]=1.into();value.as_object_mut().unwrap().remove("quota");let legacy:LegacyQuotaJobIntent=serde_json::from_value(value).unwrap();let bytes=serde_json::to_vec(&legacy).unwrap();assert_eq!(serde_json::to_vec(&serde_json::from_slice::<LegacyQuotaJobIntent>(&bytes).unwrap()).unwrap(),bytes);fs::write(&path,&bytes).unwrap();
            assert!(start_fixture_run(&manager,||Ok((ACCOUNT,MACHINE.into()))).is_err());assert_eq!(fs::read(path).unwrap(),bytes);assert!(!f.installation().join(files::discovery_quota::CURRENT).exists());
        }else{let path=f.installation().join(files::discovery_quota::CURRENT);fs::write(&path,b"foreign-orphan").unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o600)).unwrap();assert!(start_fixture_run(&manager,||Ok((ACCOUNT,MACHINE.into()))).is_err());assert_eq!(fs::read(path).unwrap(),b"foreign-orphan");assert!(!f.installation().join("network-job.intent.json").exists());}
        assert_eq!(manager.root.calls.get(),0);
    }
}
struct NetworkRootCtl{
    successor:RefCell<Option<Vec<u8>>>,
    calls:Cell<usize>,probes:Cell<usize>,enabled:Cell<bool>,uncertain:Cell<bool>,
    wrong_boot:Cell<bool>,wrong_machine:Cell<bool>,approval:Cell<bool>,
    hook:RefCell<Option<Box<dyn FnOnce()>>>,
    after_ready:RefCell<Option<Box<dyn FnOnce()>>>,
    authorization_hook:RefCell<Option<Box<dyn FnOnce()>>>,
}
impl Default for NetworkRootCtl{
    fn default()->Self{Self{successor:RefCell::new(None),calls:Cell::new(0),probes:Cell::new(0),enabled:Cell::new(false),uncertain:Cell::new(false),
        wrong_boot:Cell::new(false),wrong_machine:Cell::new(false),approval:Cell::new(false),hook:RefCell::new(None),after_ready:RefCell::new(None),authorization_hook:RefCell::new(None)}}
}
struct NetworkRootManager{path:std::path::PathBuf,boot:std::rc::Rc<Cell<uuid::Uuid>>,control:std::rc::Rc<NetworkRootCtl>}
impl NetworkRootManager{
    fn account(&self)->Result<Account>{
        let path=self.path.join("fixture-account.json");
        if !path.exists(){return Ok(ACCOUNT);}
        let value:serde_json::Value=serde_json::from_slice(&fs::read(path)?)?;
        Ok(Account{uid:value["uid"].as_u64().ok_or_else(refused)? as u32,gid:value["gid"].as_u64().ok_or_else(refused)? as u32,
            user_record:uuid::Uuid::parse_str(value["user"].as_str().ok_or_else(refused)?)?,group_record:uuid::Uuid::parse_str(value["group"].as_str().ok_or_else(refused)?)?})
    }
    fn unlocked(&self)->Result<()>{
        if let Some(request)=self.control.successor.borrow().as_ref(){
            return Source::from_identity(repair_fixture_identity(&self.path,request,self.account()?)?)?.finish();
        }
        let source=Source::load(RootDirectory::fixture(&self.path,false)?,RootDirectory::fixture(&self.path.join("installation"),true)?,
            RootDirectory::fixture(&self.path.join("installation/registration"),true)?,self.account()?,MACHINE.into())?;
        source.finish()
    }
}
impl network_job::Manager for NetworkRootManager{
    fn boot_session(&self)->Result<uuid::Uuid>{Ok(if self.control.wrong_boot.get(){uuid::Uuid::nil()}else{self.boot.get()})}
    fn observe(&self,uid:u32)->Result<(Account,String)>{let account=self.account()?;assert_eq!(uid,account.uid);
        Ok((account,if self.control.wrong_machine.get(){"changed-host".into()}else{MACHINE.into()}))}
    fn inspect(&self,_:&milvago_macos_artifact_identity::ExpectedInstalledBinary)->Result<()>{
        if self.path.join("installation/network-start.ready.json").exists(){if let Some(hook)=self.control.after_ready.borrow_mut().take(){hook();}}
        Ok(())
    }
    fn authorization(&self)->Result<StartAuthorization>{
        Ok(if self.control.approval.get(){StartAuthorization::RequiresApproval}else if self.control.enabled.get(){StartAuthorization::Enabled}else{StartAuthorization::Unregistered})
    }
    fn bootstrap(&self,lease:&dyn Fn()->Result<()>)->Result<()>{
        lease()?;self.unlocked()?;
        assert!(self.path.join("installation/network-start.intent.json").is_file());
        assert!(!self.path.join("installation/network-start.accepted.json").exists());
        self.control.calls.set(self.control.calls.get()+1);self.control.enabled.set(true);
        if self.control.uncertain.replace(false){return Err("fixture uncertain Root bootstrap".into());}lease()
    }
    fn readiness(&self,pins:&lifecycle_wire::Pins,boot:uuid::Uuid,deadline:Instant)->Result<[u8;32]>{
        self.unlocked()?;assert!(deadline>Instant::now());assert!(self.control.enabled.get());
        pins.validate()?;assert_eq!(boot,self.boot.get());
        self.control.probes.set(self.control.probes.get()+1);
        if let Some(hook)=self.control.hook.borrow_mut().take(){hook();}
        Ok([71;32])
    }
}
fn network_job_paths(f:&Fixture)->Vec<std::path::PathBuf>{
    let mut paths=["network-job.intent.json","network-job.prepared.json","network-job.published.json","network-start.intent.json","network-start.accepted.json","network-start.ready.json"]
        .map(|name|f.installation().join(name)).to_vec();
    paths.push(launchd_path(f).join(crate::proxy::service_jobs::CoordinatorJob::names().1));paths
}
fn network_root_snapshot(f:&Fixture)->Vec<(std::path::PathBuf,u64,Vec<u8>)>{network_job_paths(f).into_iter().map(|p|{let inode=fs::metadata(&p).unwrap().ino();let bytes=fs::read(&p).unwrap();(p,inode,bytes)}).collect()}
fn network_root_unchanged(snapshot:&[(std::path::PathBuf,u64,Vec<u8>)]){for(p,inode,bytes)in snapshot{assert_eq!(fs::metadata(p).unwrap().ino(),*inode);assert_eq!(fs::read(p).unwrap(),*bytes);}}

#[test]#[ignore="isolated Root full flow and independent third job"]
fn macos_network_job_root_full_flow_and_retry_release_locks_before_each_root_exchange(){
    let f=co_fixture();bp_oracle_paths(&f);let manager=StartManager::new(&f);
    for _ in 0..2{finish_fixture_run(&manager,&preparation_input(false),false,CoCtl::default(),FlowChecks::default(),||Ok((ACCOUNT,MACHINE.into()))).unwrap();}
    assert_eq!(manager.root.calls.get(),1);assert_eq!(manager.root.probes.get(),2);assert_eq!(*manager.calls.borrow(),StartJob::ALL);
    let snapshot=network_root_snapshot(&f);start_fixture_run(&manager,||Ok((ACCOUNT,MACHINE.into()))).unwrap();
    assert_eq!(manager.root.calls.get(),1);assert_eq!(manager.root.probes.get(),3);network_root_unchanged(&snapshot);
    let paths=network_job_paths(&f);for p in paths{assert_eq!(fs::metadata(&p).unwrap().mode()&0o7777,if p.extension().is_some_and(|x|x=="plist"){0o644}else{0o600});}
    launchd_reader(&f).unwrap();
}
#[test]#[ignore="isolated Root uncertain bootstrap is probe-only"]
fn macos_network_job_root_uncertain_bootstrap_never_repeats_effect(){
    let f=start_fixture(true);let manager=StartManager::new(&f);manager.root.uncertain.set(true);
    assert!(start_fixture_run(&manager,||Ok((ACCOUNT,MACHINE.into()))).is_err());
    assert_eq!(manager.root.calls.get(),1);assert!(!f.installation().join("network-start.accepted.json").exists());
    start_fixture_run(&manager,||Ok((ACCOUNT,MACHINE.into()))).unwrap();
    assert_eq!(manager.root.calls.get(),1);assert_eq!(manager.root.probes.get(),1);
    assert!(!f.installation().join("network-start.accepted.json").exists());assert!(f.installation().join("network-start.ready.json").exists());
}
#[test]#[ignore="isolated Root post-IPC original witness check"]
fn macos_network_job_root_same_bytes_replacement_during_readiness_is_refused(){
    for name in ["network-job.published.json","installation-preparation.complete.json","service-launchd.intent.json","provision.json"]{
        let f=start_fixture(true);let manager=StartManager::new(&f);let path=f.installation().join(name);
        *manager.root.hook.borrow_mut()=Some(Box::new(move||{let bytes=fs::read(&path).unwrap();fs::rename(&path,path.with_extension("old")).unwrap();fs::write(&path,bytes).unwrap();fs::set_permissions(path,fs::Permissions::from_mode(0o600)).unwrap();}));
        assert!(start_fixture_run(&manager,||Ok((ACCOUNT,MACHINE.into()))).is_err(),"{name}");
        assert_eq!(manager.root.calls.get(),1);assert_eq!(manager.root.probes.get(),1);assert!(!f.installation().join("network-start.ready.json").exists());
    }
}
#[test]#[ignore="isolated Root refuses approval and host change before effect"]
fn macos_network_job_root_approval_and_changed_host_never_bootstrap(){
    for mode in 0..3{
        let f=start_fixture(true);let manager=StartManager::new(&f);
        match mode{0=>manager.root.approval.set(true),1=>manager.root.wrong_machine.set(true),_=>manager.root.wrong_boot.set(true)};
        assert!(start_fixture_run(&manager,||Ok((ACCOUNT,MACHINE.into()))).is_err());assert_eq!(manager.root.calls.get(),0);
        assert!(!f.installation().join("network-start.intent.json").exists());
    }
}
#[test]#[ignore="isolated Root refuses replacement discovery inode on retry"]
fn macos_network_job_root_recreated_discovery_file_is_not_adopted(){
    let f=start_fixture(true);let manager=StartManager::new(&f);start_fixture_run(&manager,||Ok((ACCOUNT,MACHINE.into()))).unwrap();
    let p=launchd_path(&f).join(crate::proxy::service_jobs::CoordinatorJob::names().1);let bytes=fs::read(&p).unwrap();fs::rename(&p,p.with_extension("old")).unwrap();
    fs::write(&p,&bytes).unwrap();fs::set_permissions(&p,fs::Permissions::from_mode(0o644)).unwrap();
    assert!(start_fixture_run(&manager,||Ok((ACCOUNT,MACHINE.into()))).is_err());assert_eq!(manager.root.calls.get(),1);assert_eq!(fs::read(p).unwrap(),bytes);
}
#[test]#[ignore="isolated Root refuses unrelated stage without deleting it"]
fn macos_network_job_root_unjournaled_stage_symlink_and_final_are_preserved(){
    for kind in 0..3{
        let f=start_fixture(true);let manager=StartManager::new(&f);let(stage,final_name)=crate::proxy::service_jobs::CoordinatorJob::names();
        let p=launchd_path(&f).join(if kind==2{final_name}else{stage});
        if kind==1{symlink("missing",&p).unwrap();}else{fs::write(&p,b"foreign").unwrap();}
        assert!(start_fixture_run(&manager,||Ok((ACCOUNT,MACHINE.into()))).is_err());assert!(fs::symlink_metadata(&p).is_ok());
        assert!(!f.installation().join("network-job.intent.json").exists());assert_eq!(manager.root.calls.get(),0);
    }
}
#[test]#[ignore="isolated Root retirement does not withdraw the coordinator"]
fn macos_network_job_root_two_job_retirement_preserves_root_for_app_withdrawal(){
    let f=retire_fixture();let start=StartManager::new(&f);start.root.enabled.set(true);
    // The fixture's legacy jobs were already started; authorize their retry.
    for auth in &start.authorization{auth.set(StartAuthorization::Enabled);}
    start_fixture_run(&start,||Ok((ACCOUNT,MACHINE.into()))).unwrap();let before=network_root_snapshot(&f);
    let manager=RetireManager::new();retire_run(&f,&manager).unwrap();network_root_unchanged(&before);
    assert!(start_fixture_run(&start,||Ok((ACCOUNT,MACHINE.into()))).is_err());
}

#[test]#[ignore="isolated Root last callback retains bootstrap acceptance inode"]
fn macos_network_job_root_final_callback_cannot_replace_bootstrap_acceptance(){
    let f=start_fixture(true);let manager=StartManager::new(&f);let path=f.installation().join("network-start.accepted.json");
    let changed=std::rc::Rc::new(Cell::new(false));let observed=changed.clone();
    *manager.root.after_ready.borrow_mut()=Some(Box::new(move||{let bytes=fs::read(&path).unwrap();let inode=fs::metadata(&path).unwrap().ino();
        fs::rename(&path,path.with_extension("old")).unwrap();fs::write(&path,bytes).unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o600)).unwrap();
        assert_ne!(fs::metadata(path).unwrap().ino(),inode);observed.set(true);
    }));
    assert!(start_fixture_run(&manager,||Ok((ACCOUNT,MACHINE.into()))).is_err());assert!(changed.get());
    assert_eq!(manager.root.calls.get(),1);assert_eq!(manager.root.probes.get(),1);
}

#[test]#[ignore="isolated Root recovery requires durable original inode witness"]
fn macos_network_job_root_publication_crash_boundaries_resume_only_proven_files(){
    for point in [files::Fault::NetworkJobIntent,files::Fault::NetworkJobStaged,files::Fault::NetworkJobPrepared,files::Fault::NetworkJobPromoted,files::Fault::NetworkJobPublished]{
        let f=start_fixture(true);let manager=StartManager::new(&f);files::inject(point);
        assert!(start_fixture_run(&manager,||Ok((ACCOUNT,MACHINE.into()))).is_err());assert_eq!(manager.root.calls.get(),0);assert!(files::fault_consumed());
        let(stage,final_name)=crate::proxy::service_jobs::CoordinatorJob::names();
        let current=if launchd_path(&f).join(stage).exists(){Some(launchd_path(&f).join(stage))}else if launchd_path(&f).join(final_name).exists(){Some(launchd_path(&f).join(final_name))}else{None};
        let original=current.map(|p|{let inode=fs::metadata(&p).unwrap().ino();let bytes=fs::read(&p).unwrap();(p,inode,bytes)});
        let result=start_fixture_run(&manager,||Ok((ACCOUNT,MACHINE.into())));
        if point==files::Fault::NetworkJobStaged{
            assert!(result.is_err());let(p,inode,bytes)=original.unwrap();assert_eq!(fs::metadata(&p).unwrap().ino(),inode);assert_eq!(fs::read(p).unwrap(),bytes);assert_eq!(manager.root.calls.get(),0);
        }else{
            result.unwrap();assert_eq!(manager.root.calls.get(),1);
            if let Some((_,inode,bytes))=original{let final_path=launchd_path(&f).join(final_name);assert_eq!(fs::metadata(&final_path).unwrap().ino(),inode);assert_eq!(fs::read(final_path).unwrap(),bytes);}
        }
    }
}
#[test]#[ignore="isolated Root Pending retains absence of launchctl acceptance"]
fn macos_network_job_root_pending_cannot_adopt_new_acceptance_from_readiness_callback(){
    let f=start_fixture(true);let manager=StartManager::new(&f);manager.root.uncertain.set(true);
    assert!(start_fixture_run(&manager,||Ok((ACCOUNT,MACHINE.into()))).is_err());let path=f.installation().join("network-start.accepted.json");
    *manager.root.hook.borrow_mut()=Some(Box::new(move||{fs::write(&path,b"{}").unwrap();fs::set_permissions(path,fs::Permissions::from_mode(0o600)).unwrap();}));
    assert!(start_fixture_run(&manager,||Ok((ACCOUNT,MACHINE.into()))).is_err());assert_eq!(manager.root.calls.get(),1);assert_eq!(manager.root.probes.get(),1);
    assert!(!f.installation().join("network-start.ready.json").exists());
}

#[test]#[ignore="isolated Root startup lock never repairs foreign metadata"]
fn macos_network_job_root_start_lock_has_live_lease_exclusive_ownership_and_no_repair(){
    let f=co_fixture();let root=RootDirectory::fixture(&f.installation(),true).unwrap();let path=f.installation().join("network-coordinator-start.lock");
    assert!(files::network_job::Lock::acquire(&root,&||Err(refused())).is_err());assert!(!path.exists());
    let lock=files::network_job::Lock::acquire(&root,&||Ok(())).unwrap();let inode=fs::metadata(&path).unwrap().ino();
    assert_eq!(fs::metadata(&path).unwrap().gid(),0);assert_eq!(fs::metadata(&path).unwrap().mode()&0o7777,0o600);
    assert!(files::network_job::Lock::acquire(&root,&||Ok(())).is_err());lock.close().unwrap();
    files::network_job::Lock::acquire(&root,&||Ok(())).unwrap().close().unwrap();assert_eq!(fs::metadata(&path).unwrap().ino(),inode);
    let file=std::fs::File::open(&path).unwrap();assert_eq!(unsafe{libc::fchown(std::os::fd::AsRawFd::as_raw_fd(&file),!0 as libc::uid_t,80)},0);
    assert!(files::network_job::Lock::acquire(&root,&||Ok(())).is_err());assert_eq!(fs::metadata(&path).unwrap().gid(),80);assert_eq!(fs::metadata(path).unwrap().ino(),inode);
}
