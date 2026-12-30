struct ParentRetirement<'a>{
    f:&'a Fixture,retire:RetireManager<'a>,freeze:FreezeManager,inspector:CoordinatorInspector,
    live:Cell<bool>,polls:Cell<usize>,absence:Cell<usize>,fail:Cell<u8>,owners:Vec<(u32,u8)>,ticket:Cell<uuid::Uuid>,pins:lifecycle_wire::Pins,
}
impl<'a> ParentRetirement<'a>{
    fn new(f:&'a Fixture)->Self{
        let retire=RetireManager::new();let freeze=FreezeManager::new(f);freeze.boot.set(retire.boot.get());
        let identity=f.identity().unwrap();let pins=network_coordinator::pins(&identity.runtime_binding.lifecycle_peers().unwrap(),network_lifecycle::Context::capture(&identity).unwrap()).unwrap();identity.finish().unwrap();
        Self{f,retire,freeze,inspector:CoordinatorInspector::new(),live:Cell::new(true),polls:Cell::new(0),absence:Cell::new(0),fail:Cell::new(0),owners:vec![(501,5)],ticket:Cell::new(uuid::Uuid::new_v4()),pins}
    }
}
impl retirement::Manager for ParentRetirement<'_>{
    fn boot_session(&self)->Result<uuid::Uuid>{retirement::Manager::boot_session(&self.retire)}
    fn unregister(&self,job:StartJob,check:&dyn Fn()->Result<()>)->Result<()>{retirement::Manager::unregister(&self.retire,job,check)}
    fn service_processes_absent(&self,uid:u32,check:&dyn Fn()->Result<()>)->Result<()>{retirement::Manager::service_processes_absent(&self.retire,uid,check)}
}
impl coordinator_freeze::Manager for ParentRetirement<'_>{
    fn lease(&self)->Result<()>{coordinator_freeze::Manager::lease(&self.freeze)}
    fn boot_session(&self)->Result<uuid::Uuid>{coordinator_freeze::Manager::boot_session(&self.freeze)}
    fn observe(&self,uid:u32)->Result<(Account,String)>{coordinator_freeze::Manager::observe(&self.freeze,uid)}
    fn inspect(&self,e:&milvago_macos_artifact_identity::ExpectedInstalledBinary)->Result<()>{coordinator_freeze::Manager::inspect(&self.freeze,e)}
    fn loaded(&self,p:&lifecycle_wire::Pins,d:Instant)->Result<bool>{coordinator_freeze::Manager::loaded(&self.freeze,p,d)}
    fn unregister(&self,c:&dyn Fn()->Result<()>)->Result<()>{coordinator_freeze::Manager::unregister(&self.freeze,c)}
    fn processes(&self,p:&lifecycle_wire::Pins,u:u32,d:Instant,c:&dyn Fn()->Result<()>)->Result<[u8;32]>{coordinator_freeze::Manager::processes(&self.freeze,p,u,d,c)}
}
impl release_retirement::Driver for ParentRetirement<'_>{
    fn update_apps(&self, _: &Identity, pins: &lifecycle_wire::Pins, deadline: Instant) -> Result<Vec<(u32, uuid::Uuid)>> {
        assert_eq!(pins, &self.pins);
        assert!(Instant::now() < deadline);
        assert!(self.retire.calls.borrow().is_empty());
        assert!(!retire_marker(self.f).exists());
        if self.fail.get() == 10 { self.live.set(false); }
        if self.fail.get() == 11 { return Err(refused()); }
        Ok(self.owners.iter().map(|&(uid, byte)| (uid, uuid::Uuid::from_bytes([byte; 16]))).collect())
    }
    fn guard(&self)->Result<()>{if self.live.get(){Ok(())}else{Err(refused())}}
    fn poll(&self,relay:&retirement_relay::Retained<'_>,check:&dyn Fn()->Result<()>)->Result<bool>{
        use lifecycle_wire::Kind;check()?;let phase=self.polls.get();
        if self.fail.get()==3&&phase==2{return Err(refused());}
        if self.fail.get()==8&&phase==0{retire_replace(&self.f.registration().join("state.key"));return check().map(|_|false);}
        // Model the longest successful App path, including both registry queries,
        // stopping the connection, removing preferences and deactivating the provider.
        let actions = [Kind::Retire, Kind::Validate, Kind::Validate, Kind::Validate,
            Kind::Validate, Kind::Validate, Kind::ObserveRetirement];
        let per_owner = actions.len() * 2;
        let (owner, guid) = *self.owners.get(phase / per_owner).ok_or_else(refused)?;
        coordinator_owner(&self.inspector, owner, guid);
        let step = phase % per_owner;
        if phase > 0 && step == 0 { self.ticket.set(uuid::Uuid::new_v4()); }
        let kind = if step.is_multiple_of(2) { Kind::Authenticate } else { actions[step / 2] };
        let client=relay_client(self.f,retained_retirement_request(&self.inspector,kind,(!matches!(kind,Kind::Authenticate)).then_some(self.ticket.get())),self.pins.clone());
        relay_poll(relay,&self.retire,&self.inspector,check,&|_,_|Ok(()))?;client.join().unwrap()?;
        self.polls.set(phase+1);retained_retirement_locks(self.f,true);
        if self.fail.get()==7&&phase==1{self.live.set(false);}
        check()?;Ok(true)
    }
    fn providers_absent(&self,_:&lifecycle_wire::Pins,_:BootstrapBudget,check:&dyn Fn()->Result<()>)->Result<()>{
        check()?;let n=self.absence.get()+1;self.absence.set(n);
        if self.fail.get()==1&&n==1||self.fail.get()==2&&n==2{return Err(refused());}
        if self.fail.get()==9&&n==1{self.retire.boot.set(uuid::Uuid::new_v4());self.freeze.boot.set(self.retire.boot.get());}
        if n==1{assert_eq!(self.freeze.calls.get(),0);assert!(self.f.installation().join(files::retirement_relay::NAME).exists());}
        else{assert_eq!(self.freeze.calls.get(),1);assert!(!self.f.installation().join(files::retirement_relay::NAME).exists());}
        check()
    }
}
fn parent_retirement_fixture()->(Fixture,files::release_store::Parts){let(f,parts,_)=release_store_fixture();prepare_executable(&f,parts).unwrap();(f,parts)}
fn parent_retirement_hold(f:&Fixture,parts:files::release_store::Parts)->release_staging::Retained{
    retain_release(f,f.source().unwrap(),parts,&mut|_,_,_,_,_,_,_|Ok(())).unwrap()
}
fn parent_retirement_originals(f:&Fixture)->Vec<(std::path::PathBuf,u64,Vec<u8>)>{
    [f.path().join("runtime.json"),f.installation().join("runtime-bootstrap.json"),f.registration().join("state.key"),f.registration().join("state.bin"),
        launchd_path(f).join(crate::proxy::service_launchd::names()[0].1),launchd_path(f).join(crate::proxy::service_launchd::names()[1].1)]
        .into_iter().map(|p|{let inode=fs::metadata(&p).unwrap().ino();let bytes=fs::read(&p).unwrap();(p,inode,bytes)}).collect()
}
fn parent_retirement_unchanged(before:&[(std::path::PathBuf,u64,Vec<u8>)]){for(p,inode,bytes)in before{assert_eq!(fs::metadata(p).unwrap().ino(),*inode);assert_eq!(&fs::read(p).unwrap(),bytes);}}
#[test]
#[ignore = "isolated failed App preflight preserves the running installation and allows another admission"]
fn macos_release_retirement_root_parent_preserves_services_on_app_preflight_failure() {
    for failure in [0, 10, 11, 12, 13] {
        let (f, parts) = parent_retirement_fixture();
        let mut driver = ParentRetirement::new(&f);
        driver.fail.set(failure);
        if failure == 0 { driver.owners.clear(); }
        if failure == 12 {
            coordinator_owner(&driver.inspector, 501, 6);
            coordinator_activate_owner(&f, &driver.retire, &driver.inspector);
        }
        if failure == 13 {
            driver.owners = vec![(501, 5), (502, 6), (503, 7), (504, 8), (505, 9)];
            for &(uid, guid) in &driver.owners {
                coordinator_owner(&driver.inspector, uid, guid);
                coordinator_activate_owner(&f, &driver.retire, &driver.inspector);
            }
        }
        let before = parent_retirement_originals(&f);
        let journal = fs::read(lifecycle_path(&f, false)).ok();
        let held = parent_retirement_hold(&f, parts);
        assert!(held.retire(launchd_directory(&f), &driver).is_err());
        assert!(driver.retire.calls.borrow().is_empty(), "case {failure}, {} relay calls", driver.polls.get());
        assert_eq!((driver.polls.get(), driver.freeze.calls.get()), (0, 0));
        assert!(!retire_marker(&f).exists());
        assert!(!f.installation().join(files::retirement_relay::NAME).exists());
        assert_eq!(fs::read(lifecycle_path(&f, false)).ok(), journal);
        parent_retirement_unchanged(&before);
        retained_retirement_locks(&f, false);
        f.source().unwrap().finish().unwrap();
    }
}
#[test]#[ignore="isolated actual retained old parent serves GUI retirement, closes relay, then freezes without replacing originals"]
fn macos_release_retirement_root_parent_runs_complete_pre_mutation_phase(){
    use std::os::fd::AsRawFd;let(f,parts)=parent_retirement_fixture();let before=parent_retirement_originals(&f);let driver=ParentRetirement::new(&f);let source=f.source().unwrap();let descriptors=[source._enrollment_lock.as_raw_fd(),source._state_lock.as_raw_fd()];let held=retain_release(&f,source,parts,&mut|_,_,_,_,_,_,_|Ok(())).unwrap();
    let retired=held.retire(launchd_directory(&f),&driver).unwrap();assert_eq!(driver.polls.get(),14);assert_eq!(driver.absence.get(),2);assert_eq!(driver.freeze.calls.get(),1);assert!(!driver.freeze.loaded.get());assert_eq!(*driver.retire.calls.borrow(),[StartJob::Maintenance,StartJob::Agent]);retained_retirement_locks(&f,true);assert!(!f.installation().join(files::retirement_relay::NAME).exists());parent_retirement_unchanged(&before);
    retired.phase(&||Ok(()),|identity,view,processes,lease|{view.check(&identity)?;view.close()?;assert_eq!(processes,[88;32]);assert_eq!([identity._enrollment_lock.as_raw_fd(),identity._state_lock.as_raw_fd()],descriptors);assert!(retained_retirement_state(&f,&identity).sealed());lease()?;identity.check()?;identity.finish()}).unwrap();retained_retirement_locks(&f,false);parent_retirement_unchanged(&before);assert!(f.source().is_err());f.identity().unwrap().finish().unwrap();
}
#[test]#[ignore="isolated actual old parent preserves multiple owner incarnations until each native request is observed"]
fn macos_release_retirement_root_parent_requires_all_known_owners(){
    let(f,parts)=parent_retirement_fixture();let mut driver=ParentRetirement::new(&f);driver.owners=vec![(501,5),(502,6),(503,7),(504,8)];
    for(uid,guid)in &driver.owners{coordinator_owner(&driver.inspector,*uid,*guid);coordinator_activate_owner(&f,&driver.retire,&driver.inspector);}
    let retired=parent_retirement_hold(&f,parts).retire(launchd_directory(&f),&driver).unwrap();assert_eq!(driver.polls.get(),56);assert_eq!(driver.absence.get(),2);retired.finish().unwrap();retained_retirement_locks(&f,false);
    let value:serde_json::Value=serde_json::from_slice(&fs::read(lifecycle_path(&f,false)).unwrap()).unwrap();assert_eq!(value["owners"]["known"],serde_json::json!([]));assert_eq!(value["owners"]["untracked_history"],false);assert_eq!(value["request"]["owner"]["uid"],504);
}
#[test]#[ignore="isolated an App observation cannot replace actual OS provider absence before sealing"]
fn macos_release_retirement_root_parent_requires_provider_registry_absence(){
    let(f,parts)=parent_retirement_fixture();let driver=ParentRetirement::new(&f);driver.fail.set(1);let before=parent_retirement_originals(&f);
    assert!(parent_retirement_hold(&f,parts).retire(launchd_directory(&f),&driver).is_err());assert_eq!(driver.freeze.calls.get(),0);assert_eq!(driver.absence.get(),1);assert!(!f.installation().join(files::retirement_relay::NAME).exists());retained_retirement_locks(&f,false);parent_retirement_unchanged(&before);
    let identity=f.identity().unwrap();let state=retained_retirement_state(&f,&identity);assert!(!state.sealed());state.require_retirement_observed(network_lifecycle::Context::capture(&identity).unwrap(),driver.retire.boot.get()).unwrap();identity.finish().unwrap();
}
#[test]#[ignore="isolated post-freeze provider failure leaves all fences and original files without Go data"]
fn macos_release_retirement_root_parent_preserves_fences_on_final_absence_failure(){
    let(f,parts)=parent_retirement_fixture();let driver=ParentRetirement::new(&f);driver.fail.set(2);let before=parent_retirement_originals(&f);
    assert!(parent_retirement_hold(&f,parts).retire(launchd_directory(&f),&driver).is_err());assert_eq!(driver.freeze.calls.get(),1);assert_eq!(driver.absence.get(),2);assert!(f.installation().join(freeze_files::FENCE).exists());assert!(retire_marker(&f).exists());parent_retirement_unchanged(&before);retained_retirement_locks(&f,false);
}
#[test]#[ignore="isolated a GUI failure keeps the exact pending ticket and refuses coordinator freeze"]
fn macos_release_retirement_root_parent_keeps_pending_gui_request(){
    let(f,parts)=parent_retirement_fixture();let driver=ParentRetirement::new(&f);driver.fail.set(3);
    assert!(parent_retirement_hold(&f,parts).retire(launchd_directory(&f),&driver).is_err());assert_eq!(driver.freeze.calls.get(),0);assert!(!f.installation().join(files::retirement_relay::NAME).exists());let value:serde_json::Value=serde_json::from_slice(&fs::read(lifecycle_path(&f,false)).unwrap()).unwrap();assert_eq!(value["request"]["phase"],"pending");assert_eq!(value["request"]["ticket"],driver.ticket.get().to_string());retained_retirement_locks(&f,false);
}
#[test]#[ignore="isolated failed original live-child guard cannot retire services or create a relay"]
fn macos_release_retirement_root_parent_refuses_failed_original_guard(){
    let(f,parts)=parent_retirement_fixture();let driver=ParentRetirement::new(&f);let held=parent_retirement_hold(&f,parts);driver.live.set(false);let before=parent_retirement_originals(&f);
    assert!(held.retire(launchd_directory(&f),&driver).is_err());assert!(driver.retire.calls.borrow().is_empty());assert_eq!(driver.polls.get(),0);assert!(!retire_marker(&f).exists());assert!(!f.installation().join(files::retirement_relay::NAME).exists());parent_retirement_unchanged(&before);retained_retirement_locks(&f,false);f.source().unwrap().finish().unwrap();
}
#[test]#[ignore="isolated loss of live successor ownership during GUI exchange cannot produce Go data"]
fn macos_release_retirement_root_parent_refuses_child_lease_loss_during_poll(){
    let(f,parts)=parent_retirement_fixture();let driver=ParentRetirement::new(&f);driver.fail.set(7);
    assert!(parent_retirement_hold(&f,parts).retire(launchd_directory(&f),&driver).is_err());assert!(!driver.live.get());assert_eq!(driver.freeze.calls.get(),0);assert!(!f.installation().join(files::retirement_relay::NAME).exists());let value:serde_json::Value=serde_json::from_slice(&fs::read(lifecycle_path(&f,false)).unwrap()).unwrap();assert_eq!(value["request"]["phase"],"pending");retained_retirement_locks(&f,false);
}
#[test]#[ignore="isolated original key inode substitution is preserved and refused by the parent phase"]
fn macos_release_retirement_root_parent_preserves_foreign_key_substitution(){
    let(f,parts)=parent_retirement_fixture();let driver=ParentRetirement::new(&f);driver.fail.set(8);let key=f.registration().join("state.key");let bytes=fs::read(&key).unwrap();let inode=fs::metadata(&key).unwrap().ino();
    assert!(parent_retirement_hold(&f,parts).retire(launchd_directory(&f),&driver).is_err());assert_ne!(fs::metadata(&key).unwrap().ino(),inode);assert_eq!(fs::read(&key).unwrap(),bytes);assert_eq!(driver.freeze.calls.get(),0);assert!(!f.installation().join(files::retirement_relay::NAME).exists());retained_retirement_locks(&f,false);
}
#[test]#[ignore="isolated current boot cannot change between App observation and administrative seal"]
fn macos_release_retirement_root_parent_refuses_boot_drift_before_seal(){
    let(f,parts)=parent_retirement_fixture();let driver=ParentRetirement::new(&f);driver.fail.set(9);
    assert!(parent_retirement_hold(&f,parts).retire(launchd_directory(&f),&driver).is_err());assert_eq!(driver.freeze.calls.get(),0);let identity=f.identity().unwrap();assert!(!retained_retirement_state(&f,&identity).sealed());identity.finish().unwrap();assert!(!f.installation().join(files::retirement_relay::NAME).exists());
}
#[test]#[ignore="isolated foreign staged lifecycle bytes survive failed full parent retirement"]
fn macos_release_retirement_root_parent_preserves_foreign_staged_journal(){
    let(f,parts)=parent_retirement_fixture();let driver=ParentRetirement::new(&f);let held=parent_retirement_hold(&f,parts);let path=lifecycle_path(&f,true);fs::write(&path,b"\x89PNG\r\n\x1a\n").unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o600)).unwrap();let inode=fs::metadata(&path).unwrap().ino();
    assert!(held.retire(launchd_directory(&f),&driver).is_err());assert_eq!(fs::read(&path).unwrap(),b"\x89PNG\r\n\x1a\n");assert_eq!(fs::metadata(&path).unwrap().ino(),inode);assert_eq!(driver.freeze.calls.get(),0);assert!(!f.installation().join(files::retirement_relay::NAME).exists());retained_retirement_locks(&f,false);
}
#[test]#[ignore="isolated failed post-retirement parent guard never enters successor mutation and closes original locks"]
fn macos_release_retirement_root_parent_phase_refuses_failed_guard(){
    let(f,parts)=parent_retirement_fixture();let driver=ParentRetirement::new(&f);let retired=parent_retirement_hold(&f,parts).retire(launchd_directory(&f),&driver).unwrap();let called=Cell::new(false);
    assert!(retired.phase(&||Err(refused()),|identity,view,_,_|{called.set(true);view.close()?;identity.finish()}).is_err());assert!(!called.get());retained_retirement_locks(&f,false);assert!(retire_marker(&f).exists());assert!(f.installation().join(freeze_files::FENCE).exists());
}
#[test]#[ignore="isolated a known foreign relay collision is refused before closing active policy or stopping any service"]
fn macos_release_retirement_root_parent_preserves_preexisting_relay_before_withdrawal(){
    let(f,parts)=parent_retirement_fixture();let driver=ParentRetirement::new(&f);let held=parent_retirement_hold(&f,parts);let path=f.installation().join(files::retirement_relay::NAME);fs::write(&path,b"foreign-preserve").unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o600)).unwrap();let inode=fs::metadata(&path).unwrap().ino();
    assert!(held.retire(launchd_directory(&f),&driver).is_err());assert_eq!(fs::read(&path).unwrap(),b"foreign-preserve");assert_eq!(fs::metadata(&path).unwrap().ino(),inode);assert!(driver.retire.calls.borrow().is_empty());assert!(!retire_marker(&f).exists());retained_retirement_locks(&f,false);fs::remove_file(&path).unwrap();f.source().unwrap().finish().unwrap();
}
