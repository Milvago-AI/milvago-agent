const SELECTOR_REPAIR:&str="generation.selection-repair.json";
const SELECTOR_RECEIPT:&str="generation.selection.json";
fn selector_gap(f:&Fixture,manager:&impl coordinator_freeze::Manager,control:std::rc::Rc<NetworkRootCtl>,clock:&QuotaClock)->ng::Plan{
    files::inject(files::Fault::GenerationHeadCreated);
    assert!(migration_run_clock(f,manager,control,clock).is_err());assert!(files::fault_consumed());
    let root=RootDirectory::fixture(&f.installation(),true).unwrap();let stage=ng::Staging::reopen(&root).unwrap();let plan=stage.plan().clone();stage.close().unwrap();root.close().unwrap();plan
}
fn selector_repair_run(f:&Fixture,manager:&impl coordinator_freeze::Manager,control:std::rc::Rc<NetworkRootCtl>,clock:&QuotaClock)->Result<()>{
    let source=f.source()?;let budget=BootstrapBudget::from_started(source.started,std::time::Duration::from_secs(10))?;
    let start=Box::new(GenerationStartManager{inner:NetworkRootManager{path:f.path().to_path_buf(),boot:std::rc::Rc::new(Cell::new(manager.boot_session()?)),control},scope:None});
    coordinator_freeze::repair(source,launchd_directory(f),budget,manager,clock,start)
}
#[test]#[ignore="isolated administrative repair binds an orphan without changing its bytes or the quota"]
fn macos_network_job_root_generation_repair_is_explicit_and_preserves(){
    for legacy in [false,true]{
        let f=metadata_fixture();if legacy{historical_freeze_fixture(&f,1);}let manager=FreezeManager::new(&f);let control=std::rc::Rc::new(NetworkRootCtl::default());let clock=QuotaClock::new();
        let plan=selector_gap(&f,&manager,control.clone(),&clock);let scope=f.installation().join(ng::STORE).join(plan.id.to_string());
        let head=f.installation().join(ng::CURRENT_STAGE);let inode=fs::metadata(&head).unwrap().ino();let bytes=fs::read(&head).unwrap();let quota=fs::read(f.installation().join(dq::CURRENT)).unwrap();
        assert!(migration_run_clock(&f,&manager,control.clone(),&clock).is_err(),"SELECTOR_REPAIR_MUST_BE_EXPLICIT");assert!(!scope.join(SELECTOR_REPAIR).exists());
        assert!(selector_repair_run(&f,&manager,control.clone(),&clock).is_ok(),"SELECTOR_EXPLICIT_REPAIR_MUST_COMPLETE");
        let current=f.installation().join(ng::CURRENT);assert_eq!(fs::metadata(&current).unwrap().ino(),inode);assert_eq!(fs::read(&current).unwrap(),bytes);
        assert_eq!(fs::read(f.installation().join(dq::CURRENT)).unwrap(),quota);assert_eq!(manager.calls.get(),1);assert_eq!(control.calls.get(),1);
        let receipt:serde_json::Value=serde_json::from_slice(&fs::read(scope.join(SELECTOR_RECEIPT)).unwrap()).unwrap();assert_eq!(receipt["schema"],2);assert!(receipt["repair"].is_object());
        assert!(scope.join(SELECTOR_REPAIR).is_file());selector_repair_run(&f,&manager,control.clone(),&clock).unwrap();migration_run_clock(&f,&manager,control.clone(),&clock).unwrap();
        assert_eq!(control.calls.get(),1);assert_eq!(control.probes.get(),3);assert_eq!(fs::read(f.installation().join(dq::CURRENT)).unwrap(),quota);
    }
}
#[test]#[ignore="isolated repair restarts only from its own durable journal or completed receipt"]
fn macos_network_job_root_generation_repair_retries_durable_boundaries(){
    for fault in [files::Fault::GenerationRepairIntent,files::Fault::GenerationRepairReceipt]{
        let f=metadata_fixture();let manager=FreezeManager::new(&f);let control=std::rc::Rc::new(NetworkRootCtl::default());let clock=QuotaClock::new();let plan=selector_gap(&f,&manager,control.clone(),&clock);
        let scope=f.installation().join(ng::STORE).join(plan.id.to_string());let quota=fs::read(f.installation().join(dq::CURRENT)).unwrap();
        files::inject(fault);assert!(selector_repair_run(&f,&manager,control.clone(),&clock).is_err());assert!(files::fault_consumed());
        let journal=scope.join(SELECTOR_REPAIR);let before=(fs::metadata(&journal).unwrap().ino(),fs::read(&journal).unwrap());
        assert!(selector_repair_run(&f,&manager,control.clone(),&clock).is_ok(),"SELECTOR_REPAIR_RETRY_MUST_COMPLETE {fault:?}");
        assert_eq!((fs::metadata(&journal).unwrap().ino(),fs::read(&journal).unwrap()),before);assert_eq!(fs::read(f.installation().join(dq::CURRENT)).unwrap(),quota);assert_eq!(control.calls.get(),1);
    }
}
#[test]#[ignore="isolated repair retains staged head and publication records across observers"]
fn macos_network_job_root_generation_repair_keeps_original_capture(){
    for name in [ng::CURRENT_STAGE,ng::PREPARED,ng::PUBLISHED]{
        let f=metadata_fixture();let manager=FreezeManager::new(&f);let control=std::rc::Rc::new(NetworkRootCtl::default());let clock=QuotaClock::new();let plan=selector_gap(&f,&manager,control.clone(),&clock);
        let scope=f.installation().join(ng::STORE).join(plan.id.to_string());let path=if name==ng::CURRENT_STAGE{f.installation().join(name)}else{scope.join(name)};
        let at=manager.inspections.get()+1;*manager.inspect_hook.borrow_mut()=Some((at,Box::new(move||replace_root_record(&path))));
        assert!(selector_repair_run(&f,&manager,control.clone(),&clock).is_err(),"SELECTOR_REPAIR_ORIGINAL_REQUIRED {name}");assert!(!scope.join(SELECTOR_REPAIR).exists());assert_eq!(control.calls.get(),0);
    }
}
#[test]#[ignore="isolated repair requires fresh stopped predecessor observations before writing"]
fn macos_network_job_root_generation_repair_requires_predecessor_absence(){
    let f=metadata_fixture();let manager=FreezeManager::new(&f);let control=std::rc::Rc::new(NetworkRootCtl::default());let clock=QuotaClock::new();let plan=selector_gap(&f,&manager,control.clone(),&clock);
    let scope=f.installation().join(ng::STORE).join(plan.id.to_string());manager.loaded.set(true);
    assert!(selector_repair_run(&f,&manager,control.clone(),&clock).is_err(),"SELECTOR_REPAIR_ABSENCE_REQUIRED");assert!(!scope.join(SELECTOR_REPAIR).exists());assert!(!scope.join(SELECTOR_RECEIPT).exists());assert_eq!(control.calls.get(),0);
}
#[test]#[ignore="isolated repair refuses missing, partial or foreign proof states"]
fn macos_network_job_root_generation_repair_refuses_ambiguous_inputs(){
    for kind in 0..5{
        let f=metadata_fixture();let manager=FreezeManager::new(&f);let control=std::rc::Rc::new(NetworkRootCtl::default());let clock=QuotaClock::new();let plan=selector_gap(&f,&manager,control.clone(),&clock);
        let scope=f.installation().join(ng::STORE).join(plan.id.to_string());let head=f.installation().join(ng::CURRENT_STAGE);let quota=fs::read(f.installation().join(dq::CURRENT)).unwrap();
        match kind{
            0=>fs::write(&head,b"\x89PNG\r\n").unwrap(),
            1=>{fs::write(scope.join(SELECTOR_REPAIR),b"{").unwrap();fs::set_permissions(scope.join(SELECTOR_REPAIR),fs::Permissions::from_mode(0o600)).unwrap();},
            2=>{fs::write(scope.join(SELECTOR_RECEIPT),b"{").unwrap();fs::set_permissions(scope.join(SELECTOR_RECEIPT),fs::Permissions::from_mode(0o600)).unwrap();},
            3=>fs::remove_file(launchd_path(&f).join(crate::proxy::service_jobs::CoordinatorJob::names().1)).unwrap(),
            _=>{let other=f.installation().join("orphan-backup");fs::rename(&head,&other).unwrap();std::os::unix::fs::symlink(&other,&head).unwrap();},
        }
        assert!(selector_repair_run(&f,&manager,control.clone(),&clock).is_err(),"SELECTOR_REPAIR_CLOSED_INPUT_REQUIRED {kind}");assert_eq!(control.calls.get(),0);assert_eq!(fs::read(f.installation().join(dq::CURRENT)).unwrap(),quota);
    }
}
#[test]#[ignore="isolated repaired selector keeps its repair journal through actual startup"]
fn macos_network_job_root_generation_repair_journal_survives_startup(){
    let f=metadata_fixture();let manager=FreezeManager::new(&f);let control=std::rc::Rc::new(NetworkRootCtl::default());let clock=QuotaClock::new();let plan=selector_gap(&f,&manager,control.clone(),&clock);
    let path=f.installation().join(ng::STORE).join(plan.id.to_string()).join(SELECTOR_REPAIR);
    *control.hook.borrow_mut()=Some(Box::new(move||replace_root_record(&path)));
    assert!(selector_repair_run(&f,&manager,control.clone(),&clock).is_err(),"SELECTOR_REPAIR_JOURNAL_MUST_SURVIVE_STARTUP");assert_eq!(control.calls.get(),1);assert_eq!(control.probes.get(),1);
}
#[test]#[ignore="isolated explicit repair recovers the existing quota transaction without scanning"]
fn macos_network_job_root_generation_repair_preserves_pending_quota(){
    let f=metadata_fixture();let manager=FreezeManager::new(&f);let control=std::rc::Rc::new(NetworkRootCtl::default());let clock=QuotaClock::new();let plan=selector_gap(&f,&manager,control.clone(),&clock);
    pending_quota_request(&f,&plan,&clock);let marker=fs::read(f.installation().join(dq::MARKER)).unwrap();
    selector_repair_run(&f,&manager,control.clone(),&clock).unwrap();assert!(!f.installation().join(dq::REQUEST).exists());assert_eq!(fs::read(f.installation().join(dq::MARKER)).unwrap(),marker);assert_eq!(control.calls.get(),1);
}
#[test]#[ignore="isolated cold readers require the same repair journal inode named by the receipt"]
fn macos_network_job_root_generation_repair_cold_journal_binding(){
    for missing in [false,true]{
        let f=metadata_fixture();let manager=FreezeManager::new(&f);let control=std::rc::Rc::new(NetworkRootCtl::default());let clock=QuotaClock::new();let plan=selector_gap(&f,&manager,control.clone(),&clock);
        selector_repair_run(&f,&manager,control.clone(),&clock).unwrap();let path=f.installation().join(ng::STORE).join(plan.id.to_string()).join(SELECTOR_REPAIR);
        if missing{fs::remove_file(&path).unwrap();}else{replace_root_record(&path);}
        let root=RootDirectory::fixture(&f.installation(),true).unwrap();assert!(ng::VerifiedSelection::open(&root).is_err(),"SELECTOR_REPAIR_COLD_JOURNAL_REQUIRED");root.close().unwrap();
        assert!(migration_run_clock(&f,&manager,control.clone(),&clock).is_err());assert_eq!(control.calls.get(),1);
    }
}
#[test]#[ignore="isolated repair retains and archives the exact selected predecessor"]
fn macos_network_job_root_generation_repair_generation_predecessor(){
    for replace in [false,true]{
        let(f,first,previous)=generation_for_freeze(false);generation_freeze_run(&f,&previous).unwrap();
        let old=f.installation().join(ng::CURRENT);let original=(fs::metadata(&old).unwrap().ino(),fs::read(&old).unwrap());
        let i=f.identity().unwrap();let global=launchd_directory(&f);let mut journal=publisher_journal(&f,&i,&global);let plan=journal.generation_plan(&i,&global).unwrap();let clock=QuotaClock::new();
        files::inject(files::Fault::GenerationHeadCreated);assert!(ng::publish_successor(&i,&global,&mut journal,plan.clone(),&clock,&||i.check(),||Ok(())).is_err());assert!(files::fault_consumed());
        journal.close().unwrap();global.close().unwrap();i.finish().unwrap();
        let manager=FreezeManager::new(&f);manager.loaded.set(false);let control=std::rc::Rc::new(NetworkRootCtl::default());
        let scope=f.installation().join(ng::STORE).join(plan.id.to_string());let quota=fs::read(f.installation().join(dq::CURRENT)).unwrap();
        if replace{
            *manager.inspect_hook.borrow_mut()=Some((1,Box::new(move||replace_root_record(&old))));
            assert!(selector_repair_run(&f,&manager,control.clone(),&clock).is_err(),"SELECTOR_REPAIR_PREDECESSOR_ORIGINAL_REQUIRED");assert!(!scope.join(SELECTOR_REPAIR).exists());assert_eq!(control.calls.get(),0);
        }else{
            assert!(selector_repair_run(&f,&manager,control.clone(),&clock).is_ok(),"SELECTOR_REPAIR_PREDECESSOR_MUST_RESUME");
            let root=RootDirectory::fixture(&f.installation(),true).unwrap();let selected=ng::VerifiedSelection::open(&root).unwrap();assert_eq!(selected.plan().id,plan.id);assert_eq!(selected.plan().sequence,2);selected.close().unwrap();root.close().unwrap();
            let archived=f.installation().join(ng::STORE).join(first.id.to_string()).join(ng::CURRENT);assert_eq!((fs::metadata(&archived).unwrap().ino(),fs::read(&archived).unwrap()),original);assert_eq!(control.calls.get(),1);
        }assert_eq!(fs::read(f.installation().join(dq::CURRENT)).unwrap(),quota);
    }
}
#[test]#[ignore="isolated historical generation readers retain the repaired selector journal"]
fn macos_network_job_root_generation_repair_historical_journal_binding(){
    let f=metadata_fixture();let manager=FreezeManager::new(&f);let control=std::rc::Rc::new(NetworkRootCtl::default());let clock=QuotaClock::new();let first=selector_gap(&f,&manager,control.clone(),&clock);
    selector_repair_run(&f,&manager,control,&clock).unwrap();let scope=f.installation().join(ng::STORE).join(first.id.to_string());
    let stop=GenerationFreezeManager{inner:FreezeManager::new(&f),scope:scope.clone()};generation_freeze_run(&f,&stop).unwrap();
    let i=f.identity().unwrap();let global=launchd_directory(&f);let mut journal=publisher_journal(&f,&i,&global);let plan=journal.generation_plan(&i,&global).unwrap();
    let held=ng::publish_successor(&i,&global,&mut journal,plan,&clock,&||i.check(),||Ok(())).unwrap();held.finish(&i.installation,&global).unwrap().close().unwrap();
    journal.close().unwrap();global.close().unwrap();i.finish().unwrap();
    let root=RootDirectory::fixture(&f.installation(),true).unwrap();let selected=ng::VerifiedSelection::open(&root).unwrap();assert_eq!(selected.plan().sequence,2);
    replace_root_record(&scope.join(SELECTOR_REPAIR));assert!(selected.check(&root).is_err(),"SELECTOR_REPAIR_HISTORY_JOURNAL_REQUIRED");selected.close().unwrap();
    assert!(ng::VerifiedSelection::open(&root).is_err());root.close().unwrap();
}
