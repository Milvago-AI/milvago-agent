// Run only in the closed offline Root/service-UID fixture profile.
fn unpublish_ready() -> (Fixture, RetireManager<'static>) {
    let f = retire_fixture();
    let manager = RetireManager::new();
    retire_run(&f, &manager).unwrap();
    manager.calls.borrow_mut().clear();
    manager.process_calls.borrow_mut().clear();
    (f, manager)
}
fn unpublish_record(f: &Fixture, complete: bool) -> std::path::PathBuf {
    f.installation().join(if complete { "service-unpublish.complete.json" } else { "service-unpublish.intent.json" })
}
fn unpublish_payload(f: &Fixture, job: StartJob, private: bool) -> std::path::PathBuf {
    if private { f.installation().join(files::service_unpublish::private_name(job)) }
    else { launchd_path(f).join(crate::proxy::service_launchd::names()[job.index()].1) }
}
fn unpublish_observe(f: &Fixture, manager: &RetireManager<'_>, budget: BootstrapBudget,
    observe: impl FnMut() -> Result<(Account, String)>) -> Result<()> {
    struct Borrowed<'a, 'b>(&'a RetireManager<'b>);
    impl retirement::Manager for Borrowed<'_, '_> {
        fn boot_session(&self) -> Result<uuid::Uuid> { retirement::Manager::boot_session(self.0) }
        fn unregister(&self, job: StartJob, lease: &dyn Fn() -> Result<()>) -> Result<()> {
            retirement::Manager::unregister(self.0, job, lease)
        }
        fn service_processes_absent(&self, uid: u32, lease: &dyn Fn() -> Result<()>) -> Result<()> {
            retirement::Manager::service_processes_absent(self.0, uid, lease)
        }
    }
    unpublish::perform(f.identity()?, launchd_directory(f), budget, observe, Borrowed(manager))
}
fn unpublish_run(f: &Fixture, manager: &RetireManager<'_>) -> Result<()> {
    unpublish_observe(f, manager, BootstrapBudget::capture(std::time::Duration::from_secs(30))?, || Ok((ACCOUNT, MACHINE.into())))
}
fn unpublish_untouched(f: &Fixture) {
    for job in StartJob::ALL {
        assert!(unpublish_payload(f, job, false).exists());
        assert!(!unpublish_payload(f, job, true).exists());
    }
    assert!(!unpublish_record(f, false).exists());
    assert!(!unpublish_record(f, true).exists());
}
fn unpublish_origin(identity: &Identity, global: &RootDirectory) -> (crate::proxy::service_jobs::Bundle, files::service_launchd::Origin) {
    let pins = crate::proxy::runtime::read_client(identity.public.directory()).unwrap();
    let (team, _, _) = pins.agent().worker_parts();
    let bundle = crate::proxy::service_jobs::Bundle::new(pins.digest(), team, ACCOUNT.uid, ACCOUNT.gid).unwrap();
    let preparation = preparation::RetirementEvidence::capture(identity).unwrap();
    let origin = files::service_launchd::reopen_origin(&identity.public, &identity.installation, global,
        service_launchd::stamp(identity), preparation.as_ref().map_or([0;32], preparation::RetirementEvidence::witness), &bundle).unwrap();
    if let Some(preparation) = preparation { preparation.close().unwrap(); }
    (bundle, origin)
}

#[test] #[ignore = "isolated actual metadata withdrawal"]
fn macos_service_unpublish_root_moves_original_files_and_preserves_all_other_installation_records() {
    let (f, manager) = unpublish_ready();
    let snapshot: Vec<_> = finish_snapshot(&f).into_iter().filter(|(p, _, _)| !p.starts_with(launchd_path(&f))).collect();
    let originals: Vec<_> = StartJob::ALL.into_iter().map(|j| {
        let p = unpublish_payload(&f, j, false); let m = fs::metadata(&p).unwrap(); (j, m, fs::read(p).unwrap())
    }).collect();
    let retirement = fs::read(retire_done(&f)).unwrap();
    unpublish_run(&f, &manager).unwrap();
    preparation_retry_unchanged(&snapshot);
    assert_eq!(fs::read(retire_done(&f)).unwrap(), retirement);
    for (job, before, bytes) in originals {
        let path = unpublish_payload(&f, job, true); let after = fs::metadata(&path).unwrap();
        assert!(!unpublish_payload(&f, job, false).exists());
        assert_eq!((after.dev(), after.ino(), after.mtime(), after.mtime_nsec()), (before.dev(), before.ino(), before.mtime(), before.mtime_nsec()));
        assert_eq!((after.uid(), after.gid(), after.mode() & 0o7777, after.nlink()), (0, 0, 0o644, 1));
        assert_eq!(fs::read(path).unwrap(), bytes);
    }
    assert_eq!(fs::metadata(f.installation()).unwrap().mode() & 0o7777, 0o700);
    assert!(unpublish_record(&f, true).exists());
    assert!(manager.calls.borrow().is_empty() && manager.process_calls.borrow().is_empty());
    assert!(launchd_reader(&f).is_err()); // The original published-name reader stays strict.
}

#[test] #[ignore = "isolated retry keeps original journal and payload identities"]
fn macos_service_unpublish_root_completed_retry_is_readonly_with_fresh_observation() {
    let (f, manager) = unpublish_ready(); unpublish_run(&f, &manager).unwrap();
    let paths = [unpublish_record(&f, false), unpublish_record(&f, true), unpublish_payload(&f, StartJob::Agent, true), unpublish_payload(&f, StartJob::Maintenance, true)];
    let snapshot: Vec<_> = paths.into_iter().map(|p| {let m=fs::metadata(&p).unwrap(); {let bytes=fs::read(&p).unwrap(); (p,(m.dev(),m.ino()),bytes)}}).collect();
    let observed = Cell::new(0);
    unpublish_observe(&f, &manager, BootstrapBudget::capture(std::time::Duration::from_secs(30)).unwrap(), || {
        observed.set(observed.get()+1); Ok((ACCOUNT, MACHINE.into()))
    }).unwrap();
    assert!(observed.get()>2); preparation_retry_unchanged(&snapshot);
    assert!(manager.calls.borrow().is_empty() && manager.process_calls.borrow().is_empty());
}

#[test] #[ignore = "isolated crash at the durable intent boundary"]
fn macos_service_unpublish_root_intent_is_durable_before_any_move_and_retry_resumes() {
    let (f, manager) = unpublish_ready(); files::inject(files::Fault::UnpublishIntent);
    assert!(unpublish_run(&f, &manager).is_err()); assert!(files::fault_consumed());
    let m=fs::metadata(unpublish_record(&f,false)).unwrap();
    assert_eq!((m.uid(),m.gid(),m.mode()&0o7777),(0,0,0o600));
    for j in StartJob::ALL { assert!(unpublish_payload(&f,j,false).exists()); assert!(!unpublish_payload(&f,j,true).exists()); }
    assert!(!unpublish_record(&f,true).exists());
    unpublish_run(&f,&manager).unwrap(); assert_eq!(fs::metadata(unpublish_record(&f,false)).unwrap().ino(),m.ino());
}

#[test] #[ignore = "isolated interruption after the first exclusive rename"]
fn macos_service_unpublish_root_maintenance_moves_first_and_retry_preserves_its_original_inode() {
    let (f,manager)=unpublish_ready(); files::inject(files::Fault::UnpublishAfterRename);
    assert!(unpublish_run(&f,&manager).is_err()); assert!(files::fault_consumed());
    let p=unpublish_payload(&f,StartJob::Maintenance,true); let m=fs::metadata(&p).unwrap();
    assert!(!unpublish_payload(&f,StartJob::Maintenance,false).exists());
    assert!(unpublish_payload(&f,StartJob::Agent,false).exists()); assert!(!unpublish_payload(&f,StartJob::Agent,true).exists());
    assert!(!unpublish_record(&f,true).exists());
    unpublish_run(&f,&manager).unwrap(); assert_eq!(fs::metadata(p).unwrap().ino(),m.ino());
}

#[test] #[ignore = "isolated both moves acknowledged only by a later complete journal"]
fn macos_service_unpublish_root_both_moved_without_completion_reforms_only_the_completion() {
    let (f,manager)=unpublish_ready(); files::inject(files::Fault::UnpublishBeforeComplete);
    assert!(unpublish_run(&f,&manager).is_err()); assert!(files::fault_consumed());
    let nodes=StartJob::ALL.map(|j| {assert!(!unpublish_payload(&f,j,false).exists()); fs::metadata(unpublish_payload(&f,j,true)).unwrap().ino()});
    assert!(!unpublish_record(&f,true).exists()); unpublish_run(&f,&manager).unwrap();
    assert_eq!(StartJob::ALL.map(|j|fs::metadata(unpublish_payload(&f,j,true)).unwrap().ino()),nodes);
}

#[test] #[ignore = "isolated lost final acknowledgement"]
fn macos_service_unpublish_root_lost_acknowledgement_does_not_rewrite_completion() {
    let (f,manager)=unpublish_ready(); files::inject(files::Fault::UnpublishComplete);
    assert!(unpublish_run(&f,&manager).is_err()); assert!(files::fault_consumed());
    let p=unpublish_record(&f,true); let m=fs::metadata(&p).unwrap(); let bytes=fs::read(&p).unwrap();
    unpublish_run(&f,&manager).unwrap(); assert_eq!(fs::metadata(&p).unwrap().ino(),m.ino()); assert_eq!(fs::read(p).unwrap(),bytes);
}

#[test] #[ignore = "isolated historical retirement is not current absence"]
fn macos_service_unpublish_root_cross_boot_before_withdrawal_preserves_historical_authorization_only() {
    let (f,manager)=unpublish_ready(); let historical=manager.boot.get(); manager.boot.set(uuid::Uuid::new_v4());
    unpublish_run(&f,&manager).unwrap();
    let v:serde_json::Value=serde_json::from_slice(&fs::read(unpublish_record(&f,false)).unwrap()).unwrap();
    assert_eq!(v["historical_retirement_boot"],historical.to_string()); assert_eq!(v["created_boot"],manager.boot.get().to_string());
    assert!(manager.calls.borrow().is_empty() && manager.process_calls.borrow().is_empty());
    assert_eq!(serde_json::from_slice::<serde_json::Value>(&fs::read(retire_marker(&f)).unwrap()).unwrap()["boot"],historical.to_string());
}

#[test] #[ignore = "isolated cross-boot resume of an interrupted withdrawal"]
fn macos_service_unpublish_root_cross_boot_after_first_move_uses_original_intent() {
    let (f,manager)=unpublish_ready(); files::inject(files::Fault::UnpublishAfterRename);
    assert!(unpublish_run(&f,&manager).is_err()); assert!(files::fault_consumed());
    let p=unpublish_record(&f,false); let bytes=fs::read(&p).unwrap(); let inode=fs::metadata(&p).unwrap().ino();
    manager.boot.set(uuid::Uuid::new_v4()); unpublish_run(&f,&manager).unwrap();
    assert_eq!(fs::read(&p).unwrap(),bytes); assert_eq!(fs::metadata(p).unwrap().ino(),inode);
}

#[test] #[ignore = "isolated boot changes during the current invocation"]
fn macos_service_unpublish_root_current_boot_drift_after_first_move_refuses_completion() {
    let (f,manager)=unpublish_ready(); let changed=Cell::new(false); let original=manager.boot.get();
    assert!(unpublish_observe(&f,&manager,BootstrapBudget::capture(std::time::Duration::from_secs(30)).unwrap(),|| {
        if unpublish_payload(&f,StartJob::Maintenance,true).exists() && !changed.get() { manager.boot.set(uuid::Uuid::new_v4()); changed.set(true); }
        Ok((ACCOUNT,MACHINE.into()))
    }).is_err());
    assert!(changed.get()); assert_ne!(manager.boot.get(),original); assert!(!unpublish_record(&f,true).exists());
    assert!(unpublish_payload(&f,StartJob::Agent,false).exists()); unpublish_run(&f,&manager).unwrap();
}

#[test] #[ignore = "isolated both OpenDirectory record GUIDs and machine binding"]
fn macos_service_unpublish_root_identity_drift_is_observed_before_effects() {
    for kind in 0..3 {
        let (f,manager)=unpublish_ready(); let reached=Cell::new(false);
        assert!(unpublish_observe(&f,&manager,BootstrapBudget::capture(std::time::Duration::from_secs(30)).unwrap(),|| {
            reached.set(true); Ok(if kind==2 {(ACCOUNT,"macos|different".into())} else {(changed_record(kind==1),MACHINE.into())})
        }).is_err()); assert!(reached.get()); unpublish_untouched(&f);
    }
}

#[test] #[ignore = "isolated original record replacement after an actual move"]
fn macos_service_unpublish_root_same_bytes_replacements_cannot_bypass_original_descriptor_custody() {
    for name in ["key","state","preparation","publication","retire-intent","retire-ack","retire-complete","marker","new-intent","agent","maintenance"] {
        let (f,manager)=unpublish_ready(); let changed=Cell::new(false);
        let p=match name {
            "key"=>f.registration().join("state.key"),"state"=>f.registration().join("state.bin"),
            "preparation"=>f.installation().join("installation-preparation.complete.json"),"publication"=>launchd_receipt(&f),
            "retire-intent"=>retire_record(&f,"service-retirement.intent.json"),"retire-ack"=>retire_ack(&f,StartJob::Maintenance),
            "retire-complete"=>retire_done(&f),"marker"=>retire_marker(&f),"new-intent"=>unpublish_record(&f,false),
            "agent"=>unpublish_payload(&f,StartJob::Agent,false),_=>unpublish_payload(&f,StartJob::Maintenance,true),
        };
        assert!(unpublish_observe(&f,&manager,BootstrapBudget::capture(std::time::Duration::from_secs(30)).unwrap(),|| {
            if unpublish_payload(&f,StartJob::Maintenance,true).exists() && !changed.get() {retire_replace(&p); changed.set(true);}
            Ok((ACCOUNT,MACHINE.into()))
        }).is_err(),"replacement {name}");
        assert!(changed.get(),"replacement never reached: {name}"); assert!(!unpublish_record(&f,true).exists());
        assert!(unpublish_payload(&f,StartJob::Agent,false).exists());
    }
}

#[test] #[ignore = "isolated original completion descriptor after final acknowledgement"]
fn macos_service_unpublish_root_completion_replacement_in_final_observer_refuses_success() {
    let (f,manager)=unpublish_ready(); let changed=Cell::new(false);
    assert!(unpublish_observe(&f,&manager,BootstrapBudget::capture(std::time::Duration::from_secs(30)).unwrap(),|| {
        if unpublish_record(&f,true).exists()&&!changed.get(){retire_replace(&unpublish_record(&f,true));changed.set(true);}
        Ok((ACCOUNT,MACHINE.into()))
    }).is_err()); assert!(changed.get());
}

#[test] #[ignore = "isolated original locks cover every host observation"]
fn macos_service_unpublish_root_no_observer_runs_after_original_identity_locks_close() {
    let (f,manager)=unpublish_ready();let count=Cell::new(0);let final_seen=Cell::new(false);
    unpublish_observe(&f,&manager,BootstrapBudget::capture(std::time::Duration::from_secs(30)).unwrap(),||{
        for path in [f.installation().join("enrollment.lock"),f.registration().join("state.lock")] {
            let file=fs::File::open(path).unwrap();assert!(fs2::FileExt::try_lock_exclusive(&file).is_err());
        }
        if unpublish_record(&f,true).exists(){final_seen.set(true);}
        count.set(count.get()+1);Ok((ACCOUNT,MACHINE.into()))
    }).unwrap();assert!(count.get()>3&&final_seen.get());f.identity().unwrap().finish().unwrap();
}

#[test] #[ignore = "isolated malformed, duplicate, binary and overlong journals"]
fn macos_service_unpublish_root_invalid_intent_never_moves_a_payload() {
    for bytes in [b"{}".to_vec(),b"\x89PNG\r\n\x1a\n".to_vec(),vec![b'x';4097],b"{\"schema\":1,\"schema\":1}".to_vec()] {
        let (f,manager)=unpublish_ready(); let p=unpublish_record(&f,false); fs::write(&p,bytes).unwrap();fs::set_permissions(&p,fs::Permissions::from_mode(0o600)).unwrap();
        assert!(unpublish_run(&f,&manager).is_err());
        for j in StartJob::ALL {assert!(unpublish_payload(&f,j,false).exists());assert!(!unpublish_payload(&f,j,true).exists());}
        assert!(!unpublish_record(&f,true).exists());
    }
}

#[test] #[ignore = "isolated exact closed intent provenance"]
fn macos_service_unpublish_root_changed_intent_fields_or_unknown_fields_refuse_resume() {
    // Unmodified canonical bytes must be admitted before testing mutations.
    {
        let (f,manager)=unpublish_ready();files::inject(files::Fault::UnpublishIntent);
        assert!(unpublish_run(&f,&manager).is_err());assert!(files::fault_consumed());
        unpublish_run(&f,&manager).unwrap();assert!(unpublish_record(&f,true).exists());
    }
    for field in ["schema","kind","operation","retirement","historical_retirement_boot","created_boot","publication","parents","jobs","unknown"] {
        let (f,manager)=unpublish_ready();files::inject(files::Fault::UnpublishIntent);
        assert!(unpublish_run(&f,&manager).is_err());assert!(files::fault_consumed());
        let p=unpublish_record(&f,false);let original=fs::read_to_string(&p).unwrap();
        let v:serde_json::Value=serde_json::from_str(&original).unwrap();let mut mutated=original.clone();
        if field=="parents"||field=="jobs" {
            let start=original.find(&format!("\"{field}\":[")).unwrap();
            let number=start+original[start..].find("\"inode\":").unwrap()+"\"inode\":".len();
            let end=number+original[number..].bytes().take_while(u8::is_ascii_digit).count();
            assert!(end>number&&&original[number..end]!="0");mutated.replace_range(number..end,"0");
        } else if field=="unknown" {
            assert!(mutated.ends_with('}'));mutated.insert_str(mutated.len()-1,",\"unknown\":true");
        } else {
            let old=serde_json::to_string(&v[field]).unwrap();let new=match field {
                "schema"=>"9".into(),"kind"=>"\"other\"".into(),
                "operation"|"created_boot"|"historical_retirement_boot"=>serde_json::to_string(&uuid::Uuid::nil()).unwrap(),
                _=>{let mut changed=v[field].clone();if field=="publication"{changed[0][0]=serde_json::json!(changed[0][0].as_u64().unwrap()^1);}else{changed[0]=serde_json::json!(changed[0].as_u64().unwrap()^1);}serde_json::to_string(&changed).unwrap()},
            };
            let needle=format!("\"{field}\":{old}");assert_eq!(original.matches(&needle).count(),1);
            mutated=original.replacen(&needle,&format!("\"{field}\":{new}"),1);
        }
        assert_ne!(mutated,original);assert!(serde_json::from_str::<serde_json::Value>(&mutated).is_ok());
        fs::write(&p,mutated).unwrap();assert!(unpublish_run(&f,&manager).is_err(),"{field}");
        for job in StartJob::ALL {assert!(unpublish_payload(&f,job,false).exists());assert!(!unpublish_payload(&f,job,true).exists());}
        assert!(!unpublish_record(&f,true).exists());
        // Restore exactly the original ordering and values; the same fixture resumes.
        fs::write(p,original).unwrap();unpublish_run(&f,&manager).unwrap();assert!(unpublish_record(&f,true).exists());
    }
}

#[test] #[ignore = "isolated immutable authorization archive; no repair or replay"]
fn macos_service_unpublish_root_missing_retirement_proofs_are_not_recreated() {
    for name in ["service-retirement.intent.json","service-retire-maintenance.intent.json","service-retire-maintenance.accepted.json","service-retire-agent.intent.json","service-retire-agent.accepted.json","service-retirement.accepted.json","service-retirement.json"] {
        let (f,manager)=unpublish_ready();let p=if name=="service-retirement.json"{f.path().join(name)}else{retire_record(&f,name)};
        fs::remove_file(&p).unwrap();assert!(unpublish_run(&f,&manager).is_err());assert!(!p.exists());unpublish_untouched(&f);
        assert!(manager.calls.borrow().is_empty()&&manager.process_calls.borrow().is_empty());
    }
}

#[test] #[ignore = "isolated collision, missing files, reverse order and fabricated completion"]
fn macos_service_unpublish_root_unrecognized_locator_states_are_never_adopted() {
    for state in 0..5 {
        let (f,manager)=unpublish_ready();
        if state>=2 {files::inject(files::Fault::UnpublishIntent);assert!(unpublish_run(&f,&manager).is_err());assert!(files::fault_consumed());}
        let source=unpublish_payload(&f,StartJob::Agent,false);let retired=unpublish_payload(&f,StartJob::Agent,true);
        match state {
            0=>{fs::copy(&source,&retired).unwrap();},1=>fs::remove_file(&source).unwrap(),
            2=>fs::rename(&source,&retired).unwrap(),
            3=>{fs::copy(&source,&retired).unwrap();},
            _=>{fs::write(unpublish_record(&f,true),b"{}").unwrap();fs::set_permissions(unpublish_record(&f,true),fs::Permissions::from_mode(0o600)).unwrap();},
        }
        let before_agent=source.exists();let before_retired=retired.exists();
        assert!(unpublish_run(&f,&manager).is_err());assert_eq!(source.exists(),before_agent);assert_eq!(retired.exists(),before_retired);
        assert!(unpublish_payload(&f,StartJob::Maintenance,false).exists());assert!(!unpublish_payload(&f,StartJob::Maintenance,true).exists());
    }
}

#[test] #[ignore = "isolated pending publication names must not be ignored"]
fn macos_service_unpublish_root_pending_publication_stages_refuse_before_intent() {
    for stage in 0..3 {
        let (f,manager)=unpublish_ready();let p=if stage<2 {launchd_path(&f).join(crate::proxy::service_launchd::names()[stage].0)}else{f.path().join(crate::proxy::service_launchd::RECEIPT_STAGE)};
        fs::write(p,b"pending").unwrap();assert!(unpublish_run(&f,&manager).is_err());unpublish_untouched(&f);
    }
}

#[test] #[ignore = "isolated symlinks, FIFO, directory and hard-link payloads"]
fn macos_service_unpublish_root_special_payloads_and_extra_links_are_refused_without_blocking() {
    for kind in 0..4 {
        let (f,manager)=unpublish_ready();let p=unpublish_payload(&f,StartJob::Maintenance,false);let old=p.with_extension("owned-fixture");fs::rename(&p,&old).unwrap();
        match kind {
            0=>symlink(&old,&p).unwrap(),1=>{let c=std::ffi::CString::new(p.as_os_str().as_encoded_bytes()).unwrap();assert_eq!(unsafe{libc::mkfifo(c.as_ptr(),0o644)},0);},
            2=>fs::create_dir(&p).unwrap(),_=>fs::hard_link(&old,&p).unwrap(),
        }
        assert!(unpublish_run(&f,&manager).is_err());assert!(!unpublish_record(&f,false).exists());
        assert!(unpublish_payload(&f,StartJob::Agent,false).exists());
    }
}

#[test] #[ignore = "isolated closed Root ownership and exact public file modes"]
fn macos_service_unpublish_root_wrong_payload_owner_group_or_mode_is_refused() {
    for kind in 0..3 {
        let (f,manager)=unpublish_ready();let p=unpublish_payload(&f,StartJob::Maintenance,false);
        if kind==2 {fs::set_permissions(&p,fs::Permissions::from_mode(0o600)).unwrap();}
        else {let c=std::ffi::CString::new(p.as_os_str().as_encoded_bytes()).unwrap();assert_eq!(unsafe{libc::chown(c.as_ptr(),if kind==0{1000}else{0},if kind==1{80}else{0})},0);}
        assert!(unpublish_run(&f,&manager).is_err());assert!(!unpublish_record(&f,false).exists());assert!(!unpublish_payload(&f,StartJob::Maintenance,true).exists());
    }
}

#[test] #[ignore = "isolated original open-file description across rename"]
fn macos_service_unpublish_root_rename_retains_the_original_descriptor_and_its_flock() {
    use std::os::fd::AsRawFd;
    let (f,_manager)=unpublish_ready();let identity=f.identity().unwrap();let global=launchd_directory(&f);let(bundle,origin)=unpublish_origin(&identity,&global);
    let mut slot=files::service_unpublish::Slot::load(StartJob::Maintenance,&global,&identity.installation,&origin,&bundle,false).unwrap();
    let fd=slot.fixture_file().unwrap().as_raw_fd();assert_eq!(unsafe{libc::flock(fd,libc::LOCK_SH|libc::LOCK_NB)},0);
    slot.withdraw(&global,&identity.installation,&origin,&bundle,&||Ok(())).unwrap();assert_eq!(slot.fixture_file().unwrap().as_raw_fd(),fd);
    let named=fs::File::open(unpublish_payload(&f,StartJob::Maintenance,true)).unwrap();
    assert_eq!(unsafe{libc::flock(named.as_raw_fd(),libc::LOCK_EX|libc::LOCK_NB)},-1);assert_eq!(std::io::Error::last_os_error().raw_os_error(),Some(libc::EWOULDBLOCK));
    slot.close().unwrap();assert_eq!(unsafe{libc::flock(named.as_raw_fd(),libc::LOCK_EX|libc::LOCK_NB)},0);
    origin.close().unwrap();global.close().unwrap();identity.finish().unwrap();
}

#[test] #[ignore = "isolated parent durability failure after rename"]
fn macos_service_unpublish_root_failed_parent_sync_preserves_moved_inode_and_refuses_success() {
    let (f,_manager)=unpublish_ready();let identity=f.identity().unwrap();let global=launchd_directory(&f);let(bundle,origin)=unpublish_origin(&identity,&global);
    let mut slot=files::service_unpublish::Slot::load(StartJob::Maintenance,&global,&identity.installation,&origin,&bundle,false).unwrap();
    let metadata=fs::metadata(f.installation()).unwrap();let injected=Cell::new(false);
    assert!(slot.withdraw(&global,&identity.installation,&origin,&bundle,&||{
        if unpublish_payload(&f,StartJob::Maintenance,true).exists()&&!injected.get(){files::inject_sync_fault(metadata.dev(),metadata.ino());injected.set(true);}Ok(())
    }).is_err());assert!(injected.get());assert!(files::sync_fault_consumed());
    assert!(unpublish_payload(&f,StartJob::Maintenance,true).exists());assert!(!unpublish_payload(&f,StartJob::Maintenance,false).exists());
    assert!(!unpublish_record(&f,true).exists());slot.close().unwrap();origin.close().unwrap();global.close().unwrap();identity.finish().unwrap();
}

#[test] #[ignore = "isolated inherited deadline remains binding after both moves"]
fn macos_service_unpublish_root_expired_original_budget_cannot_acknowledge_success() {
    let (f,manager)=unpublish_ready();let waited=Cell::new(false);let budget=BootstrapBudget::capture(std::time::Duration::from_secs(3)).unwrap();
    assert!(unpublish_observe(&f,&manager,budget,||{
        if unpublish_record(&f,true).exists()&&!waited.get(){std::thread::sleep(std::time::Duration::from_millis(3100));waited.set(true);}Ok((ACCOUNT,MACHINE.into()))
    }).is_err());assert!(waited.get());assert!(unpublish_record(&f,true).exists());unpublish_run(&f,&manager).unwrap();
}

#[test] #[ignore = "isolated exact private writer namespace and group normalization"]
fn macos_service_unpublish_root_writer_never_creates_retired_payloads_or_public_journals() {
    let f=retire_fixture();let public=RootDirectory::fixture(f.path(),false).unwrap();let private=RootDirectory::fixture(&f.installation(),true).unwrap();
    for name in ["retired-service-agent.plist","retired-tls-maintenance.plist"] {
        for root in [&public,&private] {assert!(root.create_leased(name,b"payload",0o644,&||Ok(())).is_err());assert!(!root.has_entry(name).unwrap());}
    }
    for name in ["service-unpublish.intent.json","service-unpublish.complete.json"] {
        assert!(public.create_leased(name,b"{}",0o600,&||Ok(())).is_err());assert!(private.create_leased(name,b"{}",0o644,&||Ok(())).is_err());
        assert!(private.create_leased(name,&vec![b'x';4097],0o600,&||Ok(())).is_err());assert!(!private.has_entry(name).unwrap());
        struct Reset;impl Drop for Reset{fn drop(&mut self){unsafe{libc::setfsgid(0);}}}
        unsafe{libc::setfsgid(80);}let reset=Reset;assert_eq!(unsafe{libc::setfsgid(!0)},80);
        private.create_leased(name,b"{}",0o600,&||Ok(())).unwrap().close().unwrap();drop(reset);
        let m=fs::metadata(f.installation().join(name)).unwrap();assert_eq!((m.uid(),m.gid(),m.mode()&0o7777),(0,0,0o600));
    }
    public.close().unwrap();private.close().unwrap();
}


#[test] #[ignore = "isolated historical authorization must resync before any new effect"]
fn macos_service_unpublish_root_historical_proof_sync_failure_never_moves_or_creates_intent() {
    for kind in 0..4 {
        let (f,manager)=unpublish_ready();
        let p=match kind {0=>launchd_receipt(&f),1=>launchd_intent(&f),2=>retire_ack(&f,StartJob::Agent),_=>retire_done(&f)};
        let m=fs::metadata(&p).unwrap();files::inject_sync_fault(m.dev(),m.ino());
        assert!(unpublish_run(&f,&manager).is_err());assert!(files::sync_fault_consumed());unpublish_untouched(&f);
        assert!(manager.calls.borrow().is_empty()&&manager.process_calls.borrow().is_empty());
    }
}


#[test] #[ignore = "isolated late foreign completion before the first rename"]
fn macos_service_unpublish_root_late_unrecognized_completion_refuses_before_any_move() {
    let (f,manager)=unpublish_ready();let inserted=Cell::new(false);let p=unpublish_record(&f,true);
    assert!(unpublish_observe(&f,&manager,BootstrapBudget::capture(std::time::Duration::from_secs(30)).unwrap(),||{
        if unpublish_record(&f,false).exists()&&!inserted.get(){
            fs::write(&p,b"foreign completion").unwrap();fs::set_permissions(&p,fs::Permissions::from_mode(0o600)).unwrap();inserted.set(true);
        }
        Ok((ACCOUNT,MACHINE.into()))
    }).is_err());assert!(inserted.get());assert_eq!(fs::read(p).unwrap(),b"foreign completion");
    for job in StartJob::ALL {assert!(unpublish_payload(&f,job,false).exists());assert!(!unpublish_payload(&f,job,true).exists());}
}
