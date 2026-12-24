struct ExecutableObservation<'a>{parts:files::release_store::Parts,inspect:&'a dyn Fn()->Result<()>}
impl release_staging::Observation for ExecutableObservation<'_>{
    fn parts(&self)->files::release_store::Parts{self.parts}
    fn check(&self)->Result<()>{Ok(())}
    fn revalidate(&mut self)->Result<()>{Ok(())}
    fn inspect_executable(&self,_:&release_transition::Artifacts,_:&milvago_macos_artifact_identity::ReleaseLocation)->Result<()>{(self.inspect)()}
    fn close(self)->Result<()>{Ok(())}
}
fn executable_paths(f:&Fixture,operation:uuid::Uuid)->(std::path::PathBuf,std::path::PathBuf){
    let root=f.installation().join("release-executable").join(operation.to_string());
    let name=if crate::extension_update::EDITION=="community"{"milvago-browser-agent"}else{"milvago-commercial-bridge"};
    let file=root.join(name);(root,file)
}
fn prepare_release_executable(f:&Fixture,parts:files::release_store::Parts,observe:impl Fn()->Result<(Account,String)>,inspect:impl Fn()->Result<()>)->Result<()>{
    release_staging::prepare_executable(f.source()?,launchd_directory(f),observe,|_,_|Ok(ExecutableObservation{parts,inspect:&inspect}))
}
fn prepare_executable(f:&Fixture,parts:files::release_store::Parts)->Result<()>{prepare_release_executable(f,parts,||Ok((ACCOUNT,MACHINE.into())),||Ok(()))}

#[test]#[ignore="isolated executable generation copies only the complete stage's agent without changing active state"]
fn macos_release_executable_root_copies_private_root_only_agent_and_exact_retry(){
    let(f,parts,operation)=release_store_fixture();let(_,binary)=executable_paths(&f,operation);
    let paths=[f.path().join("runtime.json"),f.installation().join("runtime-bootstrap.json"),f.installation().join(dq::CURRENT)];
    let before=paths.iter().map(fs::read).collect::<std::io::Result<Vec<_>>>().unwrap();
    let observed=Cell::new(0);prepare_release_executable(&f,parts,||Ok((ACCOUNT,MACHINE.into())),||{observed.set(observed.get()+1);Ok(())}).unwrap();assert_eq!(observed.get(),2);
    let(root,_)=executable_paths(&f,operation);assert_eq!(fs::read_dir(&root).unwrap().count(),1);
    for(path,mode)in [(&root,0o700),(&binary,0o500)]{let m=fs::metadata(path).unwrap();assert_eq!((m.uid(),m.gid(),m.mode()&0o7777),(0,0,mode));}
    let staged=f.installation().join("release-staging").join(operation.to_string()).join(binary.file_name().unwrap());
    assert_eq!(fs::read(&binary).unwrap(),fs::read(&staged).unwrap());assert_ne!(fs::metadata(&binary).unwrap().ino(),fs::metadata(staged).unwrap().ino());
    let record=f.installation().join("release-transition.executable.json");let bytes=fs::read(&record).unwrap();let inode=fs::metadata(&record).unwrap().ino();let image=fs::metadata(&binary).unwrap().ino();
    let value:serde_json::Value=serde_json::from_slice(&bytes).unwrap();assert_eq!(value["operation"],operation.to_string());assert_eq!(value.as_object().unwrap().len(),6);
    prepare_executable(&f,parts).unwrap();assert_eq!(fs::read(record).unwrap(),bytes);assert_eq!(fs::metadata(f.installation().join("release-transition.executable.json")).unwrap().ino(),inode);
    assert_eq!(fs::metadata(binary).unwrap().ino(),image);assert_eq!(before,paths.iter().map(fs::read).collect::<std::io::Result<Vec<_>>>().unwrap());
}
#[test]#[ignore="isolated unreceipted executable trees are preserved and never adopted"]
fn macos_release_executable_root_refuses_unreceipted_generation(){
    let(f,parts,operation)=release_store_fixture();let(root,file)=executable_paths(&f,operation);
    for p in [root.parent().unwrap(),root.as_path()]{fs::create_dir(p).unwrap();fs::set_permissions(p,fs::Permissions::from_mode(0o700)).unwrap();}
    fs::write(&file,b"existing-unreceipted").unwrap();fs::set_permissions(&file,fs::Permissions::from_mode(0o500)).unwrap();let inode=fs::metadata(&file).unwrap().ino();
    assert!(prepare_executable(&f,parts).is_err());assert_eq!(fs::read(&file).unwrap(),b"existing-unreceipted");assert_eq!(fs::metadata(file).unwrap().ino(),inode);
    assert!(!f.installation().join("release-transition.executable.json").exists());
}
#[test]#[ignore="isolated conflicting executable receipts never authorize another tree or overwrite its proof"]
fn macos_release_executable_root_preserves_changed_receipt(){
    for field in ["operation","admission","staged","handoff","executable","unknown"]{
        let(f,parts,_)=release_store_fixture();prepare_executable(&f,parts).unwrap();let path=f.installation().join("release-transition.executable.json");
        let mut value:serde_json::Value=serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        match field{"operation"=>value[field]=uuid::Uuid::new_v4().to_string().into(),"unknown"=>value[field]=true.into(),_=>value[field]=serde_json::to_value([0;32]).unwrap()}
        fs::write(&path,serde_json::to_vec(&value).unwrap()).unwrap();let bytes=fs::read(&path).unwrap();let inode=fs::metadata(&path).unwrap().ino();
        assert!(prepare_executable(&f,parts).is_err(),"EXECUTABLE_ORIGINAL_RECEIPT:{field}");assert_eq!(fs::read(&path).unwrap(),bytes);assert_eq!(fs::metadata(path).unwrap().ino(),inode);
    }
}
#[test]#[ignore="isolated executable roles refuse unsafe modes, aliases, FIFOs, substitutions and extra entries"]
fn macos_release_executable_root_refuses_changed_file_and_closed_inventory(){
    for fault in ["mode","group","symlink","hardlink","fifo","replacement","extra"]{
        let(f,parts,operation)=release_store_fixture();prepare_executable(&f,parts).unwrap();let(root,file)=executable_paths(&f,operation);
        match fault{
            "mode"=>fs::set_permissions(&file,fs::Permissions::from_mode(0o700)).unwrap(),
            "group"=>{let path=std::ffi::CString::new(file.as_os_str().as_encoded_bytes()).unwrap();assert_eq!(unsafe{libc::chown(path.as_ptr(),0,80)},0);},
            "symlink"=>{fs::remove_file(&file).unwrap();std::os::unix::fs::symlink("absent",&file).unwrap();},
            "hardlink"=>fs::hard_link(&file,f.installation().join("other-executable-link")).unwrap(),
            "fifo"=>{fs::remove_file(&file).unwrap();let path=std::ffi::CString::new(file.as_os_str().as_encoded_bytes()).unwrap();assert_eq!(unsafe{libc::mkfifo(path.as_ptr(),0o500)},0);},
            "replacement"=>replace_root_record(&file),
            _=>fs::write(root.join("unexpected"),b"foreign").unwrap(),
        }
        let quota=fs::read(f.installation().join(dq::CURRENT)).unwrap();assert!(prepare_executable(&f,parts).is_err(),"EXECUTABLE_CLOSED_OBJECT:{fault}");
        assert_eq!(fs::read(f.installation().join(dq::CURRENT)).unwrap(),quota);
    }
}
#[test]#[ignore="isolated last account observer cannot rewrite a prepared executable"]
fn macos_release_executable_root_last_observer_checks_executable_bytes(){
    let(f,parts,operation)=release_store_fixture();let(_,file)=executable_paths(&f,operation);let fired=Cell::new(false);
    assert!(prepare_release_executable(&f,parts,||{
        if f.installation().join("release-transition.executable.json").exists()&&!fired.replace(true){let mut bytes=fs::read(&file).unwrap();bytes[0]^=1;fs::set_permissions(&file,fs::Permissions::from_mode(0o700)).unwrap();fs::write(&file,bytes).unwrap();fs::set_permissions(&file,fs::Permissions::from_mode(0o500)).unwrap();}Ok((ACCOUNT,MACHINE.into()))
    },||Ok(())).is_err(),"EXECUTABLE_FINAL_BYTES_REQUIRED");assert!(fired.get());
}
#[test]#[ignore="isolated last code observer cannot substitute the original quota or the created receipt"]
fn macos_release_executable_root_last_code_observer_keeps_original_quota_and_receipt(){
    for name in [dq::CURRENT,"release-transition.executable.json"]{
        let(f,parts,_)=release_store_fixture();let count=Cell::new(0);
        assert!(prepare_release_executable(&f,parts,||Ok((ACCOUNT,MACHINE.into())),||{
            count.set(count.get()+1);if count.get()==2{replace_root_record(&f.installation().join(name));}Ok(())
        }).is_err(),"EXECUTABLE_FINAL_ORIGINAL_FD_REQUIRED:{name}");assert_eq!(count.get(),2);
    }
}
#[test]#[ignore="isolated last code observer cannot change the complete staged candidate"]
fn macos_release_executable_root_last_code_observer_rechecks_complete_stage(){
    let(f,parts,operation)=release_store_fixture();let(_,file)=executable_paths(&f,operation);
    let staged=f.installation().join("release-staging").join(operation.to_string()).join(file.file_name().unwrap());let count=Cell::new(0);
    assert!(prepare_release_executable(&f,parts,||Ok((ACCOUNT,MACHINE.into())),||{
        count.set(count.get()+1);if count.get()==2{let mut bytes=fs::read(&staged).unwrap();bytes[0]^=1;fs::write(&staged,bytes).unwrap();}Ok(())
    }).is_err(),"EXECUTABLE_COMPLETE_STAGE_MUST_SURVIVE_LAST_OBSERVER");assert_eq!(count.get(),2);
}
#[test]#[ignore="isolated independent native code refusal grants no completed executable proof"]
fn macos_release_executable_root_refused_code_observer_preserves_incomplete_candidate(){
    let(f,parts,operation)=release_store_fixture();let(_,file)=executable_paths(&f,operation);
    assert!(prepare_release_executable(&f,parts,||Ok((ACCOUNT,MACHINE.into())),||Err(refused())).is_err());
    assert!(file.is_file());assert!(!f.installation().join("release-transition.executable.json").exists());
    let inode=fs::metadata(&file).unwrap().ino();assert!(prepare_executable(&f,parts).is_err());assert_eq!(fs::metadata(file).unwrap().ino(),inode);
}
#[test]#[ignore="isolated exact retry resynchronizes the original executable and receipt"]
fn macos_release_executable_root_retry_restores_durability_without_copying(){
    for image in [false,true]{
        let(f,parts,operation)=release_store_fixture();prepare_executable(&f,parts).unwrap();let(_,file)=executable_paths(&f,operation);
        let path=if image{file}else{f.installation().join("release-transition.executable.json")};let m=fs::metadata(&path).unwrap();let before=fs::read(&path).unwrap();
        files::inject_sync_fault(m.dev(),m.ino());assert!(prepare_executable(&f,parts).is_err());assert!(files::sync_fault_consumed());
        prepare_executable(&f,parts).unwrap();assert_eq!(fs::metadata(&path).unwrap().ino(),m.ino());assert_eq!(fs::read(path).unwrap(),before);
    }
}
#[test]#[ignore="isolated caller group and record-role checks cannot widen executable permissions"]
fn macos_release_executable_root_group_modes_and_record_limits_are_fixed(){
    struct Restore(libc::gid_t);impl Drop for Restore{fn drop(&mut self){assert_eq!(unsafe{libc::setegid(self.0)},0);}}
    let(f,parts,operation)=release_store_fixture();let source=f.source().unwrap();
    for(root,mode,bytes)in [(&source.public,0o600,vec![1]),(&source.installation,0o644,vec![1]),(&source.installation,0o600,vec![1;4097])]{
        assert!(root.create_leased("release-transition.executable.json",&bytes,mode,&||Ok(())).is_err());assert!(!root.has_entry("release-transition.executable.json").unwrap());
    }source.finish().unwrap();let restore=Restore(unsafe{libc::getegid()});assert_eq!(unsafe{libc::setegid(80)},0);prepare_executable(&f,parts).unwrap();drop(restore);
    let(root,file)=executable_paths(&f,operation);for(path,mode)in [(root,0o700),(file,0o500),(f.installation().join("release-transition.executable.json"),0o600)]{
        let m=fs::metadata(path).unwrap();assert_eq!((m.uid(),m.gid(),m.mode()&0o7777),(0,0,mode));
    }
}
#[test]#[ignore="isolated quota progress between retries never resets the consumed original ledger"]
fn macos_release_executable_root_retry_preserves_latest_consumed_quota(){
    let(f,parts,_)=release_store_fixture();let clock=QuotaClock::new();let scanner=MetadataScan(Cell::new(0));
    for round in 0..2{
        if round>0{clock.advance(61_000_000_000,61);}
        let request=metadata_request(&f,&clock,true);assert!(matches!(metadata_run(&f,&request,&clock,&ServiceInspector::new(),&scanner).unwrap().status,metadata_wire::Status::Collected));
        let before=fs::read(f.installation().join(dq::CURRENT)).unwrap();prepare_executable(&f,parts).unwrap();assert_eq!(fs::read(f.installation().join(dq::CURRENT)).unwrap(),before);
    }assert_eq!(scanner.0.get(),2);
}
#[test]#[ignore="isolated selected coordinator generations retain both supported quota origins"]
fn macos_release_executable_root_selected_generations_retain_quota_ancestry(){
    for legacy in [false,true]{
        let(f,parts,_)=release_store_fixture();if legacy{historical_freeze_fixture(&f,1);}let manager=FreezeManager::new(&f);freeze_run(&f,&manager).unwrap();
        let identity=f.identity().unwrap();let global=launchd_directory(&f);let(_,quota,file,selected)=generation_selected(&f,&identity,&global);
        let descriptor=serde_json::to_value(quota.descriptor()).unwrap();
        selected.close().unwrap();file.close().unwrap();quota.close().unwrap();global.close().unwrap();identity.finish().unwrap();
        let before=fs::read(f.installation().join(dq::CURRENT)).unwrap();prepare_executable(&f,parts).unwrap();assert_eq!(fs::read(f.installation().join(dq::CURRENT)).unwrap(),before);
        let value:serde_json::Value=serde_json::from_slice(&fs::read(f.installation().join("release-transition.handoff.json")).unwrap()).unwrap();
        assert_eq!(value["quota"],descriptor);
        assert_eq!(value["quota"]["kind"],if legacy{"dedicated_v1"}else{"legacy_v2"});
    }
}

#[test]#[ignore="isolated original policy deadline survives executable and proof closes"]
fn macos_release_executable_root_original_policy_cap_survives_final_close(){
    let(f,parts,_)=release_store_fixture();let source=f.source().unwrap();let mut budget=ObservationBudget::capture(&source).unwrap();
    budget.policy=budget.policy.cap_for_test(std::time::Duration::from_secs(6));
    assert!(release_staging::fixture_executable_close_budget(source,launchd_directory(&f),|_,_|Ok(StageObservation{parts}),budget,
        std::time::Duration::from_millis(6100)).is_err(),"EXECUTABLE_ORIGINAL_POLICY_CAP_AFTER_CLOSE");
    assert!(f.installation().join("release-transition.executable.json").exists());
}

#[test]
#[ignore = "isolated root campaign receipts retain their identities across a cut and a new admission"]
fn macos_release_root_archives_six_campaign_receipts_and_reopens_admission() {
    use release_transition::history::{self, Inventory, Release};
    let (f, parts, operation) = release_store_fixture();
    prepare_release_executable(&f, parts, || Ok((ACCOUNT, MACHINE.into())), || Ok(())).unwrap();
    let source = f.source().unwrap();
    let admission = release_transition::Admission::open(&source).unwrap();
    let release = Release::admitted_fixture(&source, &admission).unwrap();
    admission.close().unwrap();
    let inventory = Inventory::capture(&source, &release, &|| Ok(()), &|| Ok(())).unwrap().unwrap();
    let names = ["release-transition.intent.json", "release-transition.admitted.json", "release-transition.imported.json",
        "release-transition.staged.json", "release-transition.handoff.json", "release-transition.executable.json"];
    let old = names.map(|name| {
        let path = f.installation().join(name);
        (fs::metadata(&path).unwrap().ino(), fs::read(path).unwrap())
    });
    let history = f.installation().join("release-campaign-history").join(operation.to_string());
    assert!(!inventory.archived(&source.installation, operation).unwrap());
    let cut = || if history.join(names[2]).exists() { Err(refused()) } else { Ok(()) };
    assert!(history::archive_completed(&source, &release, &inventory, &cut, &|| Ok(())).is_err());
    assert!(!history.join(names[3]).exists());
    let witness = serde_json::to_vec(&inventory).unwrap();
    source.finish().unwrap();
    let source = f.source().unwrap();
    let inventory: Inventory = serde_json::from_slice(&witness).unwrap();
    let saved = history.join(names[1]);
    let displaced = f.path().join("fixture-temporarily-displaced");
    fs::rename(&saved, &displaced).unwrap();
    fs::write(&saved, &old[1].1).unwrap();
    fs::set_permissions(&saved, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(history::archive_completed(&source, &release, &inventory, &|| Ok(()), &|| Ok(())).is_err());
    assert!(!history.join(names[3]).exists());
    fs::remove_file(&saved).unwrap();
    fs::rename(&displaced, &saved).unwrap();
    history::archive_completed(&source, &release, &inventory, &|| Ok(()), &|| Ok(())).unwrap();
    assert!(inventory.archived(&source.installation, operation).unwrap());
    for (name, (inode, bytes)) in names.into_iter().zip(old) {
        assert!(!f.installation().join(name).exists());
        let path = history.join(name);
        assert_eq!((fs::metadata(&path).unwrap().ino(), fs::read(path).unwrap()), (inode, bytes));
    }
    source.finish().unwrap();
    let request = release_candidate(&f, |_| {});
    release_admit(&f, &request, || Ok((ACCOUNT, MACHINE.into()))).unwrap();
    let source = f.source().unwrap();
    let next = release_transition::Admission::open(&source).unwrap();
    assert_ne!(next.operation(&source).unwrap(), operation);
    next.close().unwrap(); source.finish().unwrap();
}

#[test]
#[ignore = "isolated recovery must not reconstruct a lost handoff behind an executable receipt"]
fn macos_release_executable_root_retry_requires_the_original_handoff() {
    let (f, parts, operation) = release_store_fixture();
    prepare_executable(&f, parts).unwrap();
    let (_, executable) = executable_paths(&f, operation);
    let receipt = f.installation().join("release-transition.executable.json");
    let handoff = f.installation().join("release-transition.handoff.json");
    let snapshot = || [&receipt, &executable].map(|p| (fs::metadata(p).unwrap().ino(), fs::read(p).unwrap()));
    let before = snapshot();
    fs::remove_file(&handoff).unwrap();
    let retry = prepare_executable(&f, parts);
    assert!(!handoff.exists(), "retry recreated a missing handoff");
    assert!(retry.is_err());
    assert_eq!(snapshot(), before);
    let observe = || Ok((ACCOUNT, MACHINE.into()));
    assert!(prepare_release_handoff(&f, parts, observe).is_err());
    assert!(!handoff.exists());
    let stage = f.installation().join("release-transition.staged.json");
    fs::remove_file(&stage).unwrap();
    assert!(stage_release(&f, parts, observe).is_err());
    assert!(!stage.exists());
    assert_eq!(snapshot(), before);
}
