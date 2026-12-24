fn prepare_release_handoff(f:&Fixture,parts:files::release_store::Parts,observe:impl Fn()->Result<(Account,String)>)->Result<()>{
    release_staging::prepare_handoff(f.source()?,launchd_directory(f),observe,|_|Ok(()),|_,_|Ok(StageObservation{parts}))
}
#[test]#[ignore="isolated handoff preparation binds the original quota without freezing or resetting it"]
fn macos_release_handoff_root_preserves_consumed_quota_and_retries_after_progress(){
    let(f,parts,operation)=release_store_fixture();let clock=QuotaClock::new();let scanner=MetadataScan(Cell::new(0));
    let request=metadata_request(&f,&clock,true);
    assert!(matches!(metadata_run(&f,&request,&clock,&ServiceInspector::new(),&scanner).unwrap().status,metadata_wire::Status::Collected));
    let paths=[f.path().join("runtime.json"),f.installation().join("runtime-bootstrap.json"),f.installation().join(dq::CURRENT),f.installation().join(dq::MARKER)];
    let before=paths.iter().map(fs::read).collect::<std::io::Result<Vec<_>>>().unwrap();
    prepare_release_handoff(&f,parts,||Ok((ACCOUNT,MACHINE.into()))).unwrap();
    assert_eq!(before,paths.iter().map(fs::read).collect::<std::io::Result<Vec<_>>>().unwrap());
    let path=f.installation().join("release-transition.handoff.json");let bytes=fs::read(&path).unwrap();let inode=fs::metadata(&path).unwrap().ino();
    let value:serde_json::Value=serde_json::from_slice(&bytes).unwrap();
    assert_eq!(value["schema"],2);assert_eq!(value["operation"],operation.to_string());assert_eq!(value["quota"]["kind"],"legacy_v2");
    assert_eq!(value["origin"].as_array().unwrap().len(),32);
    assert_eq!(value["enrollment"],serde_json::from_slice::<serde_json::Value>(&fs::read(f.path().join("anchor.json")).unwrap()).unwrap());
    assert!(value.get("credential").is_none()&&value.get("key").is_none()&&value.get("current_ledger").is_none());
    clock.advance(61_000_000_000,61);let request=metadata_request(&f,&clock,true);
    assert!(matches!(metadata_run(&f,&request,&clock,&ServiceInspector::new(),&scanner).unwrap().status,metadata_wire::Status::Collected));
    let progressed=fs::read(f.installation().join(dq::CURRENT)).unwrap();assert_ne!(progressed,before[2]);
    prepare_release_handoff(&f,parts,||Ok((ACCOUNT,MACHINE.into()))).unwrap();
    assert_eq!(fs::read(&path).unwrap(),bytes);assert_eq!(fs::metadata(path).unwrap().ino(),inode);
    assert_eq!(fs::read(f.installation().join(dq::CURRENT)).unwrap(),progressed);assert_eq!(scanner.0.get(),2);
}
#[test]#[ignore="isolated handoff refuses corrupt or unrelated immutable origins without rewriting them"]
fn macos_release_handoff_root_changed_receipt_is_preserved_and_refused(){
    for field in ["operation","admission","staged","context","publication","enrollment","quota","origin","unknown"]{
        let(f,parts,_)=release_store_fixture();prepare_release_handoff(&f,parts,||Ok((ACCOUNT,MACHINE.into()))).unwrap();
        let path=f.installation().join("release-transition.handoff.json");let mut value:serde_json::Value=serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        match field{
            "operation"=>value[field]=uuid::Uuid::new_v4().to_string().into(),
            "enrollment"=>value[field]["enrollment"]["installation_id"]=uuid::Uuid::new_v4().to_string().into(),
            "quota"=>value[field]["initialization"]["initialization"]=uuid::Uuid::new_v4().to_string().into(),
            "unknown"=>value[field]=true.into(),
            _=>value[field]=serde_json::to_value([0;32]).unwrap(),
        }
        fs::write(&path,serde_json::to_vec(&value).unwrap()).unwrap();let bytes=fs::read(&path).unwrap();let inode=fs::metadata(&path).unwrap().ino();
        let quota=fs::read(f.installation().join(dq::CURRENT)).unwrap();
        assert!(prepare_release_handoff(&f,parts,||Ok((ACCOUNT,MACHINE.into()))).is_err(),"HANDOFF_ORIGINAL_REQUIRED:{field}");
        assert_eq!(fs::read(&path).unwrap(),bytes);assert_eq!(fs::metadata(path).unwrap().ino(),inode);assert_eq!(fs::read(f.installation().join(dq::CURRENT)).unwrap(),quota);
    }
}
#[test]#[ignore="isolated handoff never initializes, repairs or adopts a pending quota"]
fn macos_release_handoff_root_missing_tampered_or_pending_quota_is_preserved(){
    for fault in ["missing","marker","ciphertext","stage","request","intent"]{
        let(f,parts,_)=release_store_fixture();
        let current=f.installation().join(dq::CURRENT);
        match fault{
            "missing"=>fs::remove_file(&current).unwrap(),
            "marker"=>fs::remove_file(f.installation().join(dq::MARKER)).unwrap(),
            "ciphertext"=>{let mut bytes=fs::read(&current).unwrap();bytes[14]^=1;fs::write(&current,bytes).unwrap();},
            "stage"|"request"=>{let path=f.installation().join(if fault=="stage"{dq::STAGE}else{dq::REQUEST});fs::write(&path,b"foreign-pending").unwrap();fs::set_permissions(path,fs::Permissions::from_mode(0o600)).unwrap();},
            _=>replace_root_record(&f.installation().join("network-job.intent.json")),
        }
        let old=fs::read(&current).ok();
        assert!(prepare_release_handoff(&f,parts,||Ok((ACCOUNT,MACHINE.into()))).is_err(),"HANDOFF_AUTHENTIC_CURRENT_QUOTA_REQUIRED:{fault}");
        assert_eq!(fs::read(&current).ok(),old);assert!(!f.installation().join("release-transition.handoff.json").exists());
        if fault=="stage"||fault=="request"{assert_eq!(fs::read(f.installation().join(if fault=="stage"{dq::STAGE}else{dq::REQUEST})).unwrap(),b"foreign-pending");}
    }
}
#[test]#[ignore="isolated late observer cannot substitute the retained quota file"]
fn macos_release_handoff_root_last_observer_retains_current_quota_inode(){
    let(f,parts,_)=release_store_fixture();let fired=Cell::new(false);let before=fs::read(f.installation().join(dq::CURRENT)).unwrap();
    assert!(prepare_release_handoff(&f,parts,||{
        if f.installation().join("release-transition.handoff.json").exists()&&!fired.replace(true){replace_root_record(&f.installation().join(dq::CURRENT));}
        Ok((ACCOUNT,MACHINE.into()))
    }).is_err(),"HANDOFF_QUOTA_FD_MUST_SURVIVE_LAST_OBSERVER");assert!(fired.get());assert_eq!(fs::read(f.installation().join(dq::CURRENT)).unwrap(),before);
}
#[test]#[ignore="isolated last observer cannot substitute a new handoff proof"]
fn macos_release_handoff_root_last_observer_retains_created_receipt(){
    let(f,parts,_)=release_store_fixture();let fired=Cell::new(false);
    assert!(prepare_release_handoff(&f,parts,||{
        let path=f.installation().join("release-transition.handoff.json");if path.exists()&&!fired.replace(true){replace_root_record(&path);}Ok((ACCOUNT,MACHINE.into()))
    }).is_err(),"HANDOFF_RECEIPT_FD_MUST_SURVIVE_LAST_OBSERVER");assert!(fired.get());
}
#[test]#[ignore="isolated handoff's last native observer cannot change a staged executable"]
fn macos_release_handoff_root_quota_observer_cannot_change_candidate_bytes(){
    let(f,parts,operation)=release_store_fixture();let source=f.source().unwrap();let layout=release_store_layout(&source,parts);
    let root=f.installation().join("release-staging").join(operation.to_string());let mut paths:Vec<std::path::PathBuf>=Vec::new();let mut binary=None;
    for(parent,name,part)in layout.fixture_entries(){let path=parent.map_or_else(||root.join(&name),|p|paths[p].join(&name));if part==Some(0){binary=Some(path.clone());}paths.push(path);}source.finish().unwrap();
    let binary=binary.unwrap();let fired=Cell::new(false);
    assert!(prepare_release_handoff(&f,parts,||{
        if f.installation().join("release-transition.handoff.json").exists()&&!fired.replace(true){let mut bytes=fs::read(&binary).unwrap();bytes[0]^=1;fs::write(&binary,bytes).unwrap();}Ok((ACCOUNT,MACHINE.into()))
    }).is_err(),"HANDOFF_CANDIDATE_BYTES_MUST_SURVIVE_QUOTA_OBSERVER");assert!(fired.get());
}
#[test]#[ignore="isolated handoff proof stays Root group even when the Root caller has another effective group"]
fn macos_release_handoff_root_receipt_has_its_own_private_bounded_role(){
    struct Restore(libc::gid_t);impl Drop for Restore{fn drop(&mut self){assert_eq!(unsafe{libc::setegid(self.0)},0);}}
    let(f,parts,_)=release_store_fixture();let source=f.source().unwrap();
    for (root,mode,bytes)in [(&source.public,0o600,vec![1]),(&source.installation,0o644,vec![1]),(&source.installation,0o600,vec![1;16385])]{
        assert!(root.create_leased("release-transition.handoff.json",&bytes,mode,&||Ok(())).is_err());
        assert!(!root.has_entry("release-transition.handoff.json").unwrap());
    }source.finish().unwrap();
    let restore=Restore(unsafe{libc::getegid()});assert_eq!(unsafe{libc::setegid(80)},0);
    prepare_release_handoff(&f,parts,||Ok((ACCOUNT,MACHINE.into()))).unwrap();drop(restore);
    let metadata=fs::metadata(f.installation().join("release-transition.handoff.json")).unwrap();
    assert_eq!(metadata.uid(),0);assert_eq!(metadata.gid(),0);assert_eq!(metadata.mode()&0o7777,0o600);
}
#[test]#[ignore="isolated existing handoff receipt must become durable on every retry"]
fn macos_release_handoff_root_retry_syncs_the_original_receipt(){
    let(f,parts,_)=release_store_fixture();prepare_release_handoff(&f,parts,||Ok((ACCOUNT,MACHINE.into()))).unwrap();
    let path=f.installation().join("release-transition.handoff.json");let before=fs::read(&path).unwrap();let metadata=fs::metadata(&path).unwrap();
    files::inject_sync_fault(metadata.dev(),metadata.ino());assert!(prepare_release_handoff(&f,parts,||Ok((ACCOUNT,MACHINE.into()))).is_err());assert!(files::sync_fault_consumed());
    prepare_release_handoff(&f,parts,||Ok((ACCOUNT,MACHINE.into()))).unwrap();assert_eq!(fs::read(&path).unwrap(),before);assert_eq!(fs::metadata(path).unwrap().ino(),metadata.ino());
}
#[test]#[ignore="isolated selected coordinator generations retain their real legacy or dedicated quota origin"]
fn macos_release_handoff_root_selected_generations_keep_the_original_quota(){
    for legacy in [false,true]{
        let(f,parts,_)=release_store_fixture();if legacy{historical_freeze_fixture(&f,1);}
        let manager=FreezeManager::new(&f);freeze_run(&f,&manager).unwrap();
        let identity=f.identity().unwrap();let global=launchd_directory(&f);
        let(_,quota,file,selected)=generation_selected(&f,&identity,&global);
        let descriptor=serde_json::to_value(quota.descriptor()).unwrap();
        selected.close().unwrap();file.close().unwrap();quota.close().unwrap();global.close().unwrap();identity.finish().unwrap();
        let before=fs::read(f.installation().join(dq::CURRENT)).unwrap();
        prepare_release_handoff(&f,parts,||Ok((ACCOUNT,MACHINE.into()))).unwrap();
        let value:serde_json::Value=serde_json::from_slice(&fs::read(f.installation().join("release-transition.handoff.json")).unwrap()).unwrap();
        assert_eq!(value["quota"],descriptor);assert_eq!(value["quota"]["kind"],if legacy{"dedicated_v1"}else{"legacy_v2"});
        assert_eq!(fs::read(f.installation().join(dq::CURRENT)).unwrap(),before);
    }
}
#[test]#[ignore="isolated original policy authorization survives every handoff and artifact close"]
fn macos_release_handoff_root_original_policy_cap_survives_final_close(){
    let(f,parts,_)=release_store_fixture();let source=f.source().unwrap();let mut budget=ObservationBudget::capture(&source).unwrap();
    budget.policy=budget.policy.cap_for_test(std::time::Duration::from_secs(6));
    assert!(release_staging::fixture_handoff_close_budget(source,launchd_directory(&f),|_,_|Ok(StageObservation{parts}),budget,
        std::time::Duration::from_millis(6100)).is_err(),"HANDOFF_POLICY_CAP_MUST_SURVIVE_FINAL_CLOSE");
    assert!(f.installation().join("release-transition.handoff.json").exists());
}
