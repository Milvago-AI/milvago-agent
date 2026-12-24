fn recovery_identity(f:&Fixture)->Result<Identity>{
    let budget=BootstrapBudget::capture(std::time::Duration::from_secs(30))?;
    let public=RootDirectory::fixture(f.path(),false)?;let installation=RootDirectory::fixture(&f.installation(),true)?;let registration=RootDirectory::fixture(&f.registration(),true)?;
    let request=release_transition::RetainedRequest::open(&installation)?;
    request.close()?;
    // This binary has the installed fixture's version. The native private
    // successor separately uses the paired historical binding, never a future
    // manifest falsely presented as this unit binary's compiled identity.
    Identity::load_recovery(public,installation,registration,ACCOUNT,MACHINE.into(),None,budget)
}
fn recovery_fixture()->Fixture{
    let f=metadata_fixture();let candidate=release_candidate(&f,|_|());release_admit(&f,&candidate,||Ok((ACCOUNT,MACHINE.into()))).unwrap();f
}
fn recovery_detached(f:&Fixture)->std::os::unix::net::UnixListener{
    let identity=f.identity().unwrap();let endpoint=files::retirement_relay::Endpoint::open_release(&identity,uuid::Uuid::new_v4(),&||identity.check()).unwrap();
    let listener=endpoint.fixture_detach().unwrap();identity.finish().unwrap();listener
}
fn recovery_paths(f:&Fixture)->[std::path::PathBuf;2]{[f.installation().join(files::retirement_relay::NAME),f.installation().join(files::retirement_ownership::NAME)]}

#[test]#[ignore="isolated fresh recovery descriptions contend with every retained lock owner"]
fn macos_retirement_recovery_root_fresh_locks_require_both_original_owners_gone(){
    use std::os::fd::AsRawFd;
    let f=recovery_fixture();let identity=f.identity().unwrap();assert!(recovery_identity(&f).is_err());
    let a=identity._enrollment_lock.try_clone().unwrap();let b=identity._state_lock.try_clone().unwrap();identity.finish().unwrap();
    assert!(recovery_identity(&f).is_err());files::close(a).unwrap();assert!(recovery_identity(&f).is_err());files::close(b).unwrap();
    let identity=recovery_identity(&f).unwrap();assert!(identity.recovery);retained_retirement_locks(&f,true);
    for file in [&identity._enrollment_lock,&identity._state_lock]{assert_ne!(unsafe{libc::fcntl(file.as_raw_fd(),libc::F_GETFD)}&libc::FD_CLOEXEC,0);}
    identity.finish().unwrap();retained_retirement_locks(&f,false);
}
#[test]#[ignore="isolated missing and invalid locks are never recreated by recovery"]
fn macos_retirement_recovery_root_missing_and_foreign_locks_stay_refused(){
    for name in ["enrollment.lock","state.lock"]{
        let f=recovery_fixture();let path=if name=="enrollment.lock"{f.installation().join(name)}else{f.registration().join(name)};
        fs::remove_file(&path).unwrap();assert!(recovery_identity(&f).is_err());assert!(!path.exists());
        for mode in [0o644,0o666]{fs::write(&path,b"").unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(mode)).unwrap();assert!(recovery_identity(&f).is_err());assert_eq!(fs::metadata(&path).unwrap().mode()&0o7777,mode);fs::remove_file(&path).unwrap();}
        std::os::unix::fs::symlink("missing",&path).unwrap();assert!(recovery_identity(&f).is_err());assert!(fs::symlink_metadata(path).unwrap().is_symlink());
    }
}
#[test]#[ignore="isolated normal retirement removes its exact socket and owner receipt"]
fn macos_retirement_recovery_root_live_owner_records_then_cleans_exact_endpoint(){
    let f=recovery_fixture();let identity=f.identity().unwrap();let before=fs::read(f.path().join("runtime.json")).unwrap();
    let endpoint=files::retirement_relay::Endpoint::open_release(&identity,uuid::Uuid::new_v4(),&||identity.check()).unwrap();let paths=recovery_paths(&f);
    assert!(paths.iter().all(|p|p.exists()));let m=fs::metadata(&paths[1]).unwrap();assert_eq!((m.uid(),m.gid(),m.mode()&0o7777,m.nlink()),(0,0,0o600,1));assert!(m.len()<=4096);
    assert!(files::retirement_ownership::recover(&identity,uuid::Uuid::new_v4(),&||Ok(())).is_err());endpoint.check().unwrap();endpoint.close().unwrap();
    assert!(paths.iter().all(|p|!p.exists()));assert_eq!(fs::read(f.path().join("runtime.json")).unwrap(),before);identity.finish().unwrap();
}
#[test]#[ignore="isolated recorded stale endpoint recovery survives a different observed boot"]
fn macos_retirement_recovery_root_stale_owned_socket_is_removed_idempotently(){
    let f=recovery_fixture();let originals=[f.path().join("runtime.json"),f.installation().join("runtime-bootstrap.json"),f.registration().join("state.bin")];let bytes:Vec<_>=originals.iter().map(|p|fs::read(p).unwrap()).collect();
    drop(recovery_detached(&f));let identity=recovery_identity(&f).unwrap();let boot=uuid::Uuid::new_v4();
    assert!(files::retirement_ownership::recover(&identity,boot,&||Ok(())).unwrap());assert!(recovery_paths(&f).iter().all(|p|!p.exists()));
    assert!(!files::retirement_ownership::recover(&identity,boot,&||Ok(())).unwrap());
    assert_eq!(bytes,originals.iter().map(|p|fs::read(p).unwrap()).collect::<Vec<_>>());identity.finish().unwrap();
}
#[test]#[ignore="isolated administrative recovery cannot become an active Source or delete a listening endpoint"]
fn macos_retirement_recovery_root_active_listener_and_source_conversion_are_refused(){
    let f=recovery_fixture();let listener=recovery_detached(&f);let paths=recovery_paths(&f);let before=fs::read(&paths[1]).unwrap();
    let identity=recovery_identity(&f).unwrap();assert!(files::retirement_ownership::recover(&identity,uuid::Uuid::new_v4(),&||Ok(())).is_err());assert_eq!(fs::read(&paths[1]).unwrap(),before);assert!(paths[0].exists());
    assert!(Source::from_identity(identity).is_err());retained_retirement_locks(&f,false);drop(listener);
    let identity=recovery_identity(&f).unwrap();assert!(files::retirement_ownership::recover(&identity,uuid::Uuid::new_v4(),&||Ok(())).unwrap());identity.finish().unwrap();
}
#[test]#[ignore="isolated no receipt never permits unlinking an unknown socket"]
fn macos_retirement_recovery_root_unrecorded_socket_is_preserved(){
    let f=recovery_fixture();let path=recovery_paths(&f)[0].clone();let listener=std::os::unix::net::UnixListener::bind(&path).unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o600)).unwrap();drop(listener);let inode=fs::metadata(&path).unwrap().ino();
    let identity=recovery_identity(&f).unwrap();assert!(files::retirement_ownership::recover(&identity,uuid::Uuid::new_v4(),&||Ok(())).is_err());assert_eq!(fs::metadata(&path).unwrap().ino(),inode);identity.finish().unwrap();
}
#[test]#[ignore="isolated malformed, foreign and noncanonical receipt inputs remain untouched"]
fn macos_retirement_recovery_root_receipt_substitution_and_hostile_bytes_are_refused(){
    for fault in ["operation","source","edition","boot","schema","unknown","noncanonical","png","oversize","mode","link"]{
        let f=recovery_fixture();drop(recovery_detached(&f));let paths=recovery_paths(&f);let original=fs::read(&paths[1]).unwrap();let mut value:serde_json::Value=serde_json::from_slice(&original).unwrap();
        match fault{
            "operation"=>value["operation"]=uuid::Uuid::new_v4().to_string().into(),"source"=>value["source"]=serde_json::to_value([0u8;32]).unwrap(),"edition"=>value["edition"]="foreign".into(),"boot"=>value["boot"]=uuid::Uuid::nil().to_string().into(),"schema"=>value["schema"]=2.into(),"unknown"=>value["image"]="PNG".into(),_=>{},
        }
        let raw=match fault{"png"=>b"\x89PNG\r\n\x1a\n".to_vec(),"oversize"=>vec![b' ';4097],"noncanonical"=>{let mut v=original.clone();v.push(b'\n');v},"mode"|"link"=>original,_=>serde_json::to_vec(&value).unwrap()};fs::write(&paths[1],&raw).unwrap();
        if fault=="mode"{fs::set_permissions(&paths[1],fs::Permissions::from_mode(0o644)).unwrap();}if fault=="link"{fs::hard_link(&paths[1],f.installation().join("foreign-owner-link")).unwrap();}
        let inode=fs::symlink_metadata(&paths[0]).unwrap().ino();let identity=recovery_identity(&f).unwrap();assert!(files::retirement_ownership::recover(&identity,uuid::Uuid::new_v4(),&||Ok(())).is_err(),"{fault}");assert_eq!(fs::metadata(&paths[0]).unwrap().ino(),inode);assert_eq!(fs::read(&paths[1]).unwrap(),raw);identity.finish().unwrap();
    }
}
#[test]#[ignore="isolated receipt cannot reclaim a same-mode foreign socket or a changed admission"]
fn macos_retirement_recovery_root_socket_and_operation_object_replacements_are_preserved(){
    for socket in [true,false]{
        let f=recovery_fixture();drop(recovery_detached(&f));let paths=recovery_paths(&f);
        let listener=if socket{fs::rename(&paths[0],f.installation().join("original.sock")).unwrap();let value=std::os::unix::net::UnixListener::bind(&paths[0]).unwrap();fs::set_permissions(&paths[0],fs::Permissions::from_mode(0o600)).unwrap();Some(value)}else{replace_root_record(&f.installation().join("release-transition.admitted.json"));None};
        let inode=fs::metadata(&paths[0]).unwrap().ino();let bytes=fs::read(&paths[1]).unwrap();let identity=recovery_identity(&f).unwrap();assert!(files::retirement_ownership::recover(&identity,uuid::Uuid::new_v4(),&||Ok(())).is_err());assert_eq!(fs::metadata(&paths[0]).unwrap().ino(),inode);assert_eq!(fs::read(&paths[1]).unwrap(),bytes);identity.finish().unwrap();drop(listener);
    }
}
#[test]#[ignore="isolated original lease and guard loss forbid cleanup; receipt-only completion is recoverable"]
fn macos_retirement_recovery_root_guard_budget_and_partial_cleanup_are_checked(){
    let f=recovery_fixture();drop(recovery_detached(&f));let paths=recovery_paths(&f);let identity=recovery_identity(&f).unwrap();let bytes=fs::read(&paths[1]).unwrap();
    assert!(files::retirement_ownership::recover(&identity,uuid::Uuid::new_v4(),&||Err(refused())).is_err());assert!(paths[0].exists());assert_eq!(fs::read(&paths[1]).unwrap(),bytes);identity.finish().unwrap();
    let mut identity=recovery_identity(&f).unwrap();identity.operation_limit=std::time::Duration::from_millis(1);std::thread::sleep(std::time::Duration::from_millis(5));assert!(files::retirement_ownership::recover(&identity,uuid::Uuid::new_v4(),&||Ok(())).is_err());assert!(identity.finish().is_err());assert!(paths[0].exists());
    let identity=recovery_identity(&f).unwrap();assert!(files::retirement_ownership::recover(&identity,uuid::Uuid::new_v4(),&||if paths[0].exists(){Ok(())}else{Err(refused())}).is_err());
    assert!(!paths[0].exists());assert_eq!(fs::read(&paths[1]).unwrap(),bytes);
    assert!(files::retirement_ownership::recover(&identity,uuid::Uuid::new_v4(),&||Ok(())).unwrap());assert!(!paths[1].exists());identity.finish().unwrap();
}
#[test]#[ignore="isolated owner receipt fixed role remains private, bounded and exclusive"]
fn macos_retirement_recovery_root_receipt_role_and_absent_scope_are_checked(){
    let f=recovery_fixture();let identity=f.identity().unwrap();
    assert!(identity.public.create_leased(files::retirement_ownership::NAME,b"{}",0o600,&||Ok(())).is_err());assert!(identity.installation.create_leased(files::retirement_ownership::NAME,b"{}",0o644,&||Ok(())).is_err());assert!(identity.installation.create_leased(files::retirement_ownership::NAME,&vec![b' ';4097],0o600,&||Ok(())).is_err());
    assert!(files::retirement_relay::Endpoint::open_release(&identity,uuid::Uuid::nil(),&||Ok(())).is_err());assert!(recovery_paths(&f).iter().all(|p|!p.exists()));identity.finish().unwrap();
    fs::remove_file(f.installation().join("release-transition.admitted.json")).unwrap();assert!(recovery_identity(&f).is_err());assert!(recovery_paths(&f).iter().all(|p|!p.exists()));
}

#[test]
#[ignore = "requires isolated Root recovery locks"]
fn macos_retirement_recovery_root_noop_checks_final_namespace() {
    use std::cell::Cell;
    for receipt in [true, false] {
        let fixture = recovery_fixture();
        let identity = recovery_identity(&fixture).unwrap();
        let [socket, owner] = recovery_paths(&fixture);
        let checks = Cell::new(0);
        let guard = || {
            checks.set(checks.get() + 1);
            if checks.get() == 3 {
                if receipt {
                    fs::write(&owner, b"new receipt")?;
                } else {
                    let _replacement = std::os::unix::net::UnixListener::bind(&socket)?;
                }
            }
            Ok(())
        };
        assert!(files::retirement_ownership::recover(&identity, uuid::Uuid::new_v4(), &guard).is_err());
        assert_eq!(socket.exists(), !receipt);
        assert_eq!(owner.exists(), receipt);
        identity.finish().unwrap();
    }
}

#[test]
#[ignore = "requires isolated Root socket ownership and a protected installation"]
fn macos_retirement_recovery_root_reappearing_endpoint_preserves_receipt() {
    use std::cell::Cell;
    use std::os::unix::net::UnixListener;

    let fixture = recovery_fixture();
    let identity = recovery_identity(&fixture).unwrap();
    let root = &identity.installation;
    let [socket, receipt] = recovery_paths(&fixture);
    let listener = UnixListener::bind(&socket).unwrap();
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o600)).unwrap();
    let node = root.directory().socket_identity(files::retirement_relay::NAME).unwrap();
    let owner = files::retirement_ownership::Owned::create(
        root, files::retirement_ownership::scope(&identity).unwrap(),
        uuid::Uuid::new_v4(), node, &|| identity.check(),
    ).unwrap();
    let original = fs::metadata(&receipt).unwrap().ino();
    drop(listener);
    fs::remove_file(&socket).unwrap();

    // Model a replacement arriving between the two cleanup checks.
    let checks = Cell::new(0);
    let guard = || {
        checks.set(checks.get() + 1);
        if checks.get() == 2 {
            let _replacement = UnixListener::bind(&socket)?;
        }
        identity.check()
    };
    assert!(owner.remove(root, &guard).is_err());
    assert!(socket.exists());
    assert_eq!(fs::metadata(&receipt).unwrap().ino(), original);
    identity.finish().unwrap();
}

fn update_source_fixture(f: &Fixture, reconcile: impl FnOnce(&Identity) -> Result<()>) -> Result<Source> {
    release_staging::load_update_source(
        RootDirectory::fixture(f.path(), false)?,
        RootDirectory::fixture(&f.installation(), true)?,
        RootDirectory::fixture(&f.registration(), true)?,
        ACCOUNT, MACHINE.into(), BootstrapBudget::capture(std::time::Duration::from_secs(30))?,
        reconcile,
    )
}

#[test]
#[ignore = "requires isolated Root installation and working enrollment"]
fn macos_update_source_clean_installation_uses_ordinary_identity() {
    let fixture = recovery_fixture();
    let source = update_source_fixture(&fixture, |_| panic!("unexpected relay recovery")).unwrap();
    assert!(!source.recovery);
    source.check().unwrap();
    source.finish().unwrap();
}

#[test]
#[ignore = "requires isolated Root retirement and protected socket"]
fn macos_update_source_recovers_detached_relay_under_locks_and_keeps_retirement() {
    use std::cell::Cell;
    let fixture = recovery_fixture();
    drop(recovery_detached(&fixture));
    let fence = fixture.path().join(crate::proxy::service_launchd::RETIREMENT);
    fs::write(&fence, b"retired").unwrap();
    let paths = recovery_paths(&fixture);

    // Before routing to recovery, the ordinary Source failed and left both names.
    assert!(fixture.identity().and_then(Source::from_identity).is_err());
    assert!(paths.iter().all(|p| p.exists()));
    let called = Cell::new(false);
    assert!(update_source_fixture(&fixture, |identity| {
        called.set(true);
        assert!(identity.recovery);
        assert!(recovery_identity(&fixture).is_err());
        assert!(files::retirement_ownership::recover(identity, uuid::Uuid::new_v4(), &|| Ok(()))?);
        Ok(())
    }).is_err());
    assert!(called.get());
    assert!(paths.iter().all(|p| !p.exists()));
    assert_eq!(fs::read(&fence).unwrap(), b"retired");
    assert!(update_source_fixture(&fixture, |_| panic!("relay already removed")).is_err());
}

#[test]
#[ignore = "requires isolated Root operation and release mutation marker"]
fn macos_update_source_preserves_live_relay_and_refuses_later_mutation() {
    let fixture = recovery_fixture();
    let listener = recovery_detached(&fixture);
    let [socket, receipt] = recovery_paths(&fixture);
    let socket_inode = fs::metadata(&socket).unwrap().ino();
    let original = fs::read(&receipt).unwrap();
    let called = std::cell::Cell::new(false);
    assert!(update_source_fixture(&fixture, |identity| {
        called.set(true);
        files::retirement_ownership::recover(identity, uuid::Uuid::new_v4(), &|| Ok(())).map(|_| ())
    }).is_err());
    assert!(called.get());
    drop(listener);
    fs::write(fixture.path().join(crate::proxy::service_launchd::RELEASE_MUTATION), b"mutation").unwrap();
    assert!(update_source_fixture(&fixture, |_| panic!("mutation already started")).is_err());
    assert_eq!(fs::metadata(&socket).unwrap().ino(), socket_inode);
    assert_eq!(fs::read(&receipt).unwrap(), original);
}
