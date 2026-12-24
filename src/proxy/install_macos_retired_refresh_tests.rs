// Linux-only isolated fixtures. Production refresh/retirement/withdrawal run
// unchanged; only the native account, boot and job-manager observations differ.
fn retired_refresh_fixture(existing: bool) -> (Fixture, RetireManager<'static>, Vec<u8>) {
    let f = retire_fixture();
    let first = f.policy_request(8, 4);
    if existing { f.refresh_policy(&first).unwrap(); }
    let request = if existing { f.policy_request(9, 5) } else { first };
    // Model the native entry's successful check before it acquires Identity.
    let identity = f.identity().unwrap();
    retirement::require_active(&identity.public, &identity.installation).unwrap();
    identity.finish().unwrap();
    let manager = RetireManager::new();
    retire_run(&f, &manager).unwrap();
    manager.calls.borrow_mut().clear();
    manager.process_calls.borrow_mut().clear();
    (f, manager, request)
}

#[test] #[ignore = "isolated completed retirement interleaves after the entry precheck"]
fn macos_retired_refresh_root_precheck_cannot_authorize_first_publication_after_retirement() {
    let (f, _manager, request) = retired_refresh_fixture(false);
    let called = Cell::new(0);
    let result = f.refresh_policy_with(&request, || { called.set(called.get()+1); Ok((ACCOUNT, MACHINE.into())) });
    assert!(result.is_err(), "accepted retired refresh; overlay_present={}", f.policy_file().exists());
    assert_eq!(called.get(), 0);
    assert!(!f.policy_file().exists() && !f.policy_pending().exists());
}

#[test] #[ignore = "isolated retired installation cannot advance an existing signed overlay"]
fn macos_retired_refresh_root_higher_valid_revision_preserves_original_overlay_inode_and_bytes() {
    let (f, _manager, request) = retired_refresh_fixture(true);
    let path = f.policy_file(); let original = fs::read(&path).unwrap(); let before = fs::metadata(&path).unwrap();
    let result = f.refresh_policy(&request);
    assert!(result.is_err(), "accepted higher policy after retirement");
    assert_eq!(fs::read(&path).unwrap(), original);
    let after = fs::metadata(path).unwrap(); assert_eq!((after.dev(), after.ino()), (before.dev(), before.ino()));
    assert!(!f.policy_pending().exists());
}

#[test] #[ignore = "isolated exact replay is not a new authorization after retirement"]
fn macos_retired_refresh_root_exact_existing_snapshot_cannot_acknowledge_retired_refresh() {
    let f = retire_fixture(); let request = f.policy_request(8, 4); f.refresh_policy(&request).unwrap();
    let manager = RetireManager::new(); retire_run(&f, &manager).unwrap();
    let path = f.policy_file(); let original = fs::read(&path).unwrap(); let inode = fs::metadata(&path).unwrap().ino();
    assert!(f.refresh_policy(&request).is_err(), "accepted exact replay after retirement");
    assert_eq!(fs::read(&path).unwrap(), original); assert_eq!(fs::metadata(path).unwrap().ino(), inode);
}

#[test] #[ignore = "isolated every private progress name and the public marker deny refresh"]
fn macos_retired_refresh_root_partial_or_malformed_retirement_refuses_before_any_observer_or_write() {
    for name in ["service-retirement.json", "service-retirement.intent.json", "service-retirement.accepted.json",
        "service-retire-maintenance.intent.json", "service-retire-maintenance.accepted.json",
        "service-retire-agent.intent.json", "service-retire-agent.accepted.json"] {
        let f = policy_fixture(); let request = f.policy_request(8, 4);
        let public = name == "service-retirement.json";
        let path = if public { f.path().join(name) } else { f.installation().join(name) };
        fs::write(&path, b"pending or malformed retirement").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(if public {0o644} else {0o600})).unwrap();
        let called = Cell::new(0);
        let result = f.refresh_policy_with(&request, || { called.set(called.get()+1); Ok((ACCOUNT, MACHINE.into())) });
        assert!(result.is_err(), "accepted retirement progress {name}"); assert_eq!(called.get(), 0);
        assert!(!f.policy_file().exists() && !f.policy_pending().exists());
        assert_eq!(fs::read(&path).unwrap(), b"pending or malformed retirement");
        fs::remove_file(path).unwrap();
        // A positive control proves the request, signatures and floors were valid.
        f.refresh_policy(&request).unwrap(); assert!(f.policy_file().exists());
    }
}

#[test] #[ignore = "isolated retirement appears during the original account observation"]
fn macos_retired_refresh_root_observer_invalidation_refuses_before_stage_creation() {
    let f = policy_fixture(); let request = f.policy_request(8, 4); let inserted = Cell::new(false);
    let result = f.refresh_policy_with(&request, || {
        if !inserted.get() {
            let path = retire_marker(&f); fs::write(&path, b"retirement appeared").unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o644)).unwrap(); inserted.set(true);
        }
        Ok((ACCOUNT, MACHINE.into()))
    });
    assert!(inserted.get()); assert!(result.is_err(), "accepted publication after observer invalidation");
    assert!(!f.policy_file().exists() && !f.policy_pending().exists());
}

#[test] #[ignore = "isolated historical identity stays usable for its withdrawal purpose"]
fn macos_retired_refresh_root_refusal_preserves_retirement_and_discovery_withdrawal_authority() {
    let (f, manager, request) = retired_refresh_fixture(false);
    let path = retire_done(&f); let original = fs::read(&path).unwrap(); let inode = fs::metadata(&path).unwrap().ino();
    assert!(f.refresh_policy(&request).is_err(), "retired policy mutation was accepted");
    assert!(!f.policy_file().exists() && !f.policy_pending().exists());
    f.identity().unwrap().finish().unwrap(); unpublish_run(&f, &manager).unwrap();
    assert_eq!(fs::read(&path).unwrap(), original); assert_eq!(fs::metadata(path).unwrap().ino(), inode);
    assert!(manager.calls.borrow().is_empty() && manager.process_calls.borrow().is_empty());
    assert!(unpublish_record(&f, true).exists()); assert!(f.source().is_err());
}
