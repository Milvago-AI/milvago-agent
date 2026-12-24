// Root Source, crypto, delegation, framed process I/O and real service UID run.
// Apple code/layout admissions, OD/hardware and native routing are stand-ins.
#[derive(Default)]struct BpControl{launches:std::cell::Cell<usize>,child_completed:std::cell::Cell<bool>,closed:std::cell::Cell<bool>,fail_close:std::cell::Cell<bool>}
type BpCtl=std::rc::Rc<BpControl>;
struct BpInspection{control:BpCtl}
impl preflight::bound::Inspector for BpInspection{
    fn observe(&mut self,_source:&Source,_jobs:crate::proxy::service_check::JobState,guard:&mut dyn FnMut()->Result<()>,action:&mut dyn FnMut()->Result<()>)->Result<()>{
        let result=(||{guard()?;assert!(!self.control.closed.get());action()?;guard()})();self.control.closed.set(true);
        if self.control.fail_close.get(){Err("fixture native close refused".into())}else{result}
    }
}
struct BpLauncher<'a>{f:&'a Fixture,mode:&'a str,control:BpCtl}
impl preflight::bound::Launcher for BpLauncher<'_>{
    fn check(&mut self,_source:&Source,request:&crate::proxy::service_check::Request,guard:&mut dyn FnMut()->Result<()>)->Result<()>{
        assert!(!self.control.closed.get());assert!(self.f.source().is_err(),"Root Source locks must remain held while child reads service state");
        self.control.launches.set(self.control.launches.get()+1);
        if self.mode=="bad-gid"{let name=std::ffi::CString::new(self.f.path().join("proxy-tls/keys").as_os_str().as_encoded_bytes()).unwrap();assert_eq!(unsafe{libc::chown(name.as_ptr(),ACCOUNT.uid,ACCOUNT.gid+1)},0);}
        let deadline=Instant::now()+std::time::Duration::from_millis(if self.mode=="block"{50}else{5000});
        let result=crate::proxy::install_operation::fixture_service_exchange(request,self.f.path(),self.mode,&mut ||{guard()?;if Instant::now()>=deadline{Err("fixture child tighter budget expired".into())}else{Ok(())}});
        if self.mode!="block"{
            use std::os::unix::fs::OpenOptionsExt;use std::io::Read;
            let path=self.f.path().join("proof-result/outcome");let m=fs::symlink_metadata(&path)?;
            assert!(m.is_file());assert_eq!((m.uid(),m.gid(),m.nlink(),m.mode()&0o7777,m.len()),(ACCOUNT.uid,ACCOUNT.gid,1,0o644,8));
            let mut file=fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_NONBLOCK).open(path)?;let mut bytes=Vec::new();Read::by_ref(&mut file).take(9).read_to_end(&mut bytes)?;
            let expected=if ["changed-credential","bad-key","bad-gid","stale-policy-no-tls"].contains(&self.mode){b"REFUSED!"}else{b"ACCEPTED"};assert_eq!(bytes,expected);
        }
        self.control.child_completed.set(true);
        result
    }
}
fn bp_service(f:&Fixture){
    handoff_source(f.source().unwrap(),||Ok((ACCOUNT,MACHINE.into()))).unwrap();
    bp_oracle_paths(f);
}
fn bp_oracle_paths(f:&Fixture){
    fs::write(f.path().join("machine-id"),MACHINE).unwrap();fs::set_permissions(f.path().join("machine-id"),fs::Permissions::from_mode(0o644)).unwrap();
    let path=f.path().join("proof-result");fs::create_dir(&path).unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o755)).unwrap();let name=std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();assert_eq!(unsafe{libc::chown(name.as_ptr(),ACCOUNT.uid,ACCOUNT.gid)},0);
}

fn preparation_input(tls: bool) -> Vec<u8> {
    let roots = if tls {
        use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair, KeyUsagePurpose};
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        vec![STANDARD.encode(params.self_signed(&KeyPair::generate().unwrap()).unwrap().der())]
    } else { Vec::new() };
    serde_json::to_vec(&serde_json::json!({
        "schema": 1, "edition": crate::extension_update::EDITION,
        "release": env!("CARGO_PKG_VERSION"), "roots": roots,
    })).unwrap()
}
fn preparation_complete(f: &Fixture) -> std::path::PathBuf {
    f.installation().join("installation-preparation.complete.json")
}
fn preparation_intent(f: &Fixture) -> std::path::PathBuf {
    f.installation().join("installation-preparation.intent.json")
}
fn preparation_fixture_run(
    f: &Fixture, bytes: &[u8], tls: bool, mode: &str, control: BpCtl,
    observe: impl FnMut() -> Result<(Account, String)>,
) -> Result<()> {
    preparation::perform(f.source()?, bytes,
        |_| Ok(if tls { vec!["a.example.com".into(), "b.example.com".into()] } else { Vec::new() }),
        observe, co_stages(f, CoCtl::default()), BpInspection { control: control.clone() },
        BpLauncher { f, mode, control })
}
fn preparation_fixture_publish(
    f: &Fixture, tls: bool, mode: &str, control: BpCtl,
    observe: impl FnMut() -> Result<(Account, String)>,
) -> Result<()> {
    preparation::publish_jobs(f.source()?, launchd_directory(f),
        |_| Ok(if tls { vec!["a.example.com".into(), "b.example.com".into()] } else { Vec::new() }),
        observe, BpInspection { control: control.clone() }, BpLauncher { f, mode, control }, |_| Ok(()))
}

fn preparation_retry_fixture(tls: bool) -> (Fixture, Vec<u8>) {
    let f = co_fixture();
    bp_oracle_paths(&f);
    let input = preparation_input(tls);
    preparation_fixture_run(&f, &input, tls, if tls { "tls" } else { "no-tls" }, BpCtl::default(),
        || Ok((ACCOUNT, MACHINE.into()))).unwrap();
    (f, input)
}
fn preparation_retry_snapshot(f: &Fixture) -> Vec<(std::path::PathBuf, (u64, u64), Vec<u8>)> {
    let mut paths = vec![preparation_intent(f), preparation_complete(f), f.private(), f.public(),
        f.registration().join("state.bin"), f.registration().join("state.key"), f.path().join("runtime.json")];
    for name in ["runtime-bootstrap.json", "provision.json", "component-install.intent.json", "component-install.complete.json", "service-state.intent.json",
        "service-state.prepared.json", "service-state.delegating.json", "service-state.complete.json",
        "service-binaries.intent.json", "service-binaries.complete.json", "review-bundle.intent.json",
        "review-bundle.complete.json", "application-bundle.intent.json", "application-bundle.complete.json",
        "service-layout.intent.json", "service-layout.prepared.json", "service-layout.delegated.json", "service-layout.complete.json",
        "service-jobs.intent.json", "tls-maintenance.intent.json", "tls-maintenance.complete.json"] {
        paths.push(f.installation().join(name));
    }
    let tls_paths = ["tls-upstream.intent.json", "tls-upstream/upstream-publication.json", "tls-issuance.intent.json",
        "tls-issuance.complete.json", "tls-import.intent.json", "tls-import.complete.json", "tls-issuer/issuer-ca.pk8"];
    if f.path().join("proxy-tls").exists() {
        for name in tls_paths { paths.push(f.installation().join(name)); }
        paths.push(f.path().join("proxy-tls/generation.json"));
    } else {
        for name in tls_paths { assert!(!f.installation().join(name).exists()); }
    }
    paths.into_iter().map(|path| {
        let m = fs::metadata(&path).unwrap();
        let bytes = fs::read(&path).unwrap();
        (path, (m.dev(), m.ino()), bytes)
    }).collect()
}
fn preparation_retry_unchanged(snapshot: &[(std::path::PathBuf, (u64, u64), Vec<u8>)]) {
    for (path, identity, bytes) in snapshot {
        let m = fs::metadata(path).unwrap();
        assert_eq!((m.dev(), m.ino()), *identity, "record identity changed: {path:?}");
        assert_eq!(fs::read(path).unwrap(), *bytes, "record contents changed: {path:?}");
    }
}

#[test]
#[ignore = "isolated completed preparation retry with actual service UID"]
fn macos_preparation_root_retry_preserves_all_original_records_without_tls() {
    let (f, input) = preparation_retry_fixture(false);
    let snapshot = preparation_retry_snapshot(&f);
    for _ in 0..2 {
        let control = BpCtl::default();
        preparation_fixture_run(&f, &input, false, "no-tls", control.clone(), || Ok((ACCOUNT, MACHINE.into()))).unwrap();
        assert!(control.closed.get() && control.launches.get() == 1);
        preparation_retry_unchanged(&snapshot);
    }
    assert!(fs::read_dir(launchd_path(&f)).unwrap().next().is_none());
    preparation_fixture_publish(&f, false, "no-tls", BpCtl::default(), || Ok((ACCOUNT, MACHINE.into()))).unwrap();
    launchd_reader(&f).unwrap();
    preparation_retry_unchanged(&snapshot);
}

#[test]
#[ignore = "isolated completed TLS preparation retry with actual service UID"]
fn macos_preparation_root_retry_preserves_existing_tls_and_never_reissues() {
    let (f, input) = preparation_retry_fixture(true);
    let snapshot = preparation_retry_snapshot(&f);
    let generation = fs::read(f.path().join("proxy-tls/generation.json")).unwrap();
    let stages = CoCtl::default();
    let control = BpCtl::default();
    preparation::perform(f.source().unwrap(), &input,
        |_| Ok(vec!["a.example.com".into(), "b.example.com".into()]), || Ok((ACCOUNT, MACHINE.into())),
        co_stages(&f, stages.clone()), BpInspection { control: control.clone() }, BpLauncher { f: &f, mode: "tls", control: control.clone() }).unwrap();
    assert!(stages.steps.borrow().is_empty() && stages.closes.get() == 1);
    assert!(control.closed.get() && control.launches.get() == 1);
    assert_eq!(fs::read(f.path().join("proxy-tls/generation.json")).unwrap(), generation);
    preparation_retry_unchanged(&snapshot);
}

#[test]
#[ignore = "isolated retry admission requires the same closed request"]
fn macos_preparation_root_retry_refuses_changed_request_and_upstream_roots() {
    let (f, input) = preparation_retry_fixture(true);
    let snapshot = preparation_retry_snapshot(&f);
    let original: serde_json::Value = serde_json::from_slice(&input).unwrap();
    let mut cases = Vec::new();
    for (name, value) in [("schema", serde_json::json!(2)), ("edition", serde_json::json!("other")),
        ("release", serde_json::json!("1.2.3")), ("roots", serde_json::json!([])),
        ("roots", serde_json::json!([null])), ("unknown", serde_json::json!(true))] {
        let mut changed = original.clone(); changed[name] = value; cases.push(serde_json::to_vec(&changed).unwrap());
    }
    cases.push(preparation_input(true));
    for bytes in cases {
        let c = BpCtl::default();
        assert!(preparation_fixture_run(&f, &bytes, true, "tls", c.clone(), || Ok((ACCOUNT, MACHINE.into()))).is_err());
        assert_eq!(c.launches.get(), 0);
        preparation_retry_unchanged(&snapshot);
    }
}

#[test]
#[ignore = "isolated retry refuses incomplete or noncanonical preparation evidence"]
fn macos_preparation_root_retry_refuses_missing_or_edited_preparation_records() {
    for kind in 0..4 {
        let (f, input) = preparation_retry_fixture(false);
        let path = if kind == 0 { preparation_intent(&f) } else { preparation_complete(&f) };
        if kind < 2 { fs::remove_file(&path).unwrap(); }
        else if kind == 2 { let mut bytes = fs::read(&path).unwrap(); bytes.push(b'\n'); fs::write(&path, bytes).unwrap(); }
        else {
            let bytes = String::from_utf8(fs::read(&path).unwrap()).unwrap();
            let v: serde_json::Value = serde_json::from_str(&bytes).unwrap();
            let old = serde_json::to_string(&v["service"]).unwrap();
            assert_eq!(bytes.matches(&old).count(), 1);
            fs::write(&path, bytes.replace(&old, &serde_json::to_string(&[0u8;32]).unwrap())).unwrap();
        }
        let before = fs::read(f.registration().join("state.bin")).unwrap();
        let c = BpCtl::default();
        assert!(preparation_fixture_run(&f, &input, false, "no-tls", c.clone(), || Ok((ACCOUNT, MACHINE.into()))).is_err());
        assert_eq!(c.launches.get(), usize::from(kind == 3));
        assert_eq!(fs::read(f.registration().join("state.bin")).unwrap(), before);
        assert_eq!(path.exists(), kind >= 2);
    }
}

#[test]
#[ignore = "isolated retry retains evidence through the last observer"]
fn macos_preparation_root_retry_refuses_same_bytes_replacement_after_child() {
    for kind in 0..3 {
        let (f, input) = preparation_retry_fixture(false);
        let target = match kind { 0 => preparation_intent(&f), 1 => preparation_complete(&f), _ => co_complete(&f) };
        let control = BpCtl::default();
        let mut replaced = false;
        let result = preparation_fixture_run(&f, &input, false, "no-tls", control.clone(), || {
            if control.child_completed.get() && !replaced { replace_root_record(&target); replaced = true; }
            Ok((ACCOUNT, MACHINE.into()))
        });
        assert!(replaced && result.is_err() && control.launches.get() == 1);
        assert!(target.exists() && preparation_complete(&f).exists());
    }
}

#[test]
#[ignore = "isolated retry verifies the child reply and native close before success"]
fn macos_preparation_root_retry_refuses_failed_child_or_inspector_close() {
    for mode in ["reply-then-fail", "no-tls"] {
        let tls = mode == "reply-then-fail";
        let (f, input) = preparation_retry_fixture(tls);
        let snapshot = preparation_retry_snapshot(&f);
        let c = BpCtl::default(); c.fail_close.set(mode == "no-tls");
        assert!(preparation_fixture_run(&f, &input, tls, mode, c.clone(), || Ok((ACCOUNT, MACHINE.into()))).is_err());
        assert!(c.closed.get() && c.launches.get() == 1);
        preparation_retry_unchanged(&snapshot);
        preparation_fixture_run(&f, &input, tls, if tls { "tls" } else { "no-tls" }, BpCtl::default(), || Ok((ACCOUNT, MACHINE.into()))).unwrap();
        preparation_retry_unchanged(&snapshot);
    }
}

#[test]
#[ignore = "isolated retry cannot rearm the original Source deadline"]
fn macos_preparation_root_retry_keeps_original_budget_before_observation() {
    let (f, input) = preparation_retry_fixture(false);
    let snapshot = preparation_retry_snapshot(&f);
    let mut source = f.source().unwrap();
    source.identity.started = Instant::now() - std::time::Duration::from_millis(29000);
    let control = BpCtl::default();
    let mut observed = false;
    let result = preparation::perform(source, &input, |_| Ok(Vec::new()), || {
        assert!(!observed); observed = true;
        std::thread::sleep(std::time::Duration::from_millis(1100)); Ok((ACCOUNT, MACHINE.into()))
    }, co_stages(&f, CoCtl::default()), BpInspection { control: control.clone() }, BpLauncher { f: &f, mode: "no-tls", control: control.clone() });
    assert!(observed && result.is_err() && control.launches.get() == 0);
    preparation_retry_unchanged(&snapshot);
}

#[test]
#[ignore = "isolated preparation retry does not adopt published launchd jobs"]
fn macos_preparation_root_retry_refuses_discovery_and_post_close_failure() {
    let (f, input) = preparation_retry_fixture(false);
    let snapshot = preparation_retry_snapshot(&f);
    let stages = CoCtl::default(); stages.close_error.set(true);
    let control = BpCtl::default();
    assert!(preparation::perform(f.source().unwrap(), &input, |_| Ok(Vec::new()), || Ok((ACCOUNT, MACHINE.into())),
        co_stages(&f, stages.clone()), BpInspection { control: control.clone() }, BpLauncher { f: &f, mode: "no-tls", control: control.clone() }).is_err());
    assert!(stages.steps.borrow().is_empty() && stages.closes.get() == 1 && control.closed.get() && control.launches.get() == 1);
    preparation_retry_unchanged(&snapshot);
    preparation_fixture_publish(&f, false, "no-tls", BpCtl::default(), || Ok((ACCOUNT, MACHINE.into()))).unwrap();
    let c = BpCtl::default();
    assert!(preparation_fixture_run(&f, &input, false, "no-tls", c.clone(), || Ok((ACCOUNT, MACHINE.into()))).is_err());
    assert_eq!(c.launches.get(), 0);
    launchd_reader(&f).unwrap();
    preparation_retry_unchanged(&snapshot);
}

#[test]
#[ignore = "isolated completed preparation retains both durability barriers"]
fn macos_preparation_root_retry_resynchronizes_each_original_preparation_record() {
    for complete in [false, true] {
        let (f, input) = preparation_retry_fixture(false);
        let snapshot = preparation_retry_snapshot(&f);
        let path = if complete { preparation_complete(&f) } else { preparation_intent(&f) };
        let m = fs::metadata(path).unwrap();
        files::inject_sync_fault(m.dev(), m.ino());
        let c = BpCtl::default();
        assert!(preparation_fixture_run(&f, &input, false, "no-tls", c.clone(), || Ok((ACCOUNT, MACHINE.into()))).is_err());
        assert!(files::sync_fault_consumed() && c.launches.get() == 0);
        preparation_retry_unchanged(&snapshot);
        preparation_fixture_run(&f, &input, false, "no-tls", BpCtl::default(), || Ok((ACCOUNT, MACHINE.into()))).unwrap();
        preparation_retry_unchanged(&snapshot);
    }
}

fn preparation_fixture_release_expiry(f: &Fixture, seconds: i64) -> milvago_browser_agent::Timestamp {
    use ed25519_dalek::{Signer, SigningKey};
    let path = f.installation().join("runtime-bootstrap.json");
    let original = String::from_utf8(fs::read(&path).unwrap()).unwrap();
    let intent: serde_json::Value = serde_json::from_str(&original).unwrap();
    let input: serde_json::Value = serde_json::from_str(intent["release_request"].as_str().unwrap()).unwrap();
    let envelope = &input["release_manifest"];
    let old_payload = envelope["payload"].as_str().unwrap();
    let payload = String::from_utf8(STANDARD.decode(old_payload).unwrap()).unwrap();
    let manifest: serde_json::Value = serde_json::from_str(&payload).unwrap();
    assert_eq!(manifest["schema"], 2);
    let old_expiry = manifest["expires_at"].as_str().unwrap();
    let expires = milvago_browser_agent::Timestamp::now() + time::Duration::seconds(seconds);
    let expiry = expires.rfc3339_seconds();
    assert_eq!(payload.matches(old_expiry).count(), 1);
    let payload = payload.replace(old_expiry, &expiry);
    let mut message = b"milvago.macos-runtime-release.v2\0".to_vec(); message.extend_from_slice(payload.as_bytes());
    let signature = STANDARD.encode(SigningKey::from_bytes(&[42;32]).sign(&message).to_bytes());
    let old_signature = envelope["signature"].as_str().unwrap();
    assert_eq!(original.matches(old_payload).count(), 1);
    assert_eq!(original.matches(old_signature).count(), 1);
    fs::write(path, original.replace(old_payload, &STANDARD.encode(payload.as_bytes())).replace(old_signature, &signature)).unwrap();
    expires
}

#[test]
#[ignore = "isolated historical preparation observation never renews publication authority"]
fn macos_preparation_root_retry_observes_expired_release_without_allowing_publication() {
    let f = co_fixture(); bp_oracle_paths(&f);
    let expires = preparation_fixture_release_expiry(&f, 5);
    let request = preparation_input(false);
    preparation_fixture_run(&f, &request, false, "no-tls", BpCtl::default(), || Ok((ACCOUNT, MACHINE.into()))).unwrap();
    let snapshot = preparation_retry_snapshot(&f);
    let deadline = Instant::now() + std::time::Duration::from_secs(6);
    while milvago_browser_agent::Timestamp::now() <= expires {
        assert!(Instant::now() < deadline); std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let c = BpCtl::default();
    preparation_fixture_run(&f, &request, false, "no-tls", c.clone(), || Ok((ACCOUNT, MACHINE.into()))).unwrap();
    assert!(c.closed.get() && c.launches.get() == 1);
    assert!(preparation_fixture_publish(&f, false, "no-tls", BpCtl::default(), || Ok((ACCOUNT, MACHINE.into()))).is_err());
    assert!(!launchd_intent(&f).exists() && !launchd_receipt(&f).exists());
    assert!(fs::read_dir(launchd_path(&f)).unwrap().next().is_none());
    preparation_retry_unchanged(&snapshot);
}

fn publication_recovery_fixture(point: files::Fault) -> Fixture {
    let f = co_fixture();
    bp_oracle_paths(&f);
    preparation_fixture_run(&f, &preparation_input(false), false, "no-tls", BpCtl::default(),
        || Ok((ACCOUNT, MACHINE.into()))).unwrap();
    files::inject(point);
    let control = BpCtl::default();
    assert!(preparation_fixture_publish(&f, false, "no-tls", control.clone(), || Ok((ACCOUNT, MACHINE.into()))).is_err());
    assert!(files::fault_consumed() && control.closed.get() && control.launches.get() == 1);
    f
}

fn assert_publication_resumes(point: files::Fault) {
    let f = publication_recovery_fixture(point);
    let discovery = launchd_path(&f);
    let unrelated = discovery.join("unrelated.plist");
    fs::write(&unrelated, b"untouched").unwrap();
    let pending_receipt = f.path().join(crate::proxy::service_launchd::RECEIPT_STAGE);
    let jobs = crate::proxy::service_launchd::names().map(|(stage, name)| (discovery.join(stage), discovery.join(name)));
    let (agent, maintenance, receipt) = match point {
        files::Fault::LaunchdIntent => (None, None, None),
        files::Fault::LaunchdStaged => (Some(false), Some(false), None),
        files::Fault::LaunchdFirst => (Some(true), Some(false), None),
        files::Fault::LaunchdPair => (Some(true), Some(true), None),
        files::Fault::LaunchdReceipt => (Some(true), Some(true), Some(false)),
        files::Fault::LaunchdPublished | files::Fault::LaunchdComplete | files::Fault::LaunchdAck => {
            (Some(true), Some(true), Some(true))
        }
        _ => panic!("unexpected publication barrier"),
    };
    let mut held = Vec::new();
    for ((pending, final_path), location) in jobs.into_iter().chain([(pending_receipt, launchd_receipt(&f))])
        .zip([agent, maintenance, receipt])
    {
        assert_eq!(pending.exists(), location == Some(false), "unexpected staging path {pending:?}");
        assert_eq!(final_path.exists(), location == Some(true), "unexpected final path {final_path:?}");
        if let Some(promoted) = location {
            let existing = if promoted { &final_path } else { &pending };
            let m = fs::metadata(existing).unwrap();
            let bytes = fs::read(existing).unwrap();
            held.push((final_path, (m.dev(), m.ino()), bytes));
        }
    }
    for (path, expected) in [
        (launchd_intent(&f), true),
        (preparation_complete(&f), true),
        (f.installation().join("service-launchd.prepared.json"), agent.is_some()),
        (f.installation().join("service-launchd.receipt-ready.json"), receipt.is_some()),
    ]
    {
        assert_eq!(path.exists(), expected, "unexpected journal {path:?}");
        if expected {
            let m = fs::metadata(&path).unwrap();
            let bytes = fs::read(&path).unwrap();
            held.push((path, (m.dev(), m.ino()), bytes));
        }
    }
    let control = BpCtl::default();
    preparation_fixture_publish(&f, false, "no-tls", control.clone(), || Ok((ACCOUNT, MACHINE.into()))).unwrap();
    assert!(control.closed.get() && control.launches.get() == 1);
    for (path, original, bytes) in held {
        let m = fs::metadata(&path).unwrap();
        assert_eq!((m.dev(), m.ino()), original);
        assert_eq!(fs::read(path).unwrap(), bytes);
    }
    launchd_reader(&f).unwrap();
    assert_eq!(fs::read_dir(discovery).unwrap().count(), 3);
    assert_eq!(fs::read(unrelated).unwrap(), b"untouched");
    assert!(!f.installation().join("service-start-agent.intent.json").exists());
    assert!(!f.installation().join("service-start-maintenance.intent.json").exists());
}

#[test]
#[ignore = "isolated recovery with actual service UID"]
fn macos_preparation_root_resumes_intent_and_staged_pair() {
    for point in [files::Fault::LaunchdIntent, files::Fault::LaunchdStaged] {
        assert_publication_resumes(point);
    }
}

#[test]
#[ignore = "isolated recovery with actual service UID"]
fn macos_preparation_root_resumes_partial_pair_and_staged_receipt() {
    for point in [files::Fault::LaunchdFirst, files::Fault::LaunchdPair, files::Fault::LaunchdReceipt] {
        assert_publication_resumes(point);
    }
}

#[test]
#[ignore = "isolated recovery with actual service UID"]
fn macos_preparation_root_reopens_completed_publication_after_lost_ack() {
    for point in [files::Fault::LaunchdPublished, files::Fault::LaunchdComplete, files::Fault::LaunchdAck] {
        assert_publication_resumes(point);
    }
}

#[test]
#[ignore = "isolated recovery rejects replacement of a recorded file"]
fn macos_preparation_root_refuses_identical_bytes_from_different_inodes() {
    let [(agent_stage, agent), _] = crate::proxy::service_launchd::names();
    for (point, name) in [(files::Fault::LaunchdStaged, agent_stage), (files::Fault::LaunchdFirst, agent),
        (files::Fault::LaunchdReceipt, crate::proxy::service_launchd::RECEIPT_STAGE),
        (files::Fault::LaunchdAck, crate::proxy::service_launchd::RECEIPT)]
    {
        let f = publication_recovery_fixture(point);
        let path = if matches!(point, files::Fault::LaunchdStaged | files::Fault::LaunchdFirst) {
            launchd_path(&f).join(name)
        } else {
            f.path().join(name)
        };
        let old = path.with_extension("original");
        fs::rename(&path, &old).unwrap();
        fs::copy(&old, &path).unwrap();
        let m = fs::metadata(&path).unwrap();
        let control = BpCtl::default();
        assert!(preparation_fixture_publish(&f, false, "no-tls", control.clone(), || Ok((ACCOUNT, MACHINE.into()))).is_err());
        assert_eq!(control.launches.get(), 0);
        assert_eq!(fs::metadata(&path).unwrap().ino(), m.ino());
        assert_eq!(fs::read(path).unwrap(), fs::read(old).unwrap());
    }
}

#[test]
#[ignore = "isolated recovery checks missing journals and unexpected discovery names"]
fn macos_preparation_root_refuses_orphan_reversed_or_ambiguous_publication() {
    let [(agent_stage, agent), (maintenance_stage, maintenance)] = crate::proxy::service_launchd::names();
    for case in 0..6 {
        let point = if case == 1 { files::Fault::LaunchdReceipt } else { files::Fault::LaunchdStaged };
        let f = publication_recovery_fixture(point);
        let discovery = launchd_path(&f);
        match case {
            0 => fs::remove_file(f.installation().join("service-launchd.prepared.json")).unwrap(),
            1 => fs::remove_file(f.installation().join("service-launchd.receipt-ready.json")).unwrap(),
            2 => fs::rename(discovery.join(maintenance_stage), discovery.join(maintenance)).unwrap(),
            3 => std::os::unix::fs::symlink("missing-fixture", discovery.join(agent)).unwrap(),
            4 => fs::write(f.installation().join("service-start-agent.intent.json"), b"unresolved").unwrap(),
            _ => {
                fs::remove_file(launchd_intent(&f)).unwrap();
                fs::remove_file(discovery.join(agent_stage)).unwrap();
                fs::remove_file(discovery.join(maintenance_stage)).unwrap();
            }
        }
        let control = BpCtl::default();
        assert!(preparation_fixture_publish(&f, false, "no-tls", control.clone(), || Ok((ACCOUNT, MACHINE.into()))).is_err());
        assert_eq!(control.launches.get(), 0);
        assert!(!launchd_receipt(&f).exists());
        if case != 3 { assert!(!discovery.join(agent).exists() || case == 1); }
    }
    let f = publication_recovery_fixture(files::Fault::LaunchdAck);
    let discovery = launchd_path(&f);
    fs::copy(discovery.join(agent), discovery.join(agent_stage)).unwrap();
    let control = BpCtl::default();
    assert!(preparation_fixture_publish(&f, false, "no-tls", control.clone(), || Ok((ACCOUNT, MACHINE.into()))).is_err());
    assert_eq!(control.launches.get(), 0);
    assert!(launchd_reader(&f).is_err(), "published runtime must refuse contradictory discovery names");
    assert!(discovery.join(agent_stage).exists() && launchd_receipt(&f).exists());
}

#[test]
#[ignore = "isolated recovery refuses mutation after the service UID check"]
fn macos_preparation_root_rechecks_retained_files_after_recovery_inspector() {
    let f = publication_recovery_fixture(files::Fault::LaunchdFirst);
    let [(_, agent), (maintenance_stage, maintenance)] = crate::proxy::service_launchd::names();
    let discovery = launchd_path(&f);
    let original = discovery.join(agent);
    let control = BpCtl::default();
    let mut replaced = false;
    assert!(preparation_fixture_publish(&f, false, "no-tls", control.clone(), || {
        if control.closed.get() && !replaced {
            let old = original.with_extension("original");
            fs::rename(&original, &old)?;
            fs::copy(old, &original)?;
            replaced = true;
        }
        Ok((ACCOUNT, MACHINE.into()))
    }).is_err());
    assert!(replaced && control.launches.get() == 1);
    assert!(discovery.join(maintenance_stage).exists());
    assert!(!discovery.join(maintenance).exists() && !launchd_receipt(&f).exists());
}

#[test]
#[ignore = "isolated recovery checks the durability barrier before promotion"]
fn macos_preparation_root_recovery_sync_failure_preserves_original_pair() {
    let f = publication_recovery_fixture(files::Fault::LaunchdStaged);
    let discovery = launchd_path(&f);
    let [(agent_stage, agent), (maintenance_stage, maintenance)] = crate::proxy::service_launchd::names();
    let m = fs::metadata(discovery.join(agent_stage)).unwrap();
    files::inject_sync_fault(m.dev(), m.ino());
    let control = BpCtl::default();
    assert!(preparation_fixture_publish(&f, false, "no-tls", control.clone(), || Ok((ACCOUNT, MACHINE.into()))).is_err());
    assert!(files::sync_fault_consumed() && control.launches.get() == 1);
    assert_eq!(fs::metadata(discovery.join(agent_stage)).unwrap().ino(), m.ino());
    assert!(discovery.join(maintenance_stage).exists());
    assert!(!discovery.join(agent).exists() && !discovery.join(maintenance).exists() && !launchd_receipt(&f).exists());
    preparation_fixture_publish(&f, false, "no-tls", BpCtl::default(), || Ok((ACCOUNT, MACHINE.into()))).unwrap();
    assert_eq!(fs::metadata(discovery.join(agent)).unwrap().ino(), m.ino());
}

fn assert_preparation_outputs(f: &Fixture, tls: bool, control: &BpCtl) {
    assert_eq!(control.launches.get(), 1);
    assert!(control.closed.get() && co_complete(f).exists());
    let completion = preparation_complete(f);
    let metadata = fs::metadata(&completion).unwrap();
    assert_eq!((metadata.uid(), metadata.gid(), metadata.mode() & 0o7777, metadata.nlink()), (0, 0, 0o600, 1));
    let value: serde_json::Value = serde_json::from_slice(&fs::read(completion).unwrap()).unwrap();
    assert_eq!(value["kind"], "macos-installation-preparation");
    assert_eq!(value["schema"], 3);
    assert_eq!(value["anchor"].as_array().unwrap().len(), 2);
    assert_eq!(value["handoff"].as_array().unwrap().len(), 4);
    let source = f.source().unwrap();
    let anchor = Anchor::capture(&source).unwrap();
    let maintenance = tls_maintenance::reopen(&source, &anchor).unwrap();
    assert_eq!(value["maintenance"], serde_json::json!(maintenance.witnesses()));
    maintenance.close().unwrap();
    anchor.close().unwrap();
    source.finish().unwrap();
    let inlet = fs::metadata(f.path().join("tls-policy.request.json")).unwrap();
    assert_eq!((inlet.uid(), inlet.gid(), inlet.mode() & 0o7777, inlet.nlink(), inlet.len()), (0, ACCOUNT.gid, 0o620, 1, 0));
    assert_eq!(value["components"].as_array().unwrap().len(), 2);
    assert_eq!(value["service"].as_array().unwrap().len(), 32);
    assert_eq!(value["tls"].is_object(), tls);
    assert_eq!(f.path().join("proxy-tls/generation.json").exists(), tls);
    assert_eq!(f.installation().join("tls-upstream/upstream-publication.json").exists(), tls);
    assert_eq!(fs::read(f.path().join("proof-result/outcome")).unwrap(), b"ACCEPTED");
    assert_eq!(fs::read_dir(launchd_path(f)).unwrap().count(), 0);
    assert!(!launchd_intent(f).exists() && !launchd_receipt(f).exists());
    jobs_reader(f).unwrap();
    let value: serde_json::Value = serde_json::from_slice(&fs::read(co_complete(f)).unwrap()).unwrap();
    assert_eq!(value["files"].as_array().unwrap().len(), 13);
}

#[test]
#[ignore = "isolated preparation with actual service UID"]
fn macos_preparation_root_runs_all_real_producers_without_tls() {
    let f = co_fixture();
    bp_oracle_paths(&f);
    let original = fs::read(f.registration().join("state.bin")).unwrap();
    let control = BpCtl::default();
    preparation_fixture_run(&f, &preparation_input(false), false, "no-tls", control.clone(),
        || Ok((ACCOUNT, MACHINE.into()))).unwrap();
    assert_preparation_outputs(&f, false, &control);
    assert_eq!(fs::read(f.registration().join("state.bin")).unwrap(), original);
    assert_eq!(fs::read(f.path().join("state/state.bin")).unwrap_err().kind(), std::io::ErrorKind::PermissionDenied);
    let completion = fs::read(preparation_complete(&f)).unwrap();
    preparation_fixture_run(&f, &preparation_input(false), false, "no-tls", BpCtl::default(),
        || Ok((ACCOUNT, MACHINE.into()))).unwrap();
    assert_eq!(fs::read(preparation_complete(&f)).unwrap(), completion);
    let publish_control = BpCtl::default();
    preparation_fixture_publish(&f, false, "no-tls", publish_control.clone(), || Ok((ACCOUNT, MACHINE.into()))).unwrap();
    assert_eq!(publish_control.launches.get(), 1);
    assert!(publish_control.closed.get());
    assert_eq!(fs::read_dir(launchd_path(&f)).unwrap().count(), 2);
    assert_eq!(fs::read(preparation_complete(&f)).unwrap(), completion);
    launchd_reader(&f).unwrap();
}

#[test]
#[ignore = "isolated preparation with actual service UID and TLS material"]
fn macos_preparation_root_issues_and_imports_exact_native_tls() {
    let f = co_fixture();
    bp_oracle_paths(&f);
    let control = BpCtl::default();
    preparation_fixture_run(&f, &preparation_input(true), true, "tls", control.clone(),
        || Ok((ACCOUNT, MACHINE.into()))).unwrap();
    assert_preparation_outputs(&f, true, &control);
    assert!(f.installation().join("tls-issuer/issuer-ca.pk8").exists());
    assert_eq!(fs::read(f.path().join("proxy-tls/keys/leaf-0.pk8")).unwrap_err().kind(), std::io::ErrorKind::PermissionDenied);
    let publish_control = BpCtl::default();
    preparation_fixture_publish(&f, true, "tls", publish_control.clone(), || Ok((ACCOUNT, MACHINE.into()))).unwrap();
    assert_eq!(publish_control.launches.get(), 1);
    assert!(publish_control.closed.get());
    launchd_reader(&f).unwrap();
}

#[test]
#[ignore = "isolated activation gate with durable records and real service UID"]
fn macos_preparation_root_publish_rejects_missing_or_old_completion_and_legacy_bypass() {
    let f = co_fixture();
    bp_oracle_paths(&f);
    preparation_fixture_run(&f, &preparation_input(false), false, "no-tls", BpCtl::default(), || Ok((ACCOUNT, MACHINE.into()))).unwrap();
    let complete = preparation_complete(&f);
    let bytes = fs::read(&complete).unwrap();
    fs::remove_file(&complete).unwrap();
    let control = BpCtl::default();
    assert!(preparation_fixture_publish(&f, false, "no-tls", control.clone(), || Ok((ACCOUNT, MACHINE.into()))).is_err());
    let old = String::from_utf8(bytes).unwrap().replacen("\"schema\":3", "\"schema\":2", 1);
    fs::write(&complete, old).unwrap();
    fs::set_permissions(&complete, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(preparation_fixture_publish(&f, false, "no-tls", control.clone(), || Ok((ACCOUNT, MACHINE.into()))).is_err());
    assert!(service_launchd::fixture(f.source().unwrap(), launchd_directory(&f), || Ok((ACCOUNT, MACHINE.into()))).is_err());
    assert_eq!(control.launches.get(), 0);
    assert_eq!(fs::read_dir(launchd_path(&f)).unwrap().count(), 0);
    assert!(!launchd_intent(&f).exists() && !launchd_receipt(&f).exists());
}

#[test]
#[ignore = "isolated prepared mailbox custody during boot publication"]
fn macos_preparation_root_publish_refuses_replaced_maintenance_evidence() {
    for replace_inlet in [false, true] {
        let f = co_fixture();
        bp_oracle_paths(&f);
        preparation_fixture_run(&f, &preparation_input(false), false, "no-tls", BpCtl::default(),
            || Ok((ACCOUNT, MACHINE.into()))).unwrap();
        let control = BpCtl::default();
        let mut replaced = false;
        assert!(preparation_fixture_publish(&f, false, "no-tls", control.clone(), || {
            if control.closed.get() && !replaced {
                if replace_inlet {
                    let path = f.path().join("tls-policy.request.json");
                    fs::rename(&path, f.path().join("previous-input"))?;
                    fs::write(&path, b"")?;
                    fs::set_permissions(&path, fs::Permissions::from_mode(0o620))?;
                    let path = std::ffi::CString::new(path.as_os_str().as_encoded_bytes())?;
                    assert_eq!(unsafe { libc::chown(path.as_ptr(), 0, ACCOUNT.gid) }, 0);
                } else {
                    replace_root_record(&f.installation().join("tls-maintenance.complete.json"));
                }
                replaced = true;
            }
            Ok((ACCOUNT, MACHINE.into()))
        }).is_err());
        assert!(replaced && control.launches.get() == 1);
        assert_eq!(fs::read_dir(launchd_path(&f)).unwrap().count(), 0);
        assert!(!launchd_intent(&f).exists() && !launchd_receipt(&f).exists());
    }
}

#[test]
#[ignore = "isolated activation gate with real service UID"]
fn macos_preparation_root_publish_waits_for_inspector_close_and_fresh_scope() {
    let f = co_fixture();
    bp_oracle_paths(&f);
    preparation_fixture_run(&f, &preparation_input(false), false, "no-tls", BpCtl::default(), || Ok((ACCOUNT, MACHINE.into()))).unwrap();
    let control = BpCtl::default();
    assert!(preparation_fixture_publish(&f, true, "tls", control.clone(), || Ok((ACCOUNT, MACHINE.into()))).is_err());
    assert_eq!(control.launches.get(), 0);
    control.fail_close.set(true);
    assert!(preparation_fixture_publish(&f, false, "no-tls", control.clone(), || Ok((ACCOUNT, MACHINE.into()))).is_err());
    assert_eq!(control.launches.get(), 1);
    assert!(control.closed.get());
    assert_eq!(fs::read_dir(launchd_path(&f)).unwrap().count(), 0);
    assert!(!launchd_intent(&f).exists() && !launchd_receipt(&f).exists());
}

#[test]
#[ignore = "isolated activation gate with real service UID and retained records"]
fn macos_preparation_root_publish_refuses_same_bytes_replacement_after_child() {
    let f = co_fixture();
    bp_oracle_paths(&f);
    preparation_fixture_run(&f, &preparation_input(false), false, "no-tls", BpCtl::default(), || Ok((ACCOUNT, MACHINE.into()))).unwrap();
    let path = f.installation().join("service-state.complete.json");
    let control = BpCtl::default();
    let mut replaced = false;
    assert!(preparation_fixture_publish(&f, false, "no-tls", control.clone(), || {
        if control.closed.get() && !replaced {
            let old = path.with_extension("original");
            fs::rename(&path, &old)?;
            fs::copy(old, &path)?;
            replaced = true;
        }
        Ok((ACCOUNT, MACHINE.into()))
    }).is_err());
    assert!(replaced && control.launches.get() == 1);
    assert_eq!(fs::read_dir(launchd_path(&f)).unwrap().count(), 0);
    assert!(!launchd_intent(&f).exists() && !launchd_receipt(&f).exists());
}

#[test]
#[ignore = "isolated preparation with real service UID and boot-path checks"]
fn macos_preparation_root_refuses_late_dangling_job_without_completion() {
    let f = co_fixture();
    bp_oracle_paths(&f);
    let final_name = crate::proxy::service_launchd::names()[0].1;
    let path = launchd_path(&f).join(final_name);
    let control = BpCtl::default();
    let mut replaced = false;
    assert!(preparation_fixture_run(&f, &preparation_input(false), false, "no-tls", control.clone(), || {
        if control.launches.get() == 1 && !replaced {
            std::os::unix::fs::symlink("absent-fixture", &path)?;
            replaced = true;
        }
        Ok((ACCOUNT, MACHINE.into()))
    }).is_err());
    assert!(replaced && fs::symlink_metadata(&path).unwrap().is_symlink());
    assert!(!preparation_complete(&f).exists() && !launchd_intent(&f).exists() && !launchd_receipt(&f).exists());
}

#[test]
#[ignore = "isolated preparation input and destination checks"]
fn macos_preparation_root_rejects_bad_inputs_before_writing() {
    let f = co_fixture();
    let mut unknown: serde_json::Value = serde_json::from_slice(&preparation_input(false)).unwrap();
    unknown["installation"] = "caller-supplied".into();
    let invalid = [
        (b"\x89PNG\r\n\x1a\n".to_vec(), false),
        (serde_json::to_vec(&unknown).unwrap(), false),
        (preparation_input(false), true),
        (preparation_input(true), false),
    ];
    for (bytes, tls) in invalid {
        let control = BpCtl::default();
        assert!(preparation_fixture_run(&f, &bytes, tls, "no-tls", control.clone(),
            || Ok((ACCOUNT, MACHINE.into()))).is_err());
        assert_eq!(control.launches.get(), 0);
        assert!(!preparation_intent(&f).exists() && !f.private().exists() && !f.public().exists());
    }
}

#[test]
#[ignore = "isolated preparation input and destination checks"]
fn macos_preparation_root_refuses_late_destination_before_first_intent() {
    for name in ["service-jobs", "tls-policy.request.json", ".tls-policy.request.pending"] {
        let f = co_fixture();
        let destination = f.path().join(name);
        let mut inserted = false;
        assert!(preparation_fixture_run(&f, &preparation_input(false), false, "no-tls", BpCtl::default(), || {
            if !inserted {
                fs::write(&destination, b"existing destination")?;
                inserted = true;
            }
            Ok((ACCOUNT, MACHINE.into()))
        }).is_err());
        assert!(inserted && !preparation_intent(&f).exists() && !f.private().exists());
        assert_eq!(fs::read(destination).unwrap(), b"existing destination");
    }
}

#[test]
#[ignore = "isolated preparation maintenance lease boundary"]
fn macos_preparation_root_maintenance_checks_lease_before_delegation() {
    let f = fixture();
    let source = f.source().unwrap();
    let path = f.path().join("tls-policy.request.json");
    let expired = std::cell::Cell::new(false);
    let result = files::tls_maintenance::prepare(&source.public, &source.installation, [39; 32], ACCOUNT.uid, ACCOUNT.gid, true,
        || {
            if fs::metadata(&path).is_ok_and(|m| m.gid() == ACCOUNT.gid) { expired.set(true); }
            Ok(())
        },
        &|| if expired.get() { Err("fixture publication lease expired".into()) } else { Ok(()) });
    assert_eq!(result.err().unwrap().to_string(), "fixture publication lease expired");
    let metadata = fs::metadata(path).unwrap();
    assert_eq!((metadata.uid(), metadata.gid(), metadata.mode() & 0o7777), (0, ACCOUNT.gid, 0o600));
    assert!(f.installation().join("tls-maintenance.intent.json").exists());
    assert!(!f.installation().join("tls-maintenance.complete.json").exists());
    source.finish().unwrap();
}

#[test]
#[ignore = "isolated preparation original witness checks"]
fn macos_preparation_root_rejects_replacement_of_prior_tls_record() {
    let f = co_fixture();
    bp_oracle_paths(&f);
    let control = BpCtl::default();
    let path = f.installation().join("tls-issuance.complete.json");
    let mut replaced = false;
    assert!(preparation_fixture_run(&f, &preparation_input(true), true, "tls", control.clone(), || {
        if !replaced && co_complete(&f).exists() {
            replace_root_record(&path);
            replaced = true;
        }
        Ok((ACCOUNT, MACHINE.into()))
    }).is_err());
    assert!(replaced && !preparation_complete(&f).exists());
    assert!(preparation_intent(&f).exists());
}

#[test]
#[ignore = "isolated preparation service process custody"]
fn macos_preparation_root_rejects_wrong_child_reply_without_completion() {
    let f = co_fixture();
    bp_oracle_paths(&f);
    let control = BpCtl::default();
    let error = preparation_fixture_run(&f, &preparation_input(true), true, "malformed-reply", control.clone(),
        || Ok((ACCOUNT, MACHINE.into()))).unwrap_err();
    assert!(error.downcast_ref::<serde_json::Error>().is_some());
    assert_eq!(fs::read(f.path().join("proof-result/outcome")).unwrap(), b"ACCEPTED");
    assert_eq!(control.launches.get(), 1);
    assert!(co_complete(&f).exists() && !preparation_complete(&f).exists());
}

#[test]
#[ignore = "isolated preparation original witness checks"]
fn macos_preparation_root_rechecks_component_receipt_after_last_observer() {
    let f = co_fixture();
    bp_oracle_paths(&f);
    let control = BpCtl::default();
    let mut replaced = false;
    assert!(preparation_fixture_run(&f, &preparation_input(false), false, "no-tls", control.clone(), || {
        let path = co_complete(&f);
        if !replaced && control.launches.get() == 1 {
            replace_root_record(&path);
            replaced = true;
        }
        Ok((ACCOUNT, MACHINE.into()))
    }).is_err());
    assert!(replaced && control.closed.get() && !preparation_complete(&f).exists());
    assert_eq!(control.launches.get(), 1);
}

#[test]
#[ignore = "isolated preparation original witness checks"]
fn macos_preparation_root_checks_upstreams_before_issuer_writes() {
    let f = co_fixture();
    let root = f.installation();
    let mut replaced = false;
    assert!(preparation_fixture_run(&f, &preparation_input(true), true, "tls", BpCtl::default(), || {
        if !replaced && root.join("tls-issuance.intent.json").exists() {
            replace_root_record(&root.join("tls-upstream/upstream-publication.json"));
            replaced = true;
        }
        Ok((ACCOUNT, MACHINE.into()))
    }).is_err());
    assert!(replaced && !root.join(".tls-issuer.pending").exists() && !root.join("tls-issuer").exists());
    assert!(!root.join("tls-import.intent.json").exists());
}

#[test]
#[ignore = "isolated preparation original witness checks"]
fn macos_preparation_root_checks_issuer_before_import_writes() {
    let f = co_fixture();
    let root = f.installation();
    let mut replaced = false;
    assert!(preparation_fixture_run(&f, &preparation_input(true), true, "tls", BpCtl::default(), || {
        if !replaced && root.join("tls-import.intent.json").exists() {
            replace_root_record(&root.join("tls-issuance.complete.json"));
            replaced = true;
        }
        Ok((ACCOUNT, MACHINE.into()))
    }).is_err());
    assert!(replaced && !f.path().join(".proxy-tls.pending").exists() && !f.path().join("proxy-tls").exists());
    assert!(!root.join("tls-import.complete.json").exists());
}

#[test]
#[ignore = "isolated preparation original policy checks"]
fn macos_preparation_root_refuses_overlay_added_after_anchor_publication() {
    let f = co_fixture();
    let path = f.installation().join("tls-policy.json");
    let mut inserted = false;
    assert!(preparation_fixture_run(&f, &preparation_input(false), false, "no-tls", BpCtl::default(), || {
        if !inserted && f.public().exists() {
            fs::write(&path, b"unexpected overlay")?;
            inserted = true;
        }
        Ok((ACCOUNT, MACHINE.into()))
    }).is_err());
    assert!(inserted && !f.installation().join("service-state.intent.json").exists());
    assert_eq!(fs::read(path).unwrap(), b"unexpected overlay");
}

#[test]
#[ignore = "isolated preparation final filesystem lease"]
fn macos_preparation_root_layout_checks_lease_before_delegating() {
    let f = fixture();
    let source = f.source().unwrap();
    let pins = crate::proxy::runtime::read_client(source.public.directory()).unwrap();
    let prepared = f.installation().join("service-layout.prepared.json");
    let observed = std::cell::Cell::new(0);
    let result = files::service_layout::prepare(&source.public, &source.installation,
        service_layout::stamp(&source), pins.digest(), ACCOUNT.uid, ACCOUNT.gid,
        || { if prepared.exists() { observed.set(observed.get() + 1); } Ok(()) },
        &|| { if observed.get() >= 2 { Err("fixture publication lease expired".into()) } else { Ok(()) } });
    assert_eq!(result.unwrap_err().to_string(), "fixture publication lease expired");
    assert_eq!(fs::metadata(f.path().join(".service-layout.pending/service/agent")).unwrap().uid(), 0);
    assert!(!f.installation().join("service-layout.delegated.json").exists());
    source.finish().unwrap();
}

#[test]
#[ignore = "isolated preparation final filesystem lease"]
fn macos_preparation_root_jobs_check_lease_before_renaming() {
    let f = jobs_fixture();
    let source = f.source().unwrap();
    let pins = crate::proxy::runtime::read_client(source.public.directory()).unwrap();
    let bundle = crate::proxy::service_jobs::Bundle::new(pins.digest(), "AAAAAAAAAA", ACCOUNT.uid, ACCOUNT.gid).unwrap();
    let receipt = f.path().join(".service-jobs.pending/publication.json");
    let observed = std::cell::Cell::new(0);
    let result = files::service_jobs::publish_leased(&source.public, &source.installation, [17; 32], &bundle,
        || { if receipt.exists() { observed.set(observed.get() + 1); } Ok(()) },
        &|| { if observed.get() >= 2 { Err("fixture publication lease expired".into()) } else { Ok(()) } });
    assert_eq!(result.err().unwrap().to_string(), "fixture publication lease expired");
    assert!(receipt.exists() && !jobs_output(&f).exists());
    source.finish().unwrap();
}

#[test]
#[ignore = "isolated preparation final filesystem lease"]
fn macos_preparation_root_launchd_checks_lease_before_first_promotion() {
    let f = launchd_fixture();
    let source = f.source().unwrap();
    let global = launchd_directory(&f);
    let pins = crate::proxy::runtime::read_client(source.public.directory()).unwrap();
    let bundle = crate::proxy::service_jobs::Bundle::new(pins.digest(), "AAAAAAAAAA", ACCOUNT.uid, ACCOUNT.gid).unwrap();
    let names = crate::proxy::service_launchd::names();
    let expired = std::cell::Cell::new(false);
    let result = files::service_launchd::publish(&source.public, &source.installation, &global, [23; 32], &bundle,
        files::service_launchd::Mode::Fresh(None),
        |full| {
            if !full && names.iter().all(|(stage, _)| launchd_path(&f).join(stage).exists()) {
                expired.set(true);
            }
            Ok(())
        },
        &|| { if expired.get() { Err("fixture publication lease expired".into()) } else { Ok(()) } });
    assert_eq!(result.err().unwrap().to_string(), "fixture publication lease expired");
    for (stage, name) in names {
        assert!(launchd_path(&f).join(stage).exists());
        assert!(!launchd_path(&f).join(name).exists());
    }
    assert!(!launchd_receipt(&f).exists());
    global.close().unwrap();
    source.finish().unwrap();
}

#[test]
#[ignore = "isolated preparation original layout records"]
fn macos_preparation_root_layout_retains_fresh_and_resumed_records() {
    for which in 0..3 {
        let f = fixture();
        let complete = f.installation().join("service-layout.complete.json");
        let target = match which {
            0 => f.installation().join("service-layout.delegated.json"),
            1 => f.path().join("service/layout.json"),
            _ => { prepare_layout(&f).unwrap(); complete.clone() }
        };
        let mut calls = 0;
        let mut replaced = false;
        let result = service_layout::prepare(f.source().unwrap(), || {
            calls += 1;
            // On resume, the second synchronization guard is after the
            // existing completion was captured and before the final checks.
            if !replaced && ((which < 2 && complete.exists()) || (which == 2 && calls == 6)) {
                replace_root_record(&target);
                replaced = true;
            }
            Ok((ACCOUNT, MACHINE.into()))
        });
        assert!(replaced && result.is_err());
        assert!(complete.exists() && f.path().join("service/layout.json").exists());
    }
}
fn bp_run(f:&Fixture,mode:&str,control:BpCtl)->Result<()>{
    preflight::bound::perform(f.source()?,|_|Ok(if mode=="no-tls"{vec![]}else{vec!["a.example.com".into(),"b.example.com".into()]}),||Ok((ACCOUNT,MACHINE.into())),
        BpInspection{control:control.clone()},BpLauncher{f,mode,control})
}
#[cfg(target_os="linux")]
#[test]#[ignore="only the owned bounded fixture child can invoke this role"]
fn macos_bound_preflight_worker(){
    let mode=std::env::var("MILVAGO_TEST_BOUND_MODE").unwrap();let path=std::path::PathBuf::from(std::env::var_os("MILVAGO_TEST_BOUND_BASE").unwrap());
    if mode=="block"||mode.ends_with("-block"){loop{unsafe{libc::pause();}}}
    #[derive(serde::Deserialize)]#[serde(deny_unknown_fields)]
    struct ObservedAccount{uid:u32,gid:u32,user:uuid::Uuid,group:uuid::Uuid}
    let identity=path.join("fixture-account.json");
    let account=match fs::symlink_metadata(&identity){
        Err(error)if error.kind()==std::io::ErrorKind::NotFound=>ACCOUNT,
        Err(error)=>panic!("fixture identity metadata failed: {error}"),
        Ok(metadata)=>{
            assert!(metadata.is_file());assert_eq!((metadata.uid(),metadata.gid(),metadata.mode()&0o7777,metadata.nlink()),(0,0,0o644,1));
            let base=crate::protected_unix::Directory::open(&path,0,false).unwrap();
            let value:ObservedAccount=serde_json::from_slice(&base.read("fixture-account.json",256,false).unwrap()).unwrap();base.close().unwrap();
            let account=Account{uid:value.uid,gid:value.gid,user_record:value.user,group_record:value.group};account.validate().unwrap();account
        }
    };
    let result=preflight::fixture_worker(&path,&mode,account,MACHINE);
    if mode.ends_with("reply-then-fail"){assert!(result.is_err());std::process::exit(23);}
    if ["changed-credential","bad-key","bad-gid"].iter().any(|suffix|mode.ends_with(suffix)){assert!(result.is_err());}else{result.unwrap();}
}
#[cfg(target_os="linux")]
#[test]#[ignore="isolated CHOWN+SETUID+SETGID+KILL Source-bound service check"]
fn macos_bound_preflight_root_real_service_state_without_tls_never_changes_root_or_service_state(){
    let f=fixture();f.publish().unwrap();bp_service(&f);let root=fs::read(f.registration().join("state.bin")).unwrap();let c=BpCtl::default();
    bp_run(&f,"no-tls",c.clone()).unwrap();assert_eq!(c.launches.get(),1);assert!(c.closed.get());assert!(!f.path().join("proxy-tls").exists());assert_eq!(unsafe{libc::geteuid()},0);
    assert_eq!(fs::read(f.registration().join("state.bin")).unwrap(),root);let source=f.source().unwrap();source.finish().unwrap();
    assert_eq!(fs::read(f.path().join("state/state.bin")).unwrap_err().kind(),std::io::ErrorKind::PermissionDenied);
}
#[cfg(target_os="linux")]
#[test]#[ignore="isolated CHOWN+SETUID+SETGID+KILL Source-bound service check"]
fn macos_bound_preflight_root_binds_real_service_keys_to_current_renewed_generation(){
    let f=installed_renewal_fixture(true);renew_installed(&f).unwrap();bp_service(&f.fixture);let receipt=fs::read(f.fixture.path().join("proxy-tls/generation.json")).unwrap();let c=BpCtl::default();
    bp_run(&f.fixture,"accept",c.clone()).unwrap();assert_eq!(c.launches.get(),1);assert!(c.closed.get());assert_eq!(fs::read(f.fixture.path().join("proxy-tls/generation.json")).unwrap(),receipt);
    assert!(f.fixture.installation().join("tls-renewal-data.json").exists());let source=f.fixture.source().unwrap();source.finish().unwrap();
}
#[cfg(target_os="linux")]
#[test]#[ignore="isolated CHOWN+SETUID+SETGID+KILL Source-bound service check"]
fn macos_bound_preflight_root_rejects_service_credential_drift_from_original_root_inputs(){
    let f=installed_renewal_fixture(false);bp_service(&f.fixture);let c=BpCtl::default();assert!(bp_run(&f.fixture,"changed-credential",c.clone()).is_err());assert_eq!(c.launches.get(),1);let source=f.fixture.source().unwrap();source.finish().unwrap();
}
#[cfg(target_os="linux")]
#[test]#[ignore="isolated CHOWN+SETUID+SETGID+KILL Source-bound service check"]
fn macos_bound_preflight_root_rejects_invalid_private_key_after_root_capture(){
    let f=installed_renewal_fixture(false);bp_service(&f.fixture);let c=BpCtl::default();assert!(bp_run(&f.fixture,"bad-key",c.clone()).is_err());assert_eq!(c.launches.get(),1);
}
#[cfg(target_os="linux")]
#[test]#[ignore="isolated CHOWN+SETUID+SETGID+KILL Source-bound service check"]
fn macos_bound_preflight_root_rejects_wrong_key_group_after_root_capture(){
    let f=installed_renewal_fixture(false);bp_service(&f.fixture);let c=BpCtl::default();assert!(bp_run(&f.fixture,"bad-gid",c.clone()).is_err());assert_eq!(c.launches.get(),1);
}
#[cfg(target_os="linux")]
#[test]#[ignore="isolated CHOWN+SETUID+SETGID+KILL Source-bound service check"]
fn macos_bound_preflight_root_rejects_noncanonical_reply_and_late_worker_failure(){
    for mode in ["wrong-reply","reply-then-fail"]{let f=installed_renewal_fixture(false);bp_service(&f.fixture);let c=BpCtl::default();assert!(bp_run(&f.fixture,mode,c.clone()).is_err());assert_eq!(c.launches.get(),1);}
}
#[cfg(target_os="linux")]
#[test]#[ignore="isolated CHOWN+SETUID+SETGID+KILL Source-bound service check"]
fn macos_bound_preflight_root_original_deadline_cleans_owned_blocked_child(){
    let f=installed_renewal_fixture(false);bp_service(&f.fixture);let c=BpCtl::default();let started=Instant::now();assert!(bp_run(&f.fixture,"block",c.clone()).is_err());assert_eq!(c.launches.get(),1);assert!(started.elapsed()<std::time::Duration::from_secs(3));
}
#[cfg(target_os="linux")]
#[test]#[ignore="isolated CHOWN+SETUID+SETGID+KILL Source-bound service check"]
fn macos_bound_preflight_root_close_failure_cannot_become_success_after_valid_child(){
    let f=fixture();f.publish().unwrap();bp_service(&f);let c=BpCtl::default();c.fail_close.set(true);assert!(bp_run(&f,"no-tls",c.clone()).is_err());assert_eq!(c.launches.get(),1);assert!(c.closed.get());
}
#[cfg(target_os="linux")]
#[test]#[ignore="isolated CHOWN+SETUID+SETGID+KILL Source-bound service check"]
fn macos_bound_preflight_root_expired_original_budget_never_launches_or_rearms(){
    let f=fixture();f.publish().unwrap();bp_service(&f);let c=BpCtl::default();let mut source=f.source().unwrap();source.identity.started=Instant::now()-std::time::Duration::from_secs(31);
    assert!(preflight::bound::perform(source,|_|Ok(vec![]),||Ok((ACCOUNT,MACHINE.into())),BpInspection{control:c.clone()},BpLauncher{f:&f,mode:"no-tls",control:c.clone()}).is_err());
    assert_eq!(c.launches.get(),0);let source=f.source().unwrap();source.finish().unwrap();
}
#[cfg(target_os="linux")]
#[test]#[ignore="isolated CHOWN+SETUID+SETGID+KILL Source-bound service check"]
fn macos_bound_preflight_root_expired_current_material_never_becomes_a_readiness_fact(){
    let f=installed_renewal_fixture(true);bp_service(&f.fixture);let c=BpCtl::default();assert!(bp_run(&f.fixture,"accept",c.clone()).is_err());assert_eq!(c.launches.get(),0);
}
#[cfg(target_os="linux")]
#[test]#[ignore="isolated CHOWN+SETUID+SETGID+KILL Source-bound service check"]
fn macos_bound_preflight_root_account_drift_after_valid_child_still_refuses(){
    let f=fixture();f.publish().unwrap();bp_service(&f);let c=BpCtl::default();
    assert!(preflight::bound::perform(f.source().unwrap(),|_|Ok(vec![]),||Ok((if c.launches.get()>0{changed_record(false)}else{ACCOUNT},MACHINE.into())),
        BpInspection{control:c.clone()},BpLauncher{f:&f,mode:"no-tls",control:c.clone()}).is_err());assert_eq!(c.launches.get(),1);assert!(c.closed.get());
}
