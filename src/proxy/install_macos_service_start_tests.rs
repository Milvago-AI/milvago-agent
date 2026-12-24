// The fixture substitutes system authorization and launchctl. Preparation,
// publication, Source custody and the service-UID exchange remain real.
use crate::proxy::service_launchd::Job as StartJob;
use service_start::Authorization as StartAuthorization;
use std::cell::{Cell, RefCell};

type FlowChecks = std::rc::Rc<RefCell<Vec<BpCtl>>>;
fn finish_fixture_run(
    manager: &StartManager<'_>, input: &[u8], tls: bool, stages: CoCtl, checks: FlowChecks,
    observe: impl FnMut() -> Result<(Account, String)>,
) -> Result<()> {
    let f = manager.fixture;
    flow::perform(f.source()?, input, launchd_directory(f),
        |_| Ok(if tls { vec!["a.example.com".into(), "b.example.com".into()] } else { Vec::new() }),
        observe, co_stages(f, stages), || {
            assert!(f.source().is_err(), "the coordinator must still own the Root locks between phases");
            let control = BpCtl::default(); checks.borrow_mut().push(control.clone());
            (BpInspection { control: control.clone() }, BpLauncher { f, mode: if tls { "tls" } else { "no-tls" }, control })
        }, |_| Ok(()), manager)
}
fn finish_snapshot(f: &Fixture) -> Vec<(std::path::PathBuf, (u64, u64), Vec<u8>)> {
    let mut snapshot = preparation_retry_snapshot(f);
    let mut paths = vec![launchd_intent(f), launchd_receipt(f),
        f.installation().join("service-launchd.prepared.json"), f.installation().join("service-launchd.receipt-ready.json")];
    for (_, name) in crate::proxy::service_launchd::names() { paths.push(launchd_path(f).join(name)); }
    for job in StartJob::ALL { let (intent, accepted) = start_records(f, job); paths.extend([intent, accepted]); }
    for path in paths {
        let m = fs::metadata(&path).unwrap(); let bytes = fs::read(&path).unwrap();
        snapshot.push((path, (m.dev(), m.ino()), bytes));
    }
    snapshot
}
fn finish_check_phases(checks: &FlowChecks, count: usize) {
    let checks = checks.borrow(); assert_eq!(checks.len(), count);
    for control in checks.iter() { assert!(control.child_completed.get() && control.closed.get() && control.launches.get() == 1); }
}

#[test]
#[ignore = "isolated full enrolled transaction with real service UID"]
fn macos_installation_flow_root_runs_preparation_publication_and_startup_under_one_source() {
    let f = co_fixture(); bp_oracle_paths(&f);
    let original = fs::read(f.registration().join("state.bin")).unwrap();
    let manager = StartManager::new(&f); let stages = CoCtl::default(); let checks = FlowChecks::default();
    finish_fixture_run(&manager, &preparation_input(false), false, stages.clone(), checks.clone(), || {
        assert!(f.source().is_err()); Ok((ACCOUNT, MACHINE.into()))
    }).unwrap();
    assert_eq!(*stages.steps.borrow(), [components::Step::Binaries, components::Step::Review, components::Step::Application, components::Step::Layout, components::Step::Jobs]);
    assert_eq!(stages.closes.get(), 1); finish_check_phases(&checks, 3);
    assert_eq!(*manager.calls.borrow(), StartJob::ALL); assert!(manager.probes.get() >= 2);
    assert_eq!(fs::read(f.registration().join("state.bin")).unwrap(), original);
    launchd_reader(&f).unwrap(); let _ = finish_snapshot(&f);
    f.source().unwrap().finish().unwrap();
}

#[test]
#[ignore = "isolated full TLS transaction with real service UID"]
fn macos_installation_flow_root_retains_one_tls_generation_across_all_phases() {
    let f = co_fixture(); bp_oracle_paths(&f); let manager = StartManager::new(&f); let checks = FlowChecks::default();
    let mut generation = None;
    finish_fixture_run(&manager, &preparation_input(true), true, CoCtl::default(), checks.clone(), || {
        let path = f.path().join("proxy-tls/generation.json");
        if path.exists() {
            let m = fs::metadata(&path).unwrap(); let current = ((m.dev(), m.ino()), fs::read(path).unwrap());
            if let Some(original) = &generation { assert_eq!(&current, original); } else { generation = Some(current); }
        }
        Ok((ACCOUNT, MACHINE.into()))
    }).unwrap();
    assert!(generation.is_some()); finish_check_phases(&checks, 3);
    assert_eq!(*manager.calls.borrow(), StartJob::ALL); let _ = finish_snapshot(&f);
}

#[test]
#[ignore = "isolated continuation from completed preparation without repeating producers"]
fn macos_installation_flow_root_reuses_preparation_and_its_original_journals() {
    let (f, input) = preparation_retry_fixture(false); let snapshot = preparation_retry_snapshot(&f);
    let manager = StartManager::new(&f); let stages = CoCtl::default(); let checks = FlowChecks::default();
    finish_fixture_run(&manager, &input, false, stages.clone(), checks.clone(), || Ok((ACCOUNT, MACHINE.into()))).unwrap();
    assert!(stages.steps.borrow().is_empty()); finish_check_phases(&checks, 2);
    preparation_retry_unchanged(&snapshot); assert_eq!(*manager.calls.borrow(), StartJob::ALL);
}

#[test]
#[ignore = "isolated lost final acknowledgement keeps completed startup receipts"]
fn macos_installation_flow_root_reopens_completion_after_a_final_close_failure() {
    let f = co_fixture(); bp_oracle_paths(&f); let input = preparation_input(false); let manager = StartManager::new(&f);
    let failed = CoCtl::default(); failed.close_error.set(true);
    assert!(finish_fixture_run(&manager, &input, false, failed.clone(), FlowChecks::default(), || Ok((ACCOUNT, MACHINE.into()))).is_err());
    assert_eq!(failed.closes.get(), 1); assert_eq!(*manager.calls.borrow(), StartJob::ALL);
    let snapshot = finish_snapshot(&f); let checks = FlowChecks::default(); let stages = CoCtl::default(); let probes = manager.probes.get();
    finish_fixture_run(&manager, &input, false, stages.clone(), checks.clone(), || Ok((ACCOUNT, MACHINE.into()))).unwrap();
    assert!(stages.steps.borrow().is_empty()); finish_check_phases(&checks, 1);
    assert_eq!(*manager.calls.borrow(), StartJob::ALL); assert!(manager.probes.get() >= probes + 2);
    preparation_retry_unchanged(&snapshot);
}

#[test]
#[ignore = "isolated continuation from original partial launchd publication"]
fn macos_installation_flow_root_resumes_original_partial_publication() {
    for point in [files::Fault::LaunchdIntent, files::Fault::LaunchdFirst, files::Fault::LaunchdReceipt] {
        let f = publication_recovery_fixture(point); let intent = fs::read(launchd_intent(&f)).unwrap();
        let inode = fs::metadata(launchd_intent(&f)).unwrap().ino(); let snapshot = preparation_retry_snapshot(&f);
        let mut existing = Vec::new();
        if point != files::Fault::LaunchdIntent {
            for (index, (stage, name)) in crate::proxy::service_launchd::names().into_iter().enumerate() {
                let from = if point == files::Fault::LaunchdFirst && index == 1 { stage } else { name };
                let original = launchd_path(&f).join(from); let m = fs::metadata(&original).unwrap();
                existing.push((launchd_path(&f).join(name), (m.dev(), m.ino()), fs::read(original).unwrap()));
            }
            let path = f.installation().join("service-launchd.prepared.json"); let m = fs::metadata(&path).unwrap();
            existing.push((path.clone(), (m.dev(), m.ino()), fs::read(path).unwrap()));
        }
        if point == files::Fault::LaunchdReceipt {
            let path = f.path().join(crate::proxy::service_launchd::RECEIPT_STAGE); let m = fs::metadata(&path).unwrap();
            existing.push((launchd_receipt(&f), (m.dev(), m.ino()), fs::read(path).unwrap()));
            let path = f.installation().join("service-launchd.receipt-ready.json"); let m = fs::metadata(&path).unwrap();
            existing.push((path.clone(), (m.dev(), m.ino()), fs::read(path).unwrap()));
        }
        let manager = StartManager::new(&f); let stages = CoCtl::default(); let checks = FlowChecks::default();
        finish_fixture_run(&manager, &preparation_input(false), false, stages.clone(), checks.clone(), || Ok((ACCOUNT, MACHINE.into()))).unwrap();
        assert!(stages.steps.borrow().is_empty()); finish_check_phases(&checks, 2);
        assert_eq!(fs::read(launchd_intent(&f)).unwrap(), intent); assert_eq!(fs::metadata(launchd_intent(&f)).unwrap().ino(), inode);
        preparation_retry_unchanged(&snapshot); assert_eq!(*manager.calls.borrow(), StartJob::ALL); launchd_reader(&f).unwrap();
        preparation_retry_unchanged(&existing);
    }
}

#[test]
#[ignore = "isolated continuation of uncertain Agent startup uses readiness instead of bootstrap"]
fn macos_installation_flow_root_resumes_pending_agent_without_second_bootstrap() {
    let f = co_fixture(); bp_oracle_paths(&f); let input = preparation_input(false); let manager = StartManager::new(&f);
    manager.fail.set(Some(StartJob::Agent));
    assert!(finish_fixture_run(&manager, &input, false, CoCtl::default(), FlowChecks::default(), || Ok((ACCOUNT, MACHINE.into()))).is_err());
    let (intent, accepted) = start_records(&f, StartJob::Agent); let before = fs::read(&intent).unwrap(); let inode = fs::metadata(&intent).unwrap().ino();
    assert!(!accepted.exists()); manager.fail.set(None); manager.authorization[StartJob::Agent.index()].set(StartAuthorization::Enabled);
    let checks = FlowChecks::default(); finish_fixture_run(&manager, &input, false, CoCtl::default(), checks.clone(), || Ok((ACCOUNT, MACHINE.into()))).unwrap();
    finish_check_phases(&checks, 1); assert_eq!(*manager.calls.borrow(), StartJob::ALL);
    assert_eq!(fs::read(&intent).unwrap(), before); assert_eq!(fs::metadata(intent).unwrap().ino(), inode);
    let value: serde_json::Value = serde_json::from_slice(&fs::read(accepted).unwrap()).unwrap(); assert_eq!(value["schema"], 2);
}

#[test]
#[ignore = "isolated closed request and final publication refuse without repair fallback"]
fn macos_installation_flow_root_refuses_changed_request_or_invalid_final_receipt() {
    for kind in 0..3 {
        let (f, input) = preparation_retry_fixture(false); let manager = StartManager::new(&f); let checks = FlowChecks::default();
        let input = if kind == 0 { let mut v: serde_json::Value = serde_json::from_slice(&input).unwrap(); v["roots"] = serde_json::json!(["invalid"]); serde_json::to_vec(&v).unwrap() } else { input };
        if kind != 0 {
            fs::write(launchd_receipt(&f), if kind == 1 { b"{}".as_slice() } else { b"not-json".as_slice() }).unwrap();
            fs::set_permissions(launchd_receipt(&f), fs::Permissions::from_mode(0o644)).unwrap();
        }
        let snapshot = preparation_retry_snapshot(&f);
        assert!(finish_fixture_run(&manager, &input, false, CoCtl::default(), checks.clone(), || Ok((ACCOUNT, MACHINE.into()))).is_err());
        assert!(checks.borrow().is_empty() && manager.calls.borrow().is_empty());
        assert!(!launchd_intent(&f).exists()); assert!(fs::read_dir(launchd_path(&f)).unwrap().next().is_none());
        assert!(!start_records(&f, StartJob::Agent).0.exists()); preparation_retry_unchanged(&snapshot);
        if kind != 0 { assert_eq!(fs::read(launchd_receipt(&f)).unwrap(), if kind == 1 { b"{}".as_slice() } else { b"not-json".as_slice() }); }
    }
}

#[test]
#[ignore = "isolated transition retains original preparation through publication"]
fn macos_installation_flow_root_rejects_replaced_preparation_at_phase_transition() {
    let f = co_fixture(); bp_oracle_paths(&f); let manager = StartManager::new(&f); let calls = Cell::new(0); let replaced = Cell::new(false);
    let result = flow::perform(f.source().unwrap(), &preparation_input(false), launchd_directory(&f), |_| Ok(Vec::new()),
        || Ok((ACCOUNT, MACHINE.into())), co_stages(&f, CoCtl::default()), || {
            calls.set(calls.get() + 1); assert!(f.source().is_err());
            if calls.get() == 2 { replace_root_record(&preparation_complete(&f)); replaced.set(true); }
            let control = BpCtl::default(); (BpInspection { control: control.clone() }, BpLauncher { f: &f, mode: "no-tls", control })
        }, |_| Ok(()), &manager);
    assert!(replaced.get() && result.is_err() && calls.get() == 2);
    assert!(!launchd_intent(&f).exists() && manager.calls.borrow().is_empty());
    assert!(preparation_complete(&f).exists());
}

#[test]
#[ignore = "isolated phase transition cannot restart the original pre-input deadline"]
fn macos_installation_flow_root_keeps_original_deadline_between_phases() {
    let (f, input) = preparation_retry_fixture(false); let snapshot = preparation_retry_snapshot(&f);
    let manager = StartManager::new(&f); let mut source = f.source().unwrap(); source.identity.started = Instant::now() - std::time::Duration::from_secs(29);
    let reached = Cell::new(false);
    let result = flow::perform(source, &input, launchd_directory(&f), |_| Ok(Vec::new()), || Ok((ACCOUNT, MACHINE.into())),
        co_stages(&f, CoCtl::default()), || {
            assert!(!reached.replace(true)); std::thread::sleep(std::time::Duration::from_millis(1100));
            let control = BpCtl::default(); (BpInspection { control: control.clone() }, BpLauncher { f: &f, mode: "no-tls", control })
        }, |_| Ok(()), &manager);
    assert!(reached.get() && result.is_err()); assert!(!launchd_intent(&f).exists() && manager.calls.borrow().is_empty());
    preparation_retry_unchanged(&snapshot);
}

#[test]
#[ignore = "isolated historical publication permits startup but never a new manufacture grant"]
fn macos_installation_flow_root_observes_completed_publication_after_release_expiry() {
    let f = co_fixture(); bp_oracle_paths(&f); let expires = preparation_fixture_release_expiry(&f, 12); let input = preparation_input(false);
    preparation_fixture_run(&f, &input, false, "no-tls", BpCtl::default(), || Ok((ACCOUNT, MACHINE.into()))).unwrap();
    preparation_fixture_publish(&f, false, "no-tls", BpCtl::default(), || Ok((ACCOUNT, MACHINE.into()))).unwrap();
    let deadline = Instant::now() + std::time::Duration::from_secs(13);
    while milvago_browser_agent::Timestamp::now() <= expires { assert!(Instant::now() < deadline); std::thread::sleep(std::time::Duration::from_millis(10)); }
    let manager = StartManager::new(&f);
    let checks = FlowChecks::default(); let stages = CoCtl::default();
    finish_fixture_run(&manager, &input, false, stages.clone(), checks.clone(), || Ok((ACCOUNT, MACHINE.into()))).unwrap();
    assert!(stages.steps.borrow().is_empty()); finish_check_phases(&checks, 1);
    assert_eq!(*manager.calls.borrow(), StartJob::ALL);
    let snapshot = finish_snapshot(&f); let probes = manager.probes.get();
    start_fixture_run(&manager, || Ok((ACCOUNT, MACHINE.into()))).unwrap();
    assert_eq!(*manager.calls.borrow(), StartJob::ALL); assert!(manager.probes.get() >= probes + 2);
    preparation_retry_unchanged(&snapshot);
}

#[test]
#[ignore = "isolated composed TLS caps must refuse actual journal creation before effects"]
fn macos_installation_flow_root_preserves_original_tls_cap_before_journal_effects() {
    let (f, _) = preparation_retry_fixture(true); let source = f.source().unwrap();
    let evidence = preparation::PreparedEvidence::capture(&source).unwrap();
    let fresh = evidence.tls_budget(&source).unwrap().unwrap(); fresh.check().unwrap();
    let expired = fresh.expired_mono_for_test(); assert!(expired.check().is_err());
    let observed = ObservationBudget::capture(&source).unwrap().with_tls(Some(expired));
    let producer = ComponentBudget::capture(&source).unwrap().with_tls(Some(expired));
    for next in [Some(fresh), None] {
        let name = service_start::names(StartJob::Agent).0;
        let read = observed.with_tls(next);
        assert!(source.installation.create_leased(name, b"fixture", 0o600, &|| read.check()).is_err());
        assert!(!f.installation().join(name).exists());
        let publication = producer.with_tls(next);
        assert!(source.installation.create_leased(name, b"fixture", 0o600, &|| publication.check()).is_err());
        assert!(!f.installation().join(name).exists());
    }
    let live = ObservationBudget::capture(&source).unwrap().with_tls(Some(fresh));
    let name = service_start::names(StartJob::Maintenance).0;
    source.installation.create_leased(name, b"fixture", 0o600, &|| live.check()).unwrap().close().unwrap();
    assert_eq!(fs::read(f.installation().join(name)).unwrap(), b"fixture");
    evidence.close().unwrap(); source.finish().unwrap();
}

#[test]
#[ignore = "isolated publisher TLS deadline must survive the transition into startup"]
fn macos_installation_flow_root_retains_shorter_publisher_cap_before_startup() {
    let f = co_fixture(); bp_oracle_paths(&f); let input = preparation_input(true); let manager = StartManager::new(&f);
    let phases = Cell::new(0); let reached = Cell::new(false);
    let source = f.source().unwrap();
    let outer = source.operation();
    // Let publication complete even on a debug build. Only the publisher's
    // shorter TLS limit should expire as startup begins, never the outer lease.
    let cap = std::time::Duration::from_secs(12);
    let result = flow::perform(source, &input, launchd_directory(&f),
        |_| Ok(vec!["a.example.com".into(), "b.example.com".into()]), || Ok((ACCOUNT, MACHINE.into())),
        co_stages(&f, CoCtl::default()), || {
            phases.set(phases.get() + 1);
            if phases.get() == 2 { tls_renewal::Budget::cap_next_for_test(cap); }
            if phases.get() == 3 {
                assert!(tls_renewal::Budget::cap_consumed_for_test()); reached.set(true);
                std::thread::sleep(cap + std::time::Duration::from_millis(200));
            }
            let control = BpCtl::default(); (BpInspection { control: control.clone() }, BpLauncher { f: &f, mode: "tls", control })
        }, |_| Ok(()), &manager);
    assert!(reached.get(), "the transition into startup was not reached");
    outer.check().expect("outer deadline expired before the publisher limit could be isolated");
    assert!(result.is_err(), "publisher cap did not stop startup: {:?}", manager.calls.borrow());
    assert!(manager.calls.borrow().is_empty());
    for job in StartJob::ALL { let (intent, accepted) = start_records(&f, job); assert!(!intent.exists() && !accepted.exists()); }
    launchd_reader(&f).unwrap();
    let snapshot = preparation_retry_snapshot(&f); let checks = FlowChecks::default(); let stages = CoCtl::default();
    finish_fixture_run(&manager, &input, true, stages.clone(), checks.clone(), || Ok((ACCOUNT, MACHINE.into()))).unwrap();
    assert!(stages.steps.borrow().is_empty()); finish_check_phases(&checks, 1);
    assert_eq!(*manager.calls.borrow(), StartJob::ALL); preparation_retry_unchanged(&snapshot);
}

struct StartManager<'a> {
    fixture: &'a Fixture,
    boot: std::rc::Rc<Cell<uuid::Uuid>>,
    root: std::rc::Rc<NetworkRootCtl>,
    authorization: [Cell<StartAuthorization>; 2],
    calls: RefCell<Vec<StartJob>>,
    fail: Cell<Option<StartJob>>,
    probes: Cell<usize>,
    enrolled_repair: Cell<bool>,
    maintenance_registration: std::rc::Rc<Cell<Option<bool>>>,
    maintenance_reads: RefCell<std::collections::VecDeque<Option<bool>>>,
    unregister_on_loaded: std::rc::Rc<Cell<Option<StartJob>>>,
    maintenance_stops: Cell<usize>,
    wrong_health_once: Cell<bool>,
    current_health: Cell<Option<[u8; 32]>>,
    healthy: Cell<bool>,
}

impl<'a> StartManager<'a> {
    fn new(fixture: &'a Fixture) -> Self {
        Self {
            fixture, boot: std::rc::Rc::new(Cell::new(uuid::Uuid::from_bytes([7; 16]))),
            root: std::rc::Rc::new(NetworkRootCtl::default()),
            authorization: std::array::from_fn(|_| Cell::new(StartAuthorization::Unregistered)),
            calls: RefCell::new(Vec::new()), fail: Cell::new(None), probes: Cell::new(0),
            enrolled_repair: Cell::new(false), maintenance_registration: std::rc::Rc::new(Cell::new(Some(false))),
            maintenance_reads: RefCell::default(),
            unregister_on_loaded: std::rc::Rc::default(),
            maintenance_stops: Cell::new(0), wrong_health_once: Cell::new(false), current_health: Cell::new(None), healthy: Cell::new(false),
        }
    }
}

impl service_start::ServiceManager for &StartManager<'_> {
    fn enrolled_repair(&self) -> bool { self.enrolled_repair.get() }
    fn maintenance_loaded(&self, deadline: Instant) -> Result<bool> {
        assert!(deadline > Instant::now());
        let loaded = self.maintenance_reads.borrow_mut().pop_front()
            .unwrap_or_else(|| self.maintenance_registration.get()).ok_or_else(refused)?;
        if loaded {
            if let Some(job) = self.unregister_on_loaded.take() {
                self.authorization[job.index()].set(StartAuthorization::Unregistered);
            }
        }
        Ok(loaded)
    }
    fn stop_maintenance(&self, lease: &dyn Fn() -> Result<()>) -> Result<()> {
        lease()?;
        assert!(self.enrolled_repair.get() && self.healthy.get());
        assert_eq!(self.maintenance_registration.replace(Some(false)), Some(true));
        self.maintenance_stops.set(self.maintenance_stops.get() + 1);
        lease()
    }
    fn root_manager(&self, predecessor: Option<service_start::EnrolledProbe>) -> Result<Box<dyn network_job::Manager>> {
        assert!(predecessor.is_none() || self.enrolled_repair.get());
        let inner = NetworkRootManager {
            path: self.fixture.path().to_path_buf(), boot: self.boot.clone(), control: self.root.clone(),
        };
        if self.fixture.installation().join(ng::CURRENT).try_exists()? {
            return Ok(Box::new(GenerationStartManager { inner, scope: None }));
        }
        Ok(Box::new(inner))
    }
    fn boot_session(&self) -> Result<uuid::Uuid> { Ok(self.boot.get()) }
    fn authorization(&self, job: StartJob) -> Result<StartAuthorization> { Ok(self.authorization[job.index()].get()) }
    fn bootstrap(&self, job: StartJob, lease: &dyn Fn() -> Result<()>) -> Result<()> {
        lease()?;
        assert!(self.fixture.source().is_err());
        let (intent, accepted) = if self.enrolled_repair.get() && job == StartJob::Maintenance {
            repair_records(self.fixture)
        } else { start_records(self.fixture, job) };
        assert!(intent.is_file() && !accepted.exists());
        if job == StartJob::Maintenance { assert!(self.healthy.get()); }
        self.calls.borrow_mut().push(job);
        if self.fail.get() == Some(job) { return Err("fixture uncertain bootstrap".into()); }
        if job == StartJob::Maintenance { self.maintenance_registration.set(Some(true)); }
        self.authorization[job.index()].set(StartAuthorization::Enabled);
        Ok(())
    }
    fn agent_health(&self, identity: &Identity, facts: [u8; 32], deadline: Instant) -> Result<[u8; 32]> {
        let pins=identity.runtime_binding.client(identity.public.directory())?;
        assert_eq!(identity.account.uid, ACCOUNT.uid);
        assert_eq!(pins.service_uid(), ACCOUNT.uid);
        let expected: serde_json::Value = serde_json::from_slice(&fs::read(preparation_complete(self.fixture)).unwrap()).unwrap();
        if let Some(current) = self.current_health.get() {
            assert_eq!(facts, current);
            assert_ne!(serde_json::json!(facts), expected["service"]);
        } else {
            assert_eq!(serde_json::json!(facts), expected["service"]);
        }
        assert!(deadline > Instant::now());
        self.probes.set(self.probes.get() + 1);
        let wrong = self.wrong_health_once.replace(false);
        if wrong { return Err("fixture health acknowledgement refused".into()); }
        self.healthy.set(true);
        Ok([23; 32])
    }
}

fn start_records(f: &Fixture, job: StartJob) -> (std::path::PathBuf, std::path::PathBuf) {
    let role = match job { StartJob::Agent => "agent", StartJob::Maintenance => "maintenance" };
    (f.installation().join(format!("service-start-{role}.intent.json")),
        f.installation().join(format!("service-start-{role}.accepted.json")))
}

fn repair_records(f: &Fixture) -> (std::path::PathBuf, std::path::PathBuf) {
    let root = RootDirectory::fixture(&f.installation(), true).unwrap();
    let record = root.record_exact(service_start::names(StartJob::Agent).1, 4096, 0o600).unwrap();
    let digest = crate::sha256_hex(record.witness());
    let directory = f.installation().join(format!("start-repair-{}", &digest[..48]));
    record.close().unwrap();
    root.close().unwrap();
    let (intent, accepted) = service_start::names(StartJob::Maintenance);
    (directory.join(intent), directory.join(accepted))
}

fn start_fixture(publish: bool) -> Fixture {
    start_fixture_tls(publish, false)
}

fn start_fixture_tls(publish: bool, tls: bool) -> Fixture {
    let f = co_fixture();
    bp_oracle_paths(&f);
    let mode = if tls { "tls" } else { "no-tls" };
    preparation_fixture_run(&f, &preparation_input(tls), tls, mode, BpCtl::default(),
        || Ok((ACCOUNT, MACHINE.into()))).unwrap();
    if publish {
        preparation_fixture_publish(&f, tls, mode, BpCtl::default(), || Ok((ACCOUNT, MACHINE.into()))).unwrap();
    }
    f
}

fn start_fixture_run(manager: &StartManager<'_>, observe: impl FnMut() -> Result<(Account,String)>) -> Result<()> {
    start_fixture_from(manager.fixture.source()?, manager, observe)
}

fn start_fixture_from(source: Source, manager: &StartManager<'_>, observe: impl FnMut() -> Result<(Account,String)>) -> Result<()> {
    let f = manager.fixture;
    let control = BpCtl::default();
    let tls = f.path().join("proxy-tls/generation.json").exists();
    let mode = if tls { "tls" } else { "no-tls" };
    service_start::perform(source, launchd_directory(f),
        |_| Ok(if tls { vec!["a.example.com".into(), "b.example.com".into()] } else { Vec::new() }), observe,
        BpInspection { control: control.clone() }, BpLauncher { f, mode, control }, manager)
}

fn pending_start_manager(f: &Fixture) -> StartManager<'_> {
    let manager = StartManager::new(f);
    manager.fail.set(Some(StartJob::Agent));
    assert!(start_fixture_run(&manager, || Ok((ACCOUNT, MACHINE.into()))).is_err());
    assert_eq!(*manager.calls.borrow(), [StartJob::Agent]);
    assert!(!start_records(f, StartJob::Agent).1.exists());
    manager.fail.set(None);
    manager.authorization[StartJob::Agent.index()].set(StartAuthorization::Enabled);
    manager
}

#[test]
#[ignore = "isolated startup recovery from a signed readiness observation"]
fn macos_preparation_root_start_reconciles_pending_agent_with_prepared_readiness() {
    let f = start_fixture(true);
    let manager = pending_start_manager(&f);
    let (intent, accepted) = start_records(&f, StartJob::Agent);
    let original = fs::read(&intent).unwrap();
    let original_inode = fs::metadata(&intent).unwrap().ino();
    start_fixture_run(&manager, || Ok((ACCOUNT, MACHINE.into()))).unwrap();
    assert_eq!(*manager.calls.borrow(), StartJob::ALL);
    assert_eq!(fs::read(&intent).unwrap(), original);
    assert_eq!(fs::metadata(&intent).unwrap().ino(), original_inode);
    let receipt = fs::read(&accepted).unwrap();
    let value: serde_json::Value = serde_json::from_slice(&receipt).unwrap();
    assert_eq!(value["schema"], 2);
    let prepared: serde_json::Value = serde_json::from_slice(&fs::read(preparation_complete(&f)).unwrap()).unwrap();
    assert_eq!(value["facts"], prepared["service"]);
    assert_eq!(value["process"], serde_json::json!(vec![23u8; 32]));
    let inode = fs::metadata(&accepted).unwrap().ino();
    start_fixture_run(&manager, || Ok((ACCOUNT, MACHINE.into()))).unwrap();
    assert_eq!(*manager.calls.borrow(), StartJob::ALL);
    assert_eq!(fs::read(&accepted).unwrap(), receipt);
    assert_eq!(fs::metadata(accepted).unwrap().ino(), inode);
}

#[test]
#[ignore = "isolated startup keeps an unhealthy uncertain attempt intact"]
fn macos_preparation_root_start_pending_agent_requires_a_health_proof() {
    let f = start_fixture(true);
    let manager = pending_start_manager(&f);
    let (intent, accepted) = start_records(&f, StartJob::Agent);
    let original = fs::read(&intent).unwrap();
    let node = fs::metadata(&intent).unwrap();
    files::inject_sync_fault(node.dev(), node.ino());
    assert!(start_fixture_run(&manager, || Ok((ACCOUNT, MACHINE.into()))).is_err());
    assert!(files::sync_fault_consumed());
    assert_eq!(manager.probes.get(), 0);
    assert!(!accepted.exists());
    manager.wrong_health_once.set(true);
    assert!(start_fixture_run(&manager, || {
        if manager.probes.get() != 0 { return Err("fixture stopped after unproved health".into()); }
        Ok((ACCOUNT, MACHINE.into()))
    }).is_err());
    assert_eq!(*manager.calls.borrow(), [StartJob::Agent]);
    assert_eq!(fs::read(intent).unwrap(), original);
    assert!(!accepted.exists() && !start_records(&f, StartJob::Maintenance).0.exists());
}

#[test]
#[ignore = "isolated startup retains the original uncertain intent across observers"]
fn macos_preparation_root_start_pending_agent_rechecks_intent_after_health() {
    let f = start_fixture(true);
    let manager = pending_start_manager(&f);
    let (intent, accepted) = start_records(&f, StartJob::Agent);
    let mut replaced = false;
    assert!(start_fixture_run(&manager, || {
        if manager.probes.get() != 0 && !replaced {
            let old = intent.with_extension("original");
            fs::rename(&intent, &old)?;
            fs::copy(old, &intent)?;
            replaced = true;
        }
        Ok((ACCOUNT, MACHINE.into()))
    }).is_err());
    assert!(replaced);
    assert_eq!(*manager.calls.borrow(), [StartJob::Agent]);
    assert!(!accepted.exists() && !start_records(&f, StartJob::Maintenance).0.exists());
}

#[test]
#[ignore = "isolated startup rejects altered readiness evidence"]
fn macos_preparation_root_start_rejects_wrong_readiness_facts_or_process() {
    for field in ["facts", "process"] {
        let f = start_fixture(true);
        let manager = pending_start_manager(&f);
        start_fixture_run(&manager, || Ok((ACCOUNT, MACHINE.into()))).unwrap();
        let accepted = start_records(&f, StartJob::Agent).1;
        let bytes = fs::read_to_string(&accepted).unwrap();
        let mut value: serde_json::Value = serde_json::from_str(&bytes).unwrap();
        let original = format!("\"{field}\":{}", value[field]);
        value[field] = serde_json::json!(vec![0u8; 32]);
        let replacement = format!("\"{field}\":{}", value[field]);
        assert_eq!(bytes.matches(&original).count(), 1);
        fs::write(accepted, bytes.replacen(&original, &replacement, 1)).unwrap();
        assert!(start_fixture_run(&manager, || Ok((ACCOUNT, MACHINE.into()))).is_err());
        assert_eq!(*manager.calls.borrow(), StartJob::ALL);
    }
}

#[test]
#[ignore = "isolated macOS startup coordination fixture"]
fn macos_preparation_root_start_bootstraps_fixed_jobs_and_reopens_acceptances() {
    for tls in [false, true] {
        let f = start_fixture_tls(true, tls);
        let manager = StartManager::new(&f);
        start_fixture_run(&manager, || Ok((ACCOUNT, MACHINE.into()))).unwrap();
        assert_eq!(*manager.calls.borrow(), StartJob::ALL);
        for job in StartJob::ALL {
            let (intent, accepted) = start_records(&f, job);
            let saved: serde_json::Value = serde_json::from_slice(&fs::read(intent).unwrap()).unwrap();
            assert_eq!(saved["boot"], serde_json::json!(manager.boot.get()));
            assert_eq!(saved["publication"].as_array().unwrap().len(), 2);
            assert!(accepted.is_file());
        }
        start_fixture_run(&manager, || Ok((ACCOUNT, MACHINE.into()))).unwrap();
        assert_eq!(*manager.calls.borrow(), StartJob::ALL);
        assert_eq!(manager.probes.get(), 4);
    }
}

#[test]
#[ignore = "isolated macOS startup coordination fixture"]
fn macos_preparation_root_start_requires_publication_and_exact_plists() {
    for publish in [false, true] {
        let f = start_fixture(publish);
        if publish {
            let path = launchd_path(&f).join(crate::proxy::service_launchd::names()[0].1);
            let original = fs::read(&path).unwrap();
            fs::rename(&path, launchd_path(&f).join("previous-plist")).unwrap();
            fs::write(path, original).unwrap();
        }
        let manager = StartManager::new(&f);
        assert!(start_fixture_run(&manager, || Ok((ACCOUNT, MACHINE.into()))).is_err());
        assert!(manager.calls.borrow().is_empty());
        assert!(!start_records(&f, StartJob::Agent).0.exists());
    }
}

#[test]
#[ignore = "isolated startup requires the original coordinated publication journals"]
fn macos_preparation_root_start_rejects_incomplete_publication_lineage() {
    for case in 0..3 {
        let f = start_fixture(true);
        match case {
            0 => fs::remove_file(f.installation().join("service-launchd.prepared.json")).unwrap(),
            1 => fs::remove_file(f.installation().join("service-launchd.receipt-ready.json")).unwrap(),
            _ => {
                let receipt = launchd_receipt(&f);
                let original = receipt.with_extension("original");
                fs::rename(&receipt, &original).unwrap();
                fs::copy(original, receipt).unwrap();
            }
        }
        let manager = StartManager::new(&f);
        assert!(start_fixture_run(&manager, || Ok((ACCOUNT, MACHINE.into()))).is_err());
        assert!(manager.calls.borrow().is_empty());
        assert!(!start_records(&f, StartJob::Agent).0.exists());
    }
}

#[test]
#[ignore = "isolated startup retains compatibility with completed unpaired schema3 publication"]
fn macos_preparation_root_start_reopens_completed_legacy_publication() {
    let f = start_fixture(true);
    let intent = launchd_intent(&f);
    let original = fs::read_to_string(&intent).unwrap();
    let original_hash = crate::sha256_hex(original.as_bytes());
    let (legacy, _) = original.rsplit_once(",\"preparation\":").unwrap();
    assert!(legacy.starts_with("{\"schema\":4,"));
    let legacy = legacy.replacen("\"schema\":4", "\"schema\":3", 1) + "}";
    let receipt = launchd_receipt(&f);
    let legacy_receipt = fs::read_to_string(&receipt).unwrap().replacen(&original_hash, &crate::sha256_hex(legacy.as_bytes()), 1);
    fs::write(intent, legacy).unwrap();
    fs::write(receipt, legacy_receipt).unwrap();
    fs::remove_file(f.installation().join("service-launchd.prepared.json")).unwrap();
    fs::remove_file(f.installation().join("service-launchd.receipt-ready.json")).unwrap();
    let manager = StartManager::new(&f);
    let extra = f.installation().join("service-launchd.receipt-ready.json");
    assert!(start_fixture_run(&manager, || {
        fs::write(&extra, b"unexpected journal")?;
        Ok((ACCOUNT, MACHINE.into()))
    }).is_err());
    assert!(extra.exists() && manager.calls.borrow().is_empty());
    assert!(!start_records(&f, StartJob::Agent).0.exists());
    fs::remove_file(extra).unwrap();
    start_fixture_run(&manager, || Ok((ACCOUNT, MACHINE.into()))).unwrap();
    assert_eq!(*manager.calls.borrow(), StartJob::ALL);
}

#[test]
#[ignore = "isolated macOS startup coordination fixture"]
fn macos_preparation_root_start_honors_approval_before_first_intent() {
    for status in [StartAuthorization::RequiresApproval, StartAuthorization::Unknown] {
        let f = start_fixture(true);
        let manager = StartManager::new(&f);
        manager.authorization[StartJob::Maintenance.index()].set(status);
        assert!(start_fixture_run(&manager, || Ok((ACCOUNT, MACHINE.into()))).is_err());
        assert!(manager.calls.borrow().is_empty());
        assert!(!start_records(&f, StartJob::Agent).0.exists());
    }
}

#[test]
#[ignore = "isolated macOS startup coordination fixture"]
fn macos_preparation_root_start_retains_uncertain_attempt_without_retry() {
    let f = start_fixture(true);
    let manager = StartManager::new(&f);
    manager.fail.set(Some(StartJob::Agent));
    assert!(start_fixture_run(&manager, || Ok((ACCOUNT, MACHINE.into()))).is_err());
    let (intent, accepted) = start_records(&f, StartJob::Agent);
    let original = fs::read(&intent).unwrap();
    manager.fail.set(None);
    assert!(start_fixture_run(&manager, || Ok((ACCOUNT, MACHINE.into()))).is_err());
    assert_eq!(*manager.calls.borrow(), [StartJob::Agent]);
    assert_eq!(fs::read(intent).unwrap(), original);
    assert!(!accepted.exists() && !start_records(&f, StartJob::Maintenance).0.exists());
}

#[test]
#[ignore = "isolated macOS startup coordination fixture"]
fn macos_preparation_root_start_resumes_known_agent_acceptance_after_interruption() {
    let f = start_fixture(true);
    let manager = StartManager::new(&f);
    assert!(start_fixture_run(&manager, || {
        if manager.probes.get() != 0 { return Err("fixture interrupted after acceptance".into()); }
        Ok((ACCOUNT, MACHINE.into()))
    }).is_err());
    assert_eq!(*manager.calls.borrow(), [StartJob::Agent]);
    assert!(start_records(&f, StartJob::Agent).1.exists());
    assert!(!start_records(&f, StartJob::Maintenance).0.exists());
    files::inject(files::Fault::ServiceStartResumeBarrier);
    assert!(start_fixture_run(&manager, || Ok((ACCOUNT, MACHINE.into()))).is_err() && files::fault_consumed());
    assert_eq!(*manager.calls.borrow(), [StartJob::Agent]);
    assert!(!start_records(&f, StartJob::Maintenance).0.exists());
    start_fixture_run(&manager, || Ok((ACCOUNT, MACHINE.into()))).unwrap();
    assert_eq!(*manager.calls.borrow(), StartJob::ALL);
}

#[test]
#[ignore = "isolated macOS startup coordination fixture"]
fn macos_preparation_root_start_refuses_replay_after_boot_change() {
    let f = start_fixture(true);
    let manager = StartManager::new(&f);
    start_fixture_run(&manager, || Ok((ACCOUNT, MACHINE.into()))).unwrap();
    manager.boot.set(uuid::Uuid::from_bytes([8; 16]));
    assert!(start_fixture_run(&manager, || Ok((ACCOUNT, MACHINE.into()))).is_err());
    assert_eq!(*manager.calls.borrow(), StartJob::ALL);
    assert_eq!(manager.probes.get(), 2);
}

#[test]
#[ignore = "isolated macOS startup coordination fixture"]
fn macos_preparation_root_start_requires_current_agent_health_before_maintenance() {
    let f = start_fixture(true);
    let manager = StartManager::new(&f);
    manager.wrong_health_once.set(true);
    start_fixture_run(&manager, || Ok((ACCOUNT, MACHINE.into()))).unwrap();
    assert_eq!(*manager.calls.borrow(), StartJob::ALL);
    assert_eq!(manager.probes.get(), 3);
}

#[test]
#[ignore = "isolated service UID and signed startup policy renewal"]
fn macos_start_root_accepted_agent_resumes_with_renewed_signed_documents() {
    start_renewed_documents(false);
}

#[test]
#[ignore = "signed successor validates renewed policy before recovering autoloaded maintenance"]
fn macos_repair_root_renews_signed_documents_after_cold_boot() {
    start_renewed_documents(true);
}

fn start_renewed_documents(cold: bool) {
    let f = start_fixture(true);
    let manager = StartManager::new(&f);
    assert!(start_fixture_run(&manager, || {
        if manager.probes.get() > 0 { return Err(refused()); }
        Ok((ACCOUNT, MACHINE.into()))
    }).is_err());
    let (intent, acceptance) = start_records(&f, StartJob::Agent);
    let original = [intent, acceptance, preparation_complete(&f)].map(|p| {
        (fs::metadata(&p).unwrap().ino(), fs::read(&p).unwrap(), p)
    });
    if cold {
        manager.boot.set(uuid::Uuid::new_v4());
        manager.enrolled_repair.set(true);
        manager.healthy.set(false);
        manager.maintenance_registration.set(Some(true));
        manager.authorization[StartJob::Maintenance.index()].set(StartAuthorization::Enabled);
    }
    let renewal = f.policy_request(7, 3);
    fs::write(f.path().join("tls-policy.request.json"), &renewal).unwrap();
    let identity = f.identity().unwrap();
    let global = launchd_directory(&f);
    service_start::refresh_partial(&identity, &global, &manager, || Ok((ACCOUNT, MACHINE.into()))).unwrap();
    global.close().unwrap();
    identity.finish().unwrap();
    assert!(f.policy_file().is_file());
    let policy = f.path().join("fixture-policy-current.json");
    fs::write(&policy, renewal).unwrap();
    fs::set_permissions(policy, fs::Permissions::from_mode(0o644)).unwrap();
    let source = f.source().unwrap();
    assert!(preparation::PreparedEvidence::capture(&source).is_err());
    let measured = preflight::bound::fixture_request(&source, false).unwrap();
    manager.current_health.set(Some(measured.expected.commitment().unwrap()));
    let control = BpCtl::default();
    service_start::perform(source, launchd_directory(&f), |_| Ok(vec![]), || Ok((ACCOUNT, MACHINE.into())),
        BpInspection { control: control.clone() }, BpLauncher { f: &f, mode: "start-renewal-no-tls", control }, &manager).unwrap();
    assert_eq!(*manager.calls.borrow(), StartJob::ALL);
    assert_eq!(manager.maintenance_stops.get(), usize::from(cold));
    for (inode, bytes, p) in original {
        assert_eq!(fs::metadata(&p).unwrap().ino(), inode);
        assert_eq!(fs::read(p).unwrap(), bytes);
    }
    assert!(if cold { repair_records(&f).1.exists() } else { start_records(&f, StartJob::Maintenance).1.exists() });
}

#[test]
#[ignore = "isolated startup renewal never grants fresh admission or a changed policy revision"]
fn macos_start_root_renewal_requires_original_revision_and_agent_acceptance() {
    let f = start_fixture(true);
    let manager = StartManager::new(&f);
    f.refresh_policy(&f.policy_request(7, 3)).unwrap();
    assert!(start_fixture_run(&manager, || Ok((ACCOUNT, MACHINE.into()))).is_err());
    assert!(manager.calls.borrow().is_empty());
    assert!(!start_records(&f, StartJob::Agent).0.exists());

    let f = start_fixture(true);
    let manager = StartManager::new(&f);
    assert!(start_fixture_run(&manager, || {
        if manager.probes.get() > 0 { return Err(refused()); }
        Ok((ACCOUNT, MACHINE.into()))
    }).is_err());
    let mailbox = f.path().join("tls-policy.request.json");
    let renewed = f.policy_request(7, 3);
    for request in [f.policy_request(8, 4),
        change_policy_request(&renewed, "policy", |v| v["config"]["dlp"]["inspection"]=serde_json::json!(false)),
        b"invalid document".to_vec()] {
        fs::write(&mailbox, request).unwrap();
        let identity = f.identity().unwrap();
        let global = launchd_directory(&f);
        assert!(service_start::refresh_partial(&identity, &global, &manager, || Ok((ACCOUNT, MACHINE.into()))).is_err());
        global.close().unwrap();
        identity.finish().unwrap();
        assert!(!f.policy_file().exists());
    }
    f.refresh_policy(&f.policy_request(8, 4)).unwrap();
    assert!(start_fixture_run(&manager, || Ok((ACCOUNT, MACHINE.into()))).is_err());
    assert_eq!(*manager.calls.borrow(), [StartJob::Agent]);
    assert!(!start_records(&f, StartJob::Maintenance).0.exists());
}

#[test]
#[ignore = "isolated enrolled migration after launchd autoloaded maintenance on a new boot"]
fn macos_repair_root_restarts_verified_maintenance_after_cold_boot() {
    let f = start_fixture(true);
    let manager = StartManager::new(&f);
    let observe = || Ok((ACCOUNT, MACHINE.into()));
    // Interrupt the original install after the agent was accepted.
    assert!(start_fixture_run(&manager, || {
        if manager.probes.get() != 0 { return Err(refused()); }
        observe()
    }).is_err());
    let (intent, ack) = start_records(&f, StartJob::Agent);
    let saved = [intent, ack].map(|path| (fs::metadata(&path).unwrap().ino(), fs::read(&path).unwrap(), path));
    let (maintenance, accepted) = repair_records(&f);
    manager.boot.set(uuid::Uuid::from_bytes([8; 16]));
    manager.healthy.set(false);
    manager.authorization[StartJob::Maintenance.index()].set(StartAuthorization::Enabled);
    manager.maintenance_registration.set(Some(true));
    assert!(start_fixture_run(&manager, observe).is_err());
    assert!(!maintenance.exists());

    let check_exchange = || {
        let identity = f.identity()?;
        let global = launchd_directory(&f);
        let result = service_start::verify_repair_for_exchange(&identity, &global, manager.boot.get(), &|| Ok(()));
        result.and(global.close()).and(identity.finish())
    };
    assert!(check_exchange().is_err());
    manager.enrolled_repair.set(true);
    manager.maintenance_registration.set(None);
    assert!(start_fixture_run(&manager, observe).is_err());
    assert!(manager.healthy.get() && maintenance.is_file() && !accepted.exists());
    assert_eq!(manager.maintenance_stops.get(), 0);
    assert_eq!(*manager.calls.borrow(), [StartJob::Agent]);

    manager.maintenance_registration.set(Some(true));
    manager.authorization[StartJob::Maintenance.index()].set(StartAuthorization::RequiresApproval);
    assert!(start_fixture_run(&manager, observe).is_err());
    assert_eq!(manager.maintenance_stops.get(), 0);
    manager.authorization[StartJob::Maintenance.index()].set(StartAuthorization::Enabled);
    let intended = fs::read(&maintenance).unwrap();
    // Interrupt a permitted bootstrap after the loaded job was removed.
    manager.fail.set(Some(StartJob::Maintenance));
    assert!(start_fixture_run(&manager, observe).is_err());
    assert!(!accepted.exists());
    assert_eq!(manager.maintenance_stops.get(), 1);
    assert!(check_exchange().is_err());
    manager.fail.set(None);
    manager.boot.set(uuid::Uuid::from_bytes([9; 16]));
    start_fixture_run(&manager, observe).unwrap();
    assert_eq!(manager.maintenance_stops.get(), 1);
    assert_eq!(fs::read(&maintenance).unwrap(), intended);
    let result: serde_json::Value = serde_json::from_slice(&fs::read(&accepted).unwrap()).unwrap();
    assert_eq!(result["boot"], manager.boot.get().to_string());
    assert_eq!(result["schema"], 3);
    check_exchange().unwrap();
    let authentic = fs::read(&accepted).unwrap();
    fs::write(&accepted, b"{}").unwrap();
    assert!(check_exchange().is_err());
    fs::write(&accepted, authentic).unwrap();
    check_exchange().unwrap();
    assert_eq!(*manager.calls.borrow(), [StartJob::Agent, StartJob::Maintenance, StartJob::Maintenance]);
    // A 0.8.22 parent captures exactly its authentic two-record prefix.
    // The later bootstrap is still durable and never occupies that namespace.
    let canonical = start_records(&f, StartJob::Maintenance);
    assert!(!canonical.0.exists() && !canonical.1.exists());
    let identity = f.identity().unwrap();
    let evidence = preparation::RetirementEvidence::capture(&identity).unwrap().unwrap();
    let bundle = identity.runtime_binding.service_jobs_data().unwrap();
    let global = launchd_directory(&f);
    let publication = files::service_launchd::reopen(&identity.public, &identity.installation, &global,
        service_launchd::stamp(&identity), evidence.witness(), &bundle).unwrap();
    let witnesses = publication.witnesses();
    let root = &identity.installation;
    let (captured, proof) = service_start::archive::capture(&identity, witnesses, &|| Ok(())).unwrap();
    assert_eq!(captured.len(), 2);
    for (_, record) in captured { record.close().unwrap(); }
    for (inode, contents, path) in &saved {
        assert_eq!(fs::metadata(path).unwrap().ino(), *inode);
        assert_eq!(&fs::read(path).unwrap(), contents);
    }
    let mut archive = Vec::new();
    for (original, moved) in files::release_start::CURRENT.into_iter().zip(files::release_start::ORIGINAL).take(2) {
        fs::rename(f.installation().join(original), f.installation().join(moved)).unwrap();
        archive.push(root.record_exact(moved, 4096, 0o600).unwrap());
    }
    service_start::archive::verify_archived(root, &archive, witnesses, proof, evidence.archived_service_facts(), &|| Ok(())).unwrap();
    for record in archive { record.close().unwrap(); }
    assert_eq!(fs::read(&maintenance).unwrap(), intended);
    assert!(accepted.is_file());
    publication.close().unwrap();
    global.close().unwrap();
    evidence.close().unwrap();
    identity.finish().unwrap();
}

#[test]
#[ignore = "isolated live service preflight after material policy drift"]
fn macos_repair_root_changed_policy_requires_current_independent_service_facts() {
    use crate::proxy::service_check::JobState;
    let f = start_fixture(true);
    let manager = StartManager::new(&f);
    assert!(start_fixture_run(&manager, || {
        if manager.probes.get() != 0 { return Err(refused()); }
        Ok((ACCOUNT, MACHINE.into()))
    }).is_err());
    let before = preparation_retry_snapshot(&f);
    let newer = change_policy_request(&f.policy_request(8, 3), "policy", |p| {
        p["config"]["dlp"]["inspection"] = false.into()
    });
    f.refresh_policy(&newer).unwrap();
    let source = f.source().unwrap();
    assert!(preparation::PreparedEvidence::capture_for_start(&source).is_err());
    let inspect = |mode: &str| {
        let control = BpCtl::default();
        preflight::bound::verify_retained(&source, JobState::Published, |_| Ok(vec![]),
            || Ok((ACCOUNT, MACHINE.into())), &mut BpInspection { control: control.clone() },
            &mut BpLauncher { f: &f, mode, control }, &|| source.check(), |_| Ok(()))
    };
    assert!(inspect("stale-policy-no-tls").is_err());
    fs::write(f.path().join("fixture-policy-current.json"), newer).unwrap();
    fs::set_permissions(f.path().join("fixture-policy-current.json"), fs::Permissions::from_mode(0o644)).unwrap();
    let observation = inspect("start-renewal-no-tls").unwrap();
    assert!(preparation::PreparedEvidence::capture_for_repair(&source, &observation).is_err());
    let observed = preparation::PreparedEvidence::fixture_observed(&source, &observation).unwrap();
    let facts = observation.published_facts(&source).unwrap();
    assert_ne!(observed.service_facts(), facts.commitment().unwrap());
    observed.check_facts(facts).unwrap();
    let mut wrong = facts.clone();
    wrong.generation += 1;
    assert!(observed.check_facts(&wrong).is_err());
    observed.close().unwrap();
    observation.close().unwrap();
    source.finish().unwrap();
    preparation_retry_unchanged(&before);
    assert!(!start_records(&f, StartJob::Maintenance).0.exists());
}

fn repair_fixture_identity(path: &std::path::Path, request: &[u8], account: Account) -> Result<Identity> {
    let budget = BootstrapBudget::capture(std::time::Duration::from_secs(30))?;
    let public = RootDirectory::fixture(path, false)?;
    let installation = RootDirectory::fixture(&path.join("installation"), true)?;
    let registration = RootDirectory::fixture(&path.join("installation/registration"), true)?;
    let locks = files::InheritedLocks::claim_existing(&installation, &registration, &|| budget.check())?;
    let predecessor = runtime::Predecessor::open(&installation, request)?;
    Identity::load_successor(public, installation, registration, account, MACHINE.into(), locks, predecessor, budget)
}

#[test]
#[ignore = "isolated paired service repair with the predecessor's accepted agent and changed policy"]
fn macos_repair_root_signed_successor_completes_both_jobs_after_revision_change() {
    repair_after_revision_change(RepairTrial::Normal, false);
}

#[test]
#[ignore = "isolated successor repair after an uncertain coordinator bootstrap"]
fn macos_repair_root_signed_successor_recovers_without_repeating_either_bootstrap() {
    repair_after_revision_change(RepairTrial::Interrupted, false);
}

#[test]
#[ignore = "isolated loss of maintenance during the final network probe"]
fn macos_repair_root_requires_maintenance_through_network_readiness() {
    repair_after_revision_change(RepairTrial::LostMaintenance, false);
}

#[test]
#[ignore = "isolated enrolled repair with two TLS hosts and a changed scope"]
fn macos_repair_root_preserves_tls_after_scope_refusal_and_network_interruption() {
    repair_after_revision_change(RepairTrial::Interrupted, true);
}

#[test]
#[ignore = "isolated enrolled repair with two TLS hosts and lost maintenance"]
fn macos_repair_root_preserves_tls_when_maintenance_disappears() {
    repair_after_revision_change(RepairTrial::LostMaintenance, true);
}

#[test]
#[ignore = "isolated coordinator approval change after the ready receipt"]
fn macos_repair_root_refuses_late_coordinator_approval_change() {
    repair_after_revision_change(RepairTrial::LostApproval, true);
}

#[test]
#[ignore = "isolated repair with delayed launchd inventory after bootout and bootstrap"]
fn macos_repair_root_delayed_registration_does_not_repeat_service_commands() {
    repair_after_revision_change(RepairTrial::Delayed, true);
}

#[test]
#[ignore = "isolated repair with an unreadable launchd inventory after bootstrap"]
fn macos_repair_root_registration_error_never_acknowledges_maintenance() {
    repair_after_revision_change(RepairTrial::Unreadable, true);
}

#[test]
#[ignore = "isolated repair with a registration that never appears"]
fn macos_repair_root_registration_timeout_never_starts_coordinator() {
    repair_after_revision_change(RepairTrial::Absent, false);
}

#[test]
#[ignore = "isolated repair with loss of maintenance approval during inventory"]
fn macos_repair_root_registration_requires_approval_after_observation() {
    repair_after_revision_change(RepairTrial::Unregistered, true);
}

#[test]
#[ignore = "isolated repair with maintenance approval lost during the final inventory"]
fn macos_repair_root_final_inventory_requires_maintenance_approval() {
    repair_after_revision_change(RepairTrial::FinalApproval(StartJob::Maintenance), true);
}

#[test]
#[ignore = "isolated repair with agent approval lost during the final inventory"]
fn macos_repair_root_final_inventory_requires_agent_approval() {
    repair_after_revision_change(RepairTrial::FinalApproval(StartJob::Agent), false);
}

enum RepairTrial {
    Normal, Interrupted, LostMaintenance, LostApproval, Delayed, Unreadable, Absent, Unregistered,
    FinalApproval(StartJob),
}

fn repair_after_revision_change(trial: RepairTrial, tls: bool) {
    let interrupted = matches!(trial, RepairTrial::Interrupted);
    let lost = matches!(trial, RepairTrial::LostMaintenance);
    let revoked = matches!(trial, RepairTrial::LostApproval);
    let (f, locks, request) = release_binary_fixture_enrolled(
        true, true, true, true, true, tls, false, false, None, 0, None);
    let source = successor_historical_source(&f, &request, &locks).unwrap();
    let measured = preflight::bound::fixture_request(&source, tls).unwrap();
    assert_eq!(measured.expected.tls.is_some(), tls);
    release_historical_preparation_with_facts(&source, tls, measured.expected.commitment().unwrap());
    release_launchd_historical(&f, &source, true);
    release_start_historical(&f, &source, 2, true);
    let binding = Binding::parse(&fs::read(f.private()).unwrap(), crate::extension_update::EDITION).unwrap();
    let original = tls_policy::export(&source.identity.state.0, &binding).unwrap();
    let updated = change_policy_request(&original, "policy", |p| {
        p["revision"] = (source.current_state().shadow_revision + 1).into();
        p["config"]["dlp"]["inspection"] = tls.into();
    });
    let mut value: serde_json::Value = serde_json::from_slice(&updated).unwrap();
    value["release"] = source.runtime_binding.version().into();
    let updated = tls_policy::canonical_request_for_test(value).unwrap();
    source.finish().unwrap();
    for lock in locks { files::close(lock).unwrap(); }
    let (intent, ack) = start_records(&f, StartJob::Agent);
    let mut retained = vec![intent, ack, preparation_complete(&f), f.registration().join("state.bin")];
    if tls {
        retained.extend([f.path().join("proxy-tls/generation.json"),
            f.installation().join("tls-issuance.complete.json"), f.installation().join("tls-import.complete.json")]);
    }
    let saved: Vec<_> = retained.into_iter()
        .map(|p| (p.clone(), fs::metadata(&p).unwrap().ino(), fs::read(&p).unwrap())).collect();
    let manager = StartManager::new(&f);
    manager.enrolled_repair.set(true);
    manager.authorization[StartJob::Agent.index()].set(StartAuthorization::Enabled);
    manager.authorization[StartJob::Maintenance.index()].set(StartAuthorization::Enabled);
    manager.root.successor.replace(Some(request.clone()));
    let observe = || Ok((ACCOUNT, MACHINE.into()));
    let open = || repair_fixture_identity(f.path(), &request, ACCOUNT);
    let global = launchd_directory(&f);
    fs::write(f.path().join("tls-policy.request.json"), &updated).unwrap();
    let identity = open().unwrap();
    service_start::refresh_partial(&identity, &global, &manager, observe).unwrap();
    let source = Source::from_identity(identity).unwrap();
    assert!(preparation::PreparedEvidence::capture_for_start(&source).is_err());
    let measured = preflight::bound::fixture_request(&source, tls).unwrap();
    manager.current_health.set(Some(measured.expected.commitment().unwrap()));
    source.finish().unwrap();
    let path = f.path().join("fixture-policy-current.json");
    fs::write(&path, updated).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o644)).unwrap();
    let run = |subset: bool| -> Result<()> {
        let identity = open()?;
        service_start::refresh_partial(&identity, &global, &manager, observe)?;
        let control = BpCtl::default();
        let (hosts, mode) = if subset {
            (vec!["a.example.com".into()], "start-enrolled-subset")
        } else if tls {
            (vec!["a.example.com".into(), "b.example.com".into()], "start-enrolled-tls")
        } else {
            (vec![], "start-enrolled-no-tls")
        };
        let result = service_start::perform(Source::from_identity(identity)?, launchd_directory(&f),
            |_| Ok(hosts.clone()), observe, BpInspection { control: control.clone() },
            BpLauncher { f: &f, mode, control: control.clone() }, &manager);
        assert!(control.child_completed.get());
        result
    };
    if tls {
        // Both readers agree on the subset. The original preparation still
        // requires both hosts, so this must fail before any launchd effect.
        assert!(run(true).is_err());
        assert_eq!(manager.probes.get(), 0);
        assert!(manager.calls.borrow().is_empty() && !repair_records(&f).0.exists());
        assert_eq!(manager.root.calls.get(), 0);
        network_root_unchanged(&saved);
    }
    let resume = || run(false);
    if matches!(trial, RepairTrial::Delayed) {
        manager.maintenance_registration.set(Some(true));
        // Initial state, stale and current after bootout, then two stale reads after bootstrap.
        manager.maintenance_reads.borrow_mut().extend([true, true, false, false, false, true].map(Some));
    }
    if matches!(trial, RepairTrial::Unreadable | RepairTrial::Absent | RepairTrial::Unregistered) {
        let unreadable = matches!(trial, RepairTrial::Unreadable);
        if unreadable {
            manager.maintenance_reads.borrow_mut().extend([Some(false), Some(false), None, Some(true)]);
        } else if matches!(trial, RepairTrial::Unregistered) {
            manager.unregister_on_loaded.set(Some(StartJob::Maintenance));
        } else {
            manager.maintenance_reads.borrow_mut().extend([Some(false); 256]);
        }
        assert!(resume().is_err());
        assert_eq!(*manager.calls.borrow(), [StartJob::Maintenance]);
        assert_eq!(manager.maintenance_stops.get(), 0);
        assert_eq!(manager.root.calls.get(), 0);
        assert!(repair_records(&f).0.is_file() && !repair_records(&f).1.exists());
        if unreadable {
            assert_eq!(manager.maintenance_reads.borrow().len(), 1);
        } else if matches!(trial, RepairTrial::Unregistered) {
            assert!(manager.unregister_on_loaded.get().is_none());
        } else {
            assert!((1..254).contains(&manager.maintenance_reads.borrow().len()));
        }
        network_root_unchanged(&saved);
        global.close().unwrap();
        return;
    }
    if interrupted {
        manager.authorization[StartJob::Maintenance.index()].set(StartAuthorization::RequiresApproval);
        assert!(resume().is_err());
        assert!(manager.calls.borrow().is_empty());
        assert!(!repair_records(&f).0.exists());
        assert_eq!(manager.root.calls.get(), 0);
        manager.authorization[StartJob::Maintenance.index()].set(StartAuthorization::Enabled);
        manager.root.uncertain.set(true);
        assert!(resume().is_err());
        assert_eq!(*manager.calls.borrow(), [StartJob::Maintenance]);
        assert_eq!(manager.root.calls.get(), 1);
        assert!(repair_records(&f).1.is_file());
        assert!(!f.installation().join("network-start.ready.json").exists());
        network_root_unchanged(&saved);
    }
    if revoked {
        // The authenticated response arrived while the job was enabled.
        // A later approval change must still prevent a successful repair.
        let control = std::rc::Rc::downgrade(&manager.root);
        manager.root.after_ready.replace(Some(Box::new(move || {
            control.upgrade().unwrap().approval.set(true);
        })));
        let result = resume();
        assert!(manager.root.approval.get());
        assert_eq!(manager.root.probes.get(), 1);
        assert!(result.is_err(), "reported success after coordinator approval changed");
        assert!(repair_records(&f).1.is_file());
        assert_eq!(*manager.calls.borrow(), [StartJob::Maintenance]);
        let receipts = network_root_snapshot(&f);
        assert!(resume().is_err());
        assert_eq!(manager.root.probes.get(), 1);
        assert_eq!(manager.root.calls.get(), 1);
        network_root_unchanged(&receipts);
        network_root_unchanged(&saved);
        manager.root.approval.set(false);
        resume().unwrap();
        assert_eq!(manager.root.probes.get(), 2);
        assert_eq!(manager.root.calls.get(), 1);
        assert_eq!(*manager.calls.borrow(), [StartJob::Maintenance]);
        network_root_unchanged(&receipts);
        network_root_unchanged(&saved);
    }
    if let RepairTrial::FinalApproval(job) = trial {
        // Arm the change only after the coordinator has recorded readiness.
        let pending = manager.unregister_on_loaded.clone();
        manager.root.after_ready.replace(Some(Box::new(move || pending.set(Some(job)))));
        let result = resume();
        let approval = &manager.authorization[job.index()];
        assert!(approval.get() == StartAuthorization::Unregistered);
        assert!(result.is_err(), "reported success after final approval changed");
        assert_eq!(manager.root.probes.get(), 1);
        assert_eq!(manager.root.calls.get(), 1);
        assert_eq!(*manager.calls.borrow(), [StartJob::Maintenance]);
        assert!(repair_records(&f).1.is_file());
        network_root_unchanged(&saved);
        let receipts = network_root_snapshot(&f);
        approval.set(StartAuthorization::Enabled);
        resume().unwrap();
        assert_eq!(manager.root.probes.get(), 2);
        assert_eq!(manager.root.calls.get(), 1);
        assert_eq!(*manager.calls.borrow(), [StartJob::Maintenance]);
        network_root_unchanged(&receipts);
        network_root_unchanged(&saved);
        global.close().unwrap();
        return;
    }
    if lost {
        // The network response is genuine, but the periodic job disappeared
        // while waiting for it. Never report a complete repair in this state.
        let registration = manager.maintenance_registration.clone();
        manager.root.hook.replace(Some(Box::new(move || registration.set(Some(false)))));
        let result = resume();
        assert_eq!(manager.root.probes.get(), 1);
        assert_eq!(manager.maintenance_registration.get(), Some(false));
        assert!(result.is_err(), "missing maintenance reported as repaired");
        assert!(repair_records(&f).1.is_file());
        assert_eq!(*manager.calls.borrow(), [StartJob::Maintenance]);
        assert_eq!(manager.root.calls.get(), 1);
        network_root_unchanged(&saved);
        manager.maintenance_registration.set(None);
        assert!(resume().is_err());
        assert_eq!(manager.root.probes.get(), 1);
        // Once launchd confirms the registration again, only re-probe.
        manager.maintenance_registration.set(Some(true));
    }
    for pass in 1..=2 {
        resume().unwrap();
        if matches!(trial, RepairTrial::Delayed) {
            assert_eq!(manager.maintenance_stops.get(), 1);
            assert!(manager.maintenance_reads.borrow().is_empty());
        }
        assert_eq!(*manager.calls.borrow(), [StartJob::Maintenance]);
        assert_eq!(manager.root.calls.get(), 1);
        assert_eq!(manager.root.probes.get(), pass + usize::from(lost) + 2 * usize::from(revoked));
        assert_eq!(f.installation().join("network-start.accepted.json").is_file(), !interrupted);
        assert!(f.installation().join("network-start.ready.json").is_file());
        assert!(repair_records(&f).1.is_file());
        assert!(!start_records(&f, StartJob::Maintenance).0.exists());
        let identity = open().unwrap();
        service_start::verify_repair_for_exchange(&identity, &global, manager.boot.get(), &|| Ok(())).unwrap();
        identity.finish().unwrap();
        network_root_unchanged(&saved);
    }
    global.close().unwrap();
}
