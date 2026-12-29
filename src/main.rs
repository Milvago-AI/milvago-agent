use milvago_browser_agent::native::native_message;
use milvago_browser_agent::{
    Provision, Result, Store, enroll, flush, frame, ipc, refresh, watch, write_frame,
};
use serde_json::{Value, json};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use std::{ffi::OsString, fs, io, path::PathBuf};

#[cfg_attr(not(windows), allow(dead_code))]
const SERVICE_NAME: &str = "Milvago Agent Logger Community";
const CHANNEL: &str = "browser";

// Safe browser operations served over IPC to the relay shim.
fn handler() -> Arc<ipc::Handler> {
    Arc::new(|home: &Path, request: Value| {
        if request["op"] == "health" {
            milvago_browser_agent::health::local(home, "community", env!("CARGO_PKG_VERSION"))
        } else { native_message(home, request) }
    })
}

// One synchronization pass of the persistent watch loop.
fn watch_pass(home: &Path, stop: &AtomicBool) -> Result<()> {
    #[cfg(not(target_os = "linux"))]
    let _ = stop;
    milvago_browser_agent::bootstrap::resume(
        home,
        "community",
        &[
            "browser.navigation",
            "browser.conversation",
            "local.inspection",
        ],
    )?;
    #[cfg(target_os = "linux")]
    if service_stopping(stop) {
        return Ok(());
    }
    milvago_browser_agent::shadow::refresh_home(home, time::Duration::seconds(30))?;
    #[cfg(target_os = "linux")]
    if service_stopping(stop) {
        return Ok(());
    }
    // Process the fresh policy before unrelated uploads can delay its publication.
    #[cfg(all(feature="portable-proxy",any(windows,target_os="macos",target_os="linux")))]
    watch::deferred("proxy configuration refresh",milvago_browser_agent::proxy::refresh_for_service());
    let state = { Store::open(home)?.load()? };
    #[cfg(target_os = "linux")]
    if service_stopping(stop) {
        return Ok(());
    }
    watch::deferred("heartbeat", milvago_browser_agent::shadow::heartbeat(&state));
    #[cfg(target_os = "linux")]
    if service_stopping(stop) {
        return Ok(());
    }
    milvago_browser_agent::shadow::flush_home(home, false, time::Duration::ZERO)?;
    #[cfg(target_os = "linux")]
    if service_stopping(stop) {
        return Ok(());
    }
    watch::deferred(
        "detection catalog refresh",
        milvago_browser_agent::detection::refresh_home(home),
    );
    #[cfg(target_os = "linux")]
    if service_stopping(stop) {
        return Ok(());
    }
    watch::deferred(
        "detection health delivery",
        milvago_browser_agent::detection::flush_health_home(home),
    );
    Ok(())
}

// Persistent loop: retry delivery every five seconds and apply signed
// updates. Returns when `stop` is set (service shutdown).
fn service_stopping(stop:&AtomicBool)->bool{
    #[cfg(all(feature="portable-proxy",target_os="macos"))]
    {milvago_browser_agent::proxy::service_stopping(stop)}
    #[cfg(target_os = "linux")]
    { milvago_browser_agent::service_signals::stopping(stop) }
    #[cfg(not(any(target_os = "linux", all(feature="portable-proxy",target_os="macos"))))]
    {stop.load(Ordering::Acquire)}
}

fn run_watch(home: &Path, stop: &Arc<AtomicBool>) {
    let mut update_at: Option<Instant> = None;
    let mut policies = None;
    let mut status = watch::Status::default();
    while !service_stopping(stop) {
        let result = watch_pass(home, stop);
        #[cfg(target_os = "linux")]
        if service_stopping(stop) {
            break;
        }
        status = watch::observe(home, status, result);
        #[cfg(all(feature="portable-proxy",any(windows,target_os="macos",target_os="linux")))]
        watch::deferred("proxy configuration refresh",milvago_browser_agent::proxy::refresh_for_service());
        #[cfg(windows)]
        watch::deferred(
            "browser cache preparation",
            milvago_browser_agent::cache_service::prepare_home(home, "community"),
        );
        #[cfg(target_os = "linux")]
        if service_stopping(stop) {
            break;
        }
        if update_at.is_none_or(|last| last.elapsed() >= Duration::from_secs(60)) {
            update_at = Some(Instant::now());
            milvago_browser_agent::extension_update::watch_policies(&mut policies);
            if milvago_browser_agent::update::launch(home, "community", env!("CARGO_PKG_VERSION"))
                .unwrap_or_else(|error| {
                    milvago_browser_agent::log::info(&format!("signed update deferred; retrying in 60 seconds: {error}"));
                    false
                })
            {
                // Updater staged a new binary; exit so the service manager restarts us.
                milvago_browser_agent::log::info("signed update staged, restarting to apply it");
                std::process::exit(75);
            }
        }
        for _ in 0..5 {
            if service_stopping(stop) {
                break;
            }
            std::thread::sleep(Duration::from_secs(1));
        }
    }
}

// The service body: the IPC endpoint (for the browser relay) plus the watch loop.
#[cfg(all(feature="portable-proxy",any(windows,target_os="macos",target_os="linux")))]
struct ProxyServiceGuard{
    #[cfg(target_os="macos")]
    _flow:Option<milvago_browser_agent::proxy::FlowService>,
    #[cfg(target_os="macos")]
    _signals:Option<milvago_browser_agent::proxy::ServiceSignals>,
}
#[cfg(all(feature="portable-proxy",any(windows,target_os="macos",target_os="linux")))]
impl ProxyServiceGuard{
    fn start(stop:Arc<AtomicBool>)->Result<Self>{
        #[cfg(target_os="macos")]
        let signals=milvago_browser_agent::proxy::ServiceSignals::install()?;
        milvago_browser_agent::proxy::initialize_for_service(stop)?;
        #[cfg(target_os="macos")]
        let flow=milvago_browser_agent::proxy::FlowService::start()?;
        Ok(Self{
            #[cfg(target_os="macos")]
            _flow:Some(flow),
            #[cfg(target_os="macos")]
            _signals:Some(signals),
        })
    }
    fn shutdown()->Self{Self{
        #[cfg(target_os="macos")]
        _flow:None,
        #[cfg(target_os="macos")]
        _signals:None,
    }}
}
#[cfg(all(feature="portable-proxy",any(windows,target_os="macos",target_os="linux")))]
impl Drop for ProxyServiceGuard{
    fn drop(&mut self){milvago_browser_agent::proxy::stop_for_service();}
}

// Only the managed Linux service owns stop signals. A foreground watch
// may have inherited a shell's signal dispositions.
#[cfg(target_os = "linux")]
fn run_linux_service(home: &Path) -> Result<()> {
    let _signals = milvago_browser_agent::service_signals::ServiceSignals::install()?;
    run_service(home, Arc::new(AtomicBool::new(false)))
}

fn run_service(home: &Path, stop: Arc<AtomicBool>) -> Result<()> {
    #[cfg(all(feature="portable-proxy",target_os="macos"))]
    milvago_browser_agent::proxy::verify_service_startup()?;
    milvago_browser_agent::log::open(home);
    // The proxy seals inherited descriptors before Safari starts worker threads.
    #[cfg(all(feature="portable-proxy",any(windows,target_os="macos",target_os="linux")))]
    let _proxy_owner=ProxyServiceGuard::start(stop.clone())?;
    #[cfg(all(feature="safari-browser",target_os="macos"))]
    let _safari_browser=milvago_browser_agent::browser_macos::start_for_service(home,stop.clone(),handler())?;
    milvago_browser_agent::log::info(&format!(
        "agent service started, version {}",
        env!("CARGO_PKG_VERSION")
    ));
    let discovery_worker = milvago_browser_agent::discovery::spawn(home.to_path_buf(), stop.clone())?;
    let _extension_server = milvago_browser_agent::extension_update::start_for_service(home, stop.clone());
    // Drop before Server joins workers, including unwinding through this scope.
    #[cfg(all(feature="portable-proxy",any(windows,target_os="macos",target_os="linux")))]
    let _proxy_shutdown=ProxyServiceGuard::shutdown();
    let ipc_home = home.to_path_buf();
    let ipc_channel = CHANNEL.to_string();
    // Only development test binaries may isolate their pipe from installed
    // services. Neither this variable name nor the override is in release code.
    #[cfg(debug_assertions)]
    let ipc_channel = std::env::var("MILVAGO_TEST_CHANNEL").ok()
        .filter(|value| !value.is_empty() && value.len() <= 64
            && value.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-'))
        .unwrap_or(ipc_channel);
    let ipc_stop = stop.clone();
    let ipc_handler = handler();
    let ipc_thread = std::thread::spawn(move || {
        // Losing the endpoint is not cosmetic: the browser extension fails closed
        // without it, so the failure must not be swallowed the way it was.
        let result = ipc::serve(&ipc_home, &ipc_channel, ipc::Access::Browser, ipc_stop.clone(), ipc_handler);
        if let Err(error) = &result {
            milvago_browser_agent::log::error(&format!(
                "browser IPC endpoint unavailable: {error}"
            ));
            ipc_stop.store(true, Ordering::Release);
        }
        result
    });
    #[cfg(all(feature="portable-proxy",target_os="macos"))]
    milvago_browser_agent::proxy::before_first_refresh(home,&stop);
    run_watch(home, &stop);
    #[cfg(all(feature="portable-proxy",any(windows,target_os="macos",target_os="linux")))]
    milvago_browser_agent::proxy::stop_for_service();
    milvago_browser_agent::log::info("agent service stopped");
    discovery_worker.join().map_err(|_| "discovery worker failed")?;
    ipc_thread.join().map_err(|_| "IPC service thread failed")?
}

#[cfg(windows)]
mod service {
    use super::{Arc, AtomicBool, Duration, Ordering, PathBuf, Result, SERVICE_NAME, run_service};
    use std::ffi::OsString;
    use windows_service::{
        define_windows_service,
        service::{
            ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
            ServiceType,
        },
        service_control_handler::{self, ServiceControlHandlerResult},
        service_dispatcher,
    };
    define_windows_service!(entry, main);
    fn main(_: Vec<OsString>) {
        let stop = Arc::new(AtomicBool::new(false));
        let signal = stop.clone();
        let Ok(status) = service_control_handler::register(SERVICE_NAME, move |event| match event {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                signal.store(true, Ordering::Release);
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        }) else {
            return;
        };
        let report = |state, code| {
            status.set_service_status(ServiceStatus {
                service_type: ServiceType::OWN_PROCESS,
                current_state: state,
                controls_accepted: if state == ServiceState::Running {
                    ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
                } else {
                    ServiceControlAccept::empty()
                },
                exit_code: ServiceExitCode::Win32(code),
                checkpoint: 0,
                wait_hint: Duration::from_secs(10),
                process_id: None,
            })
        };
        let _ = report(ServiceState::Running, 0);
        let result = match std::env::args_os().nth(2) {
            Some(dir) => run_service(&PathBuf::from(dir), stop),
            None => {
                let _ = report(ServiceState::Stopped, 1);
                return;
            }
        };
        let _ = report(ServiceState::Stopped, if result.is_ok() { 0 } else { 1 });
    }
    pub fn start() -> Result<()> {
        service_dispatcher::start(SERVICE_NAME, entry)?;
        Ok(())
    }
}

#[cfg(not(all(target_os="macos",feature="portable-proxy")))]
const MACOS_BUILD_REQUIRED: &str = "macOS application proxy build required";

/// The refusal of an extra argument for each macOS operation that takes none; `None` for
/// anything else.
fn macos_argument_refusal(operation: &str) -> Option<&'static str> {
    Some(match operation {
        "coordinate-macos-network" => "unexpected macOS coordinator argument",
        "reconcile-macos-frozen-quota" => "unexpected macOS quota reconciliation argument",
        "freeze-macos-network-coordinator" => "unexpected macOS coordinator freeze argument",
        "migrate-macos-network-coordinator" => "unexpected macOS coordinator migration argument",
        "repair-macos-service-start" => "unexpected macOS repair argument",
        "prepare-macos-campaign" => "unexpected macOS campaign argument",
        "prepare-macos-release-transition" => "unexpected macOS release transition argument",
        "stage-macos-release-transition" => "unexpected macOS release staging argument",
        "update-macos-release" => "unexpected macOS release update argument",
        "exchange-macos-release-successor" => "unexpected macOS successor exchange argument",
        "prepare-macos-release-executable" => "unexpected macOS release executable preparation argument",
        "prepare-macos-release-handoff" => "unexpected macOS release handoff preparation argument",
        "import-macos-release-artifacts" => "unexpected macOS release import argument",
        "repair-macos-network-selection" => "unexpected macOS selection repair argument",
        "seal-macos-network-lifecycle" => "unexpected macOS lifecycle seal argument",
        "check-macos-retired-processes" => "unexpected macOS retired process observation argument",
        "check-macos-network-coordinator" => "unexpected macOS coordinator probe argument",
        "--macos-host-discovery-worker" => "unexpected macOS metadata worker argument",
        "--macos-network-lifecycle-worker" => "unexpected macOS lifecycle worker argument",
        "export-macos-tls-policy" => "unexpected macOS policy export argument",
        "--macos-release-successor-worker" => "unexpected macOS successor worker argument",
        "--macos-retirement-recovery-worker" => "unexpected macOS retirement recovery argument",
        "--macos-release-mutation-worker" => "unexpected macOS mutation worker argument",
        "--macos-release-service-preflight-worker" => "unexpected macOS release service check argument",
        "--macos-release-parent-preflight-worker" => "unexpected macOS historical parent read argument",
        "--macos-service-preflight-worker" => "unexpected macOS service check argument",
        "publish-macos-anchor"
        | "handoff-macos-service-state"
        | "enroll-macos-root"
        | "import-macos-provision"
        | "prepare-macos-runtime"
        | "prepare-macos-directories"
        | "prepare-macos-service-account"
        | "import-macos-tls"
        | "issue-macos-tls"
        | "import-macos-upstreams"
        | "export-macos-tls-profile"
        | "refresh-macos-tls-policy"
        | "renew-macos-tls"
        | "prepare-macos-tls-maintenance"
        | "maintain-macos-tls"
        | "prepare-macos-service-layout"
        | "prepare-macos-service-jobs"
        | "publish-macos-service-jobs"
        | "start-macos-services"
        | "install-macos-service-binaries"
        | "install-macos-review-bundle"
        | "install-macos-application-bundle"
        | "install-macos-components"
        | "verify-macos-service-installation"
        | "prepare-macos-installation"
        | "finish-macos-installation"
        | "bootstrap-macos-installation"
        | "install-macos-agent"
        | "authorize-macos-provider-retirement"
        | "unpublish-macos-service-jobs"
        | "retire-macos-service-jobs"
        | "prepare-macos-review-layout" => "unexpected macOS installation argument",
        _ => return None,
    })
}

#[cfg(all(target_os="macos",feature="portable-proxy"))]
fn run_macos_operation(operation: &str) -> Result<()> {
    use milvago_browser_agent::proxy;
    match operation {
        "coordinate-macos-network" => proxy::run_network_lifecycle_coordinator(),
        "reconcile-macos-frozen-quota" => proxy::reconcile_frozen_quota(),
        "freeze-macos-network-coordinator" => proxy::freeze_network_coordinator(),
        "migrate-macos-network-coordinator" => proxy::migrate_network_coordinator(),
        "repair-macos-service-start" => proxy::repair_macos_service_start(),
        "prepare-macos-campaign" => proxy::prepare_macos_campaign(),
        "prepare-macos-release-transition" => proxy::prepare_release_transition(),
        "stage-macos-release-transition" => proxy::stage_release_transition(),
        "update-macos-release" => proxy::update_release(),
        "exchange-macos-release-successor" => proxy::exchange_release_successor(),
        "prepare-macos-release-executable" => proxy::prepare_release_executable(),
        "prepare-macos-release-handoff" => proxy::prepare_release_handoff(),
        "import-macos-release-artifacts" => proxy::import_release_artifacts(),
        "repair-macos-network-selection" => proxy::repair_network_selection(),
        "seal-macos-network-lifecycle" => proxy::seal_network_lifecycle(),
        "check-macos-retired-processes" => proxy::check_retired_processes(),
        "check-macos-network-coordinator" => proxy::check_network_lifecycle_coordinator(),
        "--macos-host-discovery-worker" => proxy::run_host_discovery_worker(),
        "--macos-network-lifecycle-worker" => proxy::run_network_lifecycle_worker(),
        "export-macos-tls-policy" => {
            use std::io::Write as _;
            let bytes = proxy::export_installation_tls_policy()?;
            std::io::stdout().lock().write_all(&bytes)?;
            Ok(())
        }
        "--macos-release-successor-worker" => proxy::run_release_successor_worker(),
        "--macos-retirement-recovery-worker" => proxy::run_retirement_recovery_worker(),
        "--macos-release-mutation-worker" => proxy::run_release_mutation_worker(),
        "--macos-release-service-preflight-worker" => proxy::run_release_service_preflight_worker(),
        "--macos-release-parent-preflight-worker" => proxy::run_parent_release_service_preflight_worker(),
        "--macos-service-preflight-worker" => proxy::run_service_preflight_worker(),
        "prepare-macos-directories" => proxy::prepare_installation_directories(),
        "prepare-macos-service-account" => proxy::prepare_installation_service_account(),
        "prepare-macos-review-layout" => proxy::prepare_installation_review_layout(),
        "authorize-macos-provider-retirement" => proxy::authorize_provider_retirement(),
        "unpublish-macos-service-jobs" => proxy::unpublish_service_jobs(),
        "retire-macos-service-jobs" => proxy::retire_service_jobs(),
        "install-macos-agent" => proxy::complete_installation(),
        "bootstrap-macos-installation" => proxy::bootstrap_installation(),
        "finish-macos-installation" => proxy::finish_installation(),
        "prepare-macos-installation" => proxy::prepare_installation(),
        "verify-macos-service-installation" => proxy::verify_service_installation(),
        "install-macos-components" => proxy::install_components(),
        "install-macos-application-bundle" => proxy::install_application_bundle(),
        "install-macos-review-bundle" => proxy::install_review_bundle(),
        "install-macos-service-binaries" => proxy::install_service_binaries(),
        "publish-macos-service-jobs" => proxy::publish_installation_service_jobs(),
        "start-macos-services" => proxy::start_installation_services(),
        "prepare-macos-service-jobs" => proxy::prepare_installation_service_jobs(),
        "prepare-macos-service-layout" => proxy::prepare_installation_service_layout(),
        "prepare-macos-tls-maintenance" => proxy::prepare_installation_tls_maintenance(),
        "maintain-macos-tls" => proxy::maintain_installation_tls(),
        "renew-macos-tls" => proxy::renew_installation_tls(),
        "refresh-macos-tls-policy" => proxy::refresh_installation_tls_policy(),
        "export-macos-tls-profile" => proxy::export_installation_tls_profile(),
        "import-macos-upstreams" => proxy::import_installation_upstreams(),
        "issue-macos-tls" => proxy::issue_installation_tls(),
        "import-macos-tls" => proxy::import_installation_tls(),
        "prepare-macos-runtime" => proxy::prepare_installation_runtime(),
        "publish-macos-anchor" => proxy::publish_installation_anchor(),
        "handoff-macos-service-state" => proxy::handoff_service_state(),
        "import-macos-provision" => proxy::import_installation_provision(),
        "enroll-macos-root" => proxy::enroll_installation_root(),
        _ => Err("unknown macOS operation".into()),
    }
}
#[cfg(not(all(target_os="macos",feature="portable-proxy")))]
fn run_macos_operation(_: &str) -> Result<()> {
    Err(MACOS_BUILD_REQUIRED.into())
}

fn launch_macos_service(mut args: impl Iterator<Item = OsString>) -> Result<()> {
    let uid=args.next().ok_or("macOS service UID required")?;
    let gid=args.next().ok_or("macOS service GID required")?;
    if args.next().is_some(){return Err("unexpected macOS service startup argument".into());}
    #[cfg(all(target_os="macos",feature="portable-proxy"))]
    {
        milvago_browser_agent::proxy::begin_service_startup(&uid,&gid)?;
        let home=Path::new("/Library/Application Support/Milvago").join(milvago_browser_agent::extension_update::EDITION).join("state");
        run_service(&home,Arc::new(AtomicBool::new(false)))
    }
    #[cfg(not(all(target_os="macos",feature="portable-proxy")))]
    {let _=(uid,gid);Err(MACOS_BUILD_REQUIRED.into())}
}

fn run_macos_root_worker(mut args: impl Iterator<Item = OsString>) -> Result<()> {
    let operation=args.next().ok_or("missing macOS installation operation")?;
    if args.next().is_some(){return Err("unexpected macOS installation worker argument".into());}
    #[cfg(all(target_os="macos",feature="portable-proxy"))]
    {milvago_browser_agent::proxy::run_installation_worker(&operation)}
    #[cfg(not(all(target_os="macos",feature="portable-proxy")))]
    {let _=operation;Err(MACOS_BUILD_REQUIRED.into())}
}

/// The macOS installation and coordination operations; `None` when the command line names
/// none of them.
fn macos_operation() -> Option<Result<()>> {
    let mut args = std::env::args_os().skip(1);
    let operation = args.next()?;
    match operation.to_str()? {
        "launch-macos-service" => Some(launch_macos_service(args)),
        "--macos-root-worker" => Some(run_macos_root_worker(args)),
        operation => {
            let refusal = macos_argument_refusal(operation)?;
            Some(if args.next().is_some() { Err(refusal.into()) } else { run_macos_operation(operation) })
        }
    }
}

#[cfg(windows)]
fn validate_package(op: &str, args: &[String]) -> Result<()> {
    let path = Path::new(args.get(1).ok_or("package required")?);
    let bytes = if op == "validate-msi" {
        milvago_browser_agent::bootstrap::msi_provision(path)?
    } else {
        let file = std::fs::File::open(path)?;
        use std::io::Read;
        let mut bytes = Vec::new();
        file.take(16385).read_to_end(&mut bytes)?;
        if bytes.len() > 16384 { return Err("provisioning file too large".into()); }
        bytes
    };
    milvago_browser_agent::bootstrap::validate_organization_package(&bytes, "community")?;
    Ok(())
}

/// Prepares the updater's TLS material, or serves the embedded
/// extensions until stopped.
fn extension_command(op: &str, args: &[String]) -> Result<()> {
    let directory = Path::new(args.get(1).ok_or("TLS directory required")?);
    if op == "extension-tls" {
        println!("{}", milvago_browser_agent::extension_tls::prepare(directory)?);
    } else {
        let stop = Arc::new(AtomicBool::new(false));
        let _server = milvago_browser_agent::extension_update::start(directory, stop.clone())?
            .ok_or("embedded extensions required")?;
        println!("{}", milvago_browser_agent::extension_update::info()?);
        while !stop.load(Ordering::Acquire) { std::thread::sleep(Duration::from_secs(1)); }
    }
    Ok(())
}

fn bootstrap(op: &str, args: &[String], home: &Path) -> Result<()> {
    let file = PathBuf::from(args.get(2).ok_or("installer configuration required")?);
    let bytes = if op == "bootstrap-msi" {
        #[cfg(windows)]
        {
            milvago_browser_agent::bootstrap::msi_provision(&file)?
        }
        #[cfg(not(windows))]
        {
            return Err("MSI requires Windows".into());
        }
    } else {
        if fs::metadata(&file)?.len() > 16384 {
            return Err("installer configuration too large".into());
        }
        fs::read(file)?
    };
    milvago_browser_agent::bootstrap::stage(
        home,
        &bytes,
        args.get(3).ok_or("hostname required")?,
        "community",
        milvago_browser_agent::bootstrap::replace_foreign_flag(args, 4)?,
    )?;
    if milvago_browser_agent::bootstrap::resume(
        home,
        "community",
        &[
            "browser.navigation",
            "browser.conversation",
            "local.inspection",
        ],
    )
    .is_err()
    {
        eprintln!("Milvago registration pending; the background agent will retry.");
    }
    Ok(())
}

fn enroll_home(op: &str, args: &[String], home: &Path) -> Result<()> {
    let file = PathBuf::from(args.get(2).ok_or("provisioning file required")?);
    if fs::metadata(&file)?.len() > 16384 {
        return Err("provisioning file too large".into());
    }
    let provision: Provision = serde_json::from_slice(&fs::read(&file)?)?;
    let host = args.get(3).ok_or("explicit hostname required")?;
    let store = Store::open(home)?;
    if op == "enroll-v2" {
        milvago_browser_agent::shadow::enroll(
            &store,
            &provision,
            host,
            "browser",
            &[
                "browser.navigation",
                "browser.conversation",
                "local.inspection",
            ],
        )?;
    } else {
        enroll(&store, &provision, host)?;
    }
    println!("Enrolled. Administrator approval is required before collection.");
    Ok(())
}

/// Answers native-messaging frames read from standard input.
fn native_session(home: &Path) -> Result<()> {
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    while let Some(mut request) = frame(&mut input)? {
        // Identity is the IPC server's to state, never a frame's.
        if let Some(object) = request.as_object_mut() { object.remove("caller"); }
        let answer = match native_message(home, request) {
            Ok(v) => v,
            Err(_) => json!({"ok":false,"error":"operation_refused"}),
        };
        write_frame(&mut output, &answer)?;
    }
    Ok(())
}

fn run() -> Result<()> {
    if let Some(result) = macos_operation() {
        return result;
    }
    let args: Vec<String> = std::env::args().skip(1).collect();
    // The browser launches this binary as the native-messaging host in the user
    // session; relay to the machine service instead of touching state directly.
    if milvago_browser_agent::native::browser_caller(&args) {
        return ipc::relay(CHANNEL);
    }
    if args.first().is_some_and(|s| s == "--version") {
        println!("Milvago Agent Logger Community {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    let op = args.first().map(String::as_str).unwrap_or("help");
    #[cfg(windows)]
    if op == "validate-msi" || op == "validate-json" {
        return validate_package(op, &args);
    }
    if matches!(op, "extension-tls" | "extension-serve") {
        return extension_command(op, &args);
    }
    if op == "extension-info" {
        println!("{}", milvago_browser_agent::extension_update::info()?);
        return Ok(());
    }
    // What the installer writes into config\milvago.toml on a first installation, so
    // the documented defaults come from the agent that applies them. An argument
    // names a certificate the installer staged, relative to the configuration
    // directory.
    if op == "default-configuration" {
        print!(
            "{}",
            milvago_browser_agent::config::default_document(args.get(1).map(String::as_str))?
        );
        return Ok(());
    }
    if op == "health" {
        println!("{}", milvago_browser_agent::health::wait(CHANNEL, ipc::Access::Browser, "community", env!("CARGO_PKG_VERSION"))?);
        return Ok(());
    }
    if op == "discovery-wsl-probe" {
        if args.len()!=1 {return Err("unexpected WSL probe argument".into());}
        #[cfg(windows)]
        return milvago_browser_agent::discovery_wsl::probe();
        #[cfg(not(windows))]
        return Err("WSL is unavailable on this platform".into());
    }
    #[cfg(windows)]
    if op == "discovery-vmware-probe" {
        if args.len()!=1 {return Err("unexpected VMware probe argument".into());}
        return milvago_browser_agent::discovery_vmware::probe();
    }
    if op == "help" {
        println!(
            "milvago-browser-agent service <state-dir>\nmilvago-browser-agent watch <state-dir>\nmilvago-browser-agent enroll <state-dir> <provision.json> <hostname>\nmilvago-browser-agent sync <state-dir>\nmilvago-browser-agent status <state-dir>"
        );
        return Ok(());
    }
    if op == "service" {
        let home = PathBuf::from(args.get(1).ok_or("state directory required")?);
        #[cfg(windows)]
        {
            let _ = &home;
            return service::start();
        }
        #[cfg(target_os = "linux")]
        {
            return run_linux_service(&home);
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        {
            return run_service(&home, Arc::new(AtomicBool::new(false)));
        }
    }
    let home = PathBuf::from(args.get(1).ok_or("state directory required")?);
    // A one-shot command must honour the administrator's `[tls]` settings exactly
    // like the running service; the log stays quiet here, only the configuration is
    // registered.
    milvago_browser_agent::config::open(&home);
    #[cfg(feature = "hybrid-channel")]
    {
        use milvago_browser_agent::hybrid;
        if hybrid::run_maintenance(&args)? {
            return Ok(());
        }
        if matches!(op, "sync" | "sync-v2") {
            hybrid::maintain(&home)?;
        }
    }

    #[cfg(target_os = "linux")]
    if op == "import-discovery-enrollment" {
        return milvago_browser_agent::discovery_privileged::enrollment::import(&home, "community", &mut io::stdin());
    }
    #[cfg(target_os = "linux")]
    if op == "bootstrap" && std::env::var("MILVAGO_DISCOVERY_MANAGED").as_deref() == Ok("1") {
        return Ok(());
    }

    if op == "installation-info" {
        println!(
            "{}",
            json!({"server_url": milvago_browser_agent::bootstrap::installation_server(&home)?})
        );
        return Ok(());
    }
    match op {
        "bootstrap" | "bootstrap-msi" => bootstrap(op, &args, &home)?,
        "enroll" | "enroll-v2" => enroll_home(op, &args, &home)?,
        "sync" => {
            let store = Store::open(&home)?;
            let mut state = store.load()?;
            let updated = refresh(&mut state);
            store.save(&state)?;
            updated?;
            let _ = milvago_browser_agent::shadow::heartbeat(&state);
            let count = flush(&mut state)?;
            store.save(&state)?;
            println!("Policy verified; {count} events acknowledged.");
        }
        "watch" => {
            // Foreground combined loop (dev/manual). The service op is preferred
            // in production; this keeps a runnable path for testing the IPC.
            run_service(&home, Arc::new(AtomicBool::new(false)))?;
        }
        "sync-v2" => {
            let store = Store::open(&home)?;
            let mut state = store.load()?;
            let policy = milvago_browser_agent::shadow::refresh(&mut state);
            store.save(&state)?;
            policy?;
            let count = milvago_browser_agent::shadow::flush(&mut state);
            store.save(&state)?;
            println!("Signed policy v2 verified; {} events acknowledged.", count?);
        }
        "associate" => println!("{}", native_message(&home, json!({"op":"associate"}))?),
        "status" => println!("{}", native_message(&home, json!({"op":"status"}))?),
        "native" => native_session(&home)?,
        _ => return Err("unknown command".into()),
    }
    Ok(())
}
fn main() {
    #[cfg(all(target_os = "linux", feature = "hybrid-channel"))]
    milvago_browser_agent::linux_package::check_if_requested(
        "milvago-browser-agent",
        env!("CARGO_PKG_VERSION"),
    );
    if let Err(error) = run() {
        eprintln!("Milvago: {error}");
        std::process::exit(1);
    }
}
