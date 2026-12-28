//! Signed opt-in discovery, isolated from browser capture and conversation collection.
use crate::{Envelope, Result, State, Store};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use milvago_browser_agent::Timestamp;
use ed25519_dalek::{Signature, VerifyingKey};
use milvago_discovery_collector as collector;
use milvago_discovery_engine::{Catalog, CoverageStatus, Engine, Report, report};
use serde::{Deserialize, Serialize};
use std::{
    io::Read,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

const QUEUE_BYTES: usize = 8 * 1024 * 1024;
// Covers every early return as well as the normal evaluation path. Transport
// libraries may keep their own buffers; raw fact values never enter the queue.
pub(crate) struct Collected(pub(crate) milvago_discovery_engine::Snapshot);
impl std::ops::Deref for Collected {
    type Target = milvago_discovery_engine::Snapshot;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
impl std::ops::DerefMut for Collected {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}
impl Drop for Collected {
    fn drop(&mut self) {
        for fact in &mut self.0.facts {
            for values in fact.fields.values_mut() {
                for value in values {
                    zeroize::Zeroize::zeroize(value);
                }
            }
        }
    }
}
static READY: AtomicBool = AtomicBool::new(false);
pub fn ready() -> bool {
    READY.load(Ordering::Acquire)
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Cache {
    pub settings_revision: u64,
    pub catalog_revision: u64,
    pub sequence: u64,
    pub last_collected: Option<Timestamp>,
    pub pending: Vec<Report>,
    pub http_cursor: usize,
    pub macos_install_cursor: usize,
    pub macos_host_cursor: usize,
    pub vm_http_cursor: usize,
    pub report_retry_after: Option<Timestamp>,
    pub completed_runs: Vec<String>,
    pub guest_failures: Vec<String>,
    pub docker_cursor: collector::docker::Cursor,
}
impl Cache {
    // Merge scan progress into the freshly revalidated durable cache only.
    pub(crate) fn retain_acquired_cursors(&mut self, acquired: &Self) {
        self.http_cursor = acquired.http_cursor;
        self.vm_http_cursor = acquired.vm_http_cursor;
        self.macos_install_cursor = acquired.macos_install_cursor;
        self.macos_host_cursor = acquired.macos_host_cursor;
    }
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Configuration {
    pub host: bool,
    pub containers: bool,
    pub virtual_machines: bool,
    pub guest_read: bool,
    pub guest_execute: bool,
    pub http: bool,
    pub network: bool,
    pub interval_seconds: u64,
}
impl Configuration {
    fn active(&self) -> bool {
        self.host || self.containers || self.virtual_machines || self.network
    }
    fn valid(&self) -> bool {
        (60..=3600).contains(&self.interval_seconds)
            && (!self.guest_execute || self.guest_read)
            && (!self.guest_read || self.virtual_machines)
            && (!self.http || self.host || self.containers || self.virtual_machines)
    }
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub kind: String,
    pub version: u32,
    pub device_id: String,
    pub revision: u64,
    pub issued_at: Timestamp,
    pub expires_at: Timestamp,
    pub configuration: Configuration,
    pub catalog: Catalog,
    pub runs: Vec<String>,
    #[serde(skip)]
    identity_binding: String,
    #[serde(skip)]
    authorization: Option<Envelope>,
}

pub fn verify(envelope: &Envelope, state: &State, now: Timestamp) -> Result<Policy> {
    if envelope.payload.len() > 256 * 1024 || envelope.signature.len() > 128 {
        return Err("discovery policy exceeds its limit".into());
    }
    let public: [u8; 32] = STANDARD
        .decode(&state.public_key)?
        .try_into()
        .map_err(|_| "invalid discovery trust key")?;
    let bytes = STANDARD.decode(&envelope.payload)?;
    let signature = STANDARD.decode(&envelope.signature)?;
    VerifyingKey::from_bytes(&public)?
        .verify_strict(&bytes, &Signature::from_slice(&signature)?)?;
    let mut policy: Policy = serde_json::from_slice(&bytes)?;
    if policy.kind != "discovery_policy"
        || policy.version != 1
        || policy.device_id != state.device_id
        || policy.revision < state.discovery.settings_revision
        || policy.catalog.revision < state.discovery.catalog_revision
        || policy.issued_at > now + time::Duration::seconds(60)
        || policy.expires_at <= now
        || policy.expires_at <= policy.issued_at
        || policy.expires_at - policy.issued_at > time::Duration::minutes(10)
        || !policy.configuration.valid()
        || policy.runs.len() > 1
        || policy
            .runs
            .iter()
            .any(|r| uuid::Uuid::parse_str(r).is_err())
    {
        return Err("discovery authorization rejected".into());
    }
    Engine::compile(&policy.catalog).map_err(|_| "discovery catalog rejected")?;
    policy.identity_binding = policy_binding(state);
    policy.authorization = Some(envelope.clone());
    Ok(policy)
}

#[cfg(target_os = "linux")]
fn system_request(
    policy: &Policy,
    sequence: Option<u64>,
) -> Result<crate::discovery_privileged::service::Response> {
    crate::discovery_privileged::service::request(
        Path::new("/run/milvago-discovery"),
        &crate::discovery_privileged::service::Request {
            version: 1,
            collect: sequence.is_some(),
            sequence: sequence.unwrap_or(0),
            authorization: policy
                .authorization
                .clone()
                .ok_or("missing signed discovery authorization")?,
        },
    )
}

#[cfg(windows)]
fn system_request(
    policy: &Policy,
    sequence: Option<u64>,
) -> Result<crate::discovery_system_protocol::Response> {
    crate::discovery_windows_system::request(
        crate::discovery_windows_system::edition(),
        &crate::discovery_system_protocol::Request {
            version: 1,
            collect: sequence.is_some(),
            sequence: sequence.unwrap_or(0),
            authorization: policy
                .authorization
                .clone()
                .ok_or("missing signed discovery authorization")?,
        },
    )
}

#[cfg(windows)]
fn withdraw_system() {
    let _ = crate::discovery_windows_system::request(
        crate::discovery_windows_system::edition(),
        &crate::discovery_system_protocol::Request {
            version: 1,
            collect: false,
            sequence: 0,
            authorization: Envelope {
                payload: String::new(),
                signature: String::new(),
            },
        },
    );
}

#[cfg(any(windows, target_os = "linux"))]
fn system_snapshot(
    policy: &Policy,
    sequence: u64,
    response: &mut crate::discovery_system_protocol::Response,
) -> Result<Option<Collected>> {
    if response.version != 1
        || response.revision != policy.revision
        || response.catalog_revision != policy.catalog.revision
    {
        return Err("system discovery authorization differs".into());
    }
    if response.status == "waiting" && response.snapshot.is_none() {
        return Ok(None);
    }
    if response.status != "collected" {
        return Err("system discovery collector unavailable".into());
    }
    let snapshot = Collected(
        response
            .snapshot
            .take()
            .ok_or("missing system discovery snapshot")?,
    );
    milvago_discovery_engine::validate_snapshot(&snapshot)?;
    if snapshot.scope != "endpoint"
        || snapshot.sequence != sequence
        || snapshot.observed_at > Timestamp::now().timestamp().saturating_add(60)
        || Timestamp::now().timestamp().saturating_sub(snapshot.observed_at) > 60
    {
        return Err("stale system discovery snapshot".into());
    }
    use milvago_discovery_engine::Source;
    let configuration = &policy.configuration;
    if snapshot.facts.iter().any(|fact| !match fact.source {
        Source::Installation | Source::HostProcess => configuration.host,
        Source::ContainerProcess | Source::ContainerMetadata => configuration.containers,
        Source::GuestProcess => {
            configuration.virtual_machines
                && configuration.guest_read
                && configuration.guest_execute
        }
        Source::Http => configuration.http,
        Source::HostFlow | Source::HostDnsQuery => configuration.network,
        Source::VmFlow => configuration.network && configuration.virtual_machines,
        Source::RuntimeFlow | Source::ContainerFlow => {
            configuration.network && configuration.containers
        }
    }) {
        return Err("system discovery source is not authorized".into());
    }
    Ok(Some(snapshot))
}

#[cfg(target_os = "linux")]
fn withdraw_system() {
    if unsafe { libc::geteuid() } != 0 {
        let _ = crate::discovery_privileged::service::request(
            Path::new("/run/milvago-discovery"),
            &crate::discovery_privileged::service::Request {
                version: 1,
                collect: false,
                sequence: 0,
                authorization: Envelope {
                    payload: String::new(),
                    signature: String::new(),
                },
            },
        );
    }
}

#[cfg(any(windows, target_os = "linux"))]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn uses_system_collector() -> bool {
    #[cfg(target_os = "linux")]
    {
        unsafe { libc::geteuid() != 0 }
    }
    #[cfg(windows)]
    {
        true
    }
}

fn policy_binding(state: &State) -> String {
    collector::identity(
        "discovery-authorization",
        &[
            &state.device_id,
            &state.server_url,
            &state.public_key,
            &state.credential,
            &state.authorization_generation.to_string(),
        ],
    )
}

fn same(current: &State, previous: &State) -> bool {
    current.device_id == previous.device_id
        && current.credential == previous.credential
        && current.server_url == previous.server_url
        && current.public_key == previous.public_key
        && current.authorization_generation == previous.authorization_generation
}

/// Keep only the identity and revision floors needed for a discovery poll.
/// This snapshot contains credentials and must stay in the local process.
pub fn policy_snapshot(state: State) -> State {
    State {
        server_url: state.server_url,
        public_key: state.public_key,
        device_id: state.device_id,
        credential: state.credential,
        #[cfg(feature="hybrid-channel")]
        hybrid: state.hybrid,
        authorization_generation: state.authorization_generation,
        discovery: Cache {
            settings_revision: state.discovery.settings_revision,
            catalog_revision: state.discovery.catalog_revision,
            ..Default::default()
        },
        ..Default::default()
    }
}

pub fn spawn(home: PathBuf, stop: Arc<AtomicBool>) -> Result<std::thread::JoinHandle<()>> {
    Ok(std::thread::Builder::new()
        .name("milvago-discovery".into())
        .spawn(move || {
            struct ReadyGuard;
            impl Drop for ReadyGuard {
                fn drop(&mut self) {
                    READY.store(false, Ordering::Release);
                }
            }
            let _ready = ReadyGuard;
            #[cfg(windows)]
            {
                withdraw_system();
                crate::discovery_network::cleanup_windows_session();
            }
            READY.store(true, Ordering::Release);
            let mut policy: Option<Policy> = None;
            let mut refreshed: Option<Instant> = None;
            let mut deferred = false;
            let mut observer = None;
            let mut system_active = false;
            while !stop.load(Ordering::Acquire) {
                let refresh =
                    refreshed.is_none_or(|last| last.elapsed() >= Duration::from_secs(60));
                if refresh {
                    refreshed = Some(Instant::now());
                }
                let outcome = pass(
                    &home,
                    &stop,
                    &mut policy,
                    refresh,
                    &mut observer,
                    &mut system_active,
                );
                if outcome.is_err()
                    || policy
                        .as_ref()
                        .is_none_or(|p| !p.configuration.network || p.expires_at <= Timestamp::now())
                {
                    observer = None;
                    #[cfg(any(windows, target_os = "linux"))]
                    withdraw_system();
                }
                if outcome.is_err() && !deferred {
                    crate::log::info("AI discovery deferred; visibility may be incomplete");
                }
                if outcome.is_ok() && deferred {
                    crate::log::info("AI discovery synchronized");
                }
                deferred = outcome.is_err();
                for _ in 0..5 {
                    if stop.load(Ordering::Acquire) {
                        break;
                    }
                    std::thread::sleep(Duration::from_secs(1));
                }
            }
        })?)
}

pub(crate) struct Acquisition<'a> {
    pub policy: &'a Policy,
    pub home: &'a Path,
    pub device_id: &'a str,
    pub sequence: u64,
    pub cache: &'a mut Cache,
    pub stop: &'a AtomicBool,
    pub observer: &'a mut Option<crate::discovery_network::Observer>,
}

#[cfg(target_os="macos")]
pub(crate) struct RootHost{pub snapshot:Collected,pub listeners:Vec<collector::host::Listener>,pub host_cursor:usize}
#[cfg(target_os="macos")]
pub(crate) enum RootHostReply{Collected(RootHost),Waiting,Disabled}

pub(crate) fn acquire_for_worker(
    context: Acquisition<'_>,
    persist_guest_failures: &mut dyn FnMut(&[String]) -> Result<()>,
) -> Result<Option<Collected>> {
    #[cfg(target_os = "linux")]
    let system_failed = if unsafe { libc::geteuid() } != 0 {
        match system_request(context.policy, Some(context.sequence)).and_then(|mut response| {
            system_snapshot(context.policy, context.sequence, &mut response)
        }) {
            Ok(snapshot) => return Ok(snapshot),
            Err(_) => true,
        }
    } else {
        false
    };
    #[cfg(windows)]
    let system_failed = match system_request(context.policy, Some(context.sequence))
        .and_then(|mut response| system_snapshot(context.policy, context.sequence, &mut response))
    {
        Ok(snapshot) => return Ok(snapshot),
        Err(_) => true,
    };
    #[cfg(not(any(windows, target_os = "linux")))]
    let system_failed = false;
    #[cfg(target_os="macos")]
    let root_host=if context.policy.configuration.host{
        #[cfg(feature="portable-proxy")]
        {match crate::proxy::host_metadata(context.policy.authorization.clone().ok_or("missing discovery envelope")?,true,context.sequence,context.cache.macos_host_cursor){
            Ok(RootHostReply::Collected(host))=>Some(host),Ok(RootHostReply::Waiting|RootHostReply::Disabled)=>return Ok(None),Err(_)=>None,
        }}
        #[cfg(not(feature="portable-proxy"))]
        {None}
    }else{None};
    let mut snapshot = acquire_parts(context, persist_guest_failures,#[cfg(target_os="macos")] root_host)?;
    if system_failed {
        collector::coverage(
            &mut snapshot,
            "system-collector",
            CoverageStatus::Unavailable,
            false,
        );
        snapshot.complete = false;
    }
    Ok(Some(snapshot))
}

// A service bound to every interface is probed through the loopback one.
fn probe_address(address: SocketAddr) -> IpAddr {
    if !address.ip().is_unspecified() {
        address.ip()
    } else if address.is_ipv4() {
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    } else {
        IpAddr::V6(Ipv6Addr::LOCALHOST)
    }
}

/// The endpoints each source proposes for the HTTP probe, and the addresses it may reach.
#[derive(Default)]
struct Endpoints {
    targets: Vec<collector::http::Target>,
    allowed: Vec<IpAddr>,
    vm_probes: Vec<collector::vm_http::Probe>,
}
impl Endpoints {
    fn allow(&mut self, address: IpAddr) {
        if !self.allowed.contains(&address) {
            self.allowed.push(address);
        }
    }
}

// Keep scoped native endpoints intact from the listener observation to the probe.
pub(crate) fn host_target(listener: collector::host::Listener) -> collector::http::Target {
    let address = if listener.address.ip().is_unspecified() {
        SocketAddr::new(probe_address(listener.address), listener.address.port())
    } else { listener.address };
    collector::http::Target { address, origin: listener.owner, published: false }
}

// Shared by the ordinary worker and the isolated system collector. Its inputs
// select only fixed adapters; no catalogue or IPC field selects a program.
pub(crate) fn acquire(
    context: Acquisition<'_>,
    persist_guest_failures: &mut dyn FnMut(&[String]) -> Result<()>,
) -> Result<Collected> {
    acquire_parts(context,persist_guest_failures,#[cfg(target_os="macos")] None)
}

fn collect_containers(
    snapshot: &mut Collected,
    endpoints: &mut Endpoints,
    home: &Path,
    device_id: &str,
    cache: &mut Cache,
    scan_budget: &collector::Budget<'_>,
) {
    let budget = scan_budget.child(Duration::from_secs(5));
    let mut engines = collector::docker::local_engines();
    crate::discovery_runtime_channels::extend(snapshot, home, device_id, &mut engines);
    for port in collector::docker::collect_with_cursor(
        snapshot,
        &engines,
        &budget,
        &mut cache.docker_cursor,
    ) {
        endpoints.targets.push(collector::http::Target {
            address: SocketAddr::new(probe_address(port.address), port.address.port()),
            origin: Some(port.entity_id),
            published: true,
        });
    }
    let budget = scan_budget.child(Duration::from_secs(2));
    for listener in collector::containerd::collect(snapshot, &budget) {
        endpoints.allow(probe_address(listener.address));
        endpoints.targets.push(host_target(listener));
    }
}

/// Collects the virtual machines and answers the identities of the running ones.
fn collect_virtual_machines(
    snapshot: &mut Collected,
    endpoints: &mut Endpoints,
    policy: &Policy,
    cache: &mut Cache,
    observer: Option<&crate::discovery_network::Observer>,
    scan_budget: &collector::Budget<'_>,
) -> std::collections::BTreeSet<String> {
    let budget = scan_budget.child(Duration::from_secs(4));
    let machines = collector::system::virtual_machines(
        snapshot,
        &crate::discovery_system::NativeReader,
        &budget,
    );
    let running_guests = machines.iter().map(|machine| machine.entity.clone()).collect();
    if policy.configuration.http {
        let mut guests: Vec<_> = machines
            .iter()
            .filter(|m| matches!(m.hypervisor, collector::vm::Hypervisor::Libvirt))
            .cloned()
            .collect();
        guests.sort_by(|a, b| a.uuid.cmp(&b.uuid));
        if !guests.is_empty() {
            let length = guests.len();
            guests.rotate_left(cache.vm_http_cursor % length);
            cache.vm_http_cursor = cache.vm_http_cursor.wrapping_add(16.min(length));
        }
        endpoints.vm_probes = collector::vm_http::collect(
            snapshot,
            &guests,
            &crate::discovery_system::NativeReader,
            &policy.catalog.http_ports,
            &scan_budget.child(Duration::from_secs(3)),
        );
        for probe in &endpoints.vm_probes {
            if !endpoints.allowed.contains(&probe.target.address.ip()) {
                endpoints.allowed.push(probe.target.address.ip());
            }
            endpoints.targets.push(probe.target.clone());
        }
    }
    if policy.configuration.network {
        if let Some(observer) = observer {
            observer.machines(machines);
            observer.refresh_interfaces(&crate::discovery_system::NativeReader, &budget);
        }
    }
    running_guests
}

fn collect_network(snapshot: &mut Collected, policy: &Policy, observer: Option<&crate::discovery_network::Observer>) {
    if policy.configuration.network {
        snapshot.observed_at = Timestamp::now().timestamp();
        if let Some(observer) = observer {
            observer.drain(snapshot);
        } else {
            collector::coverage(snapshot, "network", CoverageStatus::Unavailable, false);
        }
    } else {
        collector::coverage(snapshot, "network", CoverageStatus::Disabled, false);
    }
}

fn acquire_parts(context:Acquisition<'_>,persist_guest_failures:&mut dyn FnMut(&[String])->Result<()>,#[cfg(target_os="macos")] mut root_host:Option<RootHost>)->Result<Collected>{
    let Acquisition {
        policy,
        home,
        device_id,
        sequence,
        cache,
        stop,
        observer,
    } = context;
    if stop.load(Ordering::Acquire) || policy.expires_at <= Timestamp::now() {
        return Err("discovery collection cancelled".into());
    }
    let mut snapshot = Collected(collector::empty(
        "endpoint",
        sequence,
        Timestamp::now().timestamp(),
    ));
    snapshot.entities.push(milvago_discovery_engine::Entity {
        display: None,
        id: collector::identity("host", &["endpoint"]),
        kind: milvago_discovery_engine::EntityKind::Host,
    });
    let mut endpoints = Endpoints::default();
    // Per-source quotas leave time for later sources; the parent also bounds
    // their combined wall time, including gaps between adapters.
    let available = std::time::Duration::try_from(policy.expires_at - Timestamp::now())
        .map_err(|_| "discovery authorization expired")?;
    let scan_budget = collector::Budget::new(available.min(Duration::from_secs(30)), stop);
    if policy.configuration.host {
        #[cfg_attr(target_os = "macos", allow(unused_variables))]
        let budget = scan_budget.child(Duration::from_secs(3));
        #[cfg(target_os="macos")]
        let host_listeners = if let Some(host)=root_host.take(){
            if host.snapshot.sequence!=sequence||host.snapshot.observed_at>Timestamp::now().timestamp().saturating_add(60)||Timestamp::now().timestamp().saturating_sub(host.snapshot.observed_at)>60{return Err("stale Root host snapshot".into());}
            snapshot=host.snapshot;cache.macos_host_cursor=host.host_cursor;host.listeners
        }else{
            collector::coverage(&mut snapshot,"host",CoverageStatus::Unavailable,false);
            vec![]
        };
        #[cfg(not(target_os="macos"))]
        let host_listeners = collector::host::collect(&mut snapshot, &budget);
        for listener in host_listeners {
            if !listener.address.ip().is_unspecified() {
                endpoints.allow(listener.address.ip());
            }
            endpoints.targets.push(host_target(listener));
        }
        #[cfg(windows)]
        {
            let budget = scan_budget.child(Duration::from_secs(2));
            collector::system::process_entries(
                &mut snapshot,
                &crate::discovery_system::NativeReader,
                &budget,
            );
        }
        let budget = scan_budget.child(Duration::from_secs(1));
        #[cfg(target_os="macos")]
        crate::discovery_macos::collect(&mut snapshot,&mut cache.macos_install_cursor,&budget);
        #[cfg(not(target_os="macos"))]
        collector::installation::collect(&mut snapshot, &budget);
    } else {
        collector::coverage(&mut snapshot, "host", CoverageStatus::Disabled, false);
        collector::coverage(
            &mut snapshot,
            "installed-packages",
            CoverageStatus::Disabled,
            false,
        );
    }
    if policy.configuration.containers {
        collect_containers(&mut snapshot, &mut endpoints, home, device_id, cache, &scan_budget);
    } else {
        collector::coverage(&mut snapshot, "containers", CoverageStatus::Disabled, false);
    }
    // Unsupported channels remain visible; they must never manufacture an empty successful inventory.
    let mut running_guests = std::collections::BTreeSet::new();
    if policy.configuration.virtual_machines {
        running_guests = collect_virtual_machines(&mut snapshot, &mut endpoints, policy, cache, observer.as_ref(), &scan_budget);
    }
    if policy.configuration.guest_read {
        let budget = scan_budget.child(Duration::from_secs(5));
        crate::discovery_guests::collect(
            &mut snapshot,
            &crate::discovery_guests::Scope {
                home,
                device: device_id,
                access: collector::guest::Access {
                    read: policy.configuration.guest_read,
                    execute: policy.configuration.guest_execute,
                },
                running: &running_guests,
                http_paths: policy.configuration.http.then_some(policy.catalog.http_paths.as_slice()),
            },
            &mut cache.guest_failures,
            &budget,
        );
        // Persist failed access attempts before cancellation/evaluation can
        // discard this scan; repeated runs must not lock guest accounts.
        persist_guest_failures(&cache.guest_failures)?;
    }
    collect_network(&mut snapshot, policy, observer.as_ref());
    if policy.configuration.http {
        let Endpoints { targets, allowed, vm_probes } = endpoints;
        let mut targets = endpoint_targets(&mut snapshot, targets);
        if !targets.is_empty() {
            let length = targets.len();
            targets.rotate_left(cache.http_cursor % length);
        }
        let budget = scan_budget.child(Duration::from_secs(5));
        let (consumed, connections) = collector::http::collect_paths_with_connections(
            &mut snapshot,
            &targets,
            &allowed,
            &policy.catalog.http_paths,
            &budget,
        );
        collector::vm_http::attribute(&mut snapshot, &vm_probes, &connections, &scan_budget);
        cache.http_cursor = cache.http_cursor.wrapping_add(consumed.max(1));
    } else {
        collector::coverage(&mut snapshot, "http", CoverageStatus::Disabled, false);
    }
    snapshot.observed_at = Timestamp::now().timestamp();
    snapshot.complete = snapshot
        .coverage
        .iter()
        .filter(|c| c.status != CoverageStatus::Disabled)
        .all(|c| c.complete);
    if stop.load(Ordering::Acquire) || policy.expires_at <= Timestamp::now() {
        return Err("discovery collection cancelled".into());
    }
    Ok(snapshot)
}

// The request deadline includes TLS setup. On Linux an RPM transition can
// delay the hybrid handshake beyond the legacy discovery budget.
fn request_timeout(state: &State) -> Duration {
    #[cfg(all(feature = "hybrid-channel", target_os = "linux"))]
    if state.hybrid.is_some() {
        return crate::agent_channel::REQUEST_TIMEOUT;
    }
    #[cfg(not(all(feature = "hybrid-channel", target_os = "linux")))]
    let _ = state;
    Duration::from_secs(3)
}

/// Fetches and records the signed policy. `false`: the server no longer offers discovery.
fn refresh_policy(home: &Path, initial: &State, cached: &mut Option<Policy>) -> Result<bool> {
    let response = crate::device_request(initial, reqwest::Method::GET, "/v1/discovery/policy")?
        .timeout(request_timeout(initial))
        .send()?;
    if matches!(response.status().as_u16(), 401 | 403 | 404 | 405) {
        *cached = None;
        let store = Store::open(home)?;
        let mut current = store.load()?;
        if same(&current, initial) {
            current.discovery.pending.clear();
            store.save(&current)?;
        }
        return Ok(false);
    }
    let response = response.error_for_status()?;
    let envelope = match crate::read_short_policy(initial,"discovery",response,256*1024) {
        Ok((envelope,_)) => envelope,
        Err(error) => { *cached=None; return Err(error); }
    };
    let policy = match verify(&envelope, initial, Timestamp::now()) {
        Ok(p) => p,
        Err(error) => {
            *cached = None;
            return Err(error);
        }
    };
    let store = Store::open(home)?;
    let mut current = store.load()?;
    if !same(&current, initial) {
        *cached = None;
        return Err("discovery identity changed".into());
    }
    if policy.revision != current.discovery.settings_revision
        || policy.catalog.revision != current.discovery.catalog_revision
        || !policy.configuration.active()
    {
        current.discovery.pending.clear();
        current.discovery.last_collected = None;
        current.discovery.report_retry_after = None;
    }
    current.discovery.settings_revision = policy.revision;
    current.discovery.catalog_revision = policy.catalog.revision;
    store.save(&current)?;
    *cached = Some(policy);
    Ok(true)
}

/// Hands a refreshed policy to the privileged component of this platform.
#[cfg(any(target_os = "linux", all(target_os = "macos", feature = "portable-proxy")))]
fn relay_policy(policy: &Policy) {
    #[cfg(target_os = "linux")]
    if uses_system_collector() {
        // Refresh also conveys signed source revocations. The helper verifies
        // the envelope independently against its administrator-owned anchor.
        let _ = system_request(policy, None);
    }
    #[cfg(all(target_os="macos",feature="portable-proxy"))]
    if let Some(envelope)=&policy.authorization{let _=crate::proxy::host_metadata(envelope.clone(),false,0,0);}
}

fn collection_due(policy: &Policy, discovery: &Cache) -> bool {
    let has_run = policy
        .runs
        .iter()
        .any(|run| !discovery.completed_runs.contains(run));
    let due = discovery.last_collected.is_none_or(|last| {
        Timestamp::now() < last
            || (Timestamp::now() - last).whole_seconds()
                >= policy.configuration.interval_seconds as i64
    });
    discovery.pending.is_empty() && (due || has_run)
}

/// Starts, keeps or stops the ordinary network observer as the policy requires.
fn observe_network(policy: &Policy, local: bool, stop: &AtomicBool, observer: &mut Option<crate::discovery_network::Observer>) -> Result<()> {
    if local && policy.configuration.network {
        if !observer.as_ref().is_some_and(|o| {
            o.authorize(
                &policy.catalog,
                policy.revision,
                policy.expires_at.timestamp(),
            )
        }) {
            *observer = None;
            *observer = Some(crate::discovery_network::Observer::start(
                &policy.catalog,
                policy.revision,
                policy.expires_at.timestamp(),
            )?);
        }
    } else {
        *observer = None;
    }
    if policy.configuration.virtual_machines && policy.configuration.network {
        if let Some(observer) = observer.as_ref() {
            observer.refresh_interfaces(
                &crate::discovery_system::NativeReader,
                &collector::Budget::new(Duration::from_secs(2), stop),
            );
        }
    }
    Ok(())
}

/// Reserves the next collection sequence durably before anything is collected.
fn reserve_sequence(home: &Path, initial: &State, current: &State) -> Result<u64> {
    let sequence = current
        .discovery
        .sequence
        .checked_add(1)
        .ok_or("discovery sequence exhausted")?
        .max(Timestamp::now().timestamp_millis().max(1) as u64);
    if sequence > i64::MAX as u64 {
        return Err("discovery sequence exhausted".into());
    }
    let store = Store::open(home)?;
    let mut checked = store.load()?;
    if !same(&checked, initial) {
        return Err("discovery identity changed".into());
    }
    checked.discovery.sequence = sequence;
    store.save(&checked)?;
    Ok(sequence)
}

fn evaluate(policy: &Policy, snapshot: &mut Collected, stop: &AtomicBool) -> Result<milvago_discovery_engine::Evaluation> {
    let deadline = Instant::now() + Duration::from_secs(2);
    let evaluation = Engine::compile(&policy.catalog)?.evaluate_with_cancel(snapshot, || {
        stop.load(Ordering::Acquire) || Instant::now() >= deadline
    });
    for fact in &mut snapshot.facts {
        for values in fact.fields.values_mut() {
            for value in values {
                zeroize::Zeroize::zeroize(value);
            }
        }
    }
    let result = match evaluation {
        Ok(result) => result,
        Err(_) => {
            snapshot.entities.clear();
            snapshot.facts.clear();
            snapshot.relations.clear();
            snapshot.complete = false;
            collector::coverage(
                snapshot,
                "detection-engine",
                CoverageStatus::Saturated,
                false,
            );
            milvago_discovery_engine::Evaluation {
                identifications: vec![],
                communications: vec![],
                queries: vec![],
                evaluated_facts: 0,
                unknown_conditions: 0,
                saturated: false,
            }
        }
    };
    Ok(result)
}

fn bounded_pages(
    policy: &Policy,
    snapshot: &mut Collected,
    result: &milvago_discovery_engine::Evaluation,
    completed_runs: &[String],
) -> Result<Vec<Report>> {
    let mut pages = delivery_pages(
        snapshot,
        result,
        policy.catalog.revision,
        policy.revision,
    )?;
    for page in &mut pages {
        page.run_id = policy
            .runs
            .iter()
            .find(|run| !completed_runs.contains(run))
            .cloned();
        report::validate(page, &policy.catalog)?;
        if crate::shadow::serialized_size(page)? > 128 * 1024 {
            return Err("discovery report exceeds its limit".into());
        }
    }
    if crate::shadow::serialized_size(&pages)? > QUEUE_BYTES {
        return Err("discovery queue is full".into());
    }
    Ok(pages)
}

/// Runs one collection and queues its report. `false`: the collector is still waiting.
fn collect(
    home: &Path,
    stop: &AtomicBool,
    policy: &Policy,
    initial: &State,
    current: &mut State,
    observer: &mut Option<crate::discovery_network::Observer>,
) -> Result<bool> {
    let sequence = reserve_sequence(home, initial, current)?;
    let mut persist_guest_failures = |failures: &[String]| -> Result<()> {
        let store = Store::open(home)?;
        let mut checked = store.load()?;
        if !same(&checked, initial) {
            return Err("discovery identity changed".into());
        }
        checked.discovery.guest_failures = failures.to_vec();
        store.save(&checked)
    };
    let Some(mut snapshot) = acquire_for_worker(
        Acquisition {
            policy,
            home,
            device_id: &initial.device_id,
            sequence,
            cache: &mut current.discovery,
            stop,
            observer,
        },
        &mut persist_guest_failures,
    )?
    else {
        return Ok(false);
    };
    let result = evaluate(policy, &mut snapshot, stop)?;
    let pages = bounded_pages(policy, &mut snapshot, &result, &current.discovery.completed_runs)?;
    let store = Store::open(home)?;
    let mut checked = store.load()?;
    if !same(&checked, initial) || checked.discovery.settings_revision != policy.revision {
        return Err("discovery authorization changed".into());
    }
    checked.discovery.pending = pages;
    checked.discovery.last_collected = Some(Timestamp::now());
    checked.discovery.retain_acquired_cursors(&current.discovery);
    checked.discovery.guest_failures = std::mem::take(&mut current.discovery.guest_failures);
    checked.discovery.docker_cursor = std::mem::take(&mut current.discovery.docker_cursor);
    store.save(&checked)?;
    Ok(true)
}

enum Delivery {
    Sent,
    Empty,
    Full,
    Rejected,
}

/// Delivers the first queued page and removes it once the server acknowledged it.
fn deliver_next(home: &Path, policy: &Policy, initial: &State) -> Result<Delivery> {
    let state = { Store::open(home)?.load()? };
    if !same(&state, initial) {
        return Err("discovery identity changed".into());
    }
    let Some(page) = state.discovery.pending.first() else {
        return Ok(Delivery::Empty);
    };
    if page.settings_revision != policy.revision
        || page.catalog_revision != policy.catalog.revision
        || state.discovery.settings_revision != policy.revision
        || state.discovery.catalog_revision != policy.catalog.revision
    {
        return Err("discovery authorization changed".into());
    }
    let response = crate::device_request(&state, reqwest::Method::POST, "/v1/discovery/reports")?
        .json(page)
        .timeout(request_timeout(&state))
        .send()?;
    let outcome = report_outcome(response)?;
    if outcome != ReportOutcome::Acknowledged {
        let capacity = outcome == ReportOutcome::Capacity;
        let store = Store::open(home)?;
        let mut checked = store.load()?;
        if current_report(&checked, &state, page)? {
            if capacity {
                defer_capacity(&mut checked.discovery, Timestamp::now());
            } else {
                checked.discovery.pending.clear();
                checked.discovery.last_collected = None;
                checked.discovery.report_retry_after = None;
            }
            store.save(&checked)?;
        }
        return Ok(if capacity { Delivery::Full } else { Delivery::Rejected });
    }
    let store = Store::open(home)?;
    let mut checked = store.load()?;
    if !current_report(&checked, &state, page)? {
        return Err("discovery queue changed during delivery".into());
    }
    checked.discovery.pending.remove(0);
    checked.discovery.report_retry_after = None;
    if checked.discovery.pending.is_empty() {
        if let Some(run) = &page.run_id {
            complete_run(&mut checked.discovery.completed_runs, run);
        }
    }
    store.save(&checked)?;
    Ok(Delivery::Sent)
}

fn complete_run(completed: &mut Vec<String>, run: &String) {
    if !completed.contains(run) {
        completed.push(run.clone());
        if completed.len() > 16 {
            completed.remove(0);
        }
    }
}

fn pass(
    home: &Path,
    stop: &AtomicBool,
    cached: &mut Option<Policy>,
    refresh: bool,
    observer: &mut Option<crate::discovery_network::Observer>,
    system_active: &mut bool,
) -> Result<()> {
    let initial = {
        let store = Store::open(home)?;
        let mut state = store.load()?;
        if expire_pending(&mut state.discovery, Timestamp::now().timestamp()) {
            store.save(&state)?;
        }
        policy_snapshot(state)
    };
    if initial.credential.is_empty() {
        *system_active = false;
        *observer = None;
        *cached = None;
        #[cfg(any(windows, target_os = "linux"))]
        withdraw_system();
        return Ok(());
    }
    if cached.as_ref().is_none_or(|p| {
        p.identity_binding != policy_binding(&initial)
            || !p.configuration.network
            || p.expires_at <= Timestamp::now()
    }) {
        *observer = None;
    }
    if refresh {
        if !refresh_policy(home, &initial, cached)? {
            return Ok(());
        }
        #[cfg(any(target_os = "linux", all(target_os = "macos", feature = "portable-proxy")))]
        if let Some(policy) = cached.as_ref() {
            relay_policy(policy);
        }
        #[cfg(windows)]
        {
            // Close the fallback observer before the root component acquires its
            // metadata session. Older installations retain ordinary discovery.
            *observer = None;
            *system_active = cached.as_ref().is_some_and(|policy| {
                system_request(policy, None).is_ok_and(|response| {
                    response.revision == policy.revision
                        && response.catalog_revision == policy.catalog.revision
                        && matches!(response.status.as_str(), "waiting" | "disabled")
                })
            });
        }
    }
    if cached
        .as_ref()
        .is_some_and(|p| p.identity_binding != policy_binding(&initial))
    {
        *cached = None;
        let store = Store::open(home)?;
        let mut current = store.load()?;
        current.discovery.pending.clear();
        store.save(&current)?;
    }
    let Some(policy) = cached
        .as_ref()
        .filter(|p| p.expires_at > Timestamp::now() && p.configuration.active())
    else {
        if cached.as_ref().is_some_and(|p| p.expires_at <= Timestamp::now()) {
            *cached = None;
        }
        return Ok(());
    };
    let mut current = { Store::open(home)?.load()? };
    if !same(&current, &initial)
        || current.discovery.settings_revision != policy.revision
        || current.discovery.catalog_revision != policy.catalog.revision
    {
        return Err("discovery identity changed".into());
    }
    let local = {
        #[cfg(target_os = "linux")]
        {
            (unsafe { libc::geteuid() }) == 0
        }
        #[cfg(not(target_os = "linux"))]
        {
            !*system_active
        }
    };
    observe_network(policy, local, stop, observer)?;
    if current.discovery.pending.len() > 256
        || crate::shadow::serialized_size(&current.discovery.pending)? > QUEUE_BYTES
    {
        return Err("discovery queue exceeds its limit".into());
    }
    if !delivery_ready(&current.discovery, Timestamp::now()) {
        return Ok(());
    }
    if collection_due(policy, &current.discovery)
        && !stop.load(Ordering::Acquire)
        && !collect(home, stop, policy, &initial, &mut current, observer)?
    {
        return Ok(());
    }
    for _ in 0..16 {
        if stop.load(Ordering::Acquire) || policy.expires_at <= Timestamp::now() {
            break;
        }
        match deliver_next(home, policy, &initial)? {
            Delivery::Sent => {}
            Delivery::Empty => break,
            Delivery::Full => return Err("discovery report rejected".into()),
            Delivery::Rejected => {
                *cached = None;
                return Err("discovery report rejected".into());
            }
        }
    }
    Ok(())
}

#[derive(PartialEq, Eq)]
enum ReportOutcome {
    Acknowledged,
    Capacity,
    Rejected,
}

// A status line alone is not a receipt. In particular redirects are not
// errors to reqwest, and the connection can close after only the headers.
fn report_outcome(response: reqwest::blocking::Response) -> Result<ReportOutcome> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Receipt {
        ok: bool,
        #[serde(default = "missing_duplicate")]
        duplicate: bool,
    }
    fn missing_duplicate() -> bool {
        true
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Rejection {
        error: String,
        #[serde(default, rename = "message")]
        _message: String,
    }
    let status = response.status().as_u16();
    match status {
        401 | 403 | 413 => return Ok(ReportOutcome::Rejected),
        200 | 400 | 409 => {}
        _ => return Err("discovery receipt unavailable".into()),
    }
    let headers = response.headers().get_all(reqwest::header::CONTENT_TYPE);
    let mut types = headers.iter();
    let json = types
        .next()
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|mime| mime.trim().eq_ignore_ascii_case("application/json"));
    if !json || types.next().is_some() {
        return Err("unconfirmed discovery content type".into());
    }
    let mut bytes = Vec::new();
    response.take(2049).read_to_end(&mut bytes)?;
    // Serde also accepts positional arrays for structs. The endpoint only
    // returns objects. Reject duplicate fields and oversized bodies as well.
    if bytes.len() > 2048 || bytes.trim_ascii_start().first() != Some(&b'{') {
        return Err("invalid discovery receipt".into());
    }
    if status == 200 {
        let receipt: Receipt =
            serde_json::from_slice(&bytes).map_err(|_| "invalid discovery receipt")?;
        if receipt.ok && receipt.duplicate {
            return Ok(ReportOutcome::Acknowledged);
        }
        return Err("invalid discovery receipt".into());
    }
    let rejection: Rejection =
        serde_json::from_slice(&bytes).map_err(|_| "unconfirmed discovery rejection")?;
    match (status, rejection.error.as_str()) {
        (409, "discovery_capacity") => Ok(ReportOutcome::Capacity),
        (400, "invalid_request" | "discovery_invalid")
        | (
            409,
            "stale_snapshot"
            | "snapshot_conflict"
            | "revision_conflict"
            | "discovery_disabled"
            | "run_not_active"
            | "discovery_identity_conflict",
        ) => Ok(ReportOutcome::Rejected),
        _ => Err("unconfirmed discovery rejection".into()),
    }
}

// A long request may outlive a policy change or a replacement of the queue.
// Check the full page under the store lock, even for rejection and backoff.
fn current_report(current: &State, sent: &State, page: &Report) -> Result<bool> {
    if !same(current, sent)
        || current.discovery.settings_revision != page.settings_revision
        || current.discovery.catalog_revision != page.catalog_revision
    {
        return Ok(false);
    }
    let Some(front) = current.discovery.pending.first() else {
        return Ok(false);
    };
    Ok(serde_json::to_vec(front)? == serde_json::to_vec(page)?)
}

fn expire_pending(cache: &mut Cache, now: i64) -> bool {
    if cache.pending.iter().any(|page| {
        page.observed_at > now.saturating_add(60)
            || now.saturating_sub(page.observed_at) > 48 * 60 * 60
    }) {
        cache.pending.clear();
        cache.last_collected = None;
        cache.report_retry_after = None;
        return true;
    }
    false
}

fn defer_capacity(cache: &mut Cache, now: Timestamp) {
    cache.report_retry_after = Some(now + time::Duration::seconds(60));
}
fn delivery_ready(cache: &Cache, now: Timestamp) -> bool {
    cache
        .report_retry_after
        .is_none_or(|until| until <= now || (until - now).whole_seconds() > 60)
}

fn delivery_pages(
    snapshot: &mut milvago_discovery_engine::Snapshot,
    result: &milvago_discovery_engine::Evaluation,
    catalog: u64,
    settings: u64,
) -> Result<Vec<Report>> {
    let pages = report::pages(snapshot, result, catalog, settings).and_then(|pages| {
        let size = crate::shadow::serialized_size(&pages)
            .map_err(|_| "Cannot size discovery report".to_string())?;
        if size.saturating_add(pages.len() * 128) > QUEUE_BYTES {
            return Err("Discovery delivery capacity reached".into());
        }
        Ok(pages)
    });
    match pages {
        Ok(pages) => Ok(pages),
        Err(_) => {
            // A single oversized observation or malformed source must not produce
            // a retry loop which continues to advertise old, apparently healthy visibility.
            snapshot.entities.clear();
            snapshot.facts.clear();
            snapshot.relations.clear();
            snapshot.coverage.clear();
            snapshot.complete = false;
            collector::coverage(
                snapshot,
                "report-delivery",
                CoverageStatus::Saturated,
                false,
            );
            report::pages(
                snapshot,
                &milvago_discovery_engine::Evaluation {
                    identifications: vec![],
                    communications: vec![],
                    queries: vec![],
                    evaluated_facts: 0,
                    unknown_conditions: 0,
                    saturated: false,
                },
                catalog,
                settings,
            )
            .map_err(Into::into)
        }
    }
}

fn endpoint_targets(
    snapshot: &mut milvago_discovery_engine::Snapshot,
    targets: Vec<collector::http::Target>,
) -> Vec<collector::http::Target> {
    use std::collections::{BTreeMap, BTreeSet};
    let mut groups: BTreeMap<SocketAddr, Vec<collector::http::Target>> = BTreeMap::new();
    for target in targets {
        groups.entry(target.address).or_default().push(target);
    }
    let mut ambiguous = false;
    let output = groups
        .into_iter()
        .map(|(address, group)| {
            let published: BTreeSet<_> = group
                .iter()
                .filter(|t| t.published)
                .filter_map(|t| t.origin.clone())
                .collect();
            let owners: BTreeSet<_> = group.iter().filter_map(|t| t.origin.clone()).collect();
            let (origin, published) = if published.len() == 1 {
                (published.into_iter().next(), true)
            } else if published.len() > 1 {
                ambiguous = true;
                (None, false)
            } else if owners.len() <= 1 {
                (owners.into_iter().next(), false)
            } else {
                ambiguous = true;
                (None, false)
            };
            collector::http::Target {
                address,
                origin,
                published,
            }
        })
        .collect();
    if ambiguous {
        collector::coverage(
            snapshot,
            "endpoint-attribution",
            CoverageStatus::Partial,
            false,
        );
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    #[test]
    fn discovery_without_a_binding_keeps_its_deadline() {
        assert_eq!(request_timeout(&State::default()), Duration::from_secs(3));
    }

    #[cfg(all(feature = "hybrid-channel", target_os = "linux"))]
    #[test]
    fn hybrid_discovery_uses_the_bounded_channel_deadline() {
        // Only exercise timeout selection. This fixture has no usable keys.
        let binding = serde_json::from_value(serde_json::json!({
            "profile": {
                "enrollment":"", "operational":"", "anchor":"", "edition":"",
                "organization":"", "keyset":"", "durable":"", "online":"", "slh":"", "ml":""
            },
            "signed_profile":{"payload":"","signature":""},
            "cache":{"revision":0,"issued":0,"document":[]},
            "journal_id":""
        })).unwrap();
        let state = State { hybrid: Some(binding), ..Default::default() };
        assert_eq!(request_timeout(&state), crate::agent_channel::REQUEST_TIMEOUT);
        assert_eq!(request_timeout(&state), Duration::from_secs(8));
        assert!(crate::device_request(&state, reqwest::Method::GET, "/v1/discovery/policy").is_err());
    }

    fn fixture() -> (State, serde_json::Value, SigningKey) {
        let key = SigningKey::from_bytes(&[37; 32]);
        let state = State {
            device_id: "fixture-device".into(),
            public_key: STANDARD.encode(key.verifying_key().to_bytes()),
            ..Default::default()
        };
        let now = Timestamp::now();
        let catalog: Catalog =
            serde_json::from_slice(include_bytes!("../discovery-engine/catalog/factory.json"))
                .unwrap();
        let value = serde_json::json!({"kind":"discovery_policy","version":1,"device_id":"fixture-device","revision":7,"issued_at":now,"expires_at":now+time::Duration::minutes(10),"configuration":{"host":true,"containers":false,"virtual_machines":false,"guest_read":false,"guest_execute":false,"http":false,"network":false,"interval_seconds":300},"catalog":catalog,"runs":[]});
        (state, value, key)
    }
    fn envelope(value: &serde_json::Value, key: &SigningKey) -> Envelope {
        let bytes = serde_json::to_vec(value).unwrap();
        Envelope {
            payload: STANDARD.encode(&bytes),
            signature: STANDARD.encode(key.sign(&bytes).to_bytes()),
        }
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn system_responses_require_current_sequence_catalog_and_every_source_consent() {
        use crate::discovery_privileged::service::Response;
        use milvago_discovery_engine::{Entity, EntityKind, Source};
        let (state, value, key) = fixture();
        let mut policy = verify(&envelope(&value, &key), &state, Timestamp::now()).unwrap();
        let response = |source, kind| {
            let mut snapshot = collector::empty("endpoint", 42, Timestamp::now().timestamp());
            snapshot.entities.push(Entity {
                id: "entity".into(),
                kind,
                display: None,
            });
            collector::fact(&mut snapshot, "entity", source, Default::default());
            Response {
                version: 1,
                revision: 7,
                catalog_revision: policy.catalog.revision,
                status: "collected".into(),
                retry_after: 0,
                snapshot: Some(snapshot),
            }
        };
        for (source, kind) in [
            (Source::Installation, EntityKind::Host),
            (Source::HostProcess, EntityKind::Process),
            (Source::GuestProcess, EntityKind::Process),
            (Source::ContainerProcess, EntityKind::Process),
            (Source::ContainerMetadata, EntityKind::Container),
            (Source::Http, EntityKind::Endpoint),
            (Source::HostFlow, EntityKind::Host),
            (Source::VmFlow, EntityKind::Vm),
            (Source::RuntimeFlow, EntityKind::Runtime),
            (Source::ContainerFlow, EntityKind::Container),
        ] {
            let mut supplied = response(source, kind);
            let expected = matches!(source, Source::HostProcess | Source::Installation);
            assert_eq!(
                system_snapshot(&policy, 42, &mut supplied).is_ok(),
                expected,
                "{source:?}"
            );
            assert!(supplied.snapshot.is_none());
        }
        for invalid in 0..6 {
            let mut supplied = response(Source::HostProcess, EntityKind::Process);
            match invalid {
                0 => supplied.revision += 1,
                1 => supplied.catalog_revision += 1,
                2 => supplied.snapshot.as_mut().unwrap().sequence += 1,
                3 => supplied.snapshot.as_mut().unwrap().scope = "other".into(),
                4 => supplied.snapshot.as_mut().unwrap().observed_at -= 61,
                _ => supplied.status = "unavailable".into(),
            }
            assert!(system_snapshot(&policy, 42, &mut supplied).is_err());
        }
        let mut waiting = Response {
            version: 1,
            revision: 7,
            catalog_revision: policy.catalog.revision,
            status: "waiting".into(),
            retry_after: 30,
            snapshot: None,
        };
        assert!(
            system_snapshot(&policy, 42, &mut waiting)
                .unwrap()
                .is_none()
        );
        policy.configuration.host = false;
        // All source switches are now off; a privileged sender cannot override them.
        let mut supplied = response(Source::HostProcess, EntityKind::Process);
        assert!(system_snapshot(&policy, 42, &mut supplied).is_err());
    }
    #[test]
    fn shared_acquisition_honors_disabled_sources_expiry_and_cancellation() {
        let (state, mut value, key) = fixture();
        value["configuration"]["host"] = false.into();
        let mut policy = verify(&envelope(&value, &key), &state, Timestamp::now()).unwrap();
        let home = tempfile::tempdir().unwrap();
        let mut cache = Cache::default();
        let mut observer = None;
        let stop = AtomicBool::new(false);
        let mut persist = |_: &[String]| -> Result<()> {
            panic!("disabled guest source attempted to access credentials")
        };
        let snapshot = acquire(
            Acquisition {
                policy: &policy,
                home: home.path(),
                device_id: &state.device_id,
                sequence: 1,
                cache: &mut cache,
                stop: &stop,
                observer: &mut observer,
            },
            &mut persist,
        )
        .unwrap();
        assert!(snapshot.facts.is_empty());
        assert!(snapshot.relations.is_empty());
        assert!(
            snapshot
                .coverage
                .iter()
                .all(|c| c.status == CoverageStatus::Disabled)
        );
        drop(snapshot);
        stop.store(true, Ordering::Release);
        assert!(
            acquire(
                Acquisition {
                    policy: &policy,
                    home: home.path(),
                    device_id: &state.device_id,
                    sequence: 2,
                    cache: &mut cache,
                    stop: &stop,
                    observer: &mut observer
                },
                &mut persist
            )
            .is_err()
        );
        stop.store(false, Ordering::Release);
        policy.expires_at = Timestamp::now() - time::Duration::seconds(1);
        assert!(
            acquire(
                Acquisition {
                    policy: &policy,
                    home: home.path(),
                    device_id: &state.device_id,
                    sequence: 3,
                    cache: &mut cache,
                    stop: &stop,
                    observer: &mut observer
                },
                &mut persist
            )
            .is_err()
        );
    }
    #[test]
    fn signed_discovery_policy_binds_device_expiry_and_revision() {
        let (mut state, value, key) = fixture();
        let signed = envelope(&value, &key);
        let verified = verify(&signed, &state, Timestamp::now()).unwrap();
        assert!(verified.configuration.host);
        assert_eq!(verified.revision, 7);
        state.device_id = "other-device".into();
        assert!(verify(&signed, &state, Timestamp::now()).is_err());
        state.device_id = "fixture-device".into();
        state.discovery.settings_revision = 8;
        assert!(verify(&signed, &state, Timestamp::now()).is_err());
        state.discovery.settings_revision = 0;
        state.discovery.catalog_revision = verified.catalog.revision + 1;
        assert!(verify(&signed, &state, Timestamp::now()).is_err());
        state.discovery.catalog_revision = 0;
        assert!(verify(&signed, &state, Timestamp::now() + time::Duration::minutes(11)).is_err());
        let mut bad = value.clone();
        bad["configuration"]["guest_execute"] = true.into();
        assert!(verify(&envelope(&bad, &key), &state, Timestamp::now()).is_err());
        let wrong = SigningKey::from_bytes(&[38; 32]);
        assert!(verify(&envelope(&value, &wrong), &state, Timestamp::now()).is_err());
    }
    #[test]
    fn signed_policy_rejects_unknown_fields_images_and_future_schema() {
        let (state, value, key) = fixture();
        for (field, data) in [
            ("version", serde_json::json!(99)),
            ("configuration", serde_json::json!("data:image/png")),
            ("exec", serde_json::json!("arbitrary-script")),
        ] {
            let mut bad = value.clone();
            bad[field] = data;
            assert!(verify(&envelope(&bad, &key), &state, Timestamp::now()).is_err());
        }
    }
    #[test]
    fn synchronization_identity_checks_include_revocation_generation() {
        let (state, _, _) = fixture();
        let mut other = State {
            device_id: state.device_id.clone(),
            public_key: state.public_key.clone(),
            ..Default::default()
        };
        assert!(same(&state, &other));
        other.authorization_generation = 1;
        assert!(!same(&state, &other));
        other.authorization_generation = 0;
        other.credential = "other-credential".into();
        assert!(!same(&state, &other));
    }

    #[test]
    fn cached_authorization_binds_every_enrollment_identity_component() {
        let (state, value, key) = fixture();
        let policy = verify(&envelope(&value, &key), &state, Timestamp::now()).unwrap();
        assert_eq!(policy.identity_binding, policy_binding(&state));
        for field in ["device", "server", "trust", "credential", "generation"] {
            let (mut changed, _, _) = fixture();
            changed.public_key = state.public_key.clone();
            match field {
                "device" => changed.device_id = "different".into(),
                "server" => changed.server_url = "https://other.example.test".into(),
                "trust" => changed.public_key = "different".into(),
                "credential" => changed.credential = "different".into(),
                _ => changed.authorization_generation = 1,
            }
            assert_ne!(
                policy.identity_binding,
                policy_binding(&changed),
                "reused {field}"
            );
        }
    }

    #[test]
    fn endpoint_candidates_use_proven_publishing_and_do_not_guess_ambiguous_owners() {
        let target = |owner: &str, published: bool| collector::http::Target {
            address: "127.0.0.1:32145".parse().unwrap(),
            origin: Some(owner.into()),
            published,
        };
        let mut snapshot = collector::empty("endpoint", 1, 100);
        let rows = endpoint_targets(
            &mut snapshot,
            vec![target("proxy", false), target("container", true)],
        );
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].origin.as_deref(), Some("container"));
        assert!(rows[0].published);
        let rows = endpoint_targets(
            &mut snapshot,
            vec![target("one", false), target("two", false)],
        );
        assert!(rows[0].origin.is_none());
        assert_eq!(snapshot.coverage[0].status, CoverageStatus::Partial);
        let rows = endpoint_targets(
            &mut snapshot,
            vec![target("container-one", true), target("container-two", true)],
        );
        assert!(rows[0].origin.is_none());
    }

    #[test]
    fn encrypted_pending_batch_expires_atomically_at_server_retention_boundary() {
        let snapshot = collector::empty("endpoint", 1, 100);
        let result = milvago_discovery_engine::Evaluation {
            identifications: vec![],
            communications: vec![],
            queries: vec![],
            evaluated_facts: 0,
            unknown_conditions: 0,
            saturated: false,
        };
        let mut cache = Cache {
            pending: report::pages(&snapshot, &result, 1, 1).unwrap(),
            last_collected: Some(Timestamp::now()),
            ..Default::default()
        };
        assert!(!expire_pending(&mut cache, 100 + 48 * 3600));
        assert!(!cache.pending.is_empty());
        assert!(expire_pending(&mut cache, 101 + 48 * 3600));
        assert!(cache.pending.is_empty());
        assert!(cache.last_collected.is_none());
        cache.pending = report::pages(&snapshot, &result, 1, 1).unwrap();
        assert!(expire_pending(&mut cache, 0));
    }

    #[test]
    fn capacity_backoff_keeps_unacknowledged_pages_and_is_bounded_after_clock_changes() {
        let now = Timestamp::now();
        let snapshot = collector::empty("endpoint", 1, now.timestamp());
        let result = milvago_discovery_engine::Evaluation {
            identifications: vec![],
            communications: vec![],
            queries: vec![],
            evaluated_facts: 0,
            unknown_conditions: 0,
            saturated: false,
        };
        let mut cache = Cache {
            pending: report::pages(&snapshot, &result, 1, 1).unwrap(),
            ..Default::default()
        };
        defer_capacity(&mut cache, now);
        assert_eq!(cache.pending.len(), 1);
        assert!(!delivery_ready(&cache, now));
        assert!(!delivery_ready(&cache, now + time::Duration::seconds(59)));
        assert!(delivery_ready(&cache, now + time::Duration::seconds(60)));
        assert!(delivery_ready(&cache, now - time::Duration::minutes(5)));
        assert!(expire_pending(&mut cache, now.timestamp() + 48 * 3600 + 1));
        assert!(cache.report_retry_after.is_none());
    }

    #[test]
    fn oversized_delivery_publishes_a_visibility_gap_instead_of_retrying_forever() {
        let mut snapshot = collector::empty("endpoint", 1, 100);
        snapshot.entities.push(milvago_discovery_engine::Entity {
            display: None,
            id: "process/one".into(),
            kind: milvago_discovery_engine::EntityKind::Endpoint,
        });
        for number in 0..300 {
            let id = format!("host/{number}");
            snapshot.entities.push(milvago_discovery_engine::Entity {
                display: None,
                id: id.clone(),
                kind: milvago_discovery_engine::EntityKind::Host,
            });
            snapshot.relations.push(milvago_discovery_engine::Relation {
                from: id,
                to: "process/one".into(),
                kind: milvago_discovery_engine::RelationKind::ObservedOrigin,
                source: "fixture".into(),
            });
        }
        collector::fact(
            &mut snapshot,
            "process/one",
            milvago_discovery_engine::Source::Http,
            std::collections::BTreeMap::from([(
                milvago_discovery_engine::Field::HttpBody,
                vec!["Ollama is running".into()],
            )]),
        );
        let catalog: Catalog =
            serde_json::from_slice(include_bytes!("../discovery-engine/catalog/factory.json"))
                .unwrap();
        let result = Engine::compile(&catalog)
            .unwrap()
            .evaluate(&snapshot)
            .unwrap();
        let pages = delivery_pages(&mut snapshot, &result, catalog.revision, 1).unwrap();
        assert_eq!(pages.len(), 1);
        assert!(pages[0].result.identifications.is_empty());
        assert_eq!(pages[0].coverage[0].status, CoverageStatus::Saturated);
        assert!(!pages[0].complete);
        report::validate(&pages[0], &catalog).unwrap();
    }

    // Exercise the real persistent queue with a local synthetic server. Never
    // use provisioning credentials or change the configured transport policy.
    #[cfg(target_os = "linux")]
    fn exercise_report_receipt(status: u16, body: &[u8], extra: usize, replace: bool) {
        use std::io::{BufRead, BufReader, Write};
        use std::net::TcpListener;
        let home = tempfile::tempdir().unwrap();
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let (mut state, value, key) = fixture();
        state.server_url = format!("http://{}", listener.local_addr().unwrap());
        state.credential = "fixture-only".into();
        let now = Timestamp::now();
        let policy = verify(&envelope(&value, &key), &state, now).unwrap();
        let result = milvago_discovery_engine::Evaluation {
            identifications: vec![],
            communications: vec![],
            queries: vec![],
            evaluated_facts: 0,
            unknown_conditions: 0,
            saturated: false,
        };
        let snapshot = collector::empty("endpoint", 42, now.timestamp());
        let cache = &mut state.discovery;
        cache.settings_revision = policy.revision;
        cache.catalog_revision = policy.catalog.revision;
        cache.sequence = 42;
        cache.last_collected = Some(now);
        cache.pending =
            report::pages(&snapshot, &result, cache.catalog_revision, policy.revision).unwrap();
        assert_eq!(cache.pending.len(), 1);
        let run = "2e196e6e-a758-46ac-a8cf-b7300d792348";
        cache.pending[0].run_id = Some(run.to_owned());
        let sent = serde_json::to_vec(&cache.pending[0]).unwrap();
        Store::open(home.path()).unwrap().save(&state).unwrap();
        let mut cached = Some(policy);
        let exchange = |cached: &mut Option<Policy>,
                        status: u16,
                        body: &[u8],
                        extra: usize,
                        replace: bool| {
            std::thread::scope(|scope| {
                let handle = scope.spawn(|| {
                            let end = Instant::now()+Duration::from_secs(5);
                            let mut socket = loop {
                                match listener.accept() {
                                    Ok((stream,_)) => break stream,
                                    Err(e) if e.kind()==std::io::ErrorKind::WouldBlock && Instant::now()<end =>
                                        std::thread::sleep(Duration::from_millis(5)),
                                    Err(e)=>panic!("missing report request: {e}"),
                                }
                            };
                            socket.set_nonblocking(false).unwrap();
                            socket.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
                            let mut input = BufReader::new(&socket);
                            let mut first = String::new();
                            input.read_line(&mut first).unwrap();
                            assert!(first.starts_with("POST /v1/discovery/reports "));
                            let mut len = None;
                            loop {
                                let mut line = String::new();
                                assert!(input.read_line(&mut line).unwrap()>0);
                                if line=="\r\n"{break;}
                                if let Some(size)=line.to_ascii_lowercase().strip_prefix("content-length:"){
                                    len=Some(size.trim().parse::<usize>().unwrap());
                                }
                            }
                            assert_eq!(len,Some(sent.len()));
                            let mut actual=vec![0;sent.len()];
                            input.read_exact(&mut actual).unwrap();
                            assert_eq!(actual,sent);
                            if replace {
                                let store=Store::open(home.path()).unwrap();
                                let mut latest=store.load().unwrap();
                                latest.discovery.pending[0].scope="replacement".into();
                                store.save(&latest).unwrap();
                            }
                            if status!=0 {
                                write!(socket,"HTTP/1.1 {status} Fixture\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",body.len()+extra).unwrap();
                                let _ = socket.write_all(body);
                            }
                        });
                let outcome = pass(
                    home.path(),
                    &AtomicBool::new(false),
                    cached,
                    false,
                    &mut None,
                    &mut false,
                );
                handle.join().unwrap();
                outcome
            })
        };
        let first = exchange(&mut cached, status, body, extra, replace);
        let after = Store::open(home.path()).unwrap().load().unwrap().discovery;
        if matches!(status, 401 | 403 | 413)
            || (status == 400 && body == br#"{"error":"invalid_request"}"#)
            || (status == 409 && body == br#"{"error":"run_not_active"}"#)
        {
            assert!(first.is_err() && cached.is_none());
            assert!(after.pending.is_empty() && after.completed_runs.is_empty());
            assert!(after.last_collected.is_none() && after.report_retry_after.is_none());
            return;
        }
        assert_eq!(
            after.pending.len(),
            1,
            "unconfirmed report removed for status {status}"
        );
        assert!(after.completed_runs.is_empty());
        if replace {
            assert!(after.report_retry_after.is_none());
            assert_eq!(after.pending[0].scope, "replacement");
            return;
        }
        assert!(first.is_err());
        assert_eq!(serde_json::to_vec(&after.pending[0]).unwrap(), sent);
        if status == 409 && body == br#"{"error":"discovery_capacity","message":"full"}"# {
            assert!(cached.is_some());
            assert!(!delivery_ready(&after, Timestamp::now()));
            return;
        }
        // Reopening the store and replaying exactly the same bytes must accept
        // either the first receipt or an acknowledgement after a lost reply.
        let ack: &[u8] = if status == 0 {
            br#"{"ok":true}"#
        } else {
            br#"{"duplicate":true,"ok":true}"#
        };
        exchange(&mut cached, 200, ack, 0, false).unwrap();
        let final_state = Store::open(home.path()).unwrap().load().unwrap().discovery;
        assert!(final_state.pending.is_empty());
        assert_eq!(final_state.completed_runs, [run]);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn report_receipt_requires_complete_success() {
        let mut oversized = br#"{"ok":true}"#.to_vec();
        oversized.resize(2049, b' ');
        for (status, body, extra) in [
            (200, &b""[..], 0),
            (200, br#"{"ok":true}"#, 5),
            (204, b"", 0),
            (200, oversized.as_slice(), 0),
            (200, br#"[true,true]"#, 0),
            (200, br#"{"ok":true,"duplicate":false}"#, 0),
            (400, br#"{"error":"unknown"}"#, 0),
            (302, br#"{"ok":true}"#, 0),
            (200, br#"{"ok":false}"#, 0),
            (200, br#"{"ok":true,"ok":true}"#, 0),
            (200, br#"{"ok":true,"duplicate":null}"#, 0),
            (200, br#"{"ok":true,"error":"unknown"}"#, 0),
            (200, br#"{"ok":"true"}"#, 0),
            (200, br#"{"ok":true}{}"#, 0),
            (200, b"\x89PNG\r\n\x1a\n", 0),
            (200, &[b' '; 2049], 0),
        ] {
            exercise_report_receipt(status, body, extra, false);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn report_receipt_preserves_unknown_conflicts() {
        for body in [
            &b""[..],
            br#"{"error":"unknown"}"#,
            br#"{"error":"discovery_capacity","error":"stale_snapshot"}"#,
        ] {
            exercise_report_receipt(409, body, 0, false);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn report_receipt_respects_authority_and_backoff() {
        for (status, body) in [
            (401, &b""[..]),
            (403, b""),
            (413, b""),
            (400, br#"{"error":"invalid_request"}"#),
            (409, br#"{"error":"run_not_active"}"#),
            (409, br#"{"error":"discovery_capacity","message":"full"}"#),
        ] {
            exercise_report_receipt(status, body, 0, false);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn report_receipt_survives_disconnect_and_temporary_failure() {
        for status in [0, 429, 500, 503] {
            exercise_report_receipt(status, b"", 0, false);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn report_receipt_cannot_consume_replaced_page() {
        for (status, body) in [
            (200, &br#"{"ok":true}"#[..]),
            (409, br#"{"error":"stale_snapshot"}"#),
            (409, br#"{"error":"discovery_capacity"}"#),
        ] {
            exercise_report_receipt(status, body, 0, true);
        }
    }
}
