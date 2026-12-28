//! Privileged cache journal. All authorization mutations are serialized and
//! written before a response can authorize a browser operation.
use crate::{
    Envelope, Result,
    browser_cache::{self as cache, Journal, Keys, Pin, Presence},
    cache_windows::{self as windows, Directory},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{fs::File, path::Path, time::{Duration, Instant}};
use zeroize::Zeroize;
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Stored {
    journal: Journal,
    keys: Keys,
    #[serde(default)]
    queue: crate::browser_broker::Queue,
}
pub struct Authority {
    stored: Stored,
    storage: Storage,
    storage_failed: bool,
    /// Labels of drafts the inspection rewrote, keyed by the rewritten text's digest
    /// (never the original): the submit only sees the masked text, which no longer
    /// carries what made it sensitive. In memory, short-lived, single-use.
    masked: Vec<Masked>,
    replay: authority_replay::ReplayState,
}
#[derive(Clone)]
struct Masked {
    key: String,
    /// Digests of its lines, so that a masked paste still lends its labels once laid out
    /// in a larger draft by the page's editor (real campaign 0.7.10: `labels=[]`).
    lines: Vec<String>,
    labels: Vec<Value>,
    dlp: Option<crate::shadow::dlp_transport::Trace>,
    verified_policy: Option<String>,
    receipt: String,
    requires_confirmation: bool,
    transformed: bool,
    confirmed: bool,
    owner: String,
    provider: String,
    at: Instant,
}
#[path = "authority_replay.rs"]
mod authority_replay;
pub(crate) use authority_replay::{Operation, Replayed};

const MASKED_ENTRIES: usize = 32;
const MASKED_LINES: usize = 256;
const MASKED_TTL: Duration = Duration::from_secs(600);
// Bound to the OS account, browser, service and policy revision: another account,
// browser or draft cannot lend its labels to a send.
fn masked_key(parsed: &crate::browser_broker::Parsed, revision: u64, text: &Value) -> String {
    cache::hash(json!([parsed.principal, parsed.request.tool, parsed.request.provider, parsed.request.upload, parsed.request.check_model.unwrap_or(false), parsed.request.model, parsed.request.observation.unwrap_or(false), revision, text]).to_string().as_bytes())
}
// Each non-blank line, its blanks collapsed (an editor splits paragraphs and may double the
// break between them), bound like the whole text. Digests only, never the line.
fn masked_lines(parsed: &crate::browser_broker::Parsed, revision: u64, text: &str) -> impl Iterator<Item = String> {
    text.lines()
        .map(|line| line.split_whitespace().collect::<Vec<_>>().join(" "))
        .filter(|line| !line.is_empty())
        .map(move |line| masked_key(parsed, revision, &json!(["line", line])))
}
enum Storage {
    Protected {
        directory: Directory,
        _public: Directory,
        _lock: File,
    },
    #[cfg(test)]
    Memory,
    #[cfg(test)]
    FaultedMemory,
}
use crate::cache_replay_authority::{Input as AgentState, matches as cache_matches};

/// What one browser request is answered under: the live agent policy, or the sealed copy
/// during grace, with the journal its events are admitted against.
struct Grant {
    mode: &'static str,
    response: Option<Value>,
    policy: crate::shadow::ShadowPolicy,
    document: Result<Value>,
    journal: Journal,
}

enum CacheSync {
    Current,
    Deferred,
    Refused,
}
pub fn channel(edition: &str) -> String {
    format!("browser-cache-{edition}")
}
fn edition_channel(edition: &str) -> &str {
    if edition == "commercial" {
        "commercial"
    } else {
        "browser"
    }
}
fn exchange_agent(edition: &str, request: &Value, timeout: Duration) -> Result<Value> {
    crate::ipc::exchange_agent(
        edition_channel(edition),
        edition,
        request,
        timeout,
    )
}
fn agent_state(response: Result<Value>) -> AgentState {
    crate::cache_replay_authority::classify(response.ok())
}
pub fn public_pin(edition: &str) -> Result<Pin> {
    let root = Directory::open(&windows::root(edition)?, false)?;
    let pin: Pin = serde_json::from_slice(&root.read("anchor.json", 4096)?)?;
    pin.validate()?;
    if pin.edition != edition {
        return Err("cache pin edition mismatch".into());
    }
    Ok(pin)
}
/// Installer-only setup after it established the directory and registry ACLs.
/// Missing files after initialization are refused, including during MSI repair.
pub fn initialize_msi(edition: &str, package: &Path, replace_foreign: bool) -> Result<()> {
    let bytes = crate::bootstrap::msi_provision(package)?;
    if serde_json::from_slice::<Value>(&bytes)? == json!({}) {
        // A generic update package carries no organization. The release anchor then
        // comes from the organization package Windows Installer keeps (SYSTEM-owned),
        // never from the agent-writable state.
        if crate::update::read_anchor(edition)?.is_none() {
            if let Some(provision) = previous_organization(edition)? {
                crate::update::write_anchor(edition, &crate::update::ReleaseAnchor {
                    update_public_key: provision.update_public_key.clone(),
                    server_url: provision.server_url.clone(),
                })?;
            }
        }
        if windows::initialized(edition, false)? {
            let pin = public_pin(edition)?;
            return initialize(edition, &pin.origin, &pin.organization_anchor, false);
        }
        if let Some(provision) = previous_organization(edition)? {
            return initialize(edition, &provision.server_url, &provision.policy_public_key, false);
        }
        // Upgrading a legacy generic package cannot manufacture an organization
        // anchor. Connected operation remains available; an organization MSI is
        // needed to provision this optional capability.
        eprintln!("Milvago browser cache requires an organization-provisioned MSI.");
        return Ok(());
    }
    initialize_provision(edition, &bytes, replace_foreign)
}

pub fn initialize_file(edition: &str, file: &Path, replace_foreign: bool) -> Result<()> {
    use std::io::Read;
    let mut bytes = Vec::new();
    File::open(file)?.take(16385).read_to_end(&mut bytes)?;
    if bytes.len() > 16384 {
        return Err("cache provisioning too large".into());
    }
    initialize_provision(edition, &bytes, replace_foreign)
}

fn initialize_provision(edition: &str, bytes: &[u8], replace_foreign: bool) -> Result<()> {
    let provision: crate::bootstrap::InstallerProvision = serde_json::from_slice(bytes)?;
    provision.validate(edition)?;
    if provision.edition != edition || provision.platform != "windows" {
        return Err("MSI cache identity mismatch".into());
    }
    // The applier's release trust follows the organization MSI the administrator
    // installs, never the agent-writable state. Pinned before the cache, which may
    // legitimately refuse a first installation for another organization.
    crate::update::write_anchor(edition, &crate::update::ReleaseAnchor {
        update_public_key: provision.update_public_key.clone(),
        server_url: provision.server_url.clone(),
    })?;
    initialize(edition, &provision.server_url, &provision.policy_public_key, replace_foreign)
}
/// `replace_foreign` is the installer's fresh-installation signal, as for the machine
/// identity: a pin of the *same* instance and organization is always kept, so
/// reinstalling never buys a new offline grace period. A pin left by an earlier,
/// since removed, installation for another instance or organization is replaced
/// only under this flag. Upgrades and repairs never pass it.
pub fn initialize(edition: &str, origin: &str, anchor: &str, replace_foreign: bool) -> Result<()> {
    let root = windows::root(edition)?;
    let public = Directory::open(&root, false)?;
    let private = Directory::open(&root.join("private"), true)?;
    let initialized = windows::initialized(edition, false)?;
    if initialized {
        let pin = public_pin(edition)?;
        if pin.origin == origin && pin.organization_anchor == anchor {
            // The running updater owns the mutable journal during MSI. Reinstallation
            // verifies only the immutable protected pin and never recreates state,
            // waits on its lock, or resets a lease while that process is alive.
            return Ok(());
        }
        if !replace_foreign {
            return Err("cache installation identity changed".into());
        }
        // The lock below is not waited on: a live updater still holding the old
        // cache makes this fail instead of replacing state under it. The new state
        // and pin overwrite the old files; a leftover snapshot of the old pin can
        // never decode against the new one.
        eprintln!("Milvago: the browser cache pinned to {} is replaced by this fresh installation.", pin.origin);
    }
    let _lock = private.lock()?;
    if !initialized && (root.join("anchor.json").exists() || root.join("private/state.bin").exists()) {
        return Err("orphan cache state refused".into());
    }
    // Set the non-transactional tombstone first. Interrupted initialization must
    // not look like a fresh installation capable of creating a new grace period.
    windows::initialized(edition, true)?;
    let keys = Keys::generate();
    let pin = Pin {
        installation: uuid::Uuid::new_v4().to_string(),
        edition: edition.into(),
        origin: origin.trim_end_matches('/').into(),
        organization_anchor: anchor.into(),
        signing_key: keys.public(),
    };
    let stored = Stored {
        journal: Journal::new(pin.clone())?,
        keys,
        queue: Default::default(),
    };
    persist(&private, &stored)?;
    public.write("anchor.json", &serde_json::to_vec(&pin)?)?;
    Ok(())
}
fn persist(directory: &Directory, stored: &Stored) -> Result<()> {
    stored.queue.validate()?;
    let queue_hash = cache::hash(&serde_json::to_vec(&stored.queue)?);
    let mut bytes = serde_json::to_vec(stored)?;
    let encrypted = crate::os_wrap(&bytes, true);
    bytes.zeroize();
    commit_snapshot(&encrypted?, |name, bytes| directory.write(name, bytes),
        || windows::save_epoch(&stored.journal, queue_hash))
}
// Stage and verify the encrypted state before advancing the non-rollbackable
// epoch. A failed final replacement leaves an exact recoverable committed copy.
fn commit_snapshot(
    encrypted: &[u8],
    mut write: impl FnMut(&str, &[u8]) -> Result<()>,
    commit_epoch: impl FnOnce() -> Result<()>,
) -> Result<()> {
    write("pending.bin", encrypted)?;
    commit_epoch()?;
    write("state.bin", encrypted)
}

fn decode_snapshot(encrypted: &[u8], pin: &Pin, epoch: &windows::Epoch) -> Result<Stored> {
    let mut bytes = crate::os_wrap(encrypted, false)?;
    let parsed = serde_json::from_slice::<Stored>(&bytes);
    bytes.zeroize();
    let mut stored = parsed?;
    if stored.journal.pin != *pin || stored.keys.public() != pin.signing_key {
        return Err("cache identity mismatch".into());
    }
    stored.queue.validate()?;
    epoch.apply(&mut stored.journal, &cache::hash(&serde_json::to_vec(&stored.queue)?))?;
    Ok(stored)
}

fn committed_snapshot(
    pin: &Pin,
    epoch: &windows::Epoch,
    mut read: impl FnMut(&str) -> Result<Vec<u8>>,
    legacy: impl FnOnce() -> Result<Vec<String>>,
) -> Result<(Stored, Option<Vec<u8>>)> {
    for name in ["state.bin", "pending.bin"] {
        if let Ok(bytes) = read(name) {
            if let Ok(stored) = decode_snapshot(&bytes, pin, epoch) {
                return Ok((stored, (name != "state.bin").then_some(bytes)));
            }
        }
    }
    // Up to 0.5.16, a failed atomic rename left a protected state.<UUID>.tmp.
    // Neither its name nor its timestamp grants authority: the current epoch,
    // exact queue hash, installation pin and signing key must all match.
    for name in legacy()? {
        if let Ok(bytes) = read(&name) {
            if let Ok(stored) = decode_snapshot(&bytes, pin, epoch) {
                return Ok((stored, Some(bytes)));
            }
        }
    }
    Err("cache has no state matching authorization journal".into())
}

impl Authority {
    pub fn open(edition: &str) -> Result<Self> {
        if !windows::initialized(edition, false)? {
            return Err("cache not provisioned".into());
        }
        let root = windows::root(edition)?;
        let public = Directory::open(&root, false)?;
        let pin: Pin = serde_json::from_slice(&public.read("anchor.json", 4096)?)?;
        pin.validate()?;
        if pin.edition != edition {
            return Err("cache edition mismatch".into());
        }
        let directory = Directory::open(&root.join("private"), true)?;
        let lock = directory.lock()?;
        let epoch = windows::read_epoch(edition)?;
        let (stored, recovered) = committed_snapshot(&pin, &epoch,
            |name| directory.read(name, 12 * 1024 * 1024 + crate::browser_broker::MAX_TRANSFER_FORMAT_BYTES as u64),
            || directory.legacy_snapshots())?;
        if let Some(encrypted) = recovered {
            directory.write("state.bin", &encrypted)?;
        }
        let mut authority=Self {
            stored,
            storage: Storage::Protected {
                directory,
                _public: public,
                _lock: lock,
            },
            storage_failed: false,
            masked: Vec::new(),
            replay: Default::default(),
        };
        authority.seal_inherited_transfers()?;
        Ok(authority)
    }
    fn save(&mut self) -> Result<()> {
        self.replay.dirty = true;
        if self.replay.staging {
            self.storage_failed = false;
            return self.stored.queue.validate();
        }
        // Retain the exact intended state on failure, including any learned
        // revocation or delivered receipt. A retry must never restore older state.
        let result = match &self.storage {
            Storage::Protected { directory, .. } => persist(directory, &self.stored),
            #[cfg(test)]
            Storage::Memory => self.stored.queue.validate(),
            #[cfg(test)]
            Storage::FaultedMemory => Err("synthetic cache persistence failure".into()),
        };
        self.storage_failed = result.is_err();
        if result.is_ok() { self.replay.dirty = false; }
        result
    }
    pub fn active(&self) -> bool {
        let j = &self.stored.journal;
        j.armed && j.deadline.is_some_and(|end| windows::tick() < end)
    }
    fn prepare_with(&mut self, request: &Value, exchange: &mut impl FnMut(&Value) -> Result<Value>, boot: &str) -> Result<Value> {
        if self.storage_failed { self.save()?; }
        if request["protocol"] != cache::PROTOCOL
            || request["op"] != "cache_prepare"
            || request["origin"] != self.stored.journal.pin.origin
            || request["organization_anchor"] != self.stored.journal.pin.organization_anchor {
            return Err("cache source identity refused".into());
        }
        let response = exchange(&json!({"op":"policy_v3"}))?;
        if response["ok"] != true {
            self.stored.journal.invalidate()?; self.save()?;
            return Err("agent refused cache".into());
        }
        self.prepare_response(request, &response, boot, windows::tick())
    }


    fn prepare_response(&mut self, request: &Value, response: &Value, boot: &str, tick: u64) -> Result<Value> {
        if request["protocol"] != cache::PROTOCOL
            || request["op"] != "cache_prepare"
            || request["origin"] != self.stored.journal.pin.origin
            || request["organization_anchor"] != self.stored.journal.pin.organization_anchor
        {
            return Err("cache source identity refused".into());
        }
        let policy=&request["policy"];
        let catalog: Envelope = serde_json::from_value(request["catalog"].clone())?;
        if response["cache_policy_hash"] != cache::source_hash(policy)?
            || response["cache_authorization_generation"] != request["authorization_generation"]
        {
            return Err("cache source changed during admission".into());
        }
        if let Err(error) = cache::prepare_source(
            &mut self.stored.journal,
            &self.stored.keys,
            policy,
            &catalog,
        ) {
            self.stored.journal.invalidate()?;
            self.save()?;
            return Err(error);
        }
        let document = cache::open(&self.stored.journal, &self.stored.keys)?;
        let policy: crate::shadow::ShadowPolicy =
            serde_json::from_value(document["policy"].clone())?;
        self.stored
            .queue
            .restrict(Some(&policy), self.stored.journal.generation);
        self.stored.journal.recovered(boot, tick)?;
        self.save()?;
        Ok(
            json!({"ok":true,"protocol":cache::PROTOCOL,"generation":self.stored.journal.generation}),
        )
    }
    fn browser_with(&mut self, parsed: &crate::browser_broker::Parsed,
        exchange: &mut impl FnMut(&Value) -> Result<Value>, boot: &str, deadline: Instant) -> Result<Value> {
        if self.storage_failed { self.save()?; }
        let outcome = self.answer_with(parsed, exchange, boot, windows::tick());
        let (mode, reply) = match outcome {
            Ok(answer) => answer,
            Err(_) => ("blocked", json!({"ok":false,"error":"control_unavailable"})),
        };
        let (mode, reply) = if Instant::now() >= deadline {
            ("blocked", json!({"ok":false,"error":"control_timeout"}))
        } else { (mode, reply) };
        // Signing and the final deadline check occur only after durable flush.
        Ok(json!({"mode":mode,"reply":reply}))
    }


    fn maintenance_with(&mut self, exchange: &mut impl FnMut(&Value) -> Result<Value>, boot: &str,
        expected:Option<&authority_replay::RowIdentity>) -> Result<()> {
        if self.storage_failed { self.save()?; }
        let state = agent_state(exchange(&json!({"op":"policy_v3"})));
        let AgentState::Authorized { response, policy } = state else {
            if matches!(state, AgentState::Refused) { let _ = self.refuse_agent()?; }
            return Ok(());
        };
        self.stored.queue.restrict(Some(&policy), self.stored.journal.generation);
        self.save()?;
        // A new row arriving after an empty snapshot has no owner gate. Likewise
        // a changed head needs a fresh ownership admission, never this old plan.
        if self.selected_row()?.as_ref()!=expected{return Ok(());}
        if self.stored.queue.len() != 0 {
            let _ = self.drain_one_with(exchange)?;
            return Ok(());
        }
        match self.sync_cache(&response, exchange, boot, windows::tick()) {
            CacheSync::Current => self.stored.journal.recovered(boot, windows::tick())?,
            CacheSync::Deferred => { self.stored.journal.armed = false; self.stored.journal.deadline = None; }
            CacheSync::Refused => { let _ = self.refuse_agent()?; return Ok(()); }
        }
        self.save()
    }

    pub fn maintenance_pending(&self) -> bool {
        self.storage_failed || self.stored.queue.len() != 0
    }
    fn drain_one_with(&mut self, exchange: &mut impl FnMut(&Value) -> Result<Value>) -> Result<bool> {
        // Maintenance transfers one row per lock acquisition. Every row remains
        // until the main agent's durable receipt has been observed.
            let event_sequence = self
                .stored
                .queue
                .pending
                .first()
                .map(|p| p.sequence)
                .unwrap_or(u64::MAX);
            let health_sequence = self
                .stored
                .queue
                .health
                .first()
                .map(|p| p.sequence)
                .unwrap_or(u64::MAX);
            if event_sequence == u64::MAX && health_sequence == u64::MAX {
                return Ok(false);
            }
            let health = health_sequence < event_sequence;
            let (packet, id) = if health {
                let pending = &self.stored.queue.health[0];
                (
                    json!({"op":"broker_event","installation":self.stored.journal.pin.installation,"sequence":pending.sequence,
                    "batch":pending.batch,"tool":pending.tool}),
                    pending.batch["id"].clone(),
                )
            } else {
                let pending = &self.stored.queue.pending[0];
                (
                    json!({"op":"broker_event","installation":self.stored.journal.pin.installation,"sequence":pending.sequence,"event":pending.event,"quota_principal":pending.principal}),
                    json!(pending.event.id),
                )
            };
            let response = exchange(&packet)?;
            if response["ok"] != true || response["durable"] != true || response["id"] != id {
                return Err("agent durable receipt absent".into());
            }
            if health {
                self.stored.queue.health.remove(0);
            } else {
                self.stored.queue.pending.remove(0);
            }
            self.save()?;
            Ok(true)
    }
    fn prepare_local_event(policy: &crate::shadow::ShadowPolicy, catalog_revision: u64,
        input: Value, trace: Option<crate::shadow::dlp_transport::Trace>,
        exchange: &mut impl FnMut(&Value) -> Result<Value>) -> Result<crate::shadow::ShadowEvent> {
        let answer=exchange(&json!({"op":"cache_local_event","policy":policy,
            "catalog_revision":catalog_revision,"input":input,"trace":trace}))?;
        Ok(serde_json::from_value(answer)?)
    }
    fn prepare_connected_event(
        &self,
        parsed: &crate::browser_broker::Parsed,
        response: &Value,
        exchange: &mut impl FnMut(&Value) -> Result<Value>,
    ) -> Result<crate::shadow::ShadowEvent> {
        let input = parsed.request.event.as_ref().ok_or("browser event absent")?;
        let answer = exchange(&json!({"op":"broker_prepare_event","event":input}))?;
        let provenance = &answer["provenance"];
        if answer["ok"] != true
            || provenance["policy_revision"] != response["policy"]["revision"]
            || provenance["policy_content_hash"] != response["cache_policy_content_hash"]
            || provenance["authorization_generation"] != response["cache_authorization_generation"]
            || provenance["catalog_revision"] != response["cache_catalog_revision"]
            || provenance["input_hash"] != cache::hash(&serde_json::to_vec(input)?)
        {
            return Err("prepared event authority changed".into());
        }
        Ok(serde_json::from_value(answer["event"].clone())?)
    }
    fn refuse_agent(&mut self) -> Result<(&'static str, Value)> {
        self.stored.journal.invalidate()?;
        self.stored
            .queue
            .restrict(None, self.stored.journal.generation);
        self.save()?;
        Ok(("blocked", json!({"ok":false,"error":"agent_refused"})))
    }
    fn sync_cache(
        &mut self,
        response: &Value,
        exchange: &mut impl FnMut(&Value) -> Result<Value>,
        boot: &str,
        tick: u64,
    ) -> CacheSync {
        if cache_matches(response, &self.stored.journal)
            && cache::open(&self.stored.journal, &self.stored.keys).is_ok()
        {
            return CacheSync::Current;
        }
        // Never change the generation while custody from the preceding live
        // policy is pending. Delivery first preserves both content and receipts.
        if self.stored.queue.len() != 0 {
            return CacheSync::Deferred;
        }
        let source = match exchange(&json!({"op":"broker_cache_source"})) {
            Ok(source) if source["ok"] == true => source,
            Ok(_) => return CacheSync::Refused,
            Err(_) => return CacheSync::Deferred,
        };
        match self.prepare_response(&source, response, boot, tick) {
            Ok(_) if cache_matches(response, &self.stored.journal) => CacheSync::Current,
            Ok(_) => CacheSync::Deferred,
            Err(error) if error.to_string() == "cache source changed during admission" => {
                CacheSync::Deferred
            }
            Err(_) => CacheSync::Refused,
        }
    }
    #[cfg(test)]
    fn answer_direct_with(&mut self, parsed: &crate::browser_broker::Parsed,
        exchange: &mut impl FnMut(&Value) -> Result<Value>, boot: &str, tick: u64) -> Result<(&'static str, Value)> {
        // Existing branch fixtures model agent IO only. Local inspection remains
        // real in them; coordinator tests exercise its out-of-lock suspension.
        self.answer_with(parsed, &mut |request: &Value| {
            if let Some(result) = authority_replay::local_work(request) { result }
            else { exchange(request) }
        }, boot, tick)
    }
    /// `None` is an explicit refusal by the agent.
    fn grant(
        &mut self,
        parsed: &crate::browser_broker::Parsed,
        exchange: &mut impl FnMut(&Value) -> Result<Value>,
        boot: &str,
        tick: u64,
    ) -> Result<Option<Grant>> {
        parsed.check_authority(&self.stored.journal)?;
        let mut document = cache::open(&self.stored.journal, &self.stored.keys);
        let state = agent_state(exchange(&json!({"op":"policy_v3","tool":parsed.request.tool})));
        let (mode, response, policy) = if let AgentState::Authorized { response, policy } = state {
            // Restriction and journal are persisted together, once: every request pays
            // one rewrite of the queue, not two.
            self.stored.queue.restrict(
                Some(&policy),
                self.stored.journal.generation,
            );
            if cache_matches(&response, &self.stored.journal)
                && cache::open(&self.stored.journal, &self.stored.keys).is_ok()
            {
                document = cache::open(&self.stored.journal, &self.stored.keys);
                self.stored.journal.recovered(boot, tick)?;
            } else {
                // A stale SYSTEM copy is repaired by maintenance. Connected
                // operation remains live, but this copy cannot arm later grace.
                self.stored.journal.armed = false;
                self.stored.journal.deadline = None;
            }
            self.save()?;
            if self.storage_failed {
                return Err("broker persistence unavailable".into());
            }
            ("connected", Some(response), policy)
        } else if matches!(state, AgentState::Unreachable) {
            if document.is_err() {
                self.stored.journal.invalidate()?;
                self.stored
                    .queue
                    .restrict(None, self.stored.journal.generation);
                self.save()?;
                return Err("cache invalid".into());
            }
            let remaining = self
                .stored
                .journal
                .remaining(boot, tick, Presence::Unreachable);
            self.save()?;
            remaining?;
            let policy: crate::shadow::ShadowPolicy = serde_json::from_value(
                document.as_ref().map_err(|_| "cache invalid")?["policy"].clone(),
            )?;
            ("grace", None, policy)
        } else {
            return Ok(None);
        };
        let mut admission_journal = self.stored.journal.clone();
        if let Some(response) = &response {
            admission_journal.policy_revision = policy.revision;
            admission_journal.catalog_revision = response["cache_catalog_revision"]
                .as_u64()
                .ok_or("agent catalog revision absent")?;
        }
        Ok(Some(Grant { mode, response, policy, document, journal: admission_journal }))
    }
    fn answer_with(
        &mut self,
        parsed: &crate::browser_broker::Parsed,
        exchange: &mut impl FnMut(&Value) -> Result<Value>,
        boot: &str,
        tick: u64,
    ) -> Result<(&'static str, Value)> {
        let Some(grant) = self.grant(parsed, exchange, boot, tick)? else {
            return self.refuse_agent();
        };
        let reply = match parsed.request.op.as_str() {
            "browser_policy" => match &grant.response {
                Some(r) => json!({"ok":true,"policy":r["policy"],"online":r["online"],"restoration":true}),
                None => json!({"ok":true,"policy":crate::native::browser_policy(&grant.policy),"online":false,"restoration":true}),
            },
            // Common policy/clock/revocation checks and queue maintenance above
            // still apply. This lookup itself performs no admission or inspection.
            "browser_receipt" => self.stored.queue.receipt(&self.stored.journal, parsed)?,
            "browser_complete" => self.complete_event(parsed, exchange)?,
            "browser_submit" => self.submit(parsed, &grant, exchange)?,
            "browser_inspect" => self.inspect_draft(parsed, &grant, exchange)?,
            "browser_confirm" => self.confirm_draft(parsed, &grant),
            "browser_cancelled" => self.cancel_draft(parsed, &grant, exchange)?,
            "browser_catalog" => self.catalog(parsed, &grant, exchange)?,
            "browser_health" => self.admit_health(parsed, &grant)?,
            "browser_event" => self.admit_event(parsed, &grant, exchange)?,
            _ => return Err("browser operation refused".into()),
        };
        Ok((grant.mode, reply))
    }
    /// A completion goes where its event still is. One awaiting delivery is
    /// completed here, so an outage loses nothing and nothing extra travels;
    /// one already handed to the agent is completed there. A delivery identity
    /// this account never used designates neither, and is dropped.
    fn complete_event(&mut self, parsed: &crate::browser_broker::Parsed,
        exchange: &mut impl FnMut(&Value) -> Result<Value>) -> Result<Value> {
        let mut completion = crate::shadow::ShadowCompletion::parse_for(
            uuid::Uuid::nil(),
            parsed
                .request
                .completion
                .as_ref()
                .ok_or("completion absent")?,
        )?;
        let Some(id) = self.stored.queue.completed(&self.stored.journal, parsed)? else {
            return Ok(json!({"ok":true,"applied":false}));
        };
        self.stored.queue.bind_completion(&self.stored.journal, parsed, id, &mut completion)?;
        // An attempted handoff may already be durable remotely even when
        // its ACK was lost. Never promise enrichment or forward it early.
        if self.stored.queue.pending.iter().any(|pending|pending.event.id==id&&(pending.principal.is_empty()||pending.transfer_started)) {
            return Ok(json!({"ok":true,"applied":false}));
        }
        if self.stored.queue.complete(&completion) {
            self.save()?;
            return Ok(json!({"ok":true,"applied":true}));
        }
        // A local capacity refusal does not transfer ownership. The
        // receiver may otherwise accept enrichment before seeing the event.
        if self.stored.queue.pending.iter().any(|pending|pending.event.id==id) {
            return Ok(json!({"ok":true,"applied":false}));
        }
        // The agent already holds the event. Failing to reach it costs the
        // enrichment, never the event: the completion is simply not placed.
        let answer = exchange(&json!({"op":"broker_complete","completion":completion}));
        Ok(json!({"ok":true,"applied":answer.is_ok_and(|a| a["ok"] == true && a["applied"] == true)}))
    }
    fn inspect_submission(&self, parsed: &crate::browser_broker::Parsed, grant: &Grant, request: &mut Value,
        exchange: &mut impl FnMut(&Value) -> Result<Value>) -> Result<Value> {
        let policy = &grant.policy;
        let key=masked_key(parsed,policy.revision,&request["text"]);
        let fingerprint=policy.config["dlp_fingerprint"].as_str().or_else(||policy.config["dlp_control"]["fingerprint"].as_str());
        // Exact bytes already passed final verification in this policy and
        // context. Reuse only privileged custody, never a page-supplied marker.
        let sealed=self.masked.iter().find(|m|m.key==key&&m.confirmed&&(!m.requires_confirmation||Some(m.receipt.as_str())==parsed.request.approval_id.as_deref())&&m.verified_policy.as_deref().is_some()&&m.verified_policy.as_deref()==fingerprint);
        if let Some(sealed)=sealed {
            let mut answer=json!({"ok":true,"action":"observe","text":request["text"],"labels":sealed.labels});
            if let Some(trace)=&sealed.dlp {answer["dlp"]=serde_json::to_value(&trace.decisions)?;answer["dlp_fingerprint"]=json!(trace.fingerprint);}
            return Ok(answer);
        }
        let Some(response) = &grant.response else {
            return exchange(&json!({"op":"cache_local_inspect","policy":policy,"request":request}));
        };
        request["op"] = json!("broker_inspect");
        let answer = exchange(request)?;
        if answer["ok"] != true || answer["policy_content_hash"] != response["cache_policy_content_hash"] {
            return Err("inspection policy changed".into());
        }
        Ok(answer["inspection"].clone())
    }
    /// Takes the reviewed texts this draft carries, single-use.
    fn take_masked(&mut self, parsed: &crate::browser_broker::Parsed, revision: u64, text: &Value) -> Vec<Masked> {
        let key = masked_key(parsed, revision, text);
        self.masked.retain(|m| m.at.elapsed() < MASKED_TTL);
        let mut lent = Vec::new();
        if let Some(found) = self.masked.iter().position(|m| m.key == key && m.confirmed && (!m.requires_confirmation || Some(m.receipt.as_str())==parsed.request.approval_id.as_deref())) {
            lent.push(self.masked.remove(found));
        }
        // Then every masked text whose lines all appear in this draft: a paste reviewed
        // apart, sent with or without words around it.
        let sent: std::collections::HashSet<String> =
            masked_lines(parsed, revision, text.as_str().unwrap_or("")).collect();
        while let Some(found) = self.masked.iter().position(|m| m.confirmed && !m.requires_confirmation && !m.lines.is_empty() && m.lines.iter().all(|line| sent.contains(line))) {
            lent.push(self.masked.remove(found));
        }
        lent
    }
    fn submit(&mut self, parsed: &crate::browser_broker::Parsed, grant: &Grant,
        exchange: &mut impl FnMut(&Value) -> Result<Value>) -> Result<Value> {
        let policy = &grant.policy;
        let mut request = parsed.request.inspection();
        self.masked.retain(|m|m.at.elapsed()<MASKED_TTL);
        let mut reply = self.inspect_submission(parsed, grant, &mut request, exchange)?;
        // A transformed/reviewed text requires the person to decide again and
        // send a new request. It can never inherit authorization for the old body.
        if reply["ok"] != true
            || reply["action"] != "observe"
            || reply["text"] != request["text"]
        {
            return Ok(reply);
        }
        let lent = self.take_masked(parsed, policy.revision, &request["text"]);
        let mut dlp=crate::shadow::dlp_transport::Trace::inspection(&reply,&request["text"]);
        let transformed=lent.iter().any(|m|m.transformed);
        if !lent.is_empty() {
            lend_masked(&mut reply, &mut dlp, lent);
        }
        if let Some(trace)=&mut dlp {if trace.action=="review" {trace.action=if transformed {"transform"}else{"observe"}.into();}}
        let required = policy.config["collection"]["enabled"] == true || dlp.is_some();
        reply["recording_required"] = json!(required);
        reply["recorded"] = json!(false);
        if required {
            self.record_submission(parsed, grant, &request, &mut reply, dlp, exchange)?;
        }
        Ok(reply)
    }
    fn record_submission(&mut self, parsed: &crate::browser_broker::Parsed, grant: &Grant, request: &Value,
        reply: &mut Value, dlp: Option<crate::shadow::dlp_transport::Trace>,
        exchange: &mut impl FnMut(&Value) -> Result<Value>) -> Result<()> {
        let policy = &grant.policy;
        let mut custody = parsed.clone();
        let event = custody
            .request
            .event
            .as_mut()
            .ok_or("submission event absent")?;
        let object = event.as_object_mut().ok_or("submission event invalid")?;
        object.insert("kind".into(), json!("prompt"));
        object.insert("source".into(), json!("browser"));
        object.insert("provider".into(), request["provider"].clone());
        object.insert("tool".into(), request["tool"].clone());
        object.insert("action".into(), json!("observed"));
        object.insert("labels".into(), reply["labels"].clone());
        object.insert(
            "characters".into(),
            json!(
                request["text"]
                    .as_str()
                    .ok_or("submission text absent")?
                    .chars()
                    .count()
            ),
        );
        object.insert("prompt".into(), request["text"].clone());
        object.remove("response");
        self.stored
            .queue
            .restrict(Some(policy), self.stored.journal.generation);
        let id = if let Some(trace) = dlp {
            let prepared=Self::prepare_local_event(policy,self.stored.journal.catalog_revision,event.clone(),Some(trace),exchange)?;
            self.stored.queue.admit_prepared(&grant.journal,&grant.policy,&custody,prepared)?
        } else if let Some(response) = &grant.response {
            let prepared = self.prepare_connected_event(&custody, response, exchange)?;
            self.stored.queue.admit_prepared(&grant.journal, &grant.policy, &custody, prepared)?
        } else {
            {
                let input=custody.request.event.clone().ok_or("submission event absent")?;
                let prepared=Self::prepare_local_event(policy,grant.journal.catalog_revision,input,None,exchange)?;
                self.stored.queue.admit_prepared(&grant.journal,&grant.policy,&custody,prepared)?
            }
        };
        self.save()?;
        reply["id"] = json!(id);
        reply["delivery_id"] = json!(parsed.request.delivery_id);
        reply["durable"] = json!(true);
        reply["recorded"] = json!(true);
        if self.storage_failed {
            return Err("submission custody unavailable".into());
        }
        Ok(())
    }
    fn inspect_draft(&mut self, parsed: &crate::browser_broker::Parsed, grant: &Grant,
        exchange: &mut impl FnMut(&Value) -> Result<Value>) -> Result<Value> {
        // Pending prompts only: informational health batches never refuse one.
        if self.stored.queue.pending.len() >= crate::browser_broker::MAX_EVENTS {
            return Err("browser queue full".into());
        }
        let request = parsed.request.inspection();
        let mut reply = if grant.response.is_some() {
            exchange(&request)?
        } else {
            exchange(&json!({"op":"cache_local_inspect","policy":grant.policy,"request":request}))?
        };
        self.hold_masked(parsed, &grant.policy, &request, &mut reply);
        if reply["action"]=="block" && request["observation"]!=true {
            self.record_blocked(parsed, grant, &request, &mut reply, exchange)?;
        }
        Ok(reply)
    }
    /// Keeps the labels of a text the inspection rewrote, for the submit that carries it.
    fn hold_masked(&mut self, parsed: &crate::browser_broker::Parsed, policy: &crate::shadow::ShadowPolicy,
        request: &Value, reply: &mut Value) {
        if let Some(labels) = reply["labels"].as_array().filter(|labels| {
            reply["ok"] == true && request["observation"]!=true && (!labels.is_empty() || reply["dlp"].as_array().is_some_and(|d|!d.is_empty()) || policy.version>=4) && reply["text"].is_string() && (reply["text"] != request["text"] || reply["confirmation"]==true)
        }) {
            self.masked.retain(|m| m.at.elapsed() < MASKED_TTL);
            if self.masked.len() >= MASKED_ENTRIES {
                self.masked.remove(0);
            }
            let labels = labels.iter().take(16).cloned().collect();
            let text = reply["text"].as_str().unwrap_or("");
            let lines = if reply["confirmation"]==true {vec![]}else{masked_lines(parsed, policy.revision, text).take(MASKED_LINES).collect()};
            let receipt=uuid::Uuid::new_v4().to_string();
            reply["dlp_receipt"]=json!(receipt);
            let verified_policy=if policy.version>=4 {policy.config["dlp_fingerprint"].as_str().or_else(||policy.config["dlp_control"]["fingerprint"].as_str()).map(str::to_owned)}else{None};
            self.masked.push(Masked { transformed:reply["text"]!=request["text"],requires_confirmation:reply["confirmation"]==true,confirmed:reply["confirmation"]!=true,verified_policy,receipt,owner:cache::hash(json!([parsed.principal,parsed.request.tool]).to_string().as_bytes()),provider:request["provider"].as_str().unwrap_or("").into(),key: masked_key(parsed, policy.revision, &reply["text"]), lines, labels, dlp:crate::shadow::dlp_transport::Trace::inspection(reply,&request["text"]), at: Instant::now() });
        }
    }
    fn record_blocked(&mut self, parsed: &crate::browser_broker::Parsed, grant: &Grant, request: &Value,
        reply: &mut Value, exchange: &mut impl FnMut(&Value) -> Result<Value>) -> Result<()> {
        if let Some(trace)=crate::shadow::dlp_transport::Trace::inspection(reply,&request["text"]) {
            let input=json!({"source":"browser","tool":parsed.request.tool,"provider":request["provider"],"kind":"prompt","action":"blocked","characters":request["text"].as_str().unwrap_or("").chars().count(),"labels":reply["labels"],"prompt":request["text"]});
            let mut custody=parsed.clone();
            custody.request.op="browser_event".into();
            custody.request.delivery_id=Some(uuid::Uuid::new_v4().to_string());
            custody.request.event=Some(input.clone());
            let event=Self::prepare_local_event(&grant.policy,self.stored.journal.catalog_revision,input,Some(trace),exchange)?;
            let id=self.stored.queue.admit_prepared(&grant.journal,&grant.policy,&custody,event)?;
            self.save()?;
            reply["dlp_recorded"]=json!(true);
            reply["id"]=json!(id);
        }
        Ok(())
    }
    fn confirm_draft(&mut self, parsed: &crate::browser_broker::Parsed, grant: &Grant) -> Value {
        let policy = &grant.policy;
        let owner=cache::hash(json!([parsed.principal,parsed.request.tool]).to_string().as_bytes());
        self.masked.retain(|m|m.at.elapsed()<MASKED_TTL);
        // Connected responses carry the redacted browser projection; grace
        // uses the complete signed policy. Bind both to the same fingerprint.
        let Some(fingerprint)=policy.config["dlp_fingerprint"].as_str().or_else(||policy.config["dlp_control"]["fingerprint"].as_str()) else {return json!({"ok":true,"applied":false});};
        let Some(pending)=self.masked.iter_mut().find(|m|m.owner==owner&&Some(m.receipt.as_str())==parsed.request.delivery_id.as_deref()&&m.verified_policy.as_deref()==Some(fingerprint)) else {return json!({"ok":true,"applied":false});};
        if !pending.requires_confirmation||pending.confirmed{return json!({"ok":true,"applied":false});}
        pending.confirmed=true;
        json!({"ok":true,"applied":true})
    }
    fn cancel_draft(&mut self, parsed: &crate::browser_broker::Parsed, grant: &Grant,
        exchange: &mut impl FnMut(&Value) -> Result<Value>) -> Result<Value> {
        let owner=cache::hash(json!([parsed.principal,parsed.request.tool]).to_string().as_bytes());
        self.masked.retain(|m|m.at.elapsed()<MASKED_TTL);
        let Some(index)=self.masked.iter().position(|m|m.owner==owner&&Some(m.receipt.as_str())==parsed.request.delivery_id.as_deref()) else {return Ok(json!({"ok":true,"applied":false}));};
        let pending=self.masked.remove(index);
        let Some(mut trace)=pending.dlp else {return Ok(json!({"ok":true,"applied":false}));};
        trace.delivery="cancelled".into();
        for decision in &mut trace.decisions {if decision.outcome=="prepared" {decision.outcome="cancelled".into();}}
        let input=json!({"source":"browser","tool":parsed.request.tool,"provider":pending.provider,"kind":"prompt","action":"observed","characters":0,"characters_known":false,"labels":pending.labels});
        let mut custody=parsed.clone();custody.request.op="browser_event".into();custody.request.event=Some(input.clone());
        let event=Self::prepare_local_event(&grant.policy,self.stored.journal.catalog_revision,input,Some(trace),exchange)?;
        let id=self.stored.queue.admit_prepared(&grant.journal,&grant.policy,&custody,event)?;self.save()?;
        Ok(json!({"ok":true,"applied":true,"id":id}))
    }
    fn catalog(&self, parsed: &crate::browser_broker::Parsed, grant: &Grant,
        exchange: &mut impl FnMut(&Value) -> Result<Value>) -> Result<Value> {
        let mut reply = if grant.response.is_some() {
            exchange(&json!({"op":"catalog","tool":parsed.request.tool}))?
        } else {
            let document = grant.document.as_ref().map_err(|_| "cache invalid")?;
            json!({"ok":true,"catalog":document["catalog"],"revision":self.stored.journal.catalog_revision,
                "expires_at":milvago_browser_agent::Timestamp::now()+time::Duration::minutes(5),"catalog_state":"ok","excluded_domains":document["excluded_domains"]})
        };
        if let Some(catalog) = reply["catalog"].as_object_mut() {
            catalog.remove("native_tools");
        }
        Ok(reply)
    }
    fn admit_health(&mut self, parsed: &crate::browser_broker::Parsed, grant: &Grant) -> Result<Value> {
        self.stored
            .queue
            .restrict(Some(&grant.policy), self.stored.journal.generation);
        self.stored
            .queue
            .admit_health(&grant.journal, &grant.policy, parsed)?;
        self.save()?;
        if self.storage_failed {
            return Err("browser custody failed".into());
        }
        Ok(json!({"ok":true,"durable":true,"accepted_health_ids":[parsed.request.batch.as_ref().ok_or("health absent")?["id"]]}))
    }
    fn admit_event(&mut self, parsed: &crate::browser_broker::Parsed, grant: &Grant,
        exchange: &mut impl FnMut(&Value) -> Result<Value>) -> Result<Value> {
        self.stored
            .queue
            .restrict(Some(&grant.policy), self.stored.journal.generation);
        let id = if let Some(response) = &grant.response {
            let prepared = self.prepare_connected_event(parsed, response, exchange)?;
            self.stored.queue.admit_prepared(&grant.journal, &grant.policy, parsed, prepared)?
        } else {
            {
                let input=parsed.request.event.clone().ok_or("browser event absent")?;
                let prepared=Self::prepare_local_event(&grant.policy,grant.journal.catalog_revision,input,None,exchange)?;
                self.stored.queue.admit_prepared(&grant.journal,&grant.policy,parsed,prepared)?
            }
        };
        self.save()?;
        if self.storage_failed {
            return Err("browser custody failed".into());
        }
        Ok(json!({"ok":true,"id":id,"delivery_id":parsed.request.delivery_id,"durable":true}))
    }
}

/// Merges the labels and traces of the texts a draft carries into its own reply.
fn lend_masked(reply: &mut Value, dlp: &mut Option<crate::shadow::dlp_transport::Trace>, lent: Vec<Masked>) {
    for masked in &lent {
        if let Some(trace)=masked.dlp.clone() {
            if let Some(current)=dlp {current.merge(trace);} else {*dlp=Some(trace);}
        }
    }
    let mut merged = reply["labels"].as_array().cloned().unwrap_or_default();
    for label in lent.into_iter().flat_map(|m| m.labels) {
        if !merged.contains(&label) {
            merged.push(label);
        }
    }
    reply["labels"] = json!(merged);
}

/// Best-effort preparation does not affect connected operation with old updater.
/// Called on every watch pass, including failures, so revocation cannot depend on
/// browser activity. The service itself verifies the live policy response.
pub fn prepare_home(home: &Path, edition: &str) -> Result<()> {
    let state = { crate::Store::open(home)?.load()? };
    static PREPARED: std::sync::Mutex<Option<(String, String)>> = std::sync::Mutex::new(None);
    let source=cache::source(&state)?;
    let policy_value = state
        .shadow_policy
        .as_ref()
        .and_then(|e| {
            use base64::Engine;
            base64::engine::general_purpose::STANDARD
                .decode(&e.payload)
                .ok()
        })
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        .unwrap_or(Value::Null);
    let fingerprint = cache::hash(&serde_json::to_vec(
        &json!({"edition":edition,"origin":state.server_url,
        "anchor":state.public_key,"revision":state.shadow_revision,"generation":state.authorization_generation,
        "hybrid":source.get("hybrid").map(|_|cache::source_hash(&source)).transpose()?,
        "config":policy_value["config"],"capabilities":policy_value["capabilities"],
        "catalog_revision":state.detection.revision,"catalog_hash":state.detection.content_hash}),
    )?);
    if PREPARED
        .lock()
        .map_err(|_| "cache preparation unavailable")?
        .as_ref()
        .is_some_and(|p| p.0 == edition && p.1 == fingerprint)
    {
        return Ok(());
    }
    let request = json!({"protocol":cache::PROTOCOL,"op":"cache_prepare","origin":state.server_url.trim_end_matches('/'),
        "organization_anchor":state.public_key,"authorization_generation":state.authorization_generation,
        "policy":source,"catalog":state.detection.envelope});
    crate::update::wake_applier(edition)?;
    let response = crate::ipc::exchange_timeout(
        &crate::update::applier_channel(edition),
        crate::ipc::Access::UpdateAgent,
        &request,
        Duration::from_secs(3),
    )?;
    if response["ok"] != true {
        return Err("cache preparation unavailable".into());
    }
    *PREPARED
        .lock()
        .map_err(|_| "cache preparation unavailable")? = Some((edition.into(), fingerprint));
    Ok(())
}

#[link(name = "msi")]
unsafe extern "system" {
    fn MsiEnumRelatedProductsW(
        upgrade: *const u16,
        reserved: u32,
        index: u32,
        product: *mut u16,
    ) -> u32;
    fn MsiGetProductInfoW(
        product: *const u16,
        property: *const u16,
        value: *mut u16,
        length: *mut u32,
    ) -> u32;
}
fn previous_organization(edition: &str) -> Result<Option<crate::bootstrap::InstallerProvision>> {
    let upgrade = match edition {
        "community" => "{7B1E2C90-6F4A-4D2B-9E3C-1A2B3C4D5E6F}",
        "commercial" => "{8C2F3DA1-7A5B-4E3C-8F4D-2B3C4D5E6F70}",
        _ => return Err("invalid MSI family".into()),
    };
    let upgrade: Vec<_> = upgrade.encode_utf16().chain(Some(0)).collect();
    let property: Vec<_> = "LocalPackage".encode_utf16().chain(Some(0)).collect();
    let installer =
        std::path::PathBuf::from(std::env::var_os("WINDIR").ok_or("Windows directory absent")?)
            .join("Installer");
    let directory = Directory::installed(&installer)?;
    let mut found: Option<crate::bootstrap::InstallerProvision> = None;
    for index in 0..64 {
        let mut product = [0u16; 39];
        let code =
            unsafe { MsiEnumRelatedProductsW(upgrade.as_ptr(), 0, index, product.as_mut_ptr()) };
        if code == 259 {
            return Ok(found);
        }
        if code != 0 {
            return Err("installed MSI family unavailable".into());
        }
        let mut local = vec![0u16; 32768];
        let mut length = local.len() as u32;
        if unsafe {
            MsiGetProductInfoW(
                product.as_ptr(),
                property.as_ptr(),
                local.as_mut_ptr(),
                &mut length,
            )
        } != 0
        {
            return Err("installed MSI cache unavailable".into());
        }
        let path = std::path::PathBuf::from(String::from_utf16(&local[..length as usize])?);
        if !path.parent().is_some_and(|p| {
            p.as_os_str()
                .to_string_lossy()
                .eq_ignore_ascii_case(&installer.as_os_str().to_string_lossy())
        }) {
            return Err("installed MSI path outside protected cache".into());
        }
        let _file =
            directory.hold_file(path.file_name().ok_or("installed MSI filename absent")?)?;
        let bytes = crate::bootstrap::msi_provision(&path)?;
        if serde_json::from_slice::<Value>(&bytes)? == json!({}) {
            continue;
        }
        let provision: crate::bootstrap::InstallerProvision = serde_json::from_slice(&bytes)?;
        if provision.edition != edition || provision.platform != "windows" {
            return Err("installed MSI identity mismatch".into());
        }
        if found.as_ref().is_some_and(|p| {
            p.server_url != provision.server_url
                || p.policy_public_key != provision.policy_public_key
        }) {
            return Err("ambiguous installed organization anchors".into());
        }
        found = Some(provision);
    }
    Err("installed MSI family exceeds bound".into())
}

#[cfg(test)]
#[path = "cache_service_tests.rs"]
mod recovery_tests;
