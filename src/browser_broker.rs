//! Bounded browser requests and durable, browser-only event custody.
//! No operation exposes the cache, its encryption key, or arbitrary signing.
use crate::{
    Result,
    browser_cache::{self as cache, Journal, Keys},
    shadow::{ShadowCompletion, ShadowEvent, ShadowPolicy},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub const PROTOCOL: u32 = 2;
pub fn capabilities() -> Value {
    json!({"version":env!("CARGO_PKG_VERSION"),"edition":crate::extension_update::EDITION,
    "browser_protocol":PROTOCOL,"model_control":cfg!(feature="model-control"),
    "browser_identity":crate::native::browser_identity()})
}
pub const MAX_EVENTS: usize = 1000;
pub const MAX_BYTES: usize = 8 * 1024 * 1024;
// Only the actual serialized true markers receive this bounded format allowance.
const TRANSFER_MARKER_BYTES:usize = br#","transfer_started":true"#.len();
pub(crate) const MAX_TRANSFER_FORMAT_BYTES:usize=MAX_EVENTS*TRANSFER_MARKER_BYTES;
fn transfer_not_started(value:&bool)->bool{!*value}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Wrapper {
    protocol: u32,
    op: String,
    body: String,
    #[serde(default)]
    caller: Value,
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub protocol: u32,
    pub op: String,
    pub challenge: String,
    pub tool: String,
    #[serde(default)]
    pub expected_authority: Option<String>,
    #[serde(default)]
    pub provider: Option<String>,
    #[serde(default)]
    pub text: Option<String>,
    #[serde(default)]
    pub upload: Option<bool>,
    #[serde(default)]
    pub check_model: Option<bool>,
    #[serde(default)]
    pub observation: Option<bool>,
    #[serde(default)]
    pub restoration: Option<Value>,
    #[serde(default)]
    pub platform_id: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub event: Option<Value>,
    #[serde(default)]
    pub delivery_id: Option<String>,
    #[serde(default)]
    pub approval_id: Option<String>,
    #[serde(default)]
    pub batch: Option<Value>,
    #[serde(default)]
    pub completion: Option<Value>,
}
#[derive(Clone)]
pub struct Parsed {
    pub request: Request,
    pub hash: String,
    pub user: String,
    pub principal: String,
}
/// Whether an operation is unknown, carries a field of another one or lacks its own.
fn operation_fields_refused(request: &Request) -> bool {
    let inspect = matches!(request.op.as_str(), "browser_inspect" | "browser_submit");
    let event = matches!(request.op.as_str(), "browser_event" | "browser_submit");
    let health = request.op == "browser_health";
    let receipt = request.op == "browser_receipt";
    let complete = request.op == "browser_complete";
    let cancelled=matches!(request.op.as_str(),"browser_cancelled"|"browser_confirm");
    !matches!(
        request.op.as_str(),
        "browser_policy"
            | "browser_inspect"
            | "browser_event"
            | "browser_catalog"
            | "browser_health"
            | "browser_submit"
            | "browser_receipt"
            | "browser_complete"
            | "browser_cancelled"
            | "browser_confirm"
    ) || (complete != request.completion.is_some())
        || (!inspect
        && (request.provider.is_some()
            || request.text.is_some()
            || request.upload.is_some()
            || request.check_model.is_some()
            || request.observation.is_some()
            || request.model.is_some()
            || request.platform_id.is_some()))
        || ((!event && request.event.is_some())
            || (!event && !receipt && !complete && !cancelled && request.delivery_id.is_some()))
        || (health != request.batch.is_some())
}
fn delivery_identity(request: &Request) -> Result<()> {
    uuid::Uuid::parse_str(
        request
            .delivery_id
            .as_deref()
            .ok_or("delivery identity missing")?,
    )?;
    Ok(())
}
fn check_receipt(request: &Request, fields: &Value) -> Result<()> {
    if fields
        .as_object()
        .ok_or("browser receipt fields refused")?
        .keys()
        .any(|k| {
            !matches!(
                k.as_str(),
                "protocol" | "op" | "challenge" | "tool" | "delivery_id" | "expected_authority"
            )
        })
    {
        return Err("browser receipt fields refused".into());
    }
    delivery_identity(request)
}
fn check_inspection(request: &Request) -> Result<()> {
    if !request.provider.as_deref().is_some_and(crate::domain_ok)
        || request.text.as_ref().is_none_or(|s| s.len() > 32 * 1024)
        || request.upload.is_none()
        || request.model.as_ref().is_some_and(|s| s.len() > 200)
        || request.platform_id.as_ref().is_some_and(|s| s.len() > 80)
    {
        return Err("browser inspection fields refused".into());
    }
    #[cfg(not(feature = "model-control"))]
    if request.check_model == Some(true) || request.model.is_some() {
        return Err("model control unavailable".into());
    }
    Ok(())
}
fn check_event(request: &Request) -> Result<()> {
    delivery_identity(request)?;
    if request
        .event
        .as_ref()
        .is_none_or(|e| !e.is_object() || e["tool"] != request.tool)
    {
        return Err("browser event fields refused".into());
    }
    Ok(())
}
fn decode(value: &Value) -> Result<(Request, String, Value)> {
    let wrapper: Wrapper = serde_json::from_value(value.clone())?;
    if wrapper.protocol != PROTOCOL
        || wrapper.op != "browser_request"
        || wrapper.body.len() > 512 * 1024
    {
        return Err("browser protocol refused".into());
    }
    let raw = STANDARD.decode(&wrapper.body)?;
    let request: Request = serde_json::from_slice(&raw)?;
    let fields: Value = serde_json::from_slice(&raw)?;
    if fields.get("expected_authority").is_some()
        && request.expected_authority.as_ref().is_none_or(|s| {
            s.len() != 64
                || !s
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
    {
        return Err("browser expected authority invalid".into());
    }
    if request.protocol != PROTOCOL
        || STANDARD.decode(&request.challenge)?.len() != 32
        || !crate::shadow::BROWSER_CONTROL_TOOLS.contains(&request.tool.as_str())
    {
        return Err("browser request identity refused".into());
    }
    if operation_fields_refused(&request) {
        return Err("browser operation fields refused".into());
    }
    let op = request.op.as_str();
    if matches!(op, "browser_receipt" | "browser_cancelled" | "browser_confirm") {
        check_receipt(&request, &fields)?;
    }
    if let Some(id)=&request.approval_id {
        if request.op!="browser_submit"||uuid::Uuid::parse_str(id).is_err(){return Err("confirmation identity refused".into());}
    }
    if op == "browser_complete" {
        // A completion names the send it enriches, and says nothing else: it carries
        // no event, no text and no decision.
        delivery_identity(&request)?;
    }
    // Values go back to a draft being checked, never with an answer or a submission.
    if request.restoration.is_some() && (op != "browser_inspect" || request.observation == Some(true)) {
        return Err("browser restoration refused".into());
    }
    if matches!(op, "browser_inspect" | "browser_submit") {
        check_inspection(&request)?;
    }
    if matches!(op, "browser_event" | "browser_submit") {
        check_event(&request)?;
    }
    Ok((request, cache::hash(&raw), wrapper.caller))
}

/// Decode a protocol 2 frame at the macOS transport boundary, before any
/// caller fields are added. The peer must come from the accepted socket.
/// This does not authorize an operation or replace policy validation.
#[cfg(target_os = "macos")]
pub fn parse_macos(
    value: &Value,
    peer: &std::os::unix::net::UnixStream,
    pin: &cache::Pin,
) -> Result<Parsed> {
    let parsed = macos_peer(value, peer)?;
    check_macos_pin(&parsed, pin)?;
    Ok(parsed)
}

#[cfg(target_os = "macos")]
fn macos_peer(value: &Value, peer: &std::os::unix::net::UnixStream) -> Result<Parsed> {
    if value.get("caller").is_some() {
        return Err("browser socket identity refused".into());
    }
    let (peer_uid, account) = crate::ipc::browser_socket_account(peer)
        .ok_or("browser socket identity unavailable")?;
    let user = crate::session_user::sanitize(&account);
    if user.is_empty() {
        return Err("browser account or edition unavailable".into());
    }
    let (request, hash, _) = decode(value)?;
    if !matches!(request.tool.as_str(), "chrome" | "firefox") {
        return Err("browser tool refused".into());
    }
    Ok(Parsed { request, hash, user, principal: format!("uid:{peer_uid}") })
}

#[cfg(target_os = "macos")]
fn check_macos_pin(parsed: &Parsed, pin: &cache::Pin) -> Result<()> {
    pin.validate()?;
    if pin.edition != crate::extension_update::EDITION
        || parsed.request.expected_authority.as_deref() != Some(authority_hash(pin)?.as_str()) {
        return Err("managed browser authority required".into());
    }
    Ok(())
}


/// The service holds the signing material inside the encrypted machine state.
/// Only its public pin may leave the service through trusted provisioning.
#[cfg(all(target_os = "macos", feature = "hybrid-channel"))]
pub mod macos {
    use super::*;
    use std::{os::unix::net::UnixStream, path::Path};

    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Identity {
        installation: uuid::Uuid,
        enrollment: String,
        keys: Keys,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        receipts: Vec<Receipt>,
    }

    fn binding(state: &crate::State) -> Result<String> {
        // The credential changes during routine certificate renewal. The
        // authenticated journal identity is stable for this enrollment.
        let journal = state.hybrid.as_ref().ok_or("missing enrollment")?.journal_id();
        if !state.credential.strip_prefix("mtls-v1:").is_some_and(|id| !id.is_empty())
            || journal.len() <= "journal-v1:".len()
            || state.pending_installation.is_some() || state.pending_reinstallation.is_some()
            || state.authorization_generation == u64::MAX
            || uuid::Uuid::parse_str(&state.device_id)?.is_nil()
        {
            return Err("managed browser enrollment unavailable".into());
        }
        let bytes = zeroize::Zeroizing::new(serde_json::to_vec(&(
            "milvago.macos.browser.enrollment.v1", crate::extension_update::EDITION,
            &state.device_id, &state.server_url, &state.public_key,
            journal, state.authorization_generation,
        ))?);
        Ok(cache::hash(&bytes))
    }

    impl Identity {
        fn pin(&self, state: &crate::State) -> Result<cache::Pin> {
            if self.installation.is_nil() || self.enrollment != binding(state)? {
                return Err("managed browser enrollment changed".into());
            }
            let pin = cache::Pin {
                installation: self.installation.to_string(),
                edition: crate::extension_update::EDITION.into(),
                origin: state.server_url.clone(),
                organization_anchor: state.public_key.clone(),
                signing_key: self.keys.public(),
            };
            pin.validate()?;
            Ok(pin)
        }
    }

    fn policy(state: &crate::State) -> Result<crate::shadow::ShadowPolicy> {
        let policy = crate::shadow::cached(state)?;
        if policy.version != 5 || policy.revision != state.shadow_revision ||
            policy.expires_at <= milvago_browser_agent::Timestamp::now() {
            return Err("managed browser policy unavailable".into());
        }
        Ok(policy)
    }

    // The policy has already been saved. A second save is deliberate: a full
    // store must never prevent revocation or a policy update from committing.
    #[cfg(feature = "portable-proxy")]
    pub(crate) fn after_policy_commit(
        store: &crate::Store, state: &mut crate::State, revision: u64,
    ) -> Result<()> {
        if !state.shadow_online || state.shadow_synced_at.is_none()
            || revision != state.shadow_revision || state.hybrid.is_none()
        {
            return Err("managed browser synchronization unavailable".into());
        }
        if state.managed_browser.is_some() {
            return Ok(());
        }
        crate::hybrid::retained::check(state, false)?;
        provision(store, state).map(|_| ())
    }

    #[cfg(test)]
    pub(crate) fn prepare(home: &Path) -> Result<cache::Pin> {
        let store = crate::Store::open(home)?;
        let mut state = store.load()?;
        provision(&store, &mut state)
    }

    fn provision(store: &crate::Store, state: &mut crate::State) -> Result<cache::Pin> {
        policy(state)?;
        if let Some(identity) = &state.managed_browser {
            return identity.pin(state);
        }
        let identity = Identity {
            installation: uuid::Uuid::new_v4(),
            enrollment: binding(state)?,
            keys: Keys::generate(),
            receipts: Vec::new(),
        };
        let pin = identity.pin(state)?;
        state.managed_browser = Some(identity);
        if let Err(error) = store.save(state) {
            state.managed_browser = None;
            return Err(error);
        }
        Ok(pin)
    }

    // Compare the stable enrollment rather than the rotating certificate
    // marker. The retained root registration never leaves its guard.
    #[cfg(feature = "portable-proxy")]
    pub(crate) fn matches_registration(state: &crate::State, root: &crate::State) -> Result<()> {
        let same_machine = match (&state.machine, &root.machine) {
            (Some(a), Some(b)) => !a.fingerprint.is_empty() && a.fingerprint == b.fingerprint,
            _ => false,
        };
        if !same_machine || state.device_id != root.device_id
            || state.public_key != root.public_key || state.server_url != root.server_url
            || state.update_public_key.is_none() || state.update_public_key != root.update_public_key
            || state.hybrid.as_ref().map(|b| b.journal_id()) != root.hybrid.as_ref().map(|b| b.journal_id())
            || root.hybrid.is_none()
        {
            return Err("managed browser registration changed".into());
        }
        Ok(())
    }

    #[cfg(feature = "portable-proxy")]
    fn files(home: &Path, owner: (u32, u32)) -> Result<Vec<(u64, u64, i64, i64)>> {
        use std::os::unix::fs::MetadataExt;
        let mut records = Vec::new();
        for leaf in ["", "state.lock", "state.key", "state.bin"] {
            let path = if leaf.is_empty() { home.to_owned() } else { home.join(leaf) };
            let meta = std::fs::symlink_metadata(path)?;
            let valid = if leaf.is_empty() {
                meta.is_dir() && meta.mode() & 0o7777 == 0o700
            } else {
                meta.is_file() && meta.nlink() == 1 && meta.mode() & 0o7777 == 0o600
                    && match leaf {
                        "state.key" => meta.len() == 32,
                        "state.lock" => meta.len() == 0,
                        _ => (1..=crate::STATE_LIMIT as u64).contains(&meta.len()),
                    }
            };
            if !valid || owner.0 == 0 || (meta.uid(), meta.gid()) != owner {
                return Err("managed browser state permissions refused".into());
            }
            records.push((meta.dev(), meta.ino(), meta.ctime(), meta.ctime_nsec()));
        }
        Ok(records)
    }

    #[cfg(feature = "portable-proxy")]
    pub(crate) fn read_public(
        home: &Path, owner: (u32, u32), check: impl Fn(&crate::State) -> Result<()>,
    ) -> Result<Vec<u8>> {
        let before = files(home, owner)?;
        let store = crate::Store::read_existing(home)?;
        let state = store.load()?;
        check(&state)?;
        crate::hybrid::retained::check(&state, false)?;
        if !state.shadow_online || state.shadow_synced_at.is_none() {
            return Err("managed browser synchronization required".into());
        }
        let active = policy(&state)?;
        let pin = state.managed_browser.as_ref().ok_or("managed browser not provisioned")?.pin(&state)?;
        let bytes = serde_json::to_vec(&pin)?;
        check(&state)?;
        if bytes.len() > 4096 || files(home, owner)? != before
            || active.expires_at <= milvago_browser_agent::Timestamp::now()
        {
            return Err("managed browser identity changed".into());
        }
        Ok(bytes)
    }

    #[cfg(feature = "portable-proxy")]
    pub(crate) fn export_installed(home: &Path) -> Result<Vec<u8>> {
        if !crate::proxy::service_health::installed_home(home) {
            return Err("installed service directory required".into());
        }
        let account = crate::proxy::InstalledServiceAccount::installed()?;
        let result = account.uid_gid().and_then(|owner| {
            read_public(home, owner, |state| account.check_browser_registration(state))
        });
        account.finish()?;
        result
    }

    // A receipt attests to local custody only. It never grants permission to
    // send again: a submit is inspected under the current policy on every try.
    fn delivery(parsed: &Parsed, pin: &cache::Pin) -> Result<String> {
        let raw = parsed.request.delivery_id.as_deref().ok_or("missing delivery")?;
        let id = uuid::Uuid::parse_str(raw)?;
        if id.is_nil() || id == uuid::Uuid::max() || id.to_string() != raw {
            return Err("invalid delivery".into());
        }
        Ok(cache::hash(&serde_json::to_vec(&(
            "milvago.macos.browser.receipt.v1", authority_hash(pin)?,
            &parsed.principal, &parsed.request.tool, id,
        ))?))
    }

    fn receipt<'a>(state: &'a crate::State, key: &str, parsed: &Parsed) -> Result<Option<&'a Receipt>> {
        let identity = state.managed_browser.as_ref().ok_or("missing browser identity")?;
        if identity.receipts.len() > MAX_EVENTS { return Err("invalid receipt ring".into()); }
        let item = identity.receipts.iter().find(|row| row.key == key);
        if item.is_some_and(|row| row.principal != parsed.principal
            || (row.id != stable_id(key) && fact_intent(key, parsed, row.id).is_none())) {
            return Err("browser receipt mismatch".into());
        }
        Ok(item)
    }

    fn record(
        state: &mut crate::State, policy: &ShadowPolicy, parsed: &Parsed, key: String,
        input: Value, trace: Option<crate::shadow::dlp_transport::Trace>,
    ) -> Result<(uuid::Uuid, bool)> {
        let request = &parsed.request;
        // A fresh challenge does not change delivery identity. Keep only the
        // fingerprint, not a second copy of sensitive content, in the receipt.
        let hash = if request.op == "browser_inspect" {
            // The keyed context already includes the frame digest. Do not retain
            // another, challenge-independent fingerprint of the refused text.
            key.clone()
        } else {
            cache::hash(&serde_json::to_vec(&(
                &request.op, &request.event, &request.text, &request.provider, request.upload,
            ))?)
        };
        if let Some(old) = receipt(state, &key, parsed)? {
            if old.hash != hash { return Err("delivery reused with different content".into()); }
            return Ok((old.id, false));
        }
        let catalog = state.detection.revision;
        let mut event = match trace {
            Some(trace) => crate::shadow::dlp_transport::event(policy, catalog, input, trace)?,
            None => crate::shadow::browser_event(policy, catalog, input)?,
        };
        if event.tool != request.tool || event.policy_revision != policy.revision
            || event.catalog_revision.is_some_and(|r| r > catalog) {
            return Err("browser event provenance mismatch".into());
        }
        name_fact(&mut event, &key, parsed, policy);
        let id = event.id;
        if state.shadow_queue.iter().any(|e| e.id == id) {
            return Err("delivery already queued without receipt".into());
        }
        event.user = Some(parsed.user.clone());
        let size = crate::shadow::fit_event(&mut event)?;
        crate::shadow::discard_under_policy(state, Some(policy));
        crate::config::current().queue.check(state, 1, size)?;
        state.shadow_queue.push(event);
        // No save on any admission error. The caller drops this snapshot.
        crate::browser_queue_quota::claim(state, id, parsed.principal.clone())?;
        let identity = state.managed_browser.as_mut().ok_or("missing browser identity")?;
        Queue::retain_receipt(&mut identity.receipts, Receipt {
            key, hash, id, principal: parsed.principal.clone(),
        });
        Ok((id, true))
    }

    // These are short-lived decisions, never durable delivery receipts. A
    // service restart requires a new inspection. No draft is retained here.
    struct Review {
        id: String,
        owner: String,
        context: String,
        body: String,
        provider: String,
        labels: Value,
        trace: Option<crate::shadow::dlp_transport::Trace>,
        transformed: bool,
        recheck: bool,
        confirmed: bool,
        issued: std::time::Instant,
        wall: std::time::SystemTime,
    }

    impl Review {
        fn current(&self) -> bool {
            let ttl = std::time::Duration::from_secs(600);
            self.issued.elapsed() < ttl && self.wall.elapsed().is_ok_and(|age| age < ttl)
        }

        fn context(parsed: &Parsed, pin: &cache::Pin, policy: &ShadowPolicy) -> Result<String> {
            Ok(cache::hash(&serde_json::to_vec(&(
                "milvago.macos.browser.review.v1", authority_hash(pin)?,
                &parsed.principal, &parsed.user, &parsed.request.tool,
                policy.revision, cache::policy_content_hash(policy)?,
            ))?))
        }

        fn body(parsed: &Parsed, text: &str) -> Result<String> {
            let data = zeroize::Zeroizing::new(serde_json::to_vec(&(
                &parsed.request.provider, parsed.request.upload, text,
            ))?);
            Ok(cache::hash(&data))
        }
    }

    fn reviews() -> Result<std::sync::MutexGuard<'static, Vec<Review>>> {
        static TABLE: std::sync::Mutex<Vec<Review>> = std::sync::Mutex::new(Vec::new());
        let mut table = TABLE.lock().map_err(|_| "browser review unavailable")?;
        table.retain(Review::current);
        Ok(table)
    }

    #[cfg(feature = "safari-page-control")]
    pub(crate) struct VerifiedSafariPage(());

    enum Inspection {
        Socket,
        #[cfg(feature = "safari-page-control")]
        Page(VerifiedSafariPage),
    }
    impl Inspection {
        fn evaluate(&self, policy: &ShadowPolicy, request: &Value) -> Result<Value> {
            match self {
                Self::Socket => crate::native::inspect_request(policy, request),
                #[cfg(feature = "safari-page-control")]
                Self::Page(page) => crate::native::inspect_safari_page(policy, request, page),
            }
        }
    }

    fn inspect(parsed: &Parsed, pin: &cache::Pin, policy: &ShadowPolicy, route: &Inspection) -> Result<Value> {
        let request = &parsed.request;
        let inspection = request.inspection();
        let mut reply = route.evaluate(policy, &inspection)?;
        // A rewritten draft already has a preview. Bind its original decision
        // to that preview instead of losing attribution on the clean text.
        // Never use this receipt to skip inspection of the rewritten draft.
        let recheck = reply["ok"] == true && reply["confirmation"] != true
            && matches!(reply["action"].as_str(), Some("observe" | "review"))
            && request.upload == Some(false) && request.observation != Some(true)
            && request.check_model.is_none() && request.model.is_none() && request.platform_id.is_none()
            && reply["text"] != inspection["text"] && crate::shadow::dlp_transport::journal(policy)
            && reply["dlp"].as_array().is_some_and(|rows| rows.iter().any(|d|
                d["mode"] == "active" && d["outcome"] == "prepared"
                && matches!(d["consequence"].as_str(), Some("mask" | "replace"))));
        if recheck {
            reply["action"] = json!("review");
            reply["confirmation"] = json!(true);
            reply["reason"] = json!("Review the transformed text before sending.");
        }
        if reply["confirmation"] != true || request.observation == Some(true) {
            return Ok(reply);
        }
        // Model checks are a separate network decision. A DOM confirmation
        // must never turn such a decision into permission to send.
        if reply["ok"] != true || reply["action"] != "review" || request.check_model.is_some()
            || request.model.is_some() || request.platform_id.is_some()
        {
            return Err("unsupported browser confirmation".into());
        }
        let text = reply["text"].as_str().filter(|s| s.len() <= 32768)
            .ok_or("review text unavailable")?;
        let trace = if crate::shadow::dlp_transport::journal(policy) {
            let trace = crate::shadow::dlp_transport::Trace::inspection(&reply, &inspection["text"])
                .ok_or("review trace absent")?;
            if policy.config["dlp_fingerprint"] != trace.fingerprint {
                return Err("review policy mismatch".into());
            }
            Some(trace)
        } else { None };
        let row = Review {
            id: uuid::Uuid::new_v4().to_string(),
            owner: parsed.principal.clone(),
            context: Review::context(parsed, pin, policy)?,
            body: Review::body(parsed, text)?,
            provider: request.provider.clone().ok_or("review provider absent")?,
            labels: reply["labels"].clone(),
            trace,
            transformed: reply["text"] != inspection["text"],
            recheck,
            confirmed: false,
            issued: std::time::Instant::now(),
            wall: std::time::SystemTime::now(),
        };
        let mut table = reviews()?;
        if table.len() >= 256 || table.iter().filter(|r| r.owner == row.owner).count() >= 64 {
            return Err("browser review capacity reached".into());
        }
        reply["dlp_receipt"] = json!(row.id);
        table.push(row);
        Ok(reply)
    }

    // Only the engine may attribute a refusal. A model or site denial may
    // have unrelated DLP matches, and an observation is not an attempted send.
    fn blocked_attempt(parsed: &Parsed, policy: &ShadowPolicy, reply: &Value) -> bool {
        parsed.request.observation != Some(true)
            && reply["ok"] == true && reply["action"] == "block"
            && matches!(reply["decision_reason"].as_str(), Some("dlp" | "control_unavailable"))
            && crate::shadow::dlp_transport::journal(policy)
            && reply["dlp"].as_array().is_some_and(|rows| !rows.is_empty())
    }

    fn record_block(
        state: &mut crate::State, parsed: &Parsed, pin: &cache::Pin,
        policy: &ShadowPolicy, mut reply: Value,
    ) -> Result<(Value, bool)> {
        let request = &parsed.request;
        let trace = crate::shadow::dlp_transport::Trace::inspection(&reply, &Value::Null)
            .ok_or("missing browser block attribution")?;
        // Never put a rejected draft or a file name in the DLP journal.
        let input = json!({"source":"browser","tool":request.tool,"provider":request.provider,
            "kind":"prompt","action":"blocked","labels":reply["labels"],
            "characters":request.text.as_deref().ok_or("missing inspected text")?.chars().count()});
        // Bind retries to the entire frame (including its challenge). An inspection
        // has no delivery_id and must never satisfy a submission receipt lookup.
        let key = cache::hash(&serde_json::to_vec(&(
            "milvago.macos.browser.block.v1", Review::context(parsed, pin, policy)?, &parsed.hash,
        ))?);
        let (id, changed) = record(state, policy, parsed, key, input, Some(trace))?;
        reply["dlp_recorded"] = json!(true);
        reply["id"] = json!(id);
        Ok((reply, changed))
    }

    fn decide(
        state: &mut crate::State, pin: &cache::Pin, parsed: &Parsed, policy: &ShadowPolicy,
    ) -> Result<(Value, bool)> {
        let context = Review::context(parsed, pin, policy)?;
        let id = parsed.request.delivery_id.as_deref().ok_or("review identity absent")?;
        let mut table = reviews()?;
        let Some(at) = table.iter().position(|row| row.id == id && row.context == context) else {
            return Ok((json!({"ok":true,"applied":false}), false));
        };
        if parsed.request.op == "browser_confirm" {
            let applied = !table[at].confirmed;
            table[at].confirmed = true;
            return Ok((json!({"ok":true,"applied":applied}), false));
        }
        // Cancellation ends the grant even when recording fails.
        let row = table.swap_remove(at);
        drop(table);
        let Some(mut trace) = row.trace else {
            return Ok((json!({"ok":true,"applied":true}), false));
        };
        trace.delivery = "cancelled".into();
        for decision in &mut trace.decisions {
            if decision.outcome == "prepared" { decision.outcome = "cancelled".into(); }
        }
        let input = json!({"source":"browser","tool":parsed.request.tool,"provider":row.provider,
            "kind":"prompt","action":"observed","characters":0,"characters_known":false,
            "labels":row.labels});
        // A cancellation cannot be looked up as a completed submission.
        let key = cache::hash(&serde_json::to_vec(&("cancelled", context, id))?);
        let (event, changed) = record(state, policy, parsed, key, input, Some(trace))?;
        Ok((json!({"ok":true,"applied":true,"id":event}), changed))
    }

    fn take_review(
        parsed: &Parsed, pin: &cache::Pin, policy: &ShadowPolicy, id: &str,
    ) -> Result<Review> {
        let context = Review::context(parsed, pin, policy)?;
        let body = Review::body(parsed, parsed.request.text.as_deref().ok_or("missing text")?)?;
        let mut table = reviews()?;
        let at = table.iter().position(|r| r.id == id && r.context == context && r.confirmed
            && r.body == body).ok_or("browser confirmation unavailable")?;
        Ok(table.swap_remove(at))
    }

    fn submit(state: &mut crate::State, pin: &cache::Pin, policy: &ShadowPolicy, parsed: &Parsed, key: String, route: &Inspection)
        -> Result<(Value, bool)>
    {
        let request = &parsed.request;
        // An approval never authorizes a model or an observation.
        if request.observation.is_some()
            || request.check_model.is_some() || request.model.is_some() || request.platform_id.is_some()
        {
            return Err("unsupported submit context".into());
        }
        let inspection = request.inspection();
        let (mut reply, trace) = if let Some(id) = &request.approval_id {
            let mut row = take_review(parsed, pin, policy, id)?;
            if receipt(state, &key, parsed)?.is_some() {
                return Err("confirmation requires a fresh delivery".into());
            }
            if let Some(trace) = &mut row.trace {
                trace.action = if row.transformed { "transform" } else { "observe" }.into();
            }
            if row.recheck {
                let mut checked = route.evaluate(policy, &inspection)?;
                checked["labels"] = row.labels;
                (checked, row.trace)
            } else {
                (json!({"ok":true,"action":"observe","text":inspection["text"],"labels":row.labels}), row.trace)
            }
        } else {
            let reply = route.evaluate(policy, &inspection)?;
            let trace = crate::shadow::dlp_transport::Trace::inspection(&reply, &inspection["text"]);
            (reply, trace)
        };
        if reply["ok"] != true || reply["action"] != "observe" || reply["confirmation"] == true
            || reply["text"] != inspection["text"]
        {
            return Err("submission requires a new decision".into());
        }
        if reply["dlp"].as_array().is_some_and(|a| !a.is_empty()) && trace.is_none() {
            return Err("submission trace invalid".into());
        }
        let required = policy.config["collection"]["enabled"] == true || trace.is_some();
        reply["recording_required"] = json!(required);
        reply["recorded"] = json!(false);
        if !required { return Ok((reply, false)); }

        let mut input = request.event.clone().ok_or("submission event absent")?;
        let text = request.text.as_deref().ok_or("missing text")?;
        if input["provider"] != inspection["provider"] || input["source"] != "browser"
            || input.get("prompt").is_some_and(|value| value != text)
            || input.get("response").is_some()
        {
            return Err("submission event differs from inspection".into());
        }
        input["kind"] = json!("prompt");
        input["action"] = json!("observed");
        input["labels"] = reply["labels"].clone();
        input["characters"] = json!(text.chars().count());
        input["prompt"] = json!(text);
        let (id, changed) = record(state, policy, parsed, key, input, trace)?;
        reply["id"] = json!(id);
        reply["delivery_id"] = json!(request.delivery_id);
        reply["recorded"] = json!(true);
        reply["durable"] = json!(true);
        Ok((reply, changed))
    }

    // A malformed diagnostic must not block delivery of the other batches
    // sharing a heartbeat. Match the server's narrower counter vocabulary.
    fn health_fields(batch: &Value) -> Result<()> {
        let version = batch["extension_version"].as_str().ok_or("missing extension version")?;
        if version.split('.').count() != 3 || !version.split('.').all(|part| {
            (1..=6).contains(&part.len()) && part.bytes().all(|b| b.is_ascii_digit())
                && (part.len() == 1 || !part.starts_with('0'))
        }) || batch["catalog_revision"].as_i64().is_none() {
            return Err("unsupported health metadata".into());
        }
        let mut providers = std::collections::HashSet::new();
        for row in batch["providers"].as_array().ok_or("missing counters")? {
            let name = row["provider"].as_str().ok_or("missing provider")?;
            if !name.starts_with(|c: char| c.is_ascii_alphanumeric())
                || name.bytes().any(|b| b.is_ascii_uppercase()) || !providers.insert(name)
            {
                return Err("invalid or duplicate health provider".into());
            }
        }
        for row in batch["candidates"].as_array().ok_or("missing candidates")? {
            let suffix = row["domain"].as_str().and_then(|s| s.rsplit('.').next())
                .ok_or("missing candidate domain")?;
            if suffix.len() < 2 || !suffix.bytes().all(|b| b.is_ascii_lowercase()) {
                return Err("invalid discovery domain".into());
            }
        }
        Ok(())
    }

    fn health(
        state: &mut crate::State, pin: &cache::Pin, parsed: &Parsed, policy: &ShadowPolicy,
    ) -> Result<(Value, bool)> {
        let request = &parsed.request;
        let batch = request.batch.as_ref().ok_or("missing diagnostic")?;
        crate::detection::validate_health(policy, &pin.origin, batch, &request.tool)?;
        health_fields(batch)?;
        let raw = batch["id"].as_str().ok_or("missing diagnostic identity")?;
        let original = uuid::Uuid::parse_str(raw)?;
        if original.is_nil() || original == uuid::Uuid::max() || original.to_string() != raw {
            return Err("invalid diagnostic identity".into());
        }
        let key = cache::hash(&serde_json::to_vec(&(
            "milvago.macos.browser.health.v1", authority_hash(pin)?,
            &parsed.principal, &request.tool, original,
        ))?);
        let hash = cache::hash(&serde_json::to_vec(batch)?);
        let reply = json!({"ok":true,"durable":true,"accepted_health_ids":[raw]});
        if let Some(old) = receipt(state, &key, parsed)? {
            if old.hash != hash { return Err("diagnostic identity reused".into()); }
            return Ok((reply, false));
        }
        // Keep the extension's UUID local. A retry after receipt eviction
        // still identifies the same queued batch for this account and tool.
        let id = stable_id(&key);
        let mut row = batch.clone();
        row["id"] = json!(id);
        crate::detection::restrict_health_queue(state);
        if let Some(known) = state.detection.health.iter().find(|b| b["id"] == row["id"]) {
            if known != &row { return Err("queued diagnostic differs".into()); }
        } else {
            if !crate::detection::enqueue_health(state, &row, &request.tool)? {
                return Err("diagnostic not queued".into());
            }
        }
        let identity = state.managed_browser.as_mut().ok_or("missing browser identity")?;
        Queue::retain_receipt(&mut identity.receipts, Receipt {
            key, hash, id, principal: parsed.principal.clone(),
        });
        Ok((reply, true))
    }

    fn exchange(
        state: &mut crate::State, pin: &cache::Pin, parsed: &Parsed, policy: &ShadowPolicy, route: &Inspection,
    ) -> Result<(Value, bool)> {
        let request = &parsed.request;
        if request.op == "browser_health" {
            return health(state, pin, parsed, policy);
        }
        let delivery_id = &request.delivery_id;
        let key = delivery(parsed, pin)?;
        match request.op.as_str() {
            "browser_submit" => submit(state, pin, policy, parsed, key, route),
            "browser_confirm" | "browser_cancelled" => decide(state, pin, parsed, policy),
            "browser_event" => {
                let input = request.event.clone().ok_or("browser event absent")?;
                let (id, changed) = record(state, policy, parsed, key, input, None)?;
                Ok((json!({"ok":true,"id":id,"durable":true,"delivery_id":delivery_id}), changed))
            }
            "browser_receipt" => {
                let reply = match receipt(state, &key, parsed)? {
                    Some(row) => json!({"ok":true,"id":row.id,"durable":true,"delivery_id":delivery_id}),
                    None => json!({"ok":true,"durable":false,"delivery_id":delivery_id}),
                };
                Ok((reply, false))
            }
            "browser_complete" => {
                if policy.config["collection"]["enabled"] != true {
                    return Err("completion collection disabled".into());
                }
                let fields = request.completion.as_ref().ok_or("completion absent")?;
                let Some(row) = receipt(state, &key, parsed)? else {
                    return Ok((json!({"ok":true,"applied":false}), false));
                };
                let mut completion = ShadowCompletion::parse_for(row.id, fields)?;
                completion.bind(fact_intent(&key, parsed, row.id));
                crate::shadow::discard_under_policy(state, Some(policy));
                let applied = crate::shadow::complete(state, completion)?;
                Ok((json!({"ok":true,"applied":applied}), applied))
            }
            _ => Err("managed browser operation unavailable".into()),
        }
    }

    /// The socket selects the account. Only mutations take an
    /// exclusive lock, before loading the state. Nothing creates a store here.
    pub(crate) fn answer(home: &Path, peer: &UnixStream, frame: &Value) -> Result<Value> {
        let parsed = macos_peer(frame, peer)?;
        let write = matches!(parsed.request.op.as_str(),
            "browser_event" | "browser_submit" | "browser_complete" | "browser_health"
            | "browser_confirm" | "browser_cancelled");
        answer_locked(home, parsed, write, None, std::time::Instant::now())
    }

    /// Safari's page control. The XPC adapter has already authenticated the extension's
    /// signature and written the peer's uid; the reply returns through that same channel,
    /// so it is not signed again. Decisions, reviews and receipts stay those of `answer`.
    #[cfg(feature = "safari-page-control")]
    pub(crate) fn answer_safari(home: &Path, page: crate::browser_macos::SafariPage<'_>) -> Result<Value> {
        let request = page.request();
        let op = match request["op"].as_str() {
            Some("safari_inspect") => "browser_inspect",
            Some("safari_submit") => "browser_submit",
            Some("safari_confirm") => "browser_confirm",
            Some("safari_cancelled") => "browser_cancelled",
            _ => return Err("Safari operation refused".into()),
        };
        let uid = request["caller"]["uid"].as_u64().filter(|uid| *uid != 0).ok_or("Safari account unavailable")?;
        let user = crate::session_user::sanitize(request["caller"]["user"].as_str().unwrap_or(""));
        let context = request["browser_authority"].as_str().ok_or("Safari context required")?;
        if user.is_empty() { return Err("Safari account unavailable".into()); }
        // A fresh challenge keeps two identical refused drafts two distinct attempts.
        let challenge = [uuid::Uuid::new_v4().into_bytes(), uuid::Uuid::new_v4().into_bytes()].concat();
        let mut body = json!({"protocol":PROTOCOL,"op":op,"tool":"safari","challenge":STANDARD.encode(challenge)});
        for key in ["provider", "text", "upload", "observation", "restoration", "event", "delivery_id", "approval_id"] {
            if let Some(value) = request.get(key) { body[key] = value.clone(); }
        }
        let raw = zeroize::Zeroizing::new(serde_json::to_vec(&body)?);
        let (request, hash, _) = decode(&json!({"protocol":PROTOCOL,"op":"browser_request","body":STANDARD.encode(&*raw)}))?;
        let parsed = Parsed { request, hash, user, principal: format!("uid:{uid}") };
        answer_locked(home, parsed, op != "browser_inspect", Some(context), std::time::Instant::now())
    }

    fn answer_locked(
        home: &Path, parsed: Parsed, write: bool, safari: Option<&str>, started: std::time::Instant,
    ) -> Result<Value> {
        // A service refresh may hold the writer for several hundred milliseconds.
        // Share one wait budget with the exclusive recheck of a blocked inspection.
        // With no time left only an immediate acquisition is possible. Never retry
        // a decision, confirmation or commit after an error.
        let remaining = std::time::Duration::from_millis(650).saturating_sub(started.elapsed());
        let store = crate::Store::lock_existing_for(home, write, remaining)?;
        let mut state = store.load()?;
        let identity = state.managed_browser.as_ref().ok_or("managed browser not provisioned")?;
        let pin = identity.pin(&state)?;
        let route = match safari {
            #[cfg(feature = "safari-page-control")]
            Some(context) if parsed.request.tool == "safari" && crate::native::safari_browser_context(&state)? == context => {
                Inspection::Page(VerifiedSafariPage(()))
            }
            Some(_) => return Err("Safari browser context changed".into()),
            None => {
                check_macos_pin(&parsed, &pin)?;
                Inspection::Socket
            }
        };
        let policy = policy(&state)?;
        let (reply, changed) = match parsed.request.op.as_str() {
            "browser_policy" => (json!({"ok":true, "policy":crate::native::browser_policy(&policy),
                                      "online":state.shadow_online,"restoration":true}), false),
            "browser_catalog" => (crate::detection::browser(&state), false),
            "browser_inspect" => {
                let reply = inspect(&parsed, &pin, &policy, &route)?;
                if !blocked_attempt(&parsed, &policy, &reply) {
                    (reply, false)
                } else if !write {
                    // Recheck identity, policy and the decision under the writer
                    // lock. Never upgrade a shared lock or save a stale snapshot.
                    drop(store);
                    return answer_locked(home, parsed, true, safari, started);
                } else {
                    record_block(&mut state, &parsed, &pin, &policy, reply)?
                }
            }
            _ => exchange(&mut state, &pin, &parsed, &policy, &route)?,
        };
        if changed {
            if !write || policy.expires_at <= milvago_browser_agent::Timestamp::now() {
                return Err("managed browser commit refused".into());
            }
            store.save(&state)?;
        }
        if policy.expires_at <= milvago_browser_agent::Timestamp::now() {
            return Err("managed browser policy expired".into());
        }
        if safari.is_some() { return Ok(reply); }
        let identity = state.managed_browser.as_ref().ok_or("missing browser identity")?;
        let mut journal = Journal::new(pin)?;
        journal.generation = policy.revision;
        signed(&journal, &identity.keys, &parsed, "connected", 0, reply)
    }
}

pub fn parse(value: &Value) -> Result<Parsed> {
    let (request, hash, caller) = decode(value)?;
    let user = crate::session_user::sanitize(caller["user"].as_str().unwrap_or(""));
    if user.is_empty() {
        return Err("browser account unavailable".into());
    }
    let principal = caller["sid"]
        .as_str()
        .filter(|s| {
            s.starts_with("S-1-")
                && s.len() <= 184
                && s.bytes()
                    .all(|b| b.is_ascii_digit() || b == b'-' || b == b'S')
        })
        .ok_or("browser principal unavailable")?
        .to_string();
    Ok(Parsed {
        hash,
        request,
        user,
        principal,
    })
}
pub fn authority_hash(pin: &cache::Pin) -> Result<String> {
    Ok(cache::hash(&serde_json::to_vec(&json!([
        pin.installation,
        pin.edition,
        pin.origin,
        pin.organization_anchor,
        pin.signing_key
    ]))?))
}
impl Parsed {
    pub fn check_authority(&self, journal: &Journal) -> Result<()> {
        if self
            .request
            .expected_authority
            .as_ref()
            .is_some_and(|expected| {
                authority_hash(&journal.pin)
                    .as_ref()
                    .map_or(true, |actual| actual != expected)
            })
        {
            return Err("browser authority changed".into());
        }
        Ok(())
    }
}
impl Request {
    pub fn inspection(&self) -> Value {
        json!({"op":"inspect","tool":self.tool,"provider":self.provider,"text":self.text,"upload":self.upload,
        "observation":self.observation.unwrap_or(false),"check_model":self.check_model.unwrap_or(false),"platform_id":self.platform_id,"model":self.model,"restoration":self.restoration})
    }
}
pub fn signed(
    journal: &Journal,
    keys: &Keys,
    parsed: &Parsed,
    mode: &str,
    remaining: u64,
    reply: Value,
) -> Result<Value> {
    if !matches!(mode, "connected" | "grace" | "blocked")
        || keys.public() != journal.pin.signing_key
        || (mode == "grace" && (remaining == 0 || remaining > cache::GRACE_MS || !journal.armed))
    {
        return Err("browser response refused".into());
    }
    let envelope=keys.sign(&json!({"kind":"milvago.browser-response.v2","protocol":PROTOCOL,"pin":journal.pin,
        "challenge":parsed.request.challenge,"request_hash":parsed.hash,"generation":journal.generation,
        "mode":mode,"remaining_ms":remaining,"reply":reply}))?;
    Ok(json!({"ok":true,"protocol":PROTOCOL,"signed":envelope}))
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pending {
    pub sequence: u64,
    pub generation: u64,
    pub event: ShadowEvent,
    /// Durable before the first transfer: a missing ACK does not prove local ownership.
    #[serde(default, skip_serializing_if = "transfer_not_started")]
    pub transfer_started: bool,
    /// The OS principal that admitted it, for its share of the machine-wide queue.
    #[serde(default)]
    pub principal: String,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    key: String,
    hash: String,
    id: uuid::Uuid,
    /// The account that earned it, for its share of the ring; empty before 0.5.49.
    #[serde(default)]
    principal: String,
}
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Queue {
    pub sequence: u64,
    pub pending: Vec<Pending>,
    #[serde(default)]
    pub health: Vec<PendingHealth>,
    receipts: Vec<Receipt>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingHealth {
    pub sequence: u64,
    pub generation: u64,
    pub batch: Value,
    pub tool: String,
    #[serde(default)]
    pub principal: String,
}
// One account's share of the SYSTEM queue every account shares: beyond it, only that
// account is refused (events) or loses its own oldest batch (health), never the others.
pub(crate) const PRINCIPAL_EVENTS: usize = 250;
const PRINCIPAL_EVENT_BYTES: usize = 2 * 1024 * 1024;
pub(crate) const PRINCIPAL_HEALTH: usize = 64;
const PRINCIPAL_HEALTH_BYTES: usize = 512 * 1024;
fn stable_id(key: &str) -> uuid::Uuid {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(key.as_bytes());
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x80;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    uuid::Uuid::from_bytes(bytes)
}
/// The identity of a delivery whose token carries a date, with that token. The date comes
/// first; the rest still binds the installation and the account, as in `stable_id`.
fn dated_id(key: &str, parsed: &Parsed) -> Option<(uuid::Uuid, uuid::Uuid)> {
    let intent = uuid::Uuid::parse_str(parsed.request.delivery_id.as_deref()?).ok()
        .filter(|id| id.get_version_num() == 7 && id.get_variant() == uuid::Variant::RFC4122)?;
    let mut bytes = *stable_id(key).as_bytes();
    bytes[..6].copy_from_slice(&intent.as_bytes()[..6]);
    Some((uuid::Uuid::from_bytes(bytes), intent))
}
/// Names a fact after its delivery. A server that does not announce dated identities, or
/// would refuse this date (the clock was corrected since), still gets the undated one.
fn name_fact(event: &mut ShadowEvent, key: &str, parsed: &Parsed, policy: &ShadowPolicy) {
    let dated = dated_id(key, parsed).filter(|(_, intent)| {
        let millis = (intent.as_u128() >> 80) as i64;
        let age = event.occurred_at.timestamp_millis() - millis;
        policy.config["ingestion"]["fact_identity"] == 2 && (-60_000..=365 * 86_400_000).contains(&age)
    });
    event.id = dated.map_or_else(|| stable_id(key), |(id, _)| id);
    event.delivery_intent = dated.map(|(_, intent)| intent);
    event.delivery_format = dated.map(|_| 2);
}
/// The token a completion must repeat, when the fact it names has a dated identity.
#[cfg_attr(not(windows), allow(dead_code))]
fn fact_intent(key: &str, parsed: &Parsed, id: uuid::Uuid) -> Option<uuid::Uuid> {
    dated_id(key, parsed).filter(|(dated, _)| *dated == id).map(|(_, intent)| intent)
}
fn delivery_key(journal: &Journal, parsed: &Parsed) -> Result<String> {
    Ok(cache::hash(&serde_json::to_vec(&json!([
        journal.pin.installation,
        parsed.principal,
        parsed.request.delivery_id
    ]))?))
}
fn sequences_overlap(pending: &[Pending], health: &[PendingHealth]) -> bool {
    let (mut event, mut batch) = (0, 0);
    while event < pending.len() && batch < health.len() {
        match pending[event].sequence.cmp(&health[batch].sequence) {
            std::cmp::Ordering::Less => event += 1,
            std::cmp::Ordering::Greater => batch += 1,
            std::cmp::Ordering::Equal => return true,
        }
    }
    false
}
impl Queue {
    /// Custody lookup only. It never admits an event or authorizes a user gesture.
    pub fn receipt(&self, journal: &Journal, parsed: &Parsed) -> Result<Value> {
        parsed.check_authority(journal)?;
        self.validate()?;
        if parsed.request.op != "browser_receipt" {
            return Err("browser receipt operation refused".into());
        }
        let key = delivery_key(journal, parsed)?;
        Ok(match self.receipts.iter().find(|r| r.key == key) {
            Some(receipt) => {
                json!({"ok":true,"durable":true,"id":receipt.id,"delivery_id":parsed.request.delivery_id})
            }
            None => json!({"ok":true,"durable":false,"delivery_id":parsed.request.delivery_id}),
        })
    }
    /// The event identity a delivery was given, for a completion. Custody is not
    /// touched: the receipt that binds a delivery to its payload stays as `admit`
    /// wrote it, so the anti-duplicate rule keeps working unchanged. The key includes
    /// the calling account, so one account cannot name another's delivery.
    pub fn completed(&self, journal: &Journal, parsed: &Parsed) -> Result<Option<uuid::Uuid>> {
        parsed.check_authority(journal)?;
        self.validate()?;
        let key = delivery_key(journal, parsed)?;
        Ok(self.receipts.iter().find(|r| r.key == key).map(|r| r.id))
    }
    /// Names the fact a completion is about, once `completed` found it.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub(crate) fn bind_completion(&self, journal: &Journal, parsed: &Parsed, id: uuid::Uuid, completion: &mut ShadowCompletion) -> Result<()> {
        completion.id = id;
        completion.bind(fact_intent(&delivery_key(journal, parsed)?, parsed, id));
        Ok(())
    }
    /// Complete an event still awaiting delivery, where it stands. Nothing extra
    /// travels, and an outage does not lose what the request said.
    pub fn complete(&mut self, completion: &ShadowCompletion) -> bool {
        let Some(index) = self.pending.iter().position(|p| p.event.id == completion.id) else {
            return false;
        };
        if self.pending[index].principal.is_empty()||self.pending[index].transfer_started { return false; }
        // A completion that would take the queue past its bounds is not placed: kept in
        // memory, it would fail every later save and wedge the queue for all accounts.
        let before = self.pending[index].event.clone();
        completion.apply(&mut self.pending[index].event);
        if self.validate().is_err() {
            self.pending[index].event = before;
            return false;
        }
        true
    }
    pub fn len(&self) -> usize {
        self.pending.len() + self.health.len()
    }
    /// Keep a receipt within its account's share of the ring. The ring is shared by
    /// every account of the machine, and any signed-in user reaches this queue: with a
    /// single global eviction, one account delivering in a loop pushed out everyone
    /// else's receipts, and their retries lost the anti-duplicate guarantee. An account
    /// at its share now gives up its own oldest receipt.
    fn keep_receipt(&mut self, receipt: Receipt) {
        Self::retain_receipt(&mut self.receipts, receipt);
    }
    fn retain_receipt(receipts: &mut Vec<Receipt>, receipt: Receipt) {
        let mut own = receipts.iter().enumerate().filter(|(_, r)| r.principal == receipt.principal);
        if let Some((oldest, _)) = own.next() {
            if own.count() + 1 >= PRINCIPAL_EVENTS {
                receipts.remove(oldest);
            }
        }
        receipts.push(receipt);
        if receipts.len() > MAX_EVENTS {
            receipts.remove(0);
        }
    }
    pub fn validate(&self) -> Result<()> {
        if self.pending.len()>MAX_EVENTS||self.health.len()>MAX_EVENTS||self.pending.len().checked_add(self.health.len()).is_none_or(|count|count>MAX_EVENTS){
            return Err("browser queue invalid".into());
        }
        let marker_bytes=self.pending.iter().filter(|pending|pending.transfer_started).count().saturating_mul(TRANSFER_MARKER_BYTES).min(MAX_TRANSFER_FORMAT_BYTES);
        if self.len() > MAX_EVENTS
            || self.receipts.len() > MAX_EVENTS
            || crate::shadow::serialized_size(self)? > MAX_BYTES.saturating_add(marker_bytes)
            || self
                .pending
                .iter()
                .any(|p| p.sequence == 0 || p.sequence > self.sequence)
            || self
                .pending
                .windows(2)
                .any(|p| p[0].sequence >= p[1].sequence)
            || self
                .health
                .iter()
                .any(|p| p.sequence == 0 || p.sequence > self.sequence)
            || self
                .health
                .windows(2)
                .any(|p| p[0].sequence >= p[1].sequence)
            || sequences_overlap(&self.pending, &self.health)
        {
            return Err("browser queue invalid".into());
        }
        Ok(())
    }
    pub fn admit(
        &mut self,
        journal: &Journal,
        policy: &ShadowPolicy,
        parsed: &Parsed,
    ) -> Result<uuid::Uuid> {
        parsed.check_authority(journal)?;
        self.validate()?;
        let input = parsed
            .request
            .event
            .as_ref()
            .ok_or("browser event absent")?;
        let event = crate::shadow::browser_event(policy, journal.catalog_revision, input.clone())?;
        self.admit_event(journal, policy, parsed, input, event)
    }
    /// Admit only an event prepared by the privileged main agent. Browser input
    /// remains the receipt/deduplication payload; the prepared value is a separate
    /// type at this boundary and receives its durable identity and OS account here.
    pub fn admit_prepared(
        &mut self,
        journal: &Journal,
        policy: &ShadowPolicy,
        parsed: &Parsed,
        event: ShadowEvent,
    ) -> Result<uuid::Uuid> {
        parsed.check_authority(journal)?;
        self.validate()?;
        let input = parsed.request.event.as_ref().ok_or("browser event absent")?;
        if event.id != uuid::Uuid::nil()
            || event.user.is_some()
            || event.policy_revision != journal.policy_revision
            || event.catalog_revision.is_some_and(|revision| revision > journal.catalog_revision)
            || event.source != "browser"
            || event.tool != parsed.request.tool
        {
            return Err("prepared browser event invalid".into());
        }
        self.admit_event(journal, policy, parsed, input, event)
    }
    fn admit_event(
        &mut self,
        journal: &Journal,
        policy: &ShadowPolicy,
        parsed: &Parsed,
        input: &Value,
        mut event: ShadowEvent,
    ) -> Result<uuid::Uuid> {
        let key = delivery_key(journal, parsed)?;
        let hash = cache::hash(&serde_json::to_vec(input)?);
        if let Some(old) = self.receipts.iter().find(|r| r.key == key) {
            if old.hash != hash {
                return Err("delivery identity collision".into());
            }
            return Ok(old.id);
        }
        if self.len() >= MAX_EVENTS {
            return Err("browser queue full".into());
        }
        let mut own = (0, 0);
        for pending in self.pending.iter().filter(|p| p.principal == parsed.principal) {
            own = (own.0 + 1, own.1 + crate::shadow::serialized_size(&pending.event)?);
        }
        if own.0 >= PRINCIPAL_EVENTS || own.1 >= PRINCIPAL_EVENT_BYTES {
            return Err("browser queue full".into());
        }
        event.user = Some(parsed.user.clone());
        name_fact(&mut event, &key, parsed, policy);
        let id = event.id;
        let sequence = self
            .sequence
            .checked_add(1)
            .ok_or("browser queue sequence exhausted")?;
        let mut next = self.clone();
        next.pending.push(Pending {
            sequence,
            generation: journal.generation,
            event,
            transfer_started:false,
            principal: parsed.principal.clone(),
        });
        next.keep_receipt(Receipt { key, hash, id, principal: parsed.principal.clone() });
        next.sequence = sequence;
        next.validate()?;
        *self = next;
        Ok(id)
    }
    pub fn admit_health(
        &mut self,
        journal: &Journal,
        policy: &ShadowPolicy,
        parsed: &Parsed,
    ) -> Result<()> {
        parsed.check_authority(journal)?;
        self.validate()?;
        let batch = parsed.request.batch.as_ref().ok_or("health batch absent")?;
        crate::detection::validate_health(
            policy,
            &journal.pin.origin,
            batch,
            &parsed.request.tool,
        )?;
        let key = cache::hash(&serde_json::to_vec(&json!([
            journal.pin.installation,
            parsed.principal,
            "health",
            batch["id"]
        ]))?);
        let hash = cache::hash(&serde_json::to_vec(batch)?);
        if let Some(old) = self.receipts.iter().find(|r| r.key == key) {
            if old.hash != hash {
                return Err("health identity collision".into());
            }
            return Ok(());
        }
        if self.len() >= MAX_EVENTS {
            return Err("browser queue full".into());
        }
        let sequence = self
            .sequence
            .checked_add(1)
            .ok_or("browser queue sequence exhausted")?;
        let id = stable_id(&key);
        let mut batch = batch.clone();
        batch["id"] = json!(id);
        let mut next = self.clone();
        // Health is informational: past its share, an account loses its own oldest batch.
        let incoming = crate::shadow::serialized_size(&batch)?;
        loop {
            let mut own = (0, 0, None);
            for (at, health) in next.health.iter().enumerate().filter(|(_, h)| h.principal == parsed.principal) {
                own = (own.0 + 1, own.1 + crate::shadow::serialized_size(&health.batch)?, own.2.or(Some(at)));
            }
            match own {
                (count, bytes, Some(oldest)) if count >= PRINCIPAL_HEALTH || bytes + incoming > PRINCIPAL_HEALTH_BYTES => {
                    next.health.remove(oldest);
                }
                _ => break,
            }
        }
        if incoming > PRINCIPAL_HEALTH_BYTES {
            return Err("health batch too large".into());
        }
        next.health.push(PendingHealth {
            sequence,
            generation: journal.generation,
            batch,
            tool: parsed.request.tool.clone(),
            principal: parsed.principal.clone(),
        });
        next.keep_receipt(Receipt { key, hash, id, principal: parsed.principal.clone() });
        next.sequence = sequence;
        next.validate()?;
        *self = next;
        Ok(())
    }
    pub fn restrict(&mut self, policy: Option<&ShadowPolicy>, generation: u64) {
        for health in &mut self.health {
            crate::detection::restrict_health(
                &mut health.batch,
                policy.filter(|_| health.generation == generation),
            );
        }
        for pending in &mut self.pending {
            let event = &mut pending.event;
            if policy.is_none_or(|p| {
                pending.generation != generation
                    || !p.config["collection"]["enabled"].as_bool().unwrap_or(false)
                    || !p.config["collection"]["store_content"]
                        .as_bool()
                        .unwrap_or(false)
                    || event.policy_revision != p.revision
                    || crate::shadow::content_expired(p, event)
            }) {
                event.discard_content()
            }
            if policy.is_none_or(|p| {
                pending.generation != generation
                    || !p.config["collection"]["enabled"].as_bool().unwrap_or(false)
                    || !p.config["collection"]["store_file_names"]
                        .as_bool()
                        .unwrap_or(false)
                    || event.policy_revision != p.revision
                    || crate::shadow::content_expired(p, event)
            }) {
                event.files.clear()
            }
        }
    }
}

/// One monotone receipt per installed authority; bounded independently of the
/// legacy receipt ring. A lost acknowledgement never requeues an earlier event.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentReceipt {
    pub installation: String,
    pub sequence: u64,
    pub id: uuid::Uuid,
}
/// Answers the reply and whether the state changed. A tuple rather than
/// `Result<(Value, bool)>` on purpose: the flag has to survive the ERROR paths too.
/// `restrict_health_queue` and `discard_unpermitted` both run before most of the
/// refusals below, so their work must still be persisted even when the call is refused
/// — and the refusals that persist nothing are the common ones, because the extension
/// re-sends until it sees its id acknowledged.
pub fn receive(state: &mut crate::State, request: &Value) -> (Result<Value>, bool) {
    let mut changed = false;
    let reply = receive_into(state, request, &mut changed);
    (reply, changed)
}

fn receive_health(state: &mut crate::State, request: &Value, batch: &Value,
    installation: &str, sequence: u64, changed: &mut bool) -> Result<Value> {
    *changed |= crate::detection::restrict_health_queue(state);
    let id = uuid::Uuid::parse_str(batch["id"].as_str().ok_or("health identity absent")?)?;
    if let Some(receipt) = &state.browser_broker_receipt {
        if receipt.installation != installation || sequence < receipt.sequence {
            return Err("old health authority".into());
        }
        if sequence == receipt.sequence {
            if receipt.id != id {
                return Err("health sequence collision".into());
            }
            return Ok(json!({"ok":true,"durable":true,"id":id}));
        }
    }
    let policy = crate::shadow::cached(state)?;
    let mut batch = batch.clone();
    // Narrows the local copy, not `state`: nothing to report to `changed` here.
    // The success path below sets it unconditionally; the error paths must not,
    // or the caller re-encrypts a store that did not move.
    crate::detection::restrict_health(&mut batch, Some(&policy));
    let start = milvago_browser_agent::Timestamp::parse_rfc3339(
        batch["window_start"]
            .as_str()
            .ok_or("health window absent")?,
    )?;
    if start >= milvago_browser_agent::Timestamp::now() - time::Duration::days(30) {
        *changed |= crate::detection::enqueue_health(
            state,
            &batch,
            request["tool"].as_str().ok_or("health tool absent")?,
        )?;
    }
    *changed = true;
    state.browser_broker_receipt = Some(AgentReceipt {
        installation: installation.into(),
        sequence,
        id,
    });
    Ok(json!({"ok":true,"durable":true,"id":id}))
}

/// Queues one event the current policy still collects.
fn queue_event(state: &mut crate::State, policy: &ShadowPolicy, event: &mut ShadowEvent, owner: String, changed: &mut bool) -> Result<()> {
    let id = event.id;
    // A delivery sent again after its receipt was forgotten. The first fact stays; refusing
    // the second forever would wedge the head of the machine-wide SYSTEM queue.
    if state.shadow_queue.iter().any(|queued| queued.id == id) {
        return Ok(());
    }
    let occurred = event.occurred_at;
    let user = event.user.clone();
    let revision = event.policy_revision;
    if !policy.config["collection"]["store_file_names"]
        .as_bool()
        .unwrap_or(false)
        || event.policy_revision != policy.revision
        || crate::shadow::content_expired(policy, event)
    {
        event.files.clear()
    }
    if !policy.config["collection"]["store_content"]
        .as_bool()
        .unwrap_or(false)
        || event.policy_revision != policy.revision
        || crate::shadow::content_expired(policy, event)
    {
        event.discard_content()
    }
    let mut input = serde_json::to_value(&*event)?;
    let obj = input.as_object_mut().ok_or("invalid broker event")?;
    for key in ["id", "occurred_at", "user", "dlp", "delivery_intent", "delivery_format"] {
        obj.remove(key);
    }
    *changed = true;
    // An event the current policy refuses for good (its service was disabled since
    // SYSTEM admitted it) is acknowledged and dropped, as when collection is off:
    // refused forever, it would wedge the head of the machine-wide SYSTEM queue.
    let mut narrow=policy.clone();
    if event.dlp.is_some() {narrow.config["collection"]["enabled"]=json!(true);}
    if crate::shadow::browser_event(&narrow, state.detection.revision, input.clone()).is_err() {
        return Ok(());
    }
    let mut prepared=crate::shadow::browser_event(&narrow,state.detection.revision,input)?;
    prepared.dlp=event.dlp.clone();
    let size=crate::shadow::fit_event(&mut prepared)?;
    crate::config::current().queue.check(state,1,size)?;
    let generated=prepared.id;
    state.shadow_queue.push(prepared);
    let received = state
        .shadow_queue
        .iter_mut()
        .find(|e| e.id == generated)
        .ok_or("broker event not queued")?;
    received.id = id;
    received.delivery_intent = event.delivery_intent;
    received.delivery_format = event.delivery_format;
    received.occurred_at = occurred;
    received.user = user;
    received.policy_revision = revision;
    // OS attribution is added after parsing; include it in the admission budget.
    if let Err(error) = crate::browser_queue_quota::claim(state, id, owner) {
        crate::browser_queue_quota::rollback(state, id);
        return Err(error);
    }
    Ok(())
}

fn receive_into(state: &mut crate::State, request: &Value, changed: &mut bool) -> Result<Value> {
    if request["caller"]["system"] != true {
        return Err("browser broker requires SYSTEM".into());
    }
    let installation = request["installation"]
        .as_str()
        .ok_or("broker identity missing")?;
    uuid::Uuid::parse_str(installation)?;
    let sequence = request["sequence"]
        .as_u64()
        .filter(|s| *s > 0)
        .ok_or("broker sequence missing")?;
    if let Some(batch) = request.get("batch") {
        return receive_health(state, request, batch, installation, sequence, changed);
    }
    let owner = crate::browser_queue_quota::broker_owner(request)?;
    let mut event: ShadowEvent = serde_json::from_value(request["event"].clone())?;
    *changed |= crate::shadow::discard_unpermitted(state);
    if let Some(receipt) = &state.browser_broker_receipt {
        if receipt.installation != installation {
            return Err("foreign browser broker".into());
        }
        if sequence < receipt.sequence {
            return Err("old browser delivery".into());
        }
        if sequence == receipt.sequence {
            if event.id != receipt.id {
                return Err("browser delivery collision".into());
            }
            return Ok(json!({"ok":true,"durable":true,"id":event.id}));
        }
    }
    let policy = crate::shadow::cached(state)?;
    // Retention is applied before accepting or retrying custody, including when
    // collection was turned off during the outage.
    let collect = policy.config["collection"]["enabled"]==true ||
        (event.dlp.as_ref().is_some_and(|t|t.valid()) && crate::shadow::dlp_transport::journal(&policy));
    if collect {
        queue_event(state, &policy, &mut event, owner, changed)?;
    }
    *changed = true;
    state.browser_broker_receipt = Some(AgentReceipt {
        installation: installation.into(),
        sequence,
        id: event.id,
    });
    Ok(json!({"ok":true,"durable":true,"id":event.id}))
}
