use crate::{Result, Store, cached_policy, enqueue};
use serde_json::{Value, json};
#[cfg(feature = "model-control")]
#[path = "native_enterprise.rs"]
mod enterprise;

#[path = "browser_control.rs"]
mod control_projection;

/// Shortest interval between two policy synchronizations triggered by an IPC
/// caller. The watch loop synchronizes every 60 s on its own; this only bounds
/// the repair path taken when no valid cached policy remains.
const RESYNC_COOLDOWN_SECONDS: i64 = 30;

/// OS account of the process behind the connection, stamped on every request by the
/// IPC layer, which overwrites whatever the client sent under `caller`. It is
/// therefore the operating system's word, never the browser's. Empty when the account
/// could not be determined, so a record is then simply left unattributed.
fn caller_user(request: &Value) -> Option<String> {
    let user = crate::session_user::sanitize(request["caller"]["user"].as_str()?);
    (!user.is_empty()).then_some(user)
}
/// Attribute a freshly queued record to the calling account, the way a native
/// record carries the profile it was collected from. Informational only: the
/// verified association remains the authority on identity.
fn attribute(state: &mut crate::State, id: uuid::Uuid, user: Option<String>) -> crate::Result<()> {
    if let Some(event) = state.shadow_queue.iter_mut().find(|event| event.id == id) {
        event.user = user;
    }
    if let Err(error) = crate::config::current().queue.check(state, 0, 0) {
        state.shadow_queue.pop();
        return Err(error);
    }
    Ok(())
}

/// Reduce a verified policy to what the browser extension actually consumes.
///
/// The IPC endpoint is reachable by every signed-in local user, so answering with
/// the whole policy handed each of them the organization's watched keywords, its
/// exceptions, its custom masking expressions and its block message. The extension
/// needs the service list, the collection switches, the model rules, and just
/// enough of the protection block to know that a local decision is required —
/// never the terms themselves. Keyword entries are therefore redacted while their
/// count is preserved, because the extension uses that count to keep network
/// control authoritative.
pub(crate) fn browser_policy(policy: &crate::shadow::ShadowPolicy) -> Value {
    let config = &policy.config;
    let mut out = json!({});
    for key in ["services", "collection", "model_access", "discovery"] {
        if let Some(value) = config.get(key) {
            out[key] = value.clone();
        }
    }
    // Blocking a known platform is Enterprise: a Community agent never hands a list on.
    if cfg!(feature = "enterprise-extension") {
        if let Some(value) = config.get("blocked_platforms") {
            out["blocked_platforms"] = value.clone();
        }
    }
    // The browser learns only whether it must seal uncontrolled transports. The
    // privileged broker keeps detector definitions and organization-specific terms.
    if let Some(dlp) = config.get("dlp") {
        let active = dlp["inspection"] == true && dlp["rules"].as_array().is_some_and(|rules|
            rules.iter().any(|r|r["mode"]=="active" && (r["consequence"]["action"]!="observe" || r["review"]==true)));
        out["dlp_control"] = json!({"enabled":active,"journal":dlp["journal"],"fingerprint":config["dlp_fingerprint"]});
    }
    let protection = &config["protection"];
    let keywords = protection["keywords"].as_array().map_or(0, Vec::len);
    out["protection"] = json!({
        "block_uploads": protection["block_uploads"].as_bool().unwrap_or(false),
        "exact": protection["exact"].clone(),
        "unicode": protection["unicode"].clone(),
        "fuzzy": protection["fuzzy"].clone(),
        "keywords": vec![Value::Null; keywords],
    });
    out["privacy"] = json!({"enabled": config["privacy"]["enabled"].as_bool().unwrap_or(false)});
    if config["dlp_legacy_disabled"]==true {
        out["protection"]["keywords"]=json!([]);
        out["protection"]["block_uploads"]=json!(false);
        out["privacy"]["enabled"]=json!(false);
    }
    json!({
        "version": policy.version,
        "revision": policy.revision,
        "issued_at": policy.issued_at,
        // Local service lease; the server-signed envelope is never altered.
        "expires_at": milvago_browser_agent::Timestamp::now() + time::Duration::seconds(90),
        "signed_expires_at": policy.expires_at,
        "config": out,
    })
}

/// A stale-message fence, never a peer identity or a transport authorization.
/// Policy validity is checked separately on every operation; renewals do not
/// rebind pending observations to another enrollment.
pub(crate) fn safari_browser_context(state: &crate::State) -> Result<String> {
    use sha2::{Digest, Sha256};
    crate::shadow::cached(state)?;
    if state.credential.is_empty() || state.server_url.is_empty()
        || uuid::Uuid::parse_str(&state.device_id).ok().is_none_or(|id| id.is_nil())
    {
        return Err("Safari enrollment unavailable".into());
    }
    let generation = state.authorization_generation.to_be_bytes();
    let mut hash = Sha256::new();
    for part in [
        b"milvago-safari-context-v1".as_slice(),
        crate::extension_update::EDITION.as_bytes(), env!("CARGO_PKG_VERSION").as_bytes(),
        state.device_id.as_bytes(), state.server_url.as_bytes(), state.public_key.as_bytes(),
        state.credential.as_bytes(), generation.as_slice(),
    ] {
        hash.update((part.len() as u64).to_be_bytes());
        hash.update(part);
    }
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(64);
    for byte in hash.finalize() {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 15) as usize] as char);
    }
    Ok(output)
}

fn safari_content_consent(policy: &crate::shadow::ShadowPolicy, event: &Value) -> Result<()> {
    let has_text = ["prompt", "response"].iter()
        .any(|key| event.get(key).is_some_and(|value| !value.is_null()));
    let has_names = event.get("files")
        .is_some_and(|value| value.as_array().is_none_or(|files| !files.is_empty()));
    // The browser stamps the policy used at capture. A delayed delivery must
    // not acquire fresh consent when retention is turned off and on again.
    if (has_text || has_names) && event["policy_revision"].as_u64() != Some(policy.revision) {
        return Err("Safari capture policy changed".into());
    }
    if has_text && policy.config["collection"]["store_content"] != true {
        return Err("Safari content collection unavailable".into());
    }
    if has_names && policy.config["collection"]["store_file_names"] != true {
        return Err("Safari file name collection unavailable".into());
    }
    Ok(())
}

/// The privileged cache never persists a browser-supplied event directly.
/// The main agent validates and masks it with the complete signed policy,
/// then returns a provenance-bound, identity-free value for SYSTEM custody.
fn prepare_event(store: &Store, state: &mut crate::State, request: &Value) -> Result<Value> {
    if request.as_object().is_none_or(|object| object.keys().any(|key|
        !matches!(key.as_str(), "op" | "event" | "caller"))) {
        return Err("prepared event fields refused".into());
    }
    if crate::shadow::discard_unpermitted(state) {
        store.save(state)?;
    }
    let policy = crate::shadow::cached(state)?;
    let input = request.get("event").ok_or("prepared event absent")?.clone();
    let input_hash = crate::browser_cache::hash(&serde_json::to_vec(&input)?);
    let mut event = crate::shadow::browser_event(&policy, state.detection.revision, input)?;
    event.id = uuid::Uuid::nil();
    event.user = None;
    Ok(json!({"ok":true,"event":event,"provenance":{
        "policy_revision":policy.revision,
        "policy_content_hash":crate::browser_cache::policy_content_hash(&policy)?,
        "authorization_generation":state.authorization_generation,
        "catalog_revision":state.detection.revision,
        "input_hash":input_hash
    }}))
}

/// What the request said about an exchange already recorded. Both paths reach
/// the same rule: fill what is empty, never revise, never create an event. The
/// browser path names the event by the identity the agent itself handed back;
/// an identity it does not recognize designates nothing.
fn complete_exchange(op: &str, store: &Store, state: &mut crate::State, request: &Value, safari: bool) -> Result<Value> {
    if safari && crate::shadow::cached(state)?.config["collection"]["enabled"] != true {
        return Err("Safari collection disabled".into());
    }
    let fields = request.get("completion").ok_or("missing completion")?;
    let completion = if op == "broker_complete" {
        crate::shadow::ShadowCompletion::parse(fields)?
    } else {
        // A delivery identity this account never used designates nothing: the
        // completion is dropped, never guessed and never turned into an event.
        let Some(id) = crate::detection::completed_delivery(state, request)? else {
            return Ok(json!({"ok":true,"applied":false}));
        };
        crate::shadow::ShadowCompletion::parse_for(id, fields)?
    };
    let applied = crate::shadow::complete(state, completion)?;
    store.save(state)?;
    Ok(json!({"ok":true,"applied":applied}))
}

fn policy_reply(state: &crate::State, safari_context: Option<String>) -> Result<Value> {
    let policy = crate::shadow::cached(state)?;
    let mut browser=browser_policy(&policy);
    if safari_context.is_some(){
        let control=control_projection::safari(&policy)?;
        if browser["config"].get("dlp_control").is_some(){
            browser["config"]["dlp_control"]["enabled"]=json!(!control["dlp_services"].as_array().is_none_or(Vec::is_empty));
        }
        browser["config"]["browser_control"]=control;
    }
    let mut reply = json!({"ok":true,"policy":browser,"online":state.shadow_online,
        "cache_policy_hash": crate::browser_cache::source_hash(&crate::browser_cache::source(state)?)?,
        "cache_authorization_generation":state.authorization_generation,
        "cache_policy_content_hash":crate::browser_cache::policy_content_hash(&policy)?,
        "cache_catalog_content_hash":state.detection.content_hash,"cache_catalog_revision":state.detection.revision});
    if let Some(context) = safari_context { reply["browser_authority"] = context.into(); }
    Ok(reply)
}

fn legacy_event(home: &std::path::Path, store: Store, state: &mut crate::State, request: &Value) -> Result<Value> {
    let provider = request
        .get("provider")
        .and_then(Value::as_str)
        .ok_or("missing provider")?;
    let characters = request
        .get("characters")
        .and_then(Value::as_u64)
        .ok_or("missing character count")?;
    if request
        .as_object()
        .ok_or("object required")?
        .keys()
        .any(|k| !matches!(k.as_str(), "op" | "provider" | "characters"))
    {
        return Err("unexpected event field".into());
    }
    let id = enqueue(state, provider, characters.try_into()?)?;
    store.save(state)?;
    // Queue durability precedes any network attempt; failures retain events.
    drop(store);
    let delivered = crate::shadow::flush_home(home, true, time::Duration::seconds(5)).unwrap_or(0);
    Ok(json!({"ok":true,"id":id,"delivered":delivered}))
}

pub fn native_message(home: &std::path::Path, request: Value) -> Result<Value> {
    let op = request
        .get("op")
        .and_then(Value::as_str)
        .ok_or("missing operation")?;
    require_system_broker(op, &request)?;
    let store = Store::open(home)?;
    let mut state = store.load()?;
    let safari_context = if request["tool"] == "safari" {
        Some(safari_browser_context(&state)?)
    } else { None };
    if op == "browser_context" {
        return Ok(json!({"ok":true,"browser_authority":safari_context.ok_or("Safari context required")?}));
    }
    if let Some(expected) = &safari_context {
        if !matches!(op, "health" | "status" | "policy_v2" | "policy_v3")
            && request["browser_authority"].as_str() != Some(expected.as_str())
        {
            return Err("Safari browser context changed".into());
        }
    }
    // Any operation carrying a browser identifies a live extension. Recorded before
    // dispatch so a refused operation still proves the extension is running.
    if let Some(tool) = request["tool"].as_str() {
        if crate::shadow::observe_browser(&mut state, tool) {
            store.save(&state)?;
        }
    }
    match op {
        "broker_cache_source" => {
            crate::shadow::cached(&state)?;
            Ok(json!({"ok":true,"protocol":crate::browser_cache::PROTOCOL,"op":"cache_prepare",
                "origin":state.server_url.trim_end_matches('/'),"organization_anchor":state.public_key,
                "authorization_generation":state.authorization_generation,"policy":crate::browser_cache::source(&state)?,"catalog":state.detection.envelope}))
        }
        "broker_event" => {
            // Saved only when something actually changed: the extension re-sends until it
            // sees its delivery acknowledged, so the duplicate-sequence path is the
            // common one, and re-encrypting the whole store for it was free work.
            let (reply,changed)=crate::browser_broker::receive(&mut state,&request);
            if changed { store.save(&state)?; }
            reply
        }
        "broker_prepare_event" => prepare_event(&store, &mut state, &request),
        "event_complete" | "broker_complete" => complete_exchange(op, &store, &mut state, &request, safari_context.is_some()),
        "event_receipt" => {
            if safari_context.is_none() { return Err("Safari context required".into()); }
            let id = crate::detection::completed_delivery(&state, &request)?;
            Ok(json!({"ok":true,"delivery_id":request["delivery_id"],"durable":id.is_some(),"id":id}))
        }
        "catalog" => {
            crate::shadow::cached(&state)?;
            Ok(crate::detection::browser(&state))
        }
        "detector_health" => {
            let batch = request.get("batch").ok_or("missing health batch")?;
            // Same reasoning as broker_event: a duplicate batch id queues nothing.
            if crate::detection::enqueue_health(&mut state,batch,request["tool"].as_str().unwrap_or(""))? {
                store.save(&state)?;
            }
            Ok(json!({"ok":true,"accepted_health_ids":[batch["id"]]}))
        }
        "policy_v2" | "policy_v3" => policy_reply(&state, safari_context),
        "dlp_enforcement" => {
            let tool=request["tool"].as_str().filter(|t|crate::shadow::BROWSER_REQUEST_TOOLS.contains(t)).ok_or("invalid DLP browser")?;
            let key=format!("dlp/{tool}");let now=milvago_browser_agent::Timestamp::now();
            if state.enforcement_attempts.get(&key).is_some_and(|at|*at<=now&&now-*at<time::Duration::seconds(20)){return Err("DLP enforcement cooldown".into());}
            state.enforcement_attempts.insert(key,now);store.save(&state)?;
            drop(store);
            crate::shadow::dlp_transport::report(&state,&request)?;
            Ok(json!({"ok":true}))
        }
        "inspect" | "broker_inspect" => {
            // Saving only when the queue actually changed: an inspection is the
            // hottest op on this channel and re-encrypting the whole queue on every
            // call, under the store's exclusive lock, is a machine-wide outage any
            // local user can ask for.
            if crate::shadow::discard_unpermitted(&mut state) {
                store.save(&state)?;
            }
            // The engine runs on the loaded copy, not under the exclusive lock.
            drop(store);
            let policy = crate::shadow::cached(&state)?;
            let inspection=inspect_request(&policy, &request)?;
            if op=="broker_inspect"{Ok(json!({"ok":true,"inspection":inspection,"policy_content_hash":crate::browser_cache::policy_content_hash(&policy)?}))}
            else{Ok(inspection)}
        }
        // Pre-send control of the agentic command-line tools is an Enterprise
        // capability, and Community's server refuses a native record outright.
        #[cfg(not(feature = "model-control"))]
        "inspect_cli" => Err("command-line control unavailable in this edition".into()),
        #[cfg(feature = "model-control")]
        "inspect_cli" => enterprise::inspect_cli(home, &request, store, state),
        // Enforcement reports only exist for per-model control.
        #[cfg(not(feature = "model-control"))]
        "enforcement" => Err("model control unavailable in this edition".into()),
        #[cfg(feature = "model-control")]
        "enforcement" => enterprise::enforcement(&request, store, state),
        "event_v2" => {
            let owner = crate::browser_queue_quota::caller_owner(&request)?;
            let event = request.get("event").ok_or("missing event")?;
            if safari_context.is_some() { safari_content_consent(&crate::shadow::cached(&state)?, event)?; }
            let event = event.clone();
            if let Some(id)=crate::detection::delivery_receipt(&state,&request,&event)? {
                return Ok(json!({"ok":true,"id":id,"delivered":0}));
            }
            let queued = crate::shadow::enqueue_browser(&mut state, event.clone()).and_then(|id| {
                attribute(&mut state, id, caller_user(&request))?;
                if let Err(error) = crate::browser_queue_quota::claim(&mut state, id, owner) {
                    crate::browser_queue_quota::rollback(&mut state, id);
                    return Err(error);
                }
                Ok(id)
            });
            // A refused event changes nothing worth a rewrite of the whole store.
            let id = queued?;
            crate::detection::remember_delivery(&mut state,&request,&event,id)?;
            store.save(&state)?;
            drop(store);
            // A durable local receipt never waits for a server round trip.
            let delivered = 0;
            Ok(json!({"ok":true,"id":id,"delivered":delivered}))
        }
        "associate" => {
            let now = milvago_browser_agent::Timestamp::now();
            if state.association_attempted_at
                .is_some_and(|last| last <= now && now - last < time::Duration::seconds(5)) {
                return Err("association cooldown".into());
            }
            state.association_attempted_at = Some(now);
            store.save(&state)?;
            drop(store);
            let reply = crate::shadow::association(&state)?;
            Ok(json!({"ok":true,"association":reply}))
        }
        "policy" => {
            drop(store);
            let _ = crate::shadow::refresh_legacy_home(home, time::Duration::seconds(RESYNC_COOLDOWN_SECONDS));
            let state = { Store::open(home)?.load()? };
            let policy = cached_policy(&state)?;
            Ok(json!({"ok":true,"policy":policy,"online":state.shadow_online}))
        }
        "event" => legacy_event(home, store, &mut state, &request),
        "status" => Ok(
            json!({"ok":true,"enrolled":!state.credential.is_empty(),"queued":state.queue.len()+state.shadow_queue.len(),"edition":"community","scope":"browser","protocol":3}),
        ),
        _ => Err("unsupported browser operation".into()),
    }
}

fn require_system_broker(op: &str, request: &Value) -> Result<()> {
    if matches!(
        op,
        "broker_event"
            | "broker_prepare_event"
            | "broker_cache_source"
            | "broker_inspect"
            | "broker_complete"
    ) && request["caller"]["system"] != true
    {
        return Err("broker operation requires SYSTEM".into());
    }
    Ok(())
}
// Each edition ships its own extension package, so each binary authenticates its own
// caller. Accepting both identities would let the other edition's extension drive
// this bridge, which is exactly what the split is meant to prevent.
#[cfg(not(feature = "enterprise-extension"))]
const EXTENSION_ID: &str = include_str!("../extension-id.txt");
#[cfg(not(feature = "enterprise-extension"))]
const FIREFOX_ID: &str = "browser-community@milvago.app";
#[cfg(feature = "enterprise-extension")]
const EXTENSION_ID: &str = include_str!("../extension-id-enterprise.txt");
#[cfg(feature = "enterprise-extension")]
const FIREFOX_ID: &str = "browser-enterprise@milvago.app";

// The local updater must only serve packages for identities this bridge accepts.
#[cfg(all(target_os = "linux", feature = "hybrid-channel"))]
pub(crate) fn update_browser_ids() -> (&'static str, &'static str) {
    (EXTENSION_ID.trim(), FIREFOX_ID)
}

pub(crate) fn matches_embedded_browser_ids(chromium: &str, firefox: &str) -> bool {
    !chromium.is_empty() && chromium == EXTENSION_ID.trim() && firefox == FIREFOX_ID
}

pub(crate) fn browser_identity() -> Value {
    json!({"chromium_id":EXTENSION_ID.trim(),"firefox_id":FIREFOX_ID,"chrome_webstore_id":crate::extension_update::CHROME_WEBSTORE_ID})
}

pub fn browser_caller(args: &[String]) -> bool {
    let id = EXTENSION_ID.trim();
    let store = crate::extension_update::CHROME_WEBSTORE_ID;
    args.first()
        .is_some_and(|s| s == &format!("chrome-extension://{id}/") || (!store.is_empty() && s == &format!("chrome-extension://{store}/")))
        || args.get(1).is_some_and(|s| s == FIREFOX_ID)
}

pub(crate) fn inspect_request(policy: &crate::shadow::ShadowPolicy, request: &Value) -> Result<Value> {
    inspect_request_inner(policy,request,false)
}
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn inspect_authorized_request(policy: &crate::shadow::ShadowPolicy, request: &Value) -> Result<Value> {
    inspect_request_inner(policy,request,true)
}
fn inspect_request_inner(policy: &crate::shadow::ShadowPolicy, request: &Value, _lease_authorized:bool) -> Result<Value> {
            if request["tool"] == "safari" { return Err("Safari request enforcement unavailable".into()); }
    evaluate_browser_text(policy,request,_lease_authorized)
}

// Only the macOS broker can construct this proof after it has rechecked
// the Safari enrollment under the store lock. No network model decision
// or request-level authority is available through the page adapter.
#[cfg(all(target_os="macos", feature="hybrid-channel", feature="safari-page-control"))]
pub(crate) fn inspect_safari_page(
    policy:&crate::shadow::ShadowPolicy, request:&Value,
    _page:&crate::browser_broker::macos::VerifiedSafariPage,
) -> Result<Value> {
    if request["tool"]!="safari" || request["op"]!="inspect" || request["check_model"]!=false
        || !request["model"].is_null() || !request["platform_id"].is_null()
    {
        return Err("Safari page inspection context refused".into());
    }
    evaluate_browser_text(policy,request,false)
}

fn evaluate_browser_text(policy: &crate::shadow::ShadowPolicy, request: &Value, _lease_authorized:bool) -> Result<Value> {
            let text = request["text"].as_str().ok_or("missing inspection text")?;
            let provider = request["provider"].as_str().ok_or("missing provider")?;
            #[cfg_attr(not(feature = "model-control"), allow(unused_mut))]
            let mut facts=std::collections::BTreeMap::new();
            if let Some(tool)=request["tool"].as_str().filter(|t|crate::shadow::BROWSER_CONTROL_TOOLS.contains(t)){facts.insert("tool".into(),tool.into());}
            // Only the network guard's model check carries a request model.
            #[cfg(feature="model-control")]
            if request["check_model"]==true {if let Some(model)=request["model"].as_str().filter(|m|!m.is_empty()&&m.len()<=200){facts.insert("model".into(),model.into());}}
            let mut inspection = crate::shadow::inspect_context(
                policy,
                text,
                provider,
                request["upload"].as_bool().unwrap_or(false),
                "browser",facts,
            )?;
            // Per-model control is an Enterprise capability: the Community agent
            // contains no model decision, so it refuses to answer the question.
            #[cfg(not(feature = "model-control"))]
            if request["check_model"] == true {
                return Err("model control unavailable in this edition".into());
            }
            #[cfg(feature = "model-control")]
            if request["check_model"] == true {
                enterprise::check_model(policy, request, provider, _lease_authorized, &mut inspection)?;
            }
    if request["restoration"].is_null() { return Ok(serde_json::to_value(inspection)?); }
    let restoration = serde_json::from_value(request["restoration"].clone())?;
    let masked = milvago_browser_engine::restoration::renumber(text, &mut inspection, &restoration, |value| crate::sha256_hex(value))
        .map_err(std::io::Error::other)?;
    let mut reply = serde_json::to_value(inspection)?;
    if !masked.is_empty() { reply["masked"] = serde_json::to_value(masked)?; }
    Ok(reply)
}

#[cfg(test)]
mod tests {
    use super::{browser_policy, require_system_broker};
    use serde_json::json;

    #[test]
    fn release_browser_identity_accepts_only_its_exact_origins() {
        let identity = super::browser_identity();
        let local = identity["chromium_id"].as_str().unwrap();
        let store = identity["chrome_webstore_id"].as_str().unwrap();
        let firefox = identity["firefox_id"].as_str().unwrap();
        assert_eq!(crate::browser_broker::capabilities()["browser_identity"], identity);
        assert!(super::browser_caller(&[format!("chrome-extension://{local}/")]));
        assert!(super::browser_caller(&["manifest.json".into(), firefox.into()]));
        if !store.is_empty() { assert!(super::browser_caller(&[format!("chrome-extension://{store}/")])); }
        for id in [local, store] {
            assert!(!super::browser_caller(&[format!("chrome-extension://{id}.invalid/")]));
            assert!(!super::browser_caller(&[format!("chrome-extension://{id}/other")]));
            assert!(!super::browser_caller(&[format!("https://{id}/")]));
        }
        assert!(!super::browser_caller(&["chrome-extension:///".into()]));
        assert!(!super::browser_caller(&["chrome-extension://cccccccccccccccccccccccccccccccc/".into()]));
    }

    #[test]
    fn embedded_browser_ids_must_match_both_native_callers() {
        let chrome = super::EXTENSION_ID.trim();
        let firefox = super::FIREFOX_ID;
        assert!(super::matches_embedded_browser_ids(chrome, firefox));
        assert!(super::browser_caller(&[format!(
            "chrome-extension://{chrome}/"
        )]));
        assert!(super::browser_caller(&[
            "manifest.json".into(),
            firefox.into()
        ]));
        let foreign = if chrome.starts_with('a') { "b" } else { "a" }.repeat(32);
        for (one, two) in [
            (foreign.as_str(), firefox),
            (chrome, "other@example.invalid"),
            ("", firefox),
            (chrome, ""),
            (firefox, chrome),
        ] {
            assert!(!super::matches_embedded_browser_ids(one, two));
        }
    }

    fn policy(config: serde_json::Value) -> crate::shadow::ShadowPolicy {
        crate::shadow::ShadowPolicy {
            version: 3,
            revision: 7,
            issued_at: milvago_browser_agent::Timestamp::now(),
            expires_at: milvago_browser_agent::Timestamp::now() + time::Duration::minutes(15),
            config,
            capabilities: vec!["native".into()],
        }
    }

    #[test]
    fn browser_answer_withholds_detection_secrets() {
        let out = browser_policy(&policy(json!({
            "collection": {"enabled": true, "store_content": false},
            "services": [{"id": "chatgpt", "domains": ["chatgpt.com"], "mode": "observe", "enabled": true}],
            "protection": {
                "block_uploads": true,
                "exact": "block",
                "unicode": "observe",
                "fuzzy": "off",
                "keywords": ["projet-interne", "codename"],
                "exceptions": ["projet-public"],
                "message": "Interdit par votre organisation."
            },
            "privacy": {"enabled": true, "review": false, "types": ["email"], "custom_rules": [{"name": "matricule", "pattern": "[0-9]{9}"}]},
            "classification": {"browser": ["iban"], "coding": [], "medical_terms": ["diagnostic"]}
        })));
        let text = out.to_string();
        for secret in [
            "projet-interne",
            "codename",
            "projet-public",
            "Interdit par votre organisation.",
            "[0-9]{9}",
            "matricule",
            "diagnostic",
            "iban",
        ] {
            assert!(!text.contains(secret), "browser answer leaked {secret}");
        }
        assert!(out["config"].get("classification").is_none());
        assert!(out["config"]["protection"].get("exceptions").is_none());
        assert!(out["config"]["protection"].get("message").is_none());
        assert!(out["config"]["privacy"].get("types").is_none());
        assert!(out["config"]["privacy"].get("custom_rules").is_none());
    }

    #[test]
    fn broker_preparation_is_reserved_to_system() {
        let request = json!({"caller":{"system":false}});
        assert!(require_system_broker("broker_prepare_event", &request).is_err());
        assert!(require_system_broker("broker_event", &request).is_err());
        assert!(require_system_broker("policy_v3", &request).is_ok());
        let system = json!({"caller":{"system":true}});
        assert!(require_system_broker("broker_prepare_event", &system).is_ok());
    }

    // Blocking a known platform is Enterprise: only an agent built with the Enterprise
    // extension hands the list on; a Community agent drops it whatever the server sent.
    #[test]
    fn browser_answer_carries_blocked_platforms_in_enterprise_only() {
        let out = browser_policy(&policy(json!({
            "collection": {"enabled": true},
            "services": [],
            "blocked_platforms": [{"id": "mammouth", "domains": ["mammouth.ai"]}]
        })));
        assert_eq!(out["config"].get("blocked_platforms").is_some(), cfg!(feature = "enterprise-extension"));
    }

    #[test]
    fn browser_answer_keeps_what_the_extension_decides_with() {
        let out = browser_policy(&policy(json!({
            "collection": {"enabled": true, "store_content": true},
            "services": [{"id": "claude", "domains": ["claude.ai"], "mode": "block", "enabled": true}],
            "protection": {"block_uploads": true, "exact": "block", "unicode": "observe", "fuzzy": "off", "keywords": ["a", "b", "c"]},
            "privacy": {"enabled": true, "types": [], "custom_rules": []},
            "model_access": [{"platform_id": "claude", "channel": "browser", "mode": "allowlist", "models": ["claude-opus-4"]}]
        })));
        assert_eq!(out["version"], 3);
        assert_eq!(out["revision"], 7);
        assert_eq!(out["config"]["services"][0]["domains"][0], "claude.ai");
        assert_eq!(out["config"]["collection"]["store_content"], true);
        assert_eq!(out["config"]["model_access"][0]["models"][0], "claude-opus-4");
        assert_eq!(out["config"]["protection"]["block_uploads"], true);
        assert_eq!(out["config"]["protection"]["exact"], "block");
        assert_eq!(out["config"]["privacy"]["enabled"], true);
        // The count is what keeps network control authoritative; the terms are not.
        assert_eq!(out["config"]["protection"]["keywords"].as_array().unwrap().len(), 3);
        assert!(out["config"]["protection"]["keywords"]
            .as_array()
            .unwrap()
            .iter()
            .all(serde_json::Value::is_null));
    }

    #[test]
    fn browser_answer_omits_a_model_rule_the_edition_never_carries() {
        let out = browser_policy(&policy(json!({
            "collection": {"enabled": true, "store_content": false},
            "services": [],
            "protection": {"keywords": []},
            "privacy": {"enabled": false}
        })));
        assert!(out["config"].get("model_access").is_none());
    }
}
