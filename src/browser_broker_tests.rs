// Intended to be included as `#[cfg(test)] mod browser_broker_tests;` by the
// endpoint crate.  It deliberately exercises the real sealed cache and signed
// protocol values; it does not mock cryptography or queue accounting.
use crate::{Envelope, State, browser_broker as broker, browser_cache as cache, detection, shadow};
use base64::{Engine, engine::general_purpose::STANDARD};
use time::Duration; use milvago_browser_agent::Timestamp;
use ed25519_dalek::{Signature, SigningKey, VerifyingKey};

use serde::Serialize;
use serde_json::{Value, json};


fn authority() -> SigningKey {
    let mut seed = [0u8; 32];
    crate::fill_random(&mut seed);
    SigningKey::from_bytes(&seed)
}

fn signed<T: Serialize>(key: &SigningKey, value: &T) -> Envelope {
    use ed25519_dalek::Signer;
    let bytes = serde_json::to_vec(value).unwrap();
    Envelope {
        payload: STANDARD.encode(&bytes),
        signature: STANDARD.encode(key.sign(&bytes).to_bytes()),
    }
}

fn policy(key: &SigningKey) -> Envelope {
    let now = Timestamp::now();
    signed(
        key,
        &json!({
            "version": 3, "revision": 1, "issued_at": now, "expires_at": now + Duration::minutes(10),
            "capabilities": [],
            "config": {
                "collection": {"enabled": true, "store_content": true, "store_file_names": true},
                "services": [{"id":"chatgpt", "domains": ["chatgpt.com"], "enabled": true, "mode": "observe"}],
                "privacy": {"enabled": false}, "protection": {}
            }
        }),
    )
}

fn catalog_header() -> detection::Header {
    let now = Timestamp::now();
    let content = detection::Content {
        providers: vec![detection::Provider {
            id: "chatgpt".into(),
            label: "Test provider".into(),
            domains: vec!["chatgpt.com".into()],
            aliases: vec![],
            conversation_path: String::new(),
            conversation_segment: 0,
            conversation_paths: vec![],
            dom: detection::Dom {
                editor: String::new(),
                send: String::new(),
                response: String::new(),
            },
            network: vec![],
            qualified_at: now.to_rfc3339(),
            asset_hosts: vec![],
        }],
        native_tools: vec![],
        heuristics: detection::Heuristics {
            keys: vec![],
            mime_types: vec![],
        },
        known_platforms: vec![],
        proxy_applications: None,
    };
    let raw = serde_json::to_vec(&content).unwrap();
    let header = detection::Header {
        kind: "detection_catalog".into(),
        schema: 1,
        revision: 1,
        issued_at: now,
        expires_at: now + Duration::minutes(10),
        min_engine: detection::Engines {
            extension: detection::ENGINE_VERSION.into(),
            bridge: detection::ENGINE_VERSION.into(),
        },
        content_hash: crate::sha256_hex(&raw),
        content: STANDARD.encode(raw),
    };
    header
}

#[cfg(feature = "hybrid-channel")]
#[path = "browser_test_v5.rs"]
pub(crate) mod v5;

fn issue(state: &mut State, key: &SigningKey, policy: &shadow::ShadowPolicy, catalog: &Envelope) {
    #[cfg(feature = "hybrid-channel")]
    if crate::hybrid::PIN.is_some() {
        v5::apply(state, policy, key, Some(catalog));
        return;
    }
    let _ = catalog;
    state.shadow_revision = policy.revision;
    state.shadow_policy = Some(signed(key, policy));
}

fn prepared() -> (cache::Journal, cache::Keys, State, SigningKey) {
    let (journal, keys, state, authority, _) = portable_replay_prepared();
    (journal, keys, state, authority)
}

fn portable_replay_prepared() -> (cache::Journal, cache::Keys, State, SigningKey, Envelope) {
    // All cases share a synthetic catalog, but each gets a fresh installation,
    // cache key, signing authority and independent journal.
    static CATALOG: std::sync::OnceLock<detection::Header> = std::sync::OnceLock::new();
    let policy_key = authority();
    let catalogue = signed(&policy_key, CATALOG.get_or_init(catalog_header));
    let keys = cache::Keys::generate();
    let mut state = State {
        device_id: "33333333-3333-4333-8333-333333333333".into(),
        server_url: "https://example.test".into(),
        public_key: STANDARD.encode(policy_key.verifying_key().as_bytes()),
        detection: detection::Cache {revision: 1, ..Default::default()},
        ..Default::default()
    };
    let initial = shadow::verify(&policy(&policy_key), &state.public_key, 1, Timestamp::now()).unwrap();
    issue(&mut state, &policy_key, &initial, &catalogue);
    let pin = cache::Pin {
        installation: uuid::Uuid::new_v4().to_string(),
        edition: crate::extension_update::EDITION.into(),
        origin: state.server_url.clone(),
        organization_anchor: state.public_key.clone(),
        signing_key: keys.public(),
    };
    let mut journal = cache::Journal::new(pin).unwrap();
    let source = cache::source(&state).unwrap();
    cache::prepare_source(&mut journal, &keys, &source, &catalogue).unwrap();
    assert_eq!(cache::source_hash(&source).unwrap(), journal.policy_hash);
    assert_eq!(cache::envelope_hash(&catalogue).unwrap(), journal.catalog_hash);
    assert_eq!(cache::policy_content_hash(&shadow::cached(&state).unwrap()).unwrap(), journal.policy_content_hash);
    (journal, keys, state, policy_key, catalogue)
}

fn wrapped(request: Value) -> Value {
    json!({"protocol": broker::PROTOCOL, "op": "browser_request", "caller": {"user": "unit-user","sid":"S-1-5-21-1-2-3-1001"},
        "body": STANDARD.encode(serde_json::to_vec(&request).unwrap())})
}

fn event_request(delivery_id: uuid::Uuid, characters: u32) -> Value {
    wrapped(json!({"protocol":broker::PROTOCOL,"op":"browser_event",
        "challenge":STANDARD.encode([7u8;32]),"tool":"chrome","delivery_id":delivery_id.to_string(),
        "event":{"kind":"prompt","provider":"chatgpt.com","source":"browser","tool":"chrome",
            "action":"observed","characters":characters,"labels":[],"prompt":"synthetic local text"}}))
}


#[cfg(all(target_os = "macos", feature = "hybrid-channel"))]
fn managed_fixture() -> State {
    let (_, _, mut state, _, _) = portable_replay_prepared();
    state.credential = format!("mtls-v1:{}", uuid::Uuid::new_v4());
    state
}


#[cfg(all(target_os = "macos", feature = "hybrid-channel", feature = "portable-proxy"))]
fn managed_registration() -> State {
    let mut state = managed_fixture();
    state.machine = Some(crate::bootstrap::MachineBinding {
        fingerprint: "macos|bb123456-1234-4321-abcd-0123456789ab".into(),
        host: "lab".into(), label: "lab".into(), provision: None,
    });
    state.update_public_key = Some(state.public_key.clone());
    state
}

#[cfg(all(target_os = "macos", feature = "hybrid-channel", feature = "portable-proxy"))]
fn managed_commit(home: &std::path::Path, state: &mut State) -> crate::Result<()> {
    state.shadow_online = true;
    state.shadow_synced_at = Some(Timestamp::now());
    let store = crate::Store::open(home)?;
    store.save(state)?;
    broker::macos::after_policy_commit(&store, state, state.shadow_revision)
}

#[cfg(all(target_os = "macos", feature = "hybrid-channel", feature = "portable-proxy"))]
fn managed_export(home: &std::path::Path, root: &State) -> crate::Result<Vec<u8>> {
    use std::os::unix::fs::MetadataExt;
    let owner = std::fs::metadata(home)?;
    broker::macos::read_public(home, (owner.uid(), owner.gid()), |state| {
        broker::macos::matches_registration(state, root)
    })
}

#[cfg(all(target_os = "macos", feature = "hybrid-channel", feature = "portable-proxy"))]
#[test]
fn managed_browser_public_export_follows_committed_enrollment() -> crate::Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use broker::macos::{after_policy_commit, matches_registration, read_public};
    if crate::hybrid::PIN.is_none() { return Ok(()); }
    let dir = tempfile::tempdir()?;
    let home = dir.path().canonicalize()?;
    let mut state = managed_registration();
    let revision = state.shadow_revision;
    let mut root = {
        let store = crate::Store::open(&home)?;
        store.save(&state)?;
        assert!(after_policy_commit(&store, &mut state, revision).is_err());
        state.shadow_online = true;
        state.shadow_synced_at = Some(Timestamp::now());
        assert!(after_policy_commit(&store, &mut state, revision + 1).is_err());
        assert!(store.load()?.managed_browser.is_none());
        store.load()?
    };
    assert!(managed_export(&home, &root).is_err());
    managed_commit(&home, &mut state)?;
    let owner = std::fs::metadata(&home)?;
    let ids = (owner.uid(), owner.gid());
    let bytes = managed_export(&home, &root)?;
    let pin: cache::Pin = serde_json::from_slice(&bytes)?;
    assert!(pin == broker::macos::prepare(&home)?);
    let public: Value = serde_json::from_slice(&bytes)?;
    assert_eq!(public.as_object().unwrap().len(), 5);
    assert_eq!(public["edition"], crate::extension_update::EDITION);
    let data = home.join("state.bin");
    let sealed = std::fs::read(&data)?;
    {
        let store = crate::Store::open(&home)?;
        after_policy_commit(&store, &mut state, revision)?;
    }
    assert_eq!(std::fs::read(&data)?, sealed);
    assert!(read_public(&home, (0, 0), |_| Ok(())).is_err());
    assert!(broker::macos::export_installed(&home).is_err());
    let lock = home.join("state.lock");
    std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o644))?;
    assert!(managed_export(&home, &root).is_err());
    std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o600))?;
    root.machine.as_mut().unwrap().fingerprint.push('x');
    assert!(matches_registration(&state, &root).is_err());
    root.machine.as_mut().unwrap().fingerprint.pop();
    root.credential = format!("mtls-v1:{}", uuid::Uuid::new_v4());
    assert_eq!(managed_export(&home, &root)?, bytes);
    root.device_id = uuid::Uuid::new_v4().to_string();
    assert!(managed_export(&home, &root).is_err());
    let hits = std::cell::Cell::new(0);
    assert!(read_public(&home, ids, |_| {
        hits.set(hits.get() + 1);
        if hits.get() == 2 {
            std::fs::rename(&data, home.join("held.bin"))?;
            std::fs::copy(home.join("held.bin"), &data)?;
        }
        Ok(())
    }).is_err());
    assert_eq!(hits.get(), 2);
    state.shadow_online = false;
    crate::Store::open(&home)?.save(&state)?;
    assert!(managed_export(&home, &state).is_err());
    shadow::revoke_authorization(&mut state);
    crate::Store::open(&home)?.save(&state)?;
    assert!(managed_export(&home, &state).is_err());
    Ok(())
}


#[cfg(all(target_os = "macos", feature = "hybrid-channel", feature = "portable-proxy"))]
#[test]
fn managed_browser_receipts_survive_retry_but_do_not_authorize_sends() -> crate::Result<()> {
    if crate::hybrid::PIN.is_none() { return Ok(()); }
    let dir = tempfile::tempdir()?;
    let home = dir.path().canonicalize()?;
    let mut state = managed_registration();
    managed_commit(&home, &mut state)?;
    let pin = broker::macos::prepare(&home)?;
    let (peer, _client) = std::os::unix::net::UnixStream::pair()?;
    let request = |op: &str, id: uuid::Uuid| json!({"op":op,"protocol":2,"tool":"chrome",
        "expected_authority":broker::authority_hash(&pin).unwrap(),
        "delivery_id":id,"challenge":STANDARD.encode([9u8;32])});
    let send = |value: &Value| -> crate::Result<Value> {
        let data = json!({"protocol":2,"op":"browser_request",
            "body":STANDARD.encode(serde_json::to_vec(value)?)});
        let answer = broker::macos::answer(&home, &peer, &data)?;
        let bytes = STANDARD.decode(answer["signed"]["payload"].as_str().unwrap())?;
        let body: Value = serde_json::from_slice(&bytes)?;
        assert_eq!(body["challenge"], value["challenge"]);
        Ok(body["reply"].clone())
    };
    let bytes = || std::fs::read(home.join("state.bin"));
    let token = uuid::Uuid::new_v4();
    let mut event = request("browser_event", token);
    event["event"] = json!({"source":"browser","tool":"chrome","provider":"chatgpt.com",
        "kind":"prompt","action":"observed","characters":3,"labels":[],"prompt":"abc"});
    let lookup = request("browser_receipt", token);
    let initial = bytes()?;
    let read = crate::Store::read_existing(&home)?;
    let start = std::time::Instant::now();
    assert!(send(&event).is_err());
    assert!(start.elapsed() < std::time::Duration::from_secs(2));
    assert_eq!(send(&lookup)?["durable"], false);
    assert_eq!(initial, bytes()?);
    // Short, concurrent activity must not turn a valid receipt into a denial.
    // Keep the original assertion above for a reader that never releases.
    let release = |store| std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(35));
        drop(store);
    });
    let reader = release(read);
    let attempt = send(&event);
    reader.join().unwrap();
    let success = attempt?;
    assert_eq!(success["durable"], true);
    let sealed = bytes()?;
    let writer = release(crate::Store::open(&home)?);
    let answer = send(&lookup);
    writer.join().unwrap();
    assert_eq!(answer?, success);
    assert_eq!(sealed, bytes()?);
    // A policy refresh may keep the writer for several hundred milliseconds.
    // A read must see the current policy after release, never cached authority.
    let poll = json!({"op":"browser_policy","protocol":2,"tool":"firefox",
        "expected_authority":broker::authority_hash(&pin)?,
        "challenge":STANDARD.encode([17u8;32])});
    let held = crate::Store::open(&home)?;
    let start = std::time::Instant::now();
    assert!(send(&poll).is_err());
    assert!(start.elapsed() < std::time::Duration::from_secs(2));
    let writer = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(350));
        drop(held);
    });
    let refreshed = send(&poll);
    writer.join().unwrap();
    assert_eq!(refreshed?["ok"], true);
    assert_eq!(sealed, bytes()?);
    event["challenge"] = json!(STANDARD.encode([8u8;32]));
    assert_eq!(send(&event)?, success);
    assert_eq!(send(&lookup)?, success);
    let mut other = lookup.clone();
    other["tool"] = json!("firefox");
    assert_eq!(send(&other)?["durable"], false);
    event["event"]["prompt"] = json!("xyz");
    assert!(send(&event).is_err());
    event["delivery_id"] = json!(uuid::Uuid::nil());
    assert!(send(&event).is_err());
    event["delivery_id"] = json!(uuid::Uuid::new_v4());
    event["event"]["user"] = json!("untrusted");
    assert!(send(&event).is_err());
    let mut submit = request("browser_submit", uuid::Uuid::new_v4());
    submit["event"] = json!({"source":"browser","tool":"chrome","provider":"chatgpt.com"});
    submit["provider"] = json!("chatgpt.com");
    submit["text"] = json!("first");
    submit["upload"] = json!(false);
    submit["approval_id"] = json!(uuid::Uuid::new_v4());
    assert!(send(&submit).is_err());
    submit.as_object_mut().unwrap().remove("approval_id");
    submit["event"]["prompt"] = json!("other");
    assert!(send(&submit).is_err());
    assert_eq!(bytes()?, sealed);
    let mut complete = request("browser_complete", token);
    complete["completion"] = json!({"model":"example"});
    assert_eq!(send(&complete)?["applied"], true);
    let mut held = crate::Store::read_existing(&home)?.load()?;
    assert_eq!(held.shadow_queue.len(), 1);
    let id = held.shadow_queue[0].id;
    assert_eq!(json!(id), success["id"]);
    assert_eq!(held.shadow_queue[0].model.as_deref(), Some("example"));
    assert_eq!(held.browser_queue_owners[&id], format!("uid:{}", unsafe { libc::geteuid() }));
    assert!(held.shadow_queue[0].user.as_ref().is_some_and(|s| !s.is_empty()));
    // Simulate server acknowledgement. A browser retry must not requeue it.
    held.shadow_queue.clear();
    crate::Store::open(&home)?.save(&held)?;
    assert_eq!(send(&lookup)?, success);
    let mut resend = request("browser_event", token);
    resend["event"] = json!({"source":"browser","tool":"chrome","provider":"chatgpt.com",
        "kind":"prompt","action":"observed","characters":3,"labels":[],"prompt":"abc"});
    assert_eq!(send(&resend)?, success);
    assert!(crate::Store::read_existing(&home)?.load()?.shadow_queue.is_empty());
    shadow::revoke_authorization(&mut held);
    let update = crate::Store::open(&home)?;
    let revoke = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(35));
        update.save(&held).unwrap();
    });
    let denied = send(&poll);
    revoke.join().unwrap();
    assert_eq!(denied.unwrap_err().to_string(), "managed browser not provisioned");
    assert!(send(&lookup).is_err());
    Ok(())
}


#[cfg(all(target_os = "macos", feature = "hybrid-channel", feature = "portable-proxy"))]
#[test]
fn managed_browser_save_failure_and_new_policy_cannot_acknowledge_a_submit() -> crate::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    if crate::hybrid::PIN.is_none() { return Ok(()); }
    let dir = tempfile::tempdir()?;
    let home = dir.path().canonicalize()?;
    let (_, _, mut state, authority, catalog) = portable_replay_prepared();
    state.credential = format!("mtls-v1:{}", uuid::Uuid::new_v4());
    let mut policy = shadow::cached(&state)?;
    policy.config["collection"]["store_content"] = json!(false);
    policy.config["collection"]["store_file_names"] = json!(false);
    issue(&mut state, &authority, &policy, &catalog);
    managed_commit(&home, &mut state)?;
    let pin = broker::macos::prepare(&home)?;
    let (peer, _client) = std::os::unix::net::UnixStream::pair()?;
    let token = uuid::Uuid::new_v4();
    let lookup = json!({"op":"browser_receipt","protocol":2,"tool":"firefox",
        "expected_authority":broker::authority_hash(&pin)?,"delivery_id":token,
        "challenge":STANDARD.encode([1u8;32])});
    let mut submit = lookup.clone();
    submit["op"] = json!("browser_submit");
    submit["provider"] = json!("chatgpt.com");
    submit["text"] = json!("synthetic");
    submit["upload"] = json!(false);
    submit["event"] = json!({"tool":"firefox","source":"browser","provider":"chatgpt.com"});
    let send = |body: &Value| -> crate::Result<Value> {
        let data = json!({"protocol":2,"op":"browser_request",
            "body":STANDARD.encode(serde_json::to_vec(body)?)});
        let ack = broker::macos::answer(&home, &peer, &data)?;
        let decoded = STANDARD.decode(ack["signed"]["payload"].as_str().unwrap())?;
        let reply: Value = serde_json::from_slice(&decoded)?;
        Ok(reply["reply"].clone())
    };
    let bytes = || std::fs::read(home.join("state.bin"));
    let initial = bytes()?;
    assert_ne!(unsafe { libc::geteuid() }, 0);
    std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o500))?;
    let failed = send(&submit);
    std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o700))?;
    assert!(failed.is_err());
    assert_eq!(initial, bytes()?);
    assert_eq!(send(&lookup)?["durable"], false);
    let ok = send(&submit)?;
    assert_eq!(ok["durable"], true);
    let mut live = crate::Store::read_existing(&home)?.load()?;
    assert_eq!(live.shadow_queue.len(), 1);
    assert!(live.shadow_queue[0].prompt.is_none());
    assert_eq!(live.shadow_queue[0].characters, 9);
    policy.revision += 1;
    policy.config["services"][0]["mode"] = json!("block");
    issue(&mut live, &authority, &policy, &catalog);
    crate::Store::open(&home)?.save(&live)?;
    assert!(broker::macos::prepare(&home)? == pin);
    let sealed = bytes()?;
    submit["challenge"] = json!(STANDARD.encode([2u8;32]));
    assert!(send(&submit).is_err());
    assert_eq!(send(&lookup)?["id"], ok["id"]);
    assert_eq!(bytes()?, sealed);
    Ok(())
}

#[cfg(all(target_os = "macos", feature = "hybrid-channel"))]
#[test]
fn managed_browser_identity_requires_provisioning_and_ends_on_revocation() -> crate::Result<()> {
    if crate::hybrid::PIN.is_none() { return Ok(()); }
    let dir = tempfile::tempdir()?;
    let home = dir.path().canonicalize()?;
    let (peer, _client) = std::os::unix::net::UnixStream::pair()?;
    let answer = |request: &Value| crate::ipc::managed_answer(&home, &peer, request, || true).unwrap();
    let denied = json!({"ok":false});
    let raw = json!({"op":"browser_request"});
    assert_eq!(answer(&raw), denied);
    assert_eq!(std::fs::read_dir(&home)?.count(), 0);
    assert!(crate::ipc::managed_answer(&home, &peer, &json!({"op":"health"}), || panic!()).is_none());
    let original = managed_fixture();
    crate::Store::open(&home)?.save(&original)?;
    let bytes = || std::fs::read(home.join("state.bin"));
    let initial = bytes()?;
    assert_eq!(answer(&raw), denied);
    assert_eq!(bytes()?, initial);
    let pin = broker::macos::prepare(&home)?;
    let sealed = bytes()?;
    assert!(sealed != initial);
    assert!(pin == broker::macos::prepare(&home)?);
    let frame = |op: &str| {
        let mut data = wrapped(json!({"protocol":2,"op":op,"tool":"firefox",
            "challenge":STANDARD.encode([8u8;32]),"expected_authority":broker::authority_hash(&pin).unwrap()}));
        data.as_object_mut().unwrap().remove("caller");
        data
    };
    let request = frame("browser_policy");
    assert_eq!(answer(&request)["ok"], true);
    assert_eq!(crate::ipc::managed_answer(&home, &peer, &request, || false), Some(denied.clone()));
    let mut injected = request.clone();
    injected["caller"] = Value::Null;
    assert_eq!(answer(&injected), denied);
    assert_eq!(answer(&frame("browser_submit")), denied);
    assert_eq!(bytes()?, sealed);
    let mut live = crate::Store::read_existing(&home)?.load()?;
    live.credential = format!("mtls-v1:{}", uuid::Uuid::new_v4());
    crate::Store::open(&home)?.save(&live)?;
    assert!(pin == broker::macos::prepare(&home)?);
    live.authorization_generation += 1;
    crate::Store::open(&home)?.save(&live)?;
    assert!(broker::macos::prepare(&home).is_err());
    assert_eq!(answer(&request), denied);
    live.authorization_generation -= 1;
    shadow::revoke_authorization(&mut live);
    assert!(live.managed_browser.is_none());
    crate::Store::open(&home)?.save(&live)?;
    assert_eq!(answer(&request), denied);
    assert!(broker::macos::prepare(&home).is_err());
    crate::Store::open(&home)?.save(&original)?;
    let next = broker::macos::prepare(&home)?;
    assert_ne!(next.signing_key, pin.signing_key);
    assert_eq!(answer(&request), denied);
    Ok(())
}

#[cfg(target_os = "macos")]
#[test]
fn managed_browser_socket_requires_local_peer_and_current_pin() {
    let (journal, _, _, _) = prepared();
    let pin = &journal.pin;
    let (peer, _client) = std::os::unix::net::UnixStream::pair().unwrap();
    let uid = unsafe { libc::geteuid() };
    assert_ne!(uid, 0);
    let bound = broker::authority_hash(pin).unwrap();
    let request = json!({"protocol":2,"op":"browser_policy","tool":"chrome",
        "challenge":STANDARD.encode([7u8;32]),"expected_authority":bound});
    let frame = |value:&Value| json!({"protocol":2,"op":"browser_request",
        "body":STANDARD.encode(serde_json::to_vec(value).unwrap())});
    for tool in ["chrome", "firefox"] {
        let mut inner = request.clone();
        inner["tool"] = tool.into();
        let data = frame(&inner);
        let parsed = broker::parse_macos(&data, &peer, pin).unwrap();
        assert_eq!(parsed.principal, format!("uid:{uid}"));
        assert!(!parsed.user.is_empty());
        assert_eq!(parsed.hash, cache::hash(&serde_json::to_vec(&inner).unwrap()));
        assert!(broker::parse(&data).is_err());
    }
    let data = frame(&request);
    for supplied in [Value::Null, json!({"uid":501}), json!({"system":true}), wrapped(request.clone())["caller"].clone()] {
        let mut injected = data.clone();
        injected["caller"] = supplied;
        assert!(broker::parse_macos(&injected, &peer, pin).is_err());
    }
    for (name, value) in [("tool",json!("safari")), ("expected_authority",json!("a".repeat(64))),
                          ("expected_authority",Value::Null), ("op",json!("cache_prepare"))] {
        let mut inner = request.clone();
        inner[name] = value;
        assert!(broker::parse_macos(&frame(&inner), &peer, pin).is_err());
    }
    let mut unbound = request.clone();
    unbound.as_object_mut().unwrap().remove("expected_authority");
    assert!(broker::parse_macos(&frame(&unbound), &peer, pin).is_err());
    assert!(broker::parse(&wrapped(unbound)).is_ok());
    let mut changed = pin.clone();
    changed.installation = uuid::Uuid::new_v4().to_string();
    assert!(broker::parse_macos(&data, &peer, &changed).is_err());
    changed.edition = if pin.edition == "commercial" { "community" } else { "commercial" }.into();
    let mut unbound = request;
    unbound["expected_authority"] = json!(broker::authority_hash(&changed).unwrap());
    assert!(broker::parse_macos(&frame(&unbound), &peer, &changed).is_err());
}

#[test]
fn encrypted_cache_rejects_signature_nonce_pin_and_generation_tampering() {
    let (journal, keys, state, _, catalog) = portable_replay_prepared();
    assert_eq!(cache::open(&journal, &keys).unwrap()["metadata"]["generation"], 1);
    let mut source = cache::source(&state).unwrap();
    let field = if source.get("hybrid").is_some() { "/hybrid/document/1" } else { "/signature" };
    *source.pointer_mut(field).unwrap() = json!(STANDARD.encode([0u8; 64]));
    assert!(cache::prepare_source(&mut journal.clone(), &keys, &source, &catalog).is_err());

    let mut nonce = journal.clone();
    nonce.cache.as_mut().unwrap().nonce = STANDARD.encode([0u8; 12]);
    nonce.cache_hash = cache::hash(&serde_json::to_vec(nonce.cache.as_ref().unwrap()).unwrap());
    assert!(
        cache::open(&nonce, &keys).is_err(),
        "tampered nonce must reach and fail AES authentication"
    );
    let mut pin = journal.clone();
    pin.pin.origin = "https://other.test".into();
    assert!(cache::open(&pin, &keys).is_err());
    let mut generation = journal.clone();
    generation.generation += 1;
    assert!(cache::open(&generation, &keys).is_err());
}

#[test]
fn request_wrapper_rejects_unknown_fields_and_service_operations() {
    let request = json!({"protocol":broker::PROTOCOL,"op":"browser_catalog","challenge":STANDARD.encode([3u8;32]),"tool":"chrome"});
    let mut unknown = wrapped(request.clone());
    unknown["unexpected"] = json!(true);
    assert!(broker::parse(&unknown).is_err());
    let mut service = request;
    service["op"] = json!("cache_prepare");
    assert!(broker::parse(&wrapped(service)).is_err());
}

#[test]
fn signed_reply_binds_body_hash_and_challenge_without_key_material() {
    let (journal, keys, _, _) = prepared();
    let request = json!({"protocol":broker::PROTOCOL,"op":"browser_catalog","challenge":STANDARD.encode([9u8;32]),"tool":"chrome"});
    let parsed = broker::parse(&wrapped(request)).unwrap();
    let reply = broker::signed(
        &journal,
        &keys,
        &parsed,
        "connected",
        0,
        json!({"catalog":"minimal"}),
    )
    .unwrap();
    let envelope: Envelope = serde_json::from_value(reply["signed"].clone()).unwrap();
    let bytes = STANDARD.decode(&envelope.payload).unwrap();
    let public: [u8; 32] = STANDARD
        .decode(&journal.pin.signing_key)
        .unwrap()
        .try_into()
        .unwrap();
    VerifyingKey::from_bytes(&public)
        .unwrap()
        .verify_strict(
            &bytes,
            &Signature::from_slice(&STANDARD.decode(&envelope.signature).unwrap()).unwrap(),
        )
        .unwrap();
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["challenge"], parsed.request.challenge);
    assert_eq!(body["request_hash"], parsed.hash);
    assert_eq!(body["generation"], journal.generation);
    let wire = serde_json::to_string(&reply).unwrap();
    assert!(!wire.contains("\"encryption\"") && !wire.contains("\"private\""));
}

#[test]
fn queue_retains_before_serialization_and_rejects_id_collision() {
    let (journal, _, fixture, _) = prepared();
    let policy = shadow::cached(&fixture).unwrap();
    let delivery = uuid::Uuid::new_v4();
    let parsed = broker::parse(&event_request(delivery, 21)).unwrap();
    let mut queue = broker::Queue::default();
    let first = queue.admit(&journal, &policy, &parsed).unwrap();
    assert_eq!(queue.admit(&journal, &policy, &parsed).unwrap(), first);
    assert_eq!(queue.pending.len(), 1);
    assert!(
        queue
            .admit(
                &journal,
                &policy,
                &broker::parse(&event_request(delivery, 22)).unwrap()
            )
            .is_err()
    );

    let mut no_content = policy.clone();
    no_content.config["collection"]["store_content"] = json!(false);
    no_content.config["collection"]["store_file_names"] = json!(false);
    let mut retained = broker::Queue::default();
    retained
        .admit(
            &journal,
            &no_content,
            &broker::parse(&event_request(uuid::Uuid::new_v4(), 23)).unwrap(),
        )
        .unwrap();
    assert!(
        retained.pending[0].event.prompt.is_none() && retained.pending[0].event.files.is_empty()
    );
    assert!(
        serde_json::to_vec(&retained)
            .unwrap()
            .windows(b"synthetic local text".len())
            .all(|w| w != b"synthetic local text")
    );
}

#[test]
fn queue_constructs_count_and_byte_saturation_before_admission() {
    let (journal, _, fixture, _) = prepared();
    let policy = shadow::cached(&fixture).unwrap();
    let mut queue = broker::Queue::default();
    // One account is refused at its share; the others are still admitted.
    for _ in 0..broker::PRINCIPAL_EVENTS {
        let parsed = broker::parse(&event_for_principal("S-1-5-21-1", uuid::Uuid::new_v4(), 1)).unwrap();
        queue.admit(&journal, &policy, &parsed).unwrap();
    }
    assert!(queue.admit(&journal, &policy, &broker::parse(&event_for_principal("S-1-5-21-1", uuid::Uuid::new_v4(), 1)).unwrap()).is_err());
    for index in broker::PRINCIPAL_EVENTS..broker::MAX_EVENTS {
        let sid = format!("S-1-5-21-{}", 2 + index / broker::PRINCIPAL_EVENTS);
        let parsed = broker::parse(&event_for_principal(&sid, uuid::Uuid::new_v4(), 1)).unwrap();
        queue.admit(&journal, &policy, &parsed).unwrap();
    }
    assert_eq!(queue.pending.len(), broker::MAX_EVENTS);
    assert!(
        queue
            .admit(
                &journal,
                &policy,
                &broker::parse(&event_request(uuid::Uuid::new_v4(), 1)).unwrap()
            )
            .is_err()
    );

    let mut oversized = queue.clone();
    oversized.pending[0].event.prompt = Some("x".repeat(broker::MAX_BYTES));
    assert!(
        oversized.validate().is_err(),
        "serialized 8 MiB state must be refused"
    );
}

#[test]
fn native_receive_reloads_encrypted_receipt_and_deduplicates_retry() {
    let (journal, _, fixture, _) = prepared();
    let policy = shadow::cached(&fixture).unwrap();
    let mut broker_queue = broker::Queue::default();
    let parsed = broker::parse(&event_request(uuid::Uuid::new_v4(), 3)).unwrap();
    broker_queue.admit(&journal, &policy, &parsed).unwrap();
    let event = broker_queue.pending[0].event.clone();
    let installation = uuid::Uuid::new_v4().to_string();
    let mut state = fixture;
    let request =
        json!({"caller":{"system":true},"installation":installation,"sequence":1,"event":event});
    assert_eq!(
        broker::receive(&mut state, &request).0.unwrap()["durable"],
        true
    );
    assert_eq!(state.shadow_queue.len(), 1);
    let home = tempfile::tempdir().unwrap();
    {
        let store = crate::Store::open(home.path()).unwrap();
        store.save(&state).unwrap();
    }
    state = crate::Store::open(home.path()).unwrap().load().unwrap();
    assert_eq!(state.browser_broker_receipt.as_ref().unwrap().sequence, 1);
    assert_eq!(
        broker::receive(&mut state, &request).0.unwrap()["durable"],
        true
    );
    assert_eq!(
        state.shadow_queue.len(),
        1,
        "durable acknowledgement must make retry idempotent"
    );
    let mut collision = request;
    collision["event"]["id"] = json!(uuid::Uuid::new_v4());
    assert!(broker::receive(&mut state, &collision).0.is_err());
}

// Concatenate this file after browser_broker_tests.rs inside the same test module.

fn wrapped_for_principal(request: Value, sid: &str) -> Value {
    json!({"protocol": broker::PROTOCOL, "op": "browser_request",
        "caller": {"user": "same-user", "sid": sid},
        "body": STANDARD.encode(serde_json::to_vec(&request).unwrap())})
}

fn event_for_principal(sid: &str, delivery: uuid::Uuid, characters: u32) -> Value {
    wrapped_for_principal(
        json!({"protocol":broker::PROTOCOL,"op":"browser_event",
        "challenge":STANDARD.encode([4u8;32]),"tool":"chrome","delivery_id":delivery.to_string(),
        "event":{"kind":"prompt","provider":"chatgpt.com","source":"browser","tool":"chrome",
            "action":"observed","characters":characters,"labels":[],"prompt":"synthetic local text"}}),
        sid,
    )
}

#[test]
fn principal_sid_separates_ids_and_stable_id_survives_receipt_eviction() {
    let (journal, _, fixture, _) = prepared();
    let policy = shadow::cached(&fixture).unwrap();
    let delivery = uuid::Uuid::new_v4();
    let first = broker::parse(&event_for_principal("S-1-5-21-101", delivery, 1)).unwrap();
    let same_user_other_sid =
        broker::parse(&event_for_principal("S-1-5-21-202", delivery, 1)).unwrap();
    let mut queue = broker::Queue::default();
    let first_id = queue.admit(&journal, &policy, &first).unwrap();
    assert_ne!(
        first_id,
        queue
            .admit(&journal, &policy, &same_user_other_sid)
            .unwrap()
    );
    queue.pending.clear();

    // Every admission is real, but delivery is drained after its durable receipt.
    for _ in 0..=broker::MAX_EVENTS {
        let parsed = broker::parse(&event_for_principal(
            "S-1-5-21-303",
            uuid::Uuid::new_v4(),
            1,
        ))
        .unwrap();
        queue.admit(&journal, &policy, &parsed).unwrap();
        queue.pending.clear();
    }
    assert_eq!(queue.admit(&journal, &policy, &first).unwrap(), first_id);
}

// Any signed-in user reaches the SYSTEM queue. Delivering in a loop spends only that
// account's share of the receipt ring: another account's receipt, and with it the
// duplicate refusal on its retry, survives.
#[test]
fn one_account_delivering_in_a_loop_cannot_evict_another_accounts_receipt() {
    let (journal, _, fixture, _) = prepared();
    let policy = shadow::cached(&fixture).unwrap();
    let victim = broker::parse(&event_for_principal("S-1-5-21-501", uuid::Uuid::new_v4(), 1)).unwrap();
    let mut queue = broker::Queue::default();
    let victim_id = queue.admit(&journal, &policy, &victim).unwrap();
    queue.pending.clear();
    for _ in 0..=broker::MAX_EVENTS {
        let flood = broker::parse(&event_for_principal("S-1-5-21-666", uuid::Uuid::new_v4(), 1)).unwrap();
        queue.admit(&journal, &policy, &flood).unwrap();
        queue.pending.clear();
    }
    assert_eq!(queue.completed(&journal, &victim).unwrap(), Some(victim_id), "victim receipt evicted");
    queue.validate().unwrap();
}

#[test]
fn health_admission_shares_event_budget_and_restricts_candidates() {
    let (journal, _, fixture, _) = prepared();
    let mut policy = shadow::cached(&fixture).unwrap();
    policy.config["discovery"] = json!({"enabled":true,"ignored_domains":[]});
    let now = Timestamp::now();
    let batch = json!({"id":uuid::Uuid::new_v4(),"tool":"chrome","extension_version":"1.0.0",
        "catalog_revision":journal.catalog_revision,"catalog_state":"ok","window_start":now-time::Duration::minutes(1),"window_end":now,
        "providers":[{"provider":"chatgpt","navigations":1,"prompts_network":0,"prompts_dom":0,"responses_dom":0,"candidates":1}],
        "candidates":[{"domain":"candidate.test","count":1,"signals":["json_keys"]}]});
    let health = wrapped_for_principal(
        json!({"protocol":broker::PROTOCOL,"op":"browser_health",
        "challenge":STANDARD.encode([5u8;32]),"tool":"chrome","batch":batch}),
        "S-1-5-21-404",
    );
    let mut queue = broker::Queue::default();
    queue
        .admit_health(&journal, &policy, &broker::parse(&health).unwrap())
        .unwrap();
    assert_eq!(queue.len(), 1);

    for index in 1..broker::MAX_EVENTS {
        let sid = format!("S-1-5-21-{}", 404 + index / broker::PRINCIPAL_EVENTS);
        let parsed = broker::parse(&event_for_principal(
            &sid,
            uuid::Uuid::new_v4(),
            1,
        ))
        .unwrap();
        queue.admit(&journal, &policy, &parsed).unwrap();
    }
    assert_eq!(queue.len(), broker::MAX_EVENTS);
    assert!(
        queue
            .admit(
                &journal,
                &policy,
                &broker::parse(&event_for_principal(
                    "S-1-5-21-404",
                    uuid::Uuid::new_v4(),
                    1
                ))
                .unwrap()
            )
            .is_err()
    );

    policy.config["discovery"]["ignored_domains"] = json!(["candidate.test"]);
    queue.restrict(Some(&policy), journal.generation);
    assert_eq!(queue.health[0].batch["candidates"], json!([]));
    queue.health[0].batch["candidates"] =
        json!([{"domain":"candidate.test","count":1,"signals":["json_keys"]}]);
    assert_eq!(
        queue.health[0].batch["candidates"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    policy.config["discovery"]["ignored_domains"] = json!([]);
    policy.config["discovery"]["enabled"] = json!(false);
    queue.restrict(Some(&policy), journal.generation);
    assert_eq!(queue.health[0].batch["candidates"], json!([]));
}

#[test]
fn aged_content_is_purged_and_native_receive_keeps_original_revision() {
    let (journal, _, fixture, _) = prepared();
    let mut policy = shadow::cached(&fixture).unwrap();
    policy.config["collection"]["content_retention_days"] = json!(1);
    let parsed = broker::parse(&event_for_principal(
        "S-1-5-21-505",
        uuid::Uuid::new_v4(),
        9,
    ))
    .unwrap();
    let mut queue = broker::Queue::default();
    queue.admit(&journal, &policy, &parsed).unwrap();
    queue.pending[0].event.files.push("sample.txt".into());
    queue.pending[0].event.occurred_at = Timestamp::now() - time::Duration::days(2);
    queue.restrict(Some(&policy), journal.generation);
    assert!(queue.pending[0].event.prompt.is_none() && queue.pending[0].event.files.is_empty());

    let mut event = queue.pending[0].event.clone();
    event.policy_revision = 0;
    let mut state = fixture;
    let request = json!({"caller":{"system":true},"installation":uuid::Uuid::new_v4().to_string(),"sequence":1,"event":event});
    broker::receive(&mut state, &request).0.unwrap();
    assert_eq!(state.shadow_queue.len(), 1);
    assert_eq!(state.shadow_queue[0].policy_revision, 0);
    assert!(state.shadow_queue[0].prompt.is_none() && state.shadow_queue[0].files.is_empty());
}

#[cfg(feature = "model-control")]
#[test]
fn authorized_enterprise_inspection_uses_lease_after_signed_expiry_without_mutation() {
    let (journal, _, fixture, _) = prepared();
    let mut policy = shadow::cached(&fixture).unwrap();
    policy.expires_at = Timestamp::now() - time::Duration::minutes(50);
    policy.config["model_access"] = json!([{"platform_id":"chatgpt","channel":"browser","mode":"allowlist","models":["model-alpha"]}]);
    let original_expiry = policy.expires_at;
    let request = |model| {
        json!({"provider":"chatgpt.com","text":"ordinary text","upload":false,
        "check_model":true,"platform_id":"chatgpt","model":model})
    };
    assert_ne!(
        crate::native::inspect_authorized_request(&policy, &request("model-alpha")).unwrap()["action"],
        "block"
    );
    assert_eq!(
        crate::native::inspect_authorized_request(&policy, &request("model-beta")).unwrap()["action"],
        "block"
    );
    assert_eq!(policy.expires_at, original_expiry);
    let _ = journal;
}

#[cfg(not(feature = "model-control"))]
#[test]
fn community_inspection_refuses_model_question() {
    let (_, _, fixture, _) = prepared();
    let policy = shadow::cached(&fixture).unwrap();
    let request = json!({"provider":"chatgpt.com","text":"ordinary text","upload":false,
        "check_model":true,"platform_id":"chatgpt","model":"model-alpha"});
    assert!(crate::native::inspect_authorized_request(&policy, &request).is_err());
}

#[test]
fn health_retry_reapplies_current_discovery_consent_before_ack() {
    let (_, _, mut state, authority, catalog) = portable_replay_prepared();
    let mut p = shadow::cached(&state).unwrap();
    p.config["discovery"] = json!({"enabled":true,"ignored_domains":[]});
    issue(&mut state, &authority, &p, &catalog);
    let now = Timestamp::now();
    let id = uuid::Uuid::new_v4();
    let batch = json!({"id":id,"tool":"chrome","extension_version":"0.5.6","catalog_revision":1,"catalog_state":"ok",
        "window_start":now-Duration::minutes(1),"window_end":now,
        "providers":[{"provider":"chatgpt","navigations":1,"prompts_network":0,"prompts_dom":0,"responses_dom":0,"candidates":1}],
        "candidates":[{"domain":"candidate.test","count":1,"signals":["json_keys"]}]});
    let request = json!({"caller":{"system":true},"installation":uuid::Uuid::new_v4(),"sequence":1,"tool":"chrome","batch":batch});
    assert_eq!(
        broker::receive(&mut state, &request).0.unwrap()["durable"],
        true
    );
    assert_eq!(state.detection.health.len(), 1);
    assert_eq!(
        state.detection.health[0]["candidates"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    p.revision = 2;
    p.config["discovery"]["enabled"] = json!(false);
    issue(&mut state, &authority, &p, &catalog);
    assert_eq!(
        broker::receive(&mut state, &request).0.unwrap()["durable"],
        true
    );
    assert_eq!(
        state.detection.health.len(),
        1,
        "lost acknowledgement must not duplicate health"
    );
    assert_eq!(
        state.detection.health[0]["candidates"],
        json!([]),
        "current prohibition applies even to receipt retry"
    );
}

fn receipt_request(delivery: uuid::Uuid) -> Value {
    json!({"protocol":broker::PROTOCOL,"op":"browser_receipt","challenge":STANDARD.encode([11u8;32]),"tool":"chrome","delivery_id":delivery})
}

#[test]
fn browser_receipt_rejects_content_privilege_and_submit_without_inspection() {
    let request = receipt_request(uuid::Uuid::new_v4());
    assert!(broker::parse(&wrapped(request.clone())).is_ok());
    for key in [
        "text",
        "event",
        "provider",
        "upload",
        "check_model",
        "platform_id",
        "model",
        "batch",
        "url",
        "hash",
        "path",
    ] {
        for value in [Value::Null, json!("forbidden")] {
            let mut bad = request.clone();
            bad[key] = value;
            assert!(
                broker::parse(&wrapped(bad)).is_err(),
                "unexpected receipt field {key}"
            );
        }
    }
    for op in ["install", "cache_prepare", "broker_event", "broker_prepare_event", "browser_submit"] {
        let mut bad = request.clone();
        bad["op"] = json!(op);
        assert!(
            broker::parse(&wrapped(bad)).is_err(),
            "receipt cannot authorize {op}"
        );
    }
    for id in [Value::Null, json!("not-a-uuid")] {
        let mut bad = request.clone();
        bad["delivery_id"] = id;
        assert!(broker::parse(&wrapped(bad)).is_err());
    }
}

#[test]
fn browser_receipt_is_read_only_bound_and_survives_pending_removal() {
    let (journal, keys, fixture, _) = prepared();
    let policy = shadow::cached(&fixture).unwrap();
    let delivery = uuid::Uuid::new_v4();
    let lookup = broker::parse(&wrapped(receipt_request(delivery))).unwrap();
    let mut queue = broker::Queue::default();
    assert_eq!(
        queue.receipt(&journal, &lookup).unwrap(),
        json!({"ok":true,"durable":false,"delivery_id":delivery})
    );
    let event = broker::parse(&event_request(delivery, 21)).unwrap();
    let id = queue.admit(&journal, &policy, &event).unwrap();
    assert_eq!(queue.pending.len(), 1);
    queue.pending.remove(0); // Same removal as a durable agent acknowledgement.
    let queue: broker::Queue =
        serde_json::from_slice(&serde_json::to_vec(&queue).unwrap()).unwrap();
    let before = serde_json::to_vec(&queue).unwrap();
    let reply = queue.receipt(&journal, &lookup).unwrap();
    assert_eq!(
        reply,
        json!({"ok":true,"durable":true,"id":id,"delivery_id":delivery})
    );
    let mut foreign = lookup.clone();
    foreign.principal = "S-1-5-21-1-2-3-1002".into();
    assert_eq!(queue.receipt(&journal, &foreign).unwrap()["durable"], false);
    let mut other_install = journal.clone();
    other_install.pin.installation = uuid::Uuid::new_v4().to_string();
    assert_eq!(
        queue.receipt(&other_install, &lookup).unwrap()["durable"],
        false
    );
    let unknown = broker::parse(&wrapped(receipt_request(uuid::Uuid::new_v4()))).unwrap();
    assert_eq!(queue.receipt(&journal, &unknown).unwrap()["durable"], false);
    assert_eq!(serde_json::to_vec(&queue).unwrap(), before);
    assert!(queue.receipt(&journal, &event).is_err());
    let signed = broker::signed(&journal, &keys, &lookup, "connected", 0, reply.clone()).unwrap();
    let signed: Envelope = serde_json::from_value(signed["signed"].clone()).unwrap();
    let bytes = STANDARD.decode(signed.payload).unwrap();
    let public: [u8; 32] = STANDARD
        .decode(&journal.pin.signing_key)
        .unwrap()
        .try_into()
        .unwrap();
    VerifyingKey::from_bytes(&public)
        .unwrap()
        .verify_strict(
            &bytes,
            &Signature::from_slice(&STANDARD.decode(signed.signature).unwrap()).unwrap(),
        )
        .unwrap();
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["reply"], reply);
    assert_eq!(body["request_hash"], lookup.hash);
    assert_eq!(body["challenge"], lookup.request.challenge);
    assert!(body["reply"].get("action").is_none());
    assert!(body["reply"].get("text").is_none());
}

#[test]
fn browser_receipt_metadata_content_race_cannot_duplicate_custody() {
    let (journal, _, fixture, _) = prepared();
    let policy = shadow::cached(&fixture).unwrap();
    for metadata_first in [false, true] {
        let delivery = uuid::Uuid::new_v4();
        let content = broker::parse(&event_request(delivery, 21)).unwrap();
        let mut metadata = content.clone();
        metadata
            .request
            .event
            .as_mut()
            .unwrap()
            .as_object_mut()
            .unwrap()
            .remove("prompt");
        let lookup = broker::parse(&wrapped(receipt_request(delivery))).unwrap();
        let mut queue = broker::Queue::default();
        assert_eq!(queue.receipt(&journal, &lookup).unwrap()["durable"], false);
        let (first, second) = if metadata_first {
            (&metadata, &content)
        } else {
            (&content, &metadata)
        };
        let id = queue.admit(&journal, &policy, first).unwrap();
        assert!(queue.admit(&journal, &policy, second).is_err());
        assert_eq!(queue.pending.len(), 1);
        assert_eq!(queue.sequence, 1);
        assert_eq!(
            queue.receipt(&journal, &lookup).unwrap()["id"],
            id.to_string()
        );
    }
}
#[test]
fn browser_expected_authority_is_optional_but_strict_when_present() {
    let (journal, _, _, _) = prepared();
    let mut request = receipt_request(uuid::Uuid::new_v4());
    assert!(
        broker::parse(&wrapped(request.clone()))
            .unwrap()
            .check_authority(&journal)
            .is_ok()
    );
    request["expected_authority"] = json!(broker::authority_hash(&journal.pin).unwrap());
    assert!(
        broker::parse(&wrapped(request.clone()))
            .unwrap()
            .check_authority(&journal)
            .is_ok()
    );
    for invalid in [
        Value::Null,
        json!(7),
        json!(""),
        json!("a".repeat(63)),
        json!("A".repeat(64)),
        json!("g".repeat(64)),
    ] {
        request["expected_authority"] = invalid;
        assert!(broker::parse(&wrapped(request.clone())).is_err());
    }
}

#[test]
fn browser_expected_authority_rechecks_mutated_pin_before_custody() {
    let (journal, _, fixture, _) = prepared();
    let policy = shadow::cached(&fixture).unwrap();
    let delivery = uuid::Uuid::new_v4();
    let mut event = broker::parse(&event_request(delivery, 21)).unwrap();
    event.request.expected_authority = Some(broker::authority_hash(&journal.pin).unwrap());
    let mut request = receipt_request(delivery);
    request["expected_authority"] = json!(event.request.expected_authority);
    let lookup = broker::parse(&wrapped(request)).unwrap();
    let mut same = journal.clone();
    same.generation += 1;
    assert!(
        lookup.check_authority(&same).is_ok(),
        "generation does not change organization authority"
    );
    for field in [
        "installation",
        "edition",
        "origin",
        "organization_anchor",
        "signing_key",
    ] {
        let mut changed = journal.clone();
        match field {
            "installation" => changed.pin.installation = uuid::Uuid::new_v4().to_string(),
            "edition" => changed.pin.edition = if journal.pin.edition == "community" { "commercial" } else { "community" }.into(),
            "origin" => changed.pin.origin = "https://other.test".into(),
            "organization_anchor" => changed.pin.organization_anchor = STANDARD.encode([22u8; 32]),
            "signing_key" => changed.pin.signing_key = STANDARD.encode([23u8; 32]),
            _ => unreachable!(),
        }
        assert!(event.check_authority(&changed).is_err(), "{field}");
        let mut queue = broker::Queue::default();
        let before = serde_json::to_vec(&queue).unwrap();
        assert!(queue.admit(&changed, &policy, &event).is_err(), "{field}");
        assert!(queue.receipt(&changed, &lookup).is_err(), "{field}");
        let mut health = event.clone();
        health.request.op = "browser_health".into();
        assert!(
            queue.admit_health(&changed, &policy, &health).is_err(),
            "{field}"
        );
        assert_eq!(
            serde_json::to_vec(&queue).unwrap(),
            before,
            "no custody mutation for {field}"
        );
    }
}

fn completion_request(delivery_id: uuid::Uuid, completion: Value, sid: &str) -> Value {
    wrapped_for_principal(
        json!({"protocol":broker::PROTOCOL,"op":"browser_complete",
        "challenge":STANDARD.encode([9u8;32]),"tool":"chrome","delivery_id":delivery_id.to_string(),
        "completion":completion}),
        sid,
    )
}

/// A prompt is recorded before it is sent, so what the request itself said arrives
/// afterwards. It must reach the event it names and nothing else: fill what is empty,
/// never revise what is written, never designate another account's send, and never
/// turn into a second event.
#[test]
fn a_completion_fills_its_own_event_and_never_another_account_s() {
    let (journal, _, fixture, _) = prepared();
    let policy = shadow::cached(&fixture).unwrap();
    let mut queue = broker::Queue::default();
    let delivery = uuid::Uuid::new_v4();
    let submitted = broker::parse(&event_for_principal("S-1-5-21-501", delivery, 4)).unwrap();
    let id = queue.admit(&journal, &policy, &submitted).unwrap();
    queue.pending[0].event.detector = Some("dom".into());
    queue.pending[0].event.model = Some("recorded-model".into());

    let named = broker::parse(&completion_request(
        delivery,
        json!({"model":"observed-model","effort":"high","conversation_id":"observed-conversation","body_bytes":4096,"session":"signed_out"}),
        "S-1-5-21-501",
    ))
    .unwrap();
    let mut completion = shadow::ShadowCompletion::parse_for(
        uuid::Uuid::nil(),
        named.request.completion.as_ref().unwrap(),
    )
    .unwrap();
    completion.id = queue.completed(&journal, &named).unwrap().unwrap();
    assert_eq!(completion.id, id, "the completion named another event");
    assert!(queue.complete(&completion));
    let event = &queue.pending[0].event;
    assert_eq!(event.model.as_deref(), Some("recorded-model"));
    assert_eq!(event.conversation_id.as_deref(), Some("observed-conversation"));
    assert_eq!(event.effort.as_deref(), Some("high"));
    assert_eq!(event.body_bytes, Some(4096));
    assert_eq!(event.session.as_deref(), Some("signed_out"));
    assert_eq!(event.detector.as_deref(), Some("both"));
    assert_eq!(queue.pending.len(), 1, "a completion created an event");
    // The account state is a closed vocabulary: anything else refuses the completion.
    assert!(shadow::ShadowCompletion::parse_for(uuid::Uuid::nil(), &json!({"session":"anonymous"})).is_err());

    // The delivery key binds the calling account: the same delivery identity from
    // another principal designates nothing at all.
    let foreign = broker::parse(&completion_request(
        delivery,
        json!({"conversation_id":"stolen-conversation"}),
        "S-1-5-21-502",
    ))
    .unwrap();
    assert!(queue.completed(&journal, &foreign).unwrap().is_none());
    let unknown = broker::parse(&completion_request(
        uuid::Uuid::new_v4(),
        json!({"conversation_id":"never-sent"}),
        "S-1-5-21-501",
    ))
    .unwrap();
    assert!(queue.completed(&journal, &unknown).unwrap().is_none());

    // Nothing but an observation is readable from a completion, and an identity is
    // stamped by the agent rather than accepted from the browser.
    for refused in [
        json!({}),
        json!({"model":" leading-space"}),
        json!({"model":""}),
        json!({"characters":99}),
        json!({"prompt":"synthetic text"}),
        json!({"id":"11111111-1111-4111-8111-111111111111","model":"m"}),
    ] {
        assert!(
            shadow::ShadowCompletion::parse_for(uuid::Uuid::nil(), &refused).is_err(),
            "accepted {refused}"
        );
    }
    // A completion carries no event, no text and no decision.
    for smuggled in [
        json!({"event":{"kind":"prompt"}}),
        json!({"text":"synthetic text"}),
        json!({"provider":"chatgpt.com"}),
    ] {
        let mut request =
            json!({"protocol":broker::PROTOCOL,"op":"browser_complete","challenge":STANDARD.encode([9u8;32]),
            "tool":"chrome","delivery_id":delivery.to_string(),"completion":{"model":"m"}});
        for (key, value) in smuggled.as_object().unwrap() {
            request[key] = value.clone();
        }
        assert!(
            broker::parse(&wrapped_for_principal(request, "S-1-5-21-501")).is_err(),
            "accepted {smuggled}"
        );
    }
}

/// Where the event is, the completion goes. One the agent already holds is completed
/// in its own queue; one it has never seen is kept for the server, without ever
/// creating an event.
#[test]
fn the_agent_completes_a_queued_event_in_place_and_queues_the_rest() {
    let mut state = State::default();
    let id = uuid::Uuid::new_v4();
    state.shadow_queue.push(
        serde_json::from_value(json!({"id":id,"kind":"prompt","occurred_at":Timestamp::now(),
        "provider":"chatgpt.com","source":"browser","tool":"chrome","action":"observed",
        "characters":4,"labels":[],"policy_revision":1,"detector":"dom",
        "conversation_id":"recorded-conversation"}))
        .unwrap(),
    );
    let completion = shadow::ShadowCompletion::parse_for(
        id,
        &json!({"model":"observed-model","conversation_id":"observed-conversation"}),
    )
    .unwrap();
    shadow::complete(&mut state, completion).unwrap();
    assert!(state.shadow_completions.is_empty(), "queued what was at hand");
    let event = &state.shadow_queue[0];
    assert_eq!(event.model.as_deref(), Some("observed-model"));
    assert_eq!(
        event.conversation_id.as_deref(),
        Some("recorded-conversation"),
        "a completion revised a written value"
    );
    assert_eq!(event.detector.as_deref(), Some("both"));

    let delivered = uuid::Uuid::new_v4();
    shadow::complete(
        &mut state,
        shadow::ShadowCompletion::parse_for(delivered, &json!({"model":"first-answer"})).unwrap(),
    )
    .unwrap();
    shadow::complete(
        &mut state,
        shadow::ShadowCompletion::parse_for(
            delivered,
            &json!({"model":"second-answer","effort":"high"}),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(state.shadow_queue.len(), 1, "a completion created an event");
    assert_eq!(state.shadow_completions.len(), 1);
    assert_eq!(
        state.shadow_completions[0].model.as_deref(),
        Some("first-answer")
    );
    assert_eq!(state.shadow_completions[0].effort.as_deref(), Some("high"));
}

#[test]
fn health_past_its_share_evicts_only_the_same_accounts_oldest_batch() {
    let (journal, _, fixture, _) = prepared();
    let policy = shadow::cached(&fixture).unwrap();
    let health = |sid: &str| {
        let now = Timestamp::now();
        let batch = json!({"id":uuid::Uuid::new_v4(),"tool":"chrome","extension_version":"1.0.0",
            "catalog_revision":journal.catalog_revision,"catalog_state":"ok","window_start":now-time::Duration::minutes(1),"window_end":now,
            "providers":[{"provider":"chatgpt","navigations":1,"prompts_network":0,"prompts_dom":0,"responses_dom":0,"candidates":0}],"candidates":[]});
        broker::parse(&wrapped_for_principal(json!({"protocol":broker::PROTOCOL,"op":"browser_health",
            "challenge":STANDARD.encode([5u8;32]),"tool":"chrome","batch":batch}), sid)).unwrap()
    };
    let mut queue = broker::Queue::default();
    queue.admit_health(&journal, &policy, &health("S-1-5-21-900")).unwrap();
    let other = queue.health[0].batch["id"].clone();
    for _ in 0..broker::PRINCIPAL_HEALTH + 5 {
        queue.admit_health(&journal, &policy, &health("S-1-5-21-901")).unwrap();
    }
    assert_eq!(queue.health.len(), broker::PRINCIPAL_HEALTH + 1);
    assert_eq!(queue.health[0].batch["id"], other, "another account's batch was evicted");
    queue.validate().unwrap();
}

#[test]
fn a_completion_that_would_overflow_the_queue_is_not_placed() {
    let (journal, _, fixture, _) = prepared();
    let policy = shadow::cached(&fixture).unwrap();
    let mut queue = broker::Queue::default();
    let parsed = broker::parse(&event_for_principal("S-1-5-21-902", uuid::Uuid::new_v4(), 1)).unwrap();
    let id = queue.admit(&journal, &policy, &parsed).unwrap();
    let size = shadow::serialized_size(&queue).unwrap();
    let prompt = queue.pending[0].event.prompt.clone().unwrap_or_default();
    queue.pending[0].event.prompt = Some(format!("{prompt}{}", "x".repeat(broker::MAX_BYTES - size)));
    queue.validate().unwrap();
    let completion = shadow::ShadowCompletion::parse_for(id, &json!({"model":"model-alpha"})).unwrap();
    assert!(!queue.complete(&completion));
    assert!(queue.pending[0].event.model.is_none());
    queue.validate().unwrap();
}

/// A send the network guard sealed after its DOM record is one blocked event: the seal
/// completes that record where it still waits. Placed nowhere else, it says so, and the
/// browser records the refusal on its own.
#[test]
fn a_sealed_send_turns_its_waiting_record_blocked_and_nothing_else() {
    let (journal, _, fixture, _) = prepared();
    let policy = shadow::cached(&fixture).unwrap();
    let mut queue = broker::Queue::default();
    let delivery = uuid::Uuid::new_v4();
    let id = queue.admit(&journal, &policy, &broker::parse(&event_for_principal("S-1-5-21-601", delivery, 4)).unwrap()).unwrap();
    let seal = json!({"decision_reason":"control_unavailable","platform_id":"chatgpt"});
    // Another account cannot name this send.
    assert!(queue.completed(&journal, &broker::parse(&completion_request(delivery, seal.clone(), "S-1-5-21-602")).unwrap()).unwrap().is_none());
    let completion = shadow::ShadowCompletion::parse_for(id, &seal).unwrap();
    let before = (queue.pending[0].event.prompt.clone(), queue.pending[0].event.characters);
    assert!(queue.complete(&completion));
    let event = &queue.pending[0].event;
    assert_eq!((event.action.as_str(), event.decision_reason.as_deref(), event.platform_id.as_deref()), ("blocked", Some("control_unavailable"), Some("chatgpt")));
    assert_eq!((event.prompt.clone(), event.characters), before, "no text and no count change");
    // A record of another platform keeps its action.
    let mut other = queue.pending[0].event.clone();
    (other.action, other.decision_reason, other.platform_id, other.provider) = ("observed".into(), None, None, "claude.ai".into());
    completion.apply(&mut other);
    assert_eq!(other.action, "observed");
    // Already at the server: not placed, and said so.
    let mut state = State::default();
    let mut gone = completion;
    gone.id = uuid::Uuid::new_v4();
    assert!(!shadow::complete(&mut state, gone).unwrap());
    assert!(state.shadow_completions.is_empty());
    for bad in [
        json!({"decision_reason":"model_denied","platform_id":"chatgpt"}),
        json!({"decision_reason":"control_unavailable"}),
        json!({"decision_reason":"control_unavailable","platform_id":"unknown-platform"}),
        json!({"platform_id":"chatgpt","model":"model-alpha"}),
    ] {
        assert!(shadow::ShadowCompletion::parse_for(uuid::Uuid::nil(), &bad).is_err(), "{bad}");
    }
}

#[test]
fn repeated_custody_transfers_keep_the_downstream_account_share() {
    let (journal, _, fixture, _) = prepared();
    let policy = shadow::cached(&fixture).unwrap();
    let mut queue=broker::Queue::default();
    let parsed=broker::parse(&event_request(uuid::Uuid::new_v4(),3)).unwrap();
    queue.admit(&journal,&policy,&parsed).unwrap();
    let event=queue.pending[0].event.clone();
    let installation=uuid::Uuid::new_v4().to_string();
    let mut state=fixture;
    let share=250.min((crate::config::current().queue.max_events/2).max(1));
    for sequence in 1..=share {
        let mut event=event.clone();event.id=uuid::Uuid::new_v4();
        let request=json!({"caller":{"system":true},"installation":installation,"sequence":sequence,
            "quota_principal":"S-1-5-21-1000","event":event});
        assert_eq!(broker::receive(&mut state,&request).0.unwrap()["durable"],true);
    }
    let mut refused=event.clone();refused.id=uuid::Uuid::new_v4();
    let mut request=json!({"caller":{"system":true},"installation":installation,"sequence":share+1,
        "quota_principal":"S-1-5-21-1000","event":refused});
    assert!(broker::receive(&mut state,&request).0.is_err());
    assert_eq!(state.browser_broker_receipt.as_ref().unwrap().sequence,share as u64);
    assert_eq!(state.shadow_queue.len(),share);
    request["quota_principal"]=json!("S-1-5-21-1001");
    assert_eq!(broker::receive(&mut state,&request).0.unwrap()["durable"],true);
    assert_eq!(state.shadow_queue.len(),share+1);
    assert_eq!(state.browser_queue_owners.len(),share+1);
}
fn replay_live_response(journal: &cache::Journal, fixture: &State, policy: &shadow::ShadowPolicy) -> Value {
    json!({"ok":true,"policy":crate::native::browser_policy(policy),
        "cache_policy_hash":cache::source_hash(&cache::source(fixture).unwrap()).unwrap(),"cache_authorization_generation":7,
        "cache_policy_content_hash":journal.policy_content_hash,
        "cache_catalog_content_hash":journal.catalog_content_hash,"cache_catalog_revision":journal.catalog_revision})
}

#[test]
fn production_observation_orders_probe_results_and_does_not_extend_an_outage() {
    use crate::cache_replay_authority::{Observation, Probe, classify};
    let (mut journal, keys, fixture, _) = prepared();
    let policy = shadow::cached(&fixture).unwrap();
    let response = replay_live_response(&journal, &fixture, &policy);
    let boot = uuid::Uuid::new_v4().to_string(); journal.recovered(&boot, 100).unwrap();
    let mut queue = broker::Queue::default(); let mut observation = Observation::default();
    let authorized = observation.ticket().unwrap();
    observation.observe(&mut journal, &keys, &mut queue, Probe { input: classify(Some(response.clone())), ticket: authorized, interactive_boot: Some(&boot), tick: 200 }).unwrap();
    let captured_authorized_epoch = observation.epoch();
    let outage = observation.ticket().unwrap();
    assert!(observation.observe(&mut journal, &keys, &mut queue, Probe { input: classify(None), ticket: outage, interactive_boot: Some(&boot), tick: 300 }).unwrap().save);
    assert_ne!(observation.epoch(), captured_authorized_epoch, "cached authorized work could otherwise recover a later outage");
    let deadline = journal.deadline;
    let outage_epoch = observation.epoch();
    let next_outage = observation.ticket().unwrap();
    observation.observe(&mut journal, &keys, &mut queue, Probe { input: classify(None), ticket: next_outage, interactive_boot: Some(&boot), tick: 400 }).unwrap();
    assert_eq!(journal.deadline, deadline); assert_eq!(observation.epoch(), outage_epoch);
    let recovery = observation.ticket().unwrap();
    observation.observe(&mut journal, &keys, &mut queue, Probe { input: classify(Some(response)), ticket: recovery, interactive_boot: Some(&boot), tick: 500 }).unwrap();
    assert_ne!(observation.epoch(), outage_epoch, "an older unreachable transcript must not start a second outage");
}

#[test]
fn production_observation_rejects_delayed_probe_after_newer_success_or_failure() {
    use crate::cache_replay_authority::{Observation, Probe, classify};
    for newer_reachable in [true, false] {
        let (mut journal, keys, fixture, _) = prepared();
        let policy = shadow::cached(&fixture).unwrap();
        let response = replay_live_response(&journal, &fixture, &policy);
        let boot = uuid::Uuid::new_v4().to_string(); journal.recovered(&boot, 100).unwrap();
        let mut queue = broker::Queue::default(); let mut observation = Observation::default();
        let old = observation.ticket().unwrap(); let new = observation.ticket().unwrap();
        let newest = if newer_reachable { Some(response.clone()) } else { None };
        observation.observe(&mut journal, &keys, &mut queue, Probe { input: classify(newest), ticket: new, interactive_boot: Some(&boot), tick: 200 }).unwrap();
        let epoch = observation.epoch(); let deadline = journal.deadline;
        let delayed = if newer_reachable { None } else { Some(response) };
        assert!(observation.observe(&mut journal, &keys, &mut queue, Probe { input: classify(delayed), ticket: old, interactive_boot: Some(&boot), tick: 300 }).is_err());
        assert_eq!(observation.epoch(), epoch); assert_eq!(journal.deadline, deadline);
    }
}

#[test]
fn production_local_event_preparation_is_identity_free_and_preserves_dlp_custody() {
    let (journal, _, fixture, _) = prepared();
    let mut policy = shadow::cached(&fixture).unwrap();
    let input = json!({"kind":"prompt","provider":"chatgpt.com","source":"browser","tool":"chrome",
        "action":"observed","characters":20,"labels":[],"prompt":"synthetic local text"});
    let normal = crate::cache_replay_authority::local_work(&json!({"op":"cache_local_event","policy":policy,
        "catalog_revision":journal.catalog_revision,"input":input,"trace":null})).unwrap().unwrap();
    let normal:shadow::ShadowEvent=serde_json::from_value(normal).unwrap();
    assert!(normal.id.is_nil()); assert!(normal.user.is_none()); assert!(normal.prompt.is_some());
    policy.version = 4;
    policy.config["collection"] = json!({"enabled":false,"store_content":false,"store_file_names":false});
    policy.config["dlp"] = json!({"schema_version":1,"domain":"endpoint","inspection":true,"native_inspection":false,"journal":true,"detectors":[],"rules":[]});
    policy.config["dlp_fingerprint"] = json!("a".repeat(64)); policy.config["dlp_legacy_disabled"] = json!(true);
    use shadow::dlp_transport::{Trace, Decision, Mode, Truth};
    for delivery in ["not_sent","cancelled"] {
        let trace = Trace { fingerprint:"a".repeat(64),action:"block".into(),delivery:delivery.into(),
            decisions:vec![Decision {rule_id:"synthetic.rule".into(),rule_revision:1,rule_name:"Synthetic rule".into(),
                mode:Mode::Active,consequence:"block".into(),condition:Truth::True,scope:Truth::True,
                outcome:if delivery=="cancelled" {"cancelled"}else{"blocked"}.into(),occurrences:1}] };
        let prepared = crate::cache_replay_authority::local_work(&json!({"op":"cache_local_event","policy":policy,
            "catalog_revision":journal.catalog_revision,"input":input,"trace":trace})).unwrap().unwrap();
        let event:shadow::ShadowEvent=serde_json::from_value(prepared).unwrap();
        assert!(event.id.is_nil()); assert!(event.user.is_none()); assert!(event.prompt.is_none());
        assert_eq!(event.dlp.as_ref().unwrap().delivery, delivery);
    }
}

#[test]
fn legacy_unattributed_row_cannot_gain_in_place_completion_during_handoff(){
    let(journal,_,fixture, _) = prepared();let policy=shadow::cached(&fixture).unwrap();
    let mut queue=broker::Queue::default();let parsed=broker::parse(&event_request(uuid::Uuid::new_v4(),1)).unwrap();
    let id=queue.admit(&journal,&policy,&parsed).unwrap();let mut value=serde_json::to_value(&queue).unwrap();
    value["pending"][0].as_object_mut().unwrap().remove("principal");
    let mut legacy:broker::Queue=serde_json::from_value(value).unwrap();legacy.validate().unwrap();
    assert!(!legacy.complete(&shadow::ShadowCompletion::parse_for(id,&json!({"model":"synthetic-model"})).unwrap()));
    assert!(legacy.pending[0].event.model.is_none());
}

#[test]
fn real_native_completion_receiver_reports_recoverable_quota_refusal(){
    let(journal,_,fixture, _) = prepared();let policy=shadow::cached(&fixture).unwrap();
    let base=shadow::browser_event(&policy,journal.catalog_revision,json!({"kind":"prompt","provider":"chatgpt.com","source":"browser","tool":"chrome",
        "action":"observed","characters":1,"labels":[],"prompt":"synthetic"})).unwrap();
    let mut state=State::default();let owner="sid:S-1-5-21-1000";
    for _ in 0..250{
        let mut row=base.clone();row.id=uuid::Uuid::new_v4();row.prompt=Some("x".repeat(32*1024));let id=row.id;state.shadow_queue.push(row);
        if crate::browser_queue_quota::claim(&mut state,id,owner.into()).is_err(){crate::browser_queue_quota::rollback(&mut state,id);break;}
    }
    let mut row=base;row.id=uuid::Uuid::new_v4();row.prompt=Some(String::new());let id=row.id;state.shadow_queue.push(row);
    crate::browser_queue_quota::claim(&mut state,id,owner.into()).unwrap();
    let cap=(2*1024*1024).min((crate::config::current().queue.max_bytes/2).max(1));
    let used=shadow::queue_bytes(&state).unwrap();let padding=cap.checked_sub(used+32).unwrap();assert!(padding<32*1024);
    state.shadow_queue.last_mut().unwrap().prompt=Some("x".repeat(padding));crate::browser_queue_quota::check_growth(&state,id).unwrap();
    let home=tempfile::tempdir().unwrap();{let store=crate::Store::open(home.path()).unwrap();store.save(&state).unwrap();}
    let too_large=shadow::ShadowCompletion::parse_for(id,&json!({"model":"m".repeat(200),"effort":"e".repeat(200),"conversation_id":"c".repeat(200)})).unwrap();
    let reply=crate::native::native_message(home.path(),json!({"op":"broker_complete","caller":{"system":true},"completion":too_large})).unwrap();
    assert_eq!(reply["ok"],true);assert_eq!(reply["applied"],false);
    {let store=crate::Store::open(home.path()).unwrap();let current=store.load().unwrap();assert!(current.shadow_queue.iter().any(|event|event.id==id&&event.model.is_none()));}
    let small=shadow::ShadowCompletion::parse_for(id,&json!({"body_bytes":1})).unwrap();
    let reply=crate::native::native_message(home.path(),json!({"op":"broker_complete","caller":{"system":true},"completion":small})).unwrap();
    assert_eq!(reply["applied"],true);
}

#[test]
fn transfer_marker_roundtrips_refuses_mutation_and_charges_only_present_format_bytes(){
    let(journal,_,fixture, _) = prepared();let policy=shadow::cached(&fixture).unwrap();
    let mut queue=broker::Queue::default();let id=queue.admit(&journal,&policy,&broker::parse(&event_request(uuid::Uuid::new_v4(),1)).unwrap()).unwrap();
    let old=serde_json::to_value(&queue).unwrap();assert!(old["pending"][0].get("transfer_started").is_none());
    queue.pending[0].transfer_started=true;let size=shadow::serialized_size(&queue).unwrap();
    let padding=broker::MAX_BYTES+24-size;queue.pending[0].event.prompt.as_mut().unwrap().push_str(&"x".repeat(padding));
    queue.pending[0].transfer_started=false;assert_eq!(shadow::serialized_size(&queue).unwrap(),broker::MAX_BYTES);queue.validate().unwrap();
    queue.pending[0].transfer_started=true;assert_eq!(shadow::serialized_size(&queue).unwrap(),broker::MAX_BYTES+24);queue.validate().unwrap();
    let bytes=serde_json::to_vec(&queue).unwrap();let mut restored:broker::Queue=serde_json::from_slice(&bytes).unwrap();restored.validate().unwrap();
    assert!(restored.pending[0].transfer_started);
    assert!(!restored.complete(&shadow::ShadowCompletion::parse_for(id,&json!({"model":"synthetic-model"})).unwrap()));
    restored.pending[0].event.prompt.as_mut().unwrap().push('x');assert!(restored.validate().is_err());
    let mut malformed=old.clone();malformed["pending"][0]["transfer_started"]=json!("true");assert!(serde_json::from_value::<broker::Queue>(malformed).is_err());
    let mut oversized=old;let mut row=oversized["pending"][0].clone();row["transfer_started"]=json!(true);oversized["pending"]=json!(vec![row;broker::MAX_EVENTS+1]);
    let oversized:broker::Queue=serde_json::from_value(oversized).unwrap();assert!(oversized.validate().is_err());
}

#[test]
fn offered_retry_allows_only_privacy_narrowing_and_never_metadata_or_identity_changes(){
    let(journal,_,fixture, _) = prepared();let policy=shadow::cached(&fixture).unwrap();
    let original=shadow::browser_event(&policy,journal.catalog_revision,json!({"kind":"prompt","provider":"chatgpt.com","source":"browser","tool":"chrome",
        "action":"observed","characters":1,"labels":[],"prompt":"synthetic"})).unwrap();
    let mut narrow=original.clone();narrow.discard_content();narrow.files.clear();
    assert!(crate::cache_replay_authority::narrow_offered(&original,&serde_json::to_value(narrow).unwrap()).is_ok());
    for field in ["id","model","action"]{
        let mut changed=serde_json::to_value(&original).unwrap();changed[field]=match field{"id"=>json!(uuid::Uuid::new_v4()),"action"=>json!("blocked"),_=>json!("injected-model")};
        assert!(crate::cache_replay_authority::narrow_offered(&original,&changed).is_err());
    }
}

// These tests exercise the actual portable observation/token implementation used
// by the Windows adapter, with real signed journals and the production driver.
struct PortableReplayAuthority {
    journal:cache::Journal, keys:cache::Keys, catalogue:Envelope, queue:broker::Queue,
    observation:crate::cache_replay_authority::Observation,
    boot:String, staged:bool, dirty:bool, saves:usize,
}
enum PortableReplayOperation {
    Policy,
    Replace { source:Value, catalog:Envelope },
}
impl PortableReplayAuthority {
    fn save(&mut self) -> crate::Result<()> {
        self.dirty=true;
        if !self.staged { self.queue.validate()?; self.saves+=1; self.dirty=false; }
        Ok(())
    }
}
impl crate::cache_replay::Target for PortableReplayAuthority {
    type Operation=PortableReplayOperation; type Output=bool;
    type Snapshot=(cache::Journal,broker::Queue,bool);
    type Token=crate::cache_replay_authority::Token; type Ticket=Option<u64>;
    fn token(&self)->crate::Result<Self::Token>{self.observation.token(&self.journal)}
    fn snapshot(&self)->Self::Snapshot{(self.journal.clone(),self.queue.clone(),self.dirty)}
    fn restore(&mut self,snapshot:Self::Snapshot){self.journal=snapshot.0;self.queue=snapshot.1;self.dirty=snapshot.2;}
    fn staging(&mut self,enabled:bool){self.staged=enabled;}
    fn flush(&mut self)->crate::Result<()>{if self.dirty{self.save()?;}Ok(())}
    fn begin_exchange(&mut self,_operation:&Self::Operation,request:&Value)->crate::Result<Option<u64>>{
        Ok(if request["op"]=="policy_v3"{Some(self.observation.ticket()?)}else{None})
    }
    fn is_refused_reply(&self,request:&Value,reply:&crate::cache_replay::Reply)->bool{
        request["op"]=="policy_v3"&&matches!(reply,crate::cache_replay::Reply::Value(value)if matches!(crate::cache_replay_authority::classify(Some(value.clone())),crate::cache_replay_authority::Input::Refused))
    }
    fn accept_changed_token(&self,expected:&Self::Token,request:&Value,reply:&crate::cache_replay::Reply,ticket:&Option<u64>)->crate::Result<bool>{
        self.observation.accept_changed_token(&self.journal,expected,request,reply,*ticket)
    }
    fn observe(&mut self,_operation:&Self::Operation,request:&Value,reply:&crate::cache_replay::Reply,ticket:Option<u64>)->crate::Result<()>{
        if request["op"]!="policy_v3"{return Ok(());}
        let input=crate::cache_replay_authority::classify(match reply{crate::cache_replay::Reply::Value(value)=>Some(value.clone()),crate::cache_replay::Reply::Unreachable=>None});
        let probe=crate::cache_replay_authority::Probe{input,ticket:ticket.unwrap(),interactive_boot:Some(&self.boot),tick:1000};
        let effect=self.observation.observe(&mut self.journal,&self.keys,&mut self.queue,probe)?;
        if effect.save{self.save()?;}Ok(())
    }
    fn attempt(&mut self,operation:&Self::Operation,transcript:&mut crate::cache_replay::Transcript)->crate::Result<bool>{
        let input=crate::cache_replay_authority::classify(transcript.exchange(&json!({"op":"policy_v3"})).ok());
        match input{
            crate::cache_replay_authority::Input::Refused=>Ok(false),
            crate::cache_replay_authority::Input::Unreachable=>{let result=self.journal.remaining(&self.boot,1000,cache::Presence::Unreachable);self.save()?;result.map(|_|true)},
            crate::cache_replay_authority::Input::Authorized{..}=>{
                if let PortableReplayOperation::Replace{source,catalog}=operation{cache::prepare_source(&mut self.journal,&self.keys,source,catalog)?;}
                self.journal.recovered(&self.boot,1000)?;self.save()?;Ok(true)
            }
        }
    }
}
// Capture one exact admitted signed catalogue; its revision-one content contains a timestamp.
fn portable_replay_fixture()->(PortableReplayAuthority,Value,SigningKey,State){
    let(mut journal,keys,fixture,authority,catalogue)=portable_replay_prepared();
    let policy=shadow::cached(&fixture).unwrap();
    let response=replay_live_response(&journal,&fixture,&policy);
    let boot=uuid::Uuid::new_v4().to_string();journal.recovered(&boot,100).unwrap();
    (PortableReplayAuthority{journal,keys,catalogue,queue:broker::Queue::default(),observation:Default::default(),boot,staged:false,dirty:false,saves:0},response,authority,fixture)
}
fn portable_deadline()->std::time::Instant{std::time::Instant::now()+std::time::Duration::from_secs(5)}

#[test]
fn production_portable_driver_reuses_delayed_same_policy_without_cancelling_the_slower_principal(){
    use std::sync::{Arc,Mutex,mpsc};use std::thread;
    let(target,response,_,_)=portable_replay_fixture();let slot=Arc::new(Mutex::new(Some(target)));
    let a_slot=slot.clone();let a_response=response.clone();let(started,seen)=mpsc::channel();let(release,wait)=mpsc::channel();
    let a=thread::spawn(move||crate::cache_replay::drive(&a_slot,&PortableReplayOperation::Policy,portable_deadline(),||unreachable!(),|_,_|{
        started.send(()).unwrap();wait.recv().unwrap();crate::cache_replay::Reply::Value(a_response.clone())
    }));
    seen.recv_timeout(std::time::Duration::from_secs(2)).unwrap();
    assert!(crate::cache_replay::drive(&slot,&PortableReplayOperation::Policy,portable_deadline(),||unreachable!(),|_,_|crate::cache_replay::Reply::Value(response.clone())).unwrap());
    let epoch=slot.lock().unwrap().as_ref().unwrap().observation.epoch();
    release.send(()).unwrap();assert!(a.join().unwrap().unwrap());
    assert_eq!(slot.lock().unwrap().as_ref().unwrap().observation.epoch(),epoch);
}

#[test]
fn production_portable_driver_keeps_delayed_refusal_across_newer_uncertainty(){
    use std::sync::{Arc,Mutex,mpsc};use std::thread;
    let(target,_,_,_)=portable_replay_fixture();let slot=Arc::new(Mutex::new(Some(target)));let a_slot=slot.clone();
    let(started,seen)=mpsc::channel();let(release,wait)=mpsc::channel();
    let a=thread::spawn(move||crate::cache_replay::drive(&a_slot,&PortableReplayOperation::Policy,portable_deadline(),||unreachable!(),|_,_|{
        started.send(()).unwrap();wait.recv().unwrap();crate::cache_replay::Reply::Value(json!({"ok":false}))
    }));
    seen.recv_timeout(std::time::Duration::from_secs(2)).unwrap();
    assert!(crate::cache_replay::drive(&slot,&PortableReplayOperation::Policy,portable_deadline(),||unreachable!(),|_,_|crate::cache_replay::Reply::Unreachable).unwrap());
    assert!(slot.lock().unwrap().as_ref().unwrap().journal.deadline.is_some());
    release.send(()).unwrap();assert!(!a.join().unwrap().unwrap());
    {let guard=slot.lock().unwrap();let current=guard.as_ref().unwrap();assert!(current.journal.cache.is_none());assert!(!current.journal.armed);}
    assert!(crate::cache_replay::drive(&slot,&PortableReplayOperation::Policy,portable_deadline(),||unreachable!(),|_,_|crate::cache_replay::Reply::Unreachable).is_err());
}

#[test]
fn production_portable_driver_newer_positive_and_replacement_protect_against_old_refusal(){
    use std::sync::{Arc,Mutex,mpsc};use std::thread;
    for replace in [false,true]{
        let(target,mut response,key,mut state)=portable_replay_fixture();
        // Issue the next signed document before starting either timed exchange.
        let operation=if replace{
            let mut policy=shadow::cached(&state).unwrap();
            policy.revision+=1;policy.issued_at+=Duration::seconds(1);policy.expires_at+=Duration::seconds(1);
            policy.config["collection"]["store_content"]=json!(false);
            issue(&mut state,&key,&policy,&target.catalogue);
            let policy=shadow::cached(&state).unwrap();
            let source=cache::source(&state).unwrap();
            response["policy"]=crate::native::browser_policy(&policy);
            response["cache_policy_hash"]=json!(cache::source_hash(&source).unwrap());
            response["cache_policy_content_hash"]=json!(cache::policy_content_hash(&policy).unwrap());
            PortableReplayOperation::Replace{source,catalog:target.catalogue.clone()}
        }else{PortableReplayOperation::Policy};
        let slot=Arc::new(Mutex::new(Some(target)));let a_slot=slot.clone();
        let(started,seen)=mpsc::channel();let(release,wait)=mpsc::channel();
        let a=thread::spawn(move||crate::cache_replay::drive(&a_slot,&PortableReplayOperation::Policy,portable_deadline(),||unreachable!(),|_,_|{
            started.send(()).unwrap();wait.recv().unwrap();crate::cache_replay::Reply::Value(json!({"ok":false}))
        }));
        seen.recv_timeout(std::time::Duration::from_secs(2)).unwrap();
        assert!(crate::cache_replay::drive(&slot,&operation,portable_deadline(),||unreachable!(),|_,_|crate::cache_replay::Reply::Value(response.clone())).unwrap());
        let generation=slot.lock().unwrap().as_ref().unwrap().journal.generation;
        release.send(()).unwrap();assert!(a.join().unwrap().is_err());
        let guard=slot.lock().unwrap();let current=guard.as_ref().unwrap();
        assert!(current.journal.cache.is_some());assert!(current.journal.armed);assert_eq!(current.journal.generation,generation);
        assert_eq!(current.journal.policy_revision,if replace{2}else{1});
    }
}

#[test]
fn production_portable_driver_never_applies_old_refusal_to_another_pin_or_generation(){
    use std::sync::{Arc,Mutex,mpsc};use std::thread;
    for replace_pin in [false,true]{
        let(target,_,_key,fixture)=portable_replay_fixture();let slot=Arc::new(Mutex::new(Some(target)));let a_slot=slot.clone();
        let(started,seen)=mpsc::channel();let(release,wait)=mpsc::channel();
        let a=thread::spawn(move||crate::cache_replay::drive(&a_slot,&PortableReplayOperation::Policy,portable_deadline(),||unreachable!(),|_,_|{
            started.send(()).unwrap();wait.recv().unwrap();crate::cache_replay::Reply::Value(json!({"ok":false}))
        }));
        seen.recv_timeout(std::time::Duration::from_secs(2)).unwrap();
        {
            let mut guard=slot.lock().unwrap();
            if replace_pin{*guard=Some(portable_replay_fixture().0);}
            else{let current=guard.as_mut().unwrap();current.journal.invalidate().unwrap();
                cache::prepare_source(&mut current.journal,&current.keys,&cache::source(&fixture).unwrap(),&current.catalogue).unwrap();
                current.journal.recovered(&current.boot,1000).unwrap();current.save().unwrap();}
        }
        let generation=slot.lock().unwrap().as_ref().unwrap().journal.generation;
        release.send(()).unwrap();assert!(a.join().unwrap().is_err());
        let guard=slot.lock().unwrap();let current=guard.as_ref().unwrap();
        assert!(current.journal.cache.is_some());assert!(current.journal.armed);assert_eq!(current.journal.generation,generation);
    }
}

#[cfg(all(target_os = "macos", feature = "hybrid-channel", feature = "portable-proxy"))]
#[test]
fn managed_browser_health_requires_valid_durable_batches_and_preserves_receipts() -> crate::Result<()> {
    if crate::hybrid::PIN.is_none() { return Ok(()); }
    let dir = tempfile::tempdir()?;
    let home = dir.path().canonicalize()?;
    let mut state = managed_registration();
    managed_commit(&home, &mut state)?;
    let pin = broker::macos::prepare(&home)?;
    let (peer, _client) = std::os::unix::net::UnixStream::pair()?;
    let send = |value: &Value| -> crate::Result<Value> {
        let data = json!({"protocol":2,"op":"browser_request",
            "body":STANDARD.encode(serde_json::to_vec(value)?)});
        let answer = broker::macos::answer(&home, &peer, &data)?;
        let bytes = STANDARD.decode(answer["signed"]["payload"].as_str().unwrap())?;
        let body: Value = serde_json::from_slice(&bytes)?;
        assert_eq!(body["challenge"], value["challenge"]);
        Ok(body["reply"].clone())
    };
    let bytes = || std::fs::read(home.join("state.bin"));
    let now = Timestamp::now();
    let id = uuid::Uuid::new_v4();
    let counters = json!({"provider":"chatgpt","navigations":1,"prompts_dom":0,
        "prompts_network":0,"responses_dom":0,"candidates":0});
    let mut req = json!({"op":"browser_health","protocol":2,"tool":"chrome",
        "expected_authority":broker::authority_hash(&pin)?,"challenge":STANDARD.encode([1u8;32]),
        "batch":{"tool":"chrome","id":id,"extension_version":"1.0.0","catalog_revision":1,
            "catalog_state":"ok","window_start":now-time::Duration::minutes(1),"window_end":now,
            "providers":[counters],"candidates":[]}});
    let original = bytes()?;
    let reader = crate::Store::read_existing(&home)?;
    assert!(send(&req).is_err());
    drop(reader);
    for (field, value) in [
        ("id", json!(uuid::Uuid::nil())),
        ("id", json!(uuid::Uuid::max())),
        ("id", json!(id.simple().to_string())),
        ("tool", json!("firefox")),
        ("prompt", json!("not a counter")),
        ("extension_version", json!("01.0.0")),
        ("extension_version", json!("1.2.3.4")),
        ("extension_version", json!("1.0.1234567")),
        ("catalog_revision", json!(u64::MAX)),
        ("window_end", json!(now + time::Duration::days(1))),
        ("providers", json!([counters,counters])),
        ("providers", json!([{"text":"unexpected"}])),
        ("candidates", json!([{"domain":"example.1","signals":["sse"],"count":1}])),
    ] {
        let mut bad = req.clone();
        bad["batch"][field] = value;
        assert!(send(&bad).is_err(), "accepted invalid {field}");
    }
    for name in ["_chat", "Upper", ""] {
        let mut bad = req.clone();
        bad["batch"]["providers"][0]["provider"] = json!(name);
        assert!(send(&bad).is_err());
    }
    assert_eq!(bytes()?, original);
    let ok = json!({"ok":true,"durable":true,"accepted_health_ids":[id]});
    assert_eq!(send(&req)?, ok);
    let saved = bytes()?;
    req["challenge"] = json!(STANDARD.encode([2u8;32]));
    assert_eq!(send(&req)?, ok);
    let mut collision = req.clone();
    collision["batch"]["providers"][0]["navigations"] = json!(2);
    assert!(send(&collision).is_err());
    assert_eq!(bytes()?, saved);
    let mut second = req.clone();
    second["tool"] = json!("firefox");
    second["batch"]["tool"] = json!("firefox");
    assert_eq!(send(&second)?, ok);
    let mut held = crate::Store::read_existing(&home)?.load()?;
    let rows = &mut held.detection.health;
    assert_eq!(rows.len(), 2);
    assert_ne!(rows[0]["id"], rows[1]["id"]);
    assert!(rows.iter().all(|row| row["id"] != json!(id)));
    assert!(held.shadow_queue.is_empty() && held.browser_queue_owners.is_empty());
    let first = rows[0].clone();
    while rows.len() < 64 {
        let mut clone = first.clone();
        clone["id"] = json!(uuid::Uuid::new_v4());
        rows.push(clone);
    }
    crate::Store::open(&home)?.save(&held)?;
    let full = bytes()?;
    let mut new_request = req.clone();
    new_request["batch"]["id"] = json!(uuid::Uuid::new_v4());
    assert!(send(&new_request).is_err());
    assert_eq!(send(&req)?, ok);
    assert_eq!(bytes()?, full);
    held.detection.health.clear();
    crate::Store::open(&home)?.save(&held)?;
    assert_eq!(send(&req)?, ok);
    assert!(crate::Store::read_existing(&home)?.load()?.detection.health.is_empty());
    assert!(send(&collision).is_err());
    Ok(())
}

#[cfg(all(target_os = "macos", feature = "hybrid-channel", feature = "portable-proxy"))]
fn managed_warning(journal: bool, key: &SigningKey) -> crate::Result<State> {
    let mut state = managed_registration();
    let mut active = shadow::cached(&state)?;
    active.revision += 1;
    active.config["collection"]["enabled"] = json!(journal);
    active.config["collection"]["store_content"] = json!(journal);
    active.config["collection"]["store_file_names"] = json!(false);
    active.config["dlp"]["journal"] = json!(journal);
    active.config["dlp"]["rules"] = json!([{
        "id":"review","revision":1,"name":"Review draft","mode":"active","priority":1,
        "condition":{"op":"contains","field":"prompt","value":"warning","ignore_case":false,"whole_word":false},
        "scope":{"op":"true"},"consequence":{"action":"warn"},"review":false,"message":"Confirm draft."
    },{
        "id":"deny","revision":1,"name":"Deny draft","mode":"active","priority":2,
        "condition":{"op":"contains","field":"prompt","value":"refused draft","ignore_case":false,"whole_word":false},
        "scope":{"op":"true"},"consequence":{"action":"block"},"review":false,"message":"Draft refused."
    }]);
    issue(&mut state, key, &active, &signed(key, &catalog_header()));
    Ok(state)
}

#[cfg(all(target_os = "macos", feature = "hybrid-channel", feature = "portable-proxy"))]
#[test]
fn managed_browser_warning_is_single_use_without_content_or_journaling() -> crate::Result<()> {
    if crate::hybrid::PIN.is_none() { return Ok(()); }
    let dir = tempfile::tempdir()?;
    let home = dir.path().canonicalize()?;
    let key = authority();
    let mut state = managed_warning(false, &key)?;
    managed_commit(&home, &mut state)?;
    let pin = broker::macos::prepare(&home)?;
    let (peer, _client) = std::os::unix::net::UnixStream::pair()?;
    let send = |mut body: Value| -> crate::Result<Value> {
        body["protocol"] = json!(2);
        body["challenge"] = json!(STANDARD.encode([19u8;32]));
        body["expected_authority"] = json!(broker::authority_hash(&pin)?);
        let frame = json!({"op":"browser_request","protocol":2,"body":STANDARD.encode(serde_json::to_vec(&body)?)});
        let signed = broker::macos::answer(&home, &peer, &frame)?;
        let value: Value = serde_json::from_slice(&STANDARD.decode(signed["signed"]["payload"].as_str().unwrap())?)?;
        Ok(value["reply"].clone())
    };
    let bytes = || std::fs::read(home.join("state.bin"));
    let start = bytes()?;
    let ask = json!({"op":"browser_inspect","tool":"chrome","provider":"chatgpt.com","text":"warning","upload":false});
    let mut observational = ask.clone();
    observational["observation"] = json!(true);
    assert!(send(observational)?.get("dlp_receipt").is_none());
    let reply = send(ask.clone())?;
    assert_eq!(reply["confirmation"],true);
    let id = &reply["dlp_receipt"];
    let confirm = json!({"op":"browser_confirm","tool":"chrome","delivery_id":id});
    let cancel = json!({"op":"browser_cancelled","tool":"chrome","delivery_id":id});
    let mut draft = json!({"op":"browser_submit","tool":"chrome","delivery_id":uuid::Uuid::new_v4(),
        "provider":"chatgpt.com","upload":false,"text":"warning","approval_id":id,
        "event":{"source":"browser","tool":"chrome","provider":"chatgpt.com"}});
    assert!(send(draft.clone()).is_err());
    let mut wrong = confirm.clone();
    wrong["tool"] = json!("firefox");
    assert_eq!(send(wrong)?["applied"],false);
    assert_eq!(send(confirm.clone())?["applied"],true);
    assert_eq!(send(confirm)?["applied"],false);
    for (field, value) in [("upload",json!(true)),("text",json!("warning ")),("provider",json!("other.test"))] {
        let mut changed = draft.clone();
        changed[field] = value;
        assert!(send(changed).is_err());
    }
    let result = send(draft.clone())?;
    assert_eq!(result["action"],"observe");
    assert_eq!(result["recording_required"],false);
    assert!(send(draft.clone()).is_err());
    assert_eq!(send(cancel)?["applied"], false);
    let new_id = send(ask.clone())?["dlp_receipt"].clone();
    assert_eq!(send(json!({"op":"browser_confirm","tool":"chrome","delivery_id":new_id}))?["applied"],true);
    assert_eq!(send(json!({"op":"browser_cancelled","tool":"chrome","delivery_id":new_id}))?["applied"],true);
    draft["approval_id"] = new_id;
    assert!(send(draft.clone()).is_err());
    let stale = send(ask)?["dlp_receipt"].clone();
    assert_eq!(send(json!({"op":"browser_confirm","tool":"chrome","delivery_id":stale}))?["applied"],true);
    assert_eq!(start, bytes()?);
    let mut state = crate::Store::read_existing(&home)?.load()?;
    let mut next = shadow::cached(&state)?;
    next.revision += 1;
    issue(&mut state, &key, &next, &signed(&key, &catalog_header()));
    managed_commit(&home, &mut state)?;
    assert!(broker::macos::prepare(&home)? == pin);
    let status = send(json!({"op":"browser_policy","tool":"chrome"}))?;
    assert_eq!(status["policy"]["revision"], next.revision);
    draft["approval_id"] = stale;
    assert!(send(draft).is_err());
    assert!(crate::Store::read_existing(&home)?.load()?.shadow_queue.is_empty());
    Ok(())
}

#[cfg(all(target_os = "macos", feature = "hybrid-channel", feature = "portable-proxy"))]
#[test]
fn managed_browser_block_is_attributed_only_after_commit() -> crate::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    if crate::hybrid::PIN.is_none() { return Ok(()); }
    let dir = tempfile::tempdir()?;
    let home = dir.path().canonicalize()?;
    let key = authority();
    let mut state = managed_warning(false, &key)?;
    managed_commit(&home, &mut state)?;
    let pin = broker::macos::prepare(&home)?;
    let (peer, _client) = std::os::unix::net::UnixStream::pair()?;
    let send = |body: &Value| -> crate::Result<Value> {
        let frame = json!({"op":"browser_request","protocol":2,"body":STANDARD.encode(serde_json::to_vec(body)?)});
        let ack = broker::macos::answer(&home, &peer, &frame)?;
        let payload = STANDARD.decode(ack["signed"]["payload"].as_str().unwrap())?;
        let decoded: Value = serde_json::from_slice(&payload)?;
        Ok(decoded["reply"].clone())
    };
    let text = "refused draft é🚲";
    let mut body = json!({"op":"browser_inspect","protocol":2,"tool":"firefox",
        "expected_authority":broker::authority_hash(&pin)?,"challenge":STANDARD.encode([41u8;32]),
        "provider":"chatgpt.com","text":text,"upload":false});
    let bytes = || std::fs::read(home.join("state.bin"));
    let initial = bytes()?;
    let off = send(&body)?;
    assert_eq!(off["action"], "block");
    assert!(off.get("dlp_recorded").is_none());
    assert_eq!(initial, bytes()?);

    let load = || crate::Store::read_existing(&home)?.load();
    let mut state = load()?;
    let mut policy = shadow::cached(&state)?;
    policy.revision += 1;
    policy.config["dlp"]["journal"] = json!(true);
    issue(&mut state, &key, &policy, &signed(&key, &catalog_header()));
    managed_commit(&home, &mut state)?;
    assert!(broker::macos::prepare(&home)? == pin);
    let initial = bytes()?;
    let mut observed = body.clone();
    observed["observation"] = json!(true);
    let passive = send(&observed)?;
    assert_eq!(passive["action"], "block");
    assert!(passive.get("dlp_recorded").is_none());
    let mut forged = body.clone();
    forged["dlp"] = json!([{"rule_id":"untrusted"}]);
    assert!(send(&forged).is_err());
    let reader = crate::Store::read_existing(&home)?;
    assert!(send(&body).is_err());
    drop(reader);
    assert_ne!(unsafe { libc::geteuid() }, 0);
    std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o500))?;
    let failed = send(&body);
    std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o700))?;
    assert!(failed.is_err());
    assert_eq!(initial, bytes()?);

    let denied = send(&body)?;
    assert_eq!(denied["action"], "block");
    assert_eq!(denied["dlp_recorded"], true);
    assert!(denied.get("dlp_receipt").is_none() && denied.get("durable").is_none());
    let committed = bytes()?;
    assert_eq!(send(&body)?["id"], denied["id"]);
    let query = json!({"op":"browser_receipt","protocol":2,"tool":"firefox",
        "expected_authority":broker::authority_hash(&pin)?,"challenge":STANDARD.encode([42u8;32]),
        "delivery_id":denied["id"]});
    assert_eq!(send(&query)?["durable"], false);
    assert_eq!(committed, bytes()?);
    body["challenge"] = json!(STANDARD.encode([43u8;32]));
    body["upload"] = json!(true);
    let upload = send(&body)?;
    assert_eq!(upload["dlp_recorded"], true);
    assert_ne!(upload["id"], denied["id"]);
    let saved = load()?;
    assert_eq!(saved.shadow_queue.len(), 2);
    assert_eq!(json!(saved.shadow_queue[0].id), denied["id"]);
    for row in &saved.shadow_queue {
        assert_eq!(row.tool, "firefox");
        assert_eq!(row.action, "blocked");
        assert_eq!(row.characters as usize, text.chars().count());
        assert!(row.prompt.is_none() && row.files.is_empty());
        assert_eq!(saved.browser_queue_owners[&row.id], format!("uid:{}", unsafe { libc::geteuid() }));
        let trace = row.dlp.as_ref().unwrap();
        assert_eq!(trace.delivery, "not_sent");
        assert_eq!(trace.action, "block");
        assert_eq!(trace.decisions[0].rule_id, "deny");
        assert_eq!(trace.decisions[0].outcome, "blocked");
        assert_eq!(trace.fingerprint, shadow::cached(&saved)?.config["dlp_fingerprint"]);
    }
    Ok(())
}

fn dated_token(age: Duration) -> uuid::Uuid {
    crate::fact_id(Timestamp::now() - age)
}

#[test]
fn a_dated_delivery_names_its_fact_only_for_a_server_that_announced_it() {
    let (journal, _, fixture, _) = prepared();
    let old = shadow::cached(&fixture).unwrap();
    let mut new = old.clone();
    new.config["ingestion"] = json!({"delivery_intent":1,"fact_identity":2});
    let token = dated_token(Duration::seconds(2));
    let parsed = broker::parse(&event_for_principal("S-1-5-21-101", token, 1)).unwrap();
    let mut queue = broker::Queue::default();
    let id = queue.admit(&journal, &new, &parsed).unwrap();
    let event = &queue.pending[0].event;
    assert_eq!((event.delivery_intent, event.delivery_format), (Some(token), Some(2)));
    assert_eq!(id.as_bytes()[..6], token.as_bytes()[..6]);
    assert_eq!(id.get_version_num(), 8);
    // The same delivery keeps its identity, even once its receipt is gone.
    assert_eq!(queue.admit(&journal, &new, &parsed).unwrap(), id);
    assert_eq!(broker::Queue::default().admit(&journal, &new, &parsed).unwrap(), id);
    // Another account cannot take it.
    let other = broker::parse(&event_for_principal("S-1-5-21-202", token, 1)).unwrap();
    assert_ne!(queue.admit(&journal, &new, &other).unwrap(), id);
    // The completion repeats the token. The browser cannot supply one.
    let named = broker::parse(&completion_request(token, json!({"model":"m"}), "S-1-5-21-101")).unwrap();
    let mut completion = shadow::ShadowCompletion::parse_for(uuid::Uuid::nil(), &json!({"model":"m"})).unwrap();
    queue.bind_completion(&journal, &named, id, &mut completion).unwrap();
    assert_eq!((completion.id, completion.delivery_intent, completion.delivery_format), (id, Some(token), Some(2)));
    shadow::ShadowCompletion::parse(&serde_json::to_value(&completion).unwrap()).unwrap();
    for forged in [json!({"model":"m","delivery_intent":token}), json!({"model":"m","delivery_format":2})] {
        assert!(shadow::ShadowCompletion::parse_for(id, &forged).is_err());
    }
    // An older server, an undated token, or a date the server would refuse: undated identity, nothing lost.
    for (policy, token) in [(&old, token), (&new, uuid::Uuid::new_v4()),
        (&new, dated_token(Duration::minutes(-10))), (&new, dated_token(Duration::days(400)))] {
        let parsed = broker::parse(&event_for_principal("S-1-5-21-101", token, 1)).unwrap();
        let mut queue = broker::Queue::default();
        let id = queue.admit(&journal, policy, &parsed).unwrap();
        let event = &queue.pending[0].event;
        assert_eq!((event.delivery_intent, event.delivery_format), (None, None));
        assert_ne!(id.as_bytes()[..6], token.as_bytes()[..6]);
        let mut completion = shadow::ShadowCompletion::parse_for(id, &json!({"model":"m"})).unwrap();
        queue.bind_completion(&journal, &parsed, id, &mut completion).unwrap();
        assert!(completion.delivery_intent.is_none());
    }
    for field in ["delivery_intent", "delivery_format"] {
        let mut forged = parsed.clone();
        forged.request.event.as_mut().unwrap()[field] = json!(token);
        assert!(broker::Queue::default().admit(&journal, &new, &forged).is_err());
    }
}

#[test]
fn a_fact_sent_twice_by_the_service_is_acknowledged_and_kept_once() {
    let (journal, _, fixture, _) = prepared();
    let mut policy = shadow::cached(&fixture).unwrap();
    policy.config["ingestion"] = json!({"fact_identity":2});
    let mut state = fixture;
    let mut queue = broker::Queue::default();
    let token = dated_token(Duration::seconds(1));
    queue.admit(&journal, &policy, &broker::parse(&event_request(token, 3)).unwrap()).unwrap();
    let event = queue.pending[0].event.clone();
    let installation = uuid::Uuid::new_v4().to_string();
    for sequence in [1, 2] {
        let request = json!({"caller":{"system":true},"installation":installation,"sequence":sequence,"event":event});
        assert_eq!(broker::receive(&mut state, &request).0.unwrap()["durable"], true);
        assert_eq!(state.shadow_queue.len(), 1, "sequence {sequence}");
    }
    assert_eq!(state.shadow_queue[0].delivery_intent, Some(token));
    assert_eq!(state.shadow_queue[0].delivery_format, Some(2));
}

#[cfg(all(target_os = "macos", feature = "hybrid-channel", feature = "portable-proxy", feature = "safari-page-control"))]
#[test]
fn managed_safari_page_policy_read_persists_fresh_presence_without_an_event() -> crate::Result<()> {
    if crate::hybrid::PIN.is_none() { return Ok(()); }
    let dir = tempfile::tempdir()?;
    let home = dir.path().canonicalize()?;
    let mut state = managed_warning(false, &authority())?;
    let prior = Timestamp::now() - time::Duration::minutes(4);
    state.browsers.insert("safari".into(), prior);
    managed_commit(&home, &mut state)?;
    broker::macos::prepare(&home)?;
    let policy = json!({"op":"policy_v3","tool":"safari"});
    let read = || crate::browser_macos::test_safari_page(&home, policy.clone());
    assert_eq!(read()?["ok"], true);
    let saved = crate::Store::open(&home)?.load()?;
    let seen = saved.browsers["safari"];
    assert!(seen > prior);
    assert!(saved.shadow_queue.is_empty());
    assert_eq!(read()?["ok"], true);
    assert_eq!(crate::Store::open(&home)?.load()?.browsers["safari"], seen);
    Ok(())
}

#[cfg(all(target_os = "macos", feature = "hybrid-channel", feature = "portable-proxy", feature = "safari-page-control"))]
#[test]
fn managed_safari_page_masks_before_submit_and_keeps_generic_requests_closed() -> crate::Result<()> {
    safari_page_mask_case(false)
}

#[cfg(all(target_os = "macos", feature = "hybrid-channel", feature = "portable-proxy", feature = "safari-page-control"))]
#[test]
fn managed_safari_page_records_metadata_without_retaining_drafts() -> crate::Result<()> {
    safari_page_mask_case(true)
}

#[cfg(all(target_os = "macos", feature = "hybrid-channel", feature = "portable-proxy", feature = "safari-page-control"))]
fn safari_page_mask_case(journal: bool) -> crate::Result<()> {
    if crate::hybrid::PIN.is_none() { return Ok(()); }
    let dir = tempfile::tempdir()?;
    let home = dir.path().canonicalize()?;
    let key = authority();
    let mut state = managed_warning(journal, &key)?;
    let mut policy = shadow::cached(&state)?;
    policy.revision += 1;
    policy.config["collection"]["store_content"] = json!(false);
    policy.config["dlp"]["detectors"] = json!([{
        "id":"ref","name":"Ticket",
        "definition":{"kind":"regex","pattern":"MVG-REC-[0-9]{6}","ignore_case":false}
    }]);
    policy.config["dlp"]["rules"].as_array_mut().unwrap().push(json!({
        "id":"mask","revision":1,"name":"Mask","mode":"active","priority":3,
        "condition":{"op":"matches","field":"prompt","detector":"ref","minimum":1},
        "scope":{"op":"true"},"consequence":{"action":"mask","detector":"ref","label":"DOSSIER"},
        "review":false,"message":""
    }));
    issue(&mut state, &key, &policy, &signed(&key, &catalog_header()));
    managed_commit(&home, &mut state)?;
    broker::macos::prepare(&home)?;
    let context = crate::native::safari_browser_context(&state)?;
    let send = |mut body: Value| {
        body["tool"] = json!("safari");
        body["browser_authority"] = json!(context);
        crate::browser_macos::test_safari_page(&home, body)
    };
    let inspect = |text: &str| json!({"op":"safari_inspect","provider":"chatgpt.com","text":text,"upload":false});
    let source = "Équipe À — MVG-REC-123456 / MVG-REC-234567 — fin";
    let masked = "Équipe À — [DOSSIER1] / [DOSSIER2] — fin";
    let generic = json!({"op":"inspect","tool":"safari","provider":"chatgpt.com","text":source,"upload":false});
    assert!(crate::native::inspect_request(&policy, &generic).is_err());
    assert!(crate::native::inspect_authorized_request(&policy, &generic).is_err());
    let mut stale = inspect(source);
    stale["tool"] = json!("safari");
    stale["caller"] = json!({"uid":501,"user":"test"});
    stale["browser_authority"] = json!("0".repeat(64));
    assert!(crate::browser_macos::test_safari_page(&home, stale.clone()).is_err());
    stale["browser_authority"] = json!(context);
    assert!(crate::native::native_message(&home, stale).is_err());
    let result = send(inspect(source))?;
    assert_eq!(result["ok"], true);
    assert_eq!(result["text"], masked);
    assert_eq!(send(inspect("MVG-REC-12345"))?["action"], "observe");
    let denied = send(inspect("refused draft MVG-REC-123456"))?;
    assert_eq!(denied["action"], "block");
    assert_eq!(denied["dlp_recorded"] == true, journal);
    let submit = |text:&str| json!({"op":"safari_submit","delivery_id":uuid::Uuid::new_v4(),
        "provider":"chatgpt.com","text":text,"upload":false,
        "event":{"source":"browser","tool":"safari","provider":"chatgpt.com"}});
    assert!(send(submit(source)).is_err());
    let mut prepared = submit(masked);
    if journal {
        assert_eq!(result["confirmation"], true);
        let receipt = &result["dlp_receipt"];
        assert!(receipt.is_string());
        prepared["approval_id"] = receipt.clone();
        assert!(send(prepared.clone()).is_err());
        assert_eq!(send(json!({"op":"safari_confirm","delivery_id":receipt}))?["applied"], true);
        let mut edited = submit("different draft");
        edited["approval_id"] = receipt.clone();
        assert!(send(edited).is_err());
    } else {
        assert!(result.get("dlp_receipt").is_none());
    }
    let accepted = send(prepared)?;
    assert_eq!(accepted["action"], "observe");
    assert_eq!(accepted["text"], masked);
    let saved = crate::Store::read_existing(&home)?.load()?;
    if journal {
        assert_eq!(accepted["durable"], true);
        assert_eq!(saved.shadow_queue.len(), 2);
        for event in &saved.shadow_queue {
            assert_eq!(event.tool, "safari");
            assert!(event.prompt.is_none() && event.response.is_none() && event.files.is_empty());
        }
        let refusal = &saved.shadow_queue[0];
        assert_eq!(json!(refusal.id), denied["id"]);
        assert_eq!(refusal.detector.as_deref(), Some("dom"));
        assert!(refusal.model.is_none() && refusal.body_bytes.is_none());
        let completion = shadow::ShadowCompletion::parse_for(refusal.id, &json!({"model":"fixture"}))?;
        let mut unchanged = refusal.clone();
        completion.apply(&mut unchanged);
        assert_eq!(json!(unchanged), json!(refusal));
        assert_eq!(refusal.action, "blocked");
        let trace = refusal.dlp.as_ref().unwrap();
        assert_eq!(trace.delivery, "not_sent");
        assert_eq!(trace.action, "block");
        assert_eq!(trace.decisions[0].rule_id, "deny");
        assert_eq!(trace.decisions[0].outcome, "blocked");
        assert_eq!(trace.fingerprint, shadow::cached(&saved)?.config["dlp_fingerprint"]);
        let sent = &saved.shadow_queue[1];
        assert_eq!(sent.action, "observed");
        assert_eq!(sent.characters as usize, masked.chars().count());
        let trace = sent.dlp.as_ref().unwrap();
        assert_eq!(trace.action, "transform");
        assert_eq!(trace.delivery, "prepared");
        assert_eq!(trace.decisions[0].rule_id, "mask");
        assert_eq!(trace.decisions[0].outcome, "prepared");
        let mut replay = submit(masked);
        replay["approval_id"] = result["dlp_receipt"].clone();
        assert!(send(replay).is_err());
        let another = send(inspect(source))?;
        let cancel = json!({"op":"safari_cancelled","delivery_id":another["dlp_receipt"]});
        assert_eq!(send(cancel.clone())?["applied"], true);
        assert_eq!(send(cancel)?["applied"], false);
        let saved = crate::Store::read_existing(&home)?.load()?;
        assert_eq!(saved.shadow_queue.len(), 3);
        let cancelled = &saved.shadow_queue[2];
        assert!(cancelled.prompt.is_none() && cancelled.files.is_empty() && cancelled.characters == 0);
        let trace = cancelled.dlp.as_ref().unwrap();
        assert_eq!(trace.action, "review");
        assert_eq!(trace.delivery, "cancelled");
        assert_eq!(trace.decisions[0].rule_id, "mask");
        assert_eq!(trace.decisions[0].outcome, "cancelled");
    } else {
        assert!(saved.shadow_queue.is_empty());
    }
    Ok(())
}
