// Intended to be included as `#[cfg(test)] mod browser_broker_tests;` by the
// endpoint crate.  It deliberately exercises the real sealed cache and signed
// protocol values; it does not mock cryptography or queue accounting.
use crate::{Envelope, State, browser_broker as broker, browser_cache as cache, detection, shadow};
use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::{Duration, Utc};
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
    let now = Utc::now();
    signed(
        key,
        &json!({
            "version": 3, "revision": 1, "issued_at": now, "expires_at": now + Duration::minutes(10),
            "capabilities": [],
            "config": {
                "collection": {"enabled": true, "store_content": true, "store_file_names": true},
                "services": [{"domains": ["chatgpt.com"], "enabled": true, "mode": "observe"}],
                "privacy": {"enabled": false}, "protection": {}
            }
        }),
    )
}

fn catalog(key: &SigningKey) -> Envelope {
    let now = Utc::now();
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
    signed(key, &header)
}

fn prepared() -> (cache::Journal, cache::Keys, Envelope, SigningKey) {
    let policy_key = authority();
    let keys = cache::Keys::generate();
    let pin = cache::Pin {
        installation: uuid::Uuid::new_v4().to_string(),
        edition: "community".into(),
        origin: "https://example.test".into(),
        organization_anchor: STANDARD.encode(policy_key.verifying_key().as_bytes()),
        signing_key: keys.public(),
    };
    let mut journal = cache::Journal::new(pin).unwrap();
    let policy = policy(&policy_key);
    cache::prepare(&mut journal, &keys, &policy, &catalog(&policy_key)).unwrap();
    (journal, keys, policy, policy_key)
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

#[test]
fn encrypted_cache_rejects_signature_nonce_pin_and_generation_tampering() {
    let (journal, keys, mut policy, authority) = prepared();
    assert_eq!(
        cache::open(&journal, &keys).unwrap()["metadata"]["generation"],
        1
    );

    policy.signature = STANDARD.encode([0u8; 64]);
    assert!(cache::prepare(&mut journal.clone(), &keys, &policy, &catalog(&authority)).is_err());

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
    let (journal, _, policy_envelope, authority) = prepared();
    let policy = shadow::verify(
        &policy_envelope,
        &STANDARD.encode(authority.verifying_key().as_bytes()),
        1,
        Utc::now(),
    )
    .unwrap();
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
    let (journal, _, policy_envelope, authority) = prepared();
    let policy = shadow::verify(
        &policy_envelope,
        &STANDARD.encode(authority.verifying_key().as_bytes()),
        1,
        Utc::now(),
    )
    .unwrap();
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
    let (journal, _, policy_envelope, authority) = prepared();
    let policy_key = STANDARD.encode(authority.verifying_key().as_bytes());
    let policy = shadow::verify(&policy_envelope, &policy_key, 1, Utc::now()).unwrap();
    let mut broker_queue = broker::Queue::default();
    let parsed = broker::parse(&event_request(uuid::Uuid::new_v4(), 3)).unwrap();
    broker_queue.admit(&journal, &policy, &parsed).unwrap();
    let event = broker_queue.pending[0].event.clone();
    let installation = uuid::Uuid::new_v4().to_string();
    let mut state = State {
        public_key: policy_key,
        shadow_policy: Some(policy_envelope),
        shadow_revision: 1,
        detection: detection::Cache {
            revision: journal.catalog_revision,
            ..Default::default()
        },
        ..State::default()
    };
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
    let (journal, _, policy_envelope, authority) = prepared();
    let policy = shadow::verify(
        &policy_envelope,
        &STANDARD.encode(authority.verifying_key().as_bytes()),
        1,
        Utc::now(),
    )
    .unwrap();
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
    let (journal, _, policy_envelope, authority) = prepared();
    let policy = shadow::verify(&policy_envelope, &STANDARD.encode(authority.verifying_key().as_bytes()), 1, Utc::now()).unwrap();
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
    let (journal, _, policy_envelope, authority) = prepared();
    let mut policy = shadow::verify(
        &policy_envelope,
        &STANDARD.encode(authority.verifying_key().as_bytes()),
        1,
        Utc::now(),
    )
    .unwrap();
    policy.config["discovery"] = json!({"enabled":true,"ignored_domains":[]});
    let now = Utc::now();
    let batch = json!({"id":uuid::Uuid::new_v4(),"tool":"chrome","extension_version":"1.0.0",
        "catalog_revision":journal.catalog_revision,"catalog_state":"ok","window_start":now-chrono::Duration::minutes(1),"window_end":now,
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
    let (journal, _, policy_envelope, authority) = prepared();
    let mut policy = shadow::verify(
        &policy_envelope,
        &STANDARD.encode(authority.verifying_key().as_bytes()),
        1,
        Utc::now(),
    )
    .unwrap();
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
    queue.pending[0].event.occurred_at = Utc::now() - chrono::Duration::days(2);
    queue.restrict(Some(&policy), journal.generation);
    assert!(queue.pending[0].event.prompt.is_none() && queue.pending[0].event.files.is_empty());

    let mut event = queue.pending[0].event.clone();
    event.policy_revision = 0;
    let policy_key = STANDARD.encode(authority.verifying_key().as_bytes());
    let mut state = State {
        public_key: policy_key,
        shadow_policy: Some(policy_envelope),
        shadow_revision: 1,
        detection: detection::Cache {
            revision: journal.catalog_revision,
            ..Default::default()
        },
        ..State::default()
    };
    let request = json!({"caller":{"system":true},"installation":uuid::Uuid::new_v4().to_string(),"sequence":1,"event":event});
    broker::receive(&mut state, &request).0.unwrap();
    assert_eq!(state.shadow_queue.len(), 1);
    assert_eq!(state.shadow_queue[0].policy_revision, 0);
    assert!(state.shadow_queue[0].prompt.is_none() && state.shadow_queue[0].files.is_empty());
}

#[cfg(feature = "model-control")]
#[test]
fn authorized_enterprise_inspection_uses_lease_after_signed_expiry_without_mutation() {
    let (journal, _, policy_envelope, authority) = prepared();
    let mut policy = shadow::verify(
        &policy_envelope,
        &STANDARD.encode(authority.verifying_key().as_bytes()),
        1,
        Utc::now(),
    )
    .unwrap();
    policy.expires_at = Utc::now() - chrono::Duration::minutes(50);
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
    let (_, _, policy_envelope, authority) = prepared();
    let policy = shadow::verify(
        &policy_envelope,
        &STANDARD.encode(authority.verifying_key().as_bytes()),
        1,
        Utc::now(),
    )
    .unwrap();
    let request = json!({"provider":"chatgpt.com","text":"ordinary text","upload":false,
        "check_model":true,"platform_id":"chatgpt","model":"model-alpha"});
    assert!(crate::native::inspect_authorized_request(&policy, &request).is_err());
}

#[test]
fn health_retry_reapplies_current_discovery_consent_before_ack() {
    let (_, _, envelope, authority) = prepared();
    let key = STANDARD.encode(authority.verifying_key().as_bytes());
    let mut p: Value =
        serde_json::from_slice(&STANDARD.decode(&envelope.payload).unwrap()).unwrap();
    p["config"]["discovery"] = json!({"enabled":true,"ignored_domains":[]});
    let mut state = State {
        server_url: "https://example.test".into(),
        public_key: key,
        shadow_policy: Some(signed(&authority, &p)),
        shadow_revision: 1,
        ..State::default()
    };
    let now = Utc::now();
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
    p["revision"] = json!(2);
    p["config"]["discovery"]["enabled"] = json!(false);
    state.shadow_policy = Some(signed(&authority, &p));
    state.shadow_revision = 2;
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
    let (journal, keys, envelope, authority) = prepared();
    let policy = shadow::verify(
        &envelope,
        &STANDARD.encode(authority.verifying_key().as_bytes()),
        1,
        Utc::now(),
    )
    .unwrap();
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
    let (journal, _, envelope, authority) = prepared();
    let policy = shadow::verify(
        &envelope,
        &STANDARD.encode(authority.verifying_key().as_bytes()),
        1,
        Utc::now(),
    )
    .unwrap();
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
    let (journal, _, envelope, authority) = prepared();
    let policy = shadow::verify(
        &envelope,
        &STANDARD.encode(authority.verifying_key().as_bytes()),
        1,
        Utc::now(),
    )
    .unwrap();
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
            "edition" => changed.pin.edition = "commercial".into(),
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
    let (journal, _, policy_envelope, authority) = prepared();
    let policy = shadow::verify(
        &policy_envelope,
        &STANDARD.encode(authority.verifying_key().as_bytes()),
        1,
        Utc::now(),
    )
    .unwrap();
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
    crate::shadow_delivery::restore(&mut state).unwrap(); // Fresh admission, not an inherited uncertain row.
    let id = uuid::Uuid::new_v4();
    state.shadow_queue.push(
        serde_json::from_value(json!({"id":id,"kind":"prompt","occurred_at":Utc::now(),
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
    let (journal, _, policy_envelope, authority) = prepared();
    let policy = shadow::verify(&policy_envelope, &STANDARD.encode(authority.verifying_key().as_bytes()), 1, Utc::now()).unwrap();
    let health = |sid: &str| {
        let now = Utc::now();
        let batch = json!({"id":uuid::Uuid::new_v4(),"tool":"chrome","extension_version":"1.0.0",
            "catalog_revision":journal.catalog_revision,"catalog_state":"ok","window_start":now-chrono::Duration::minutes(1),"window_end":now,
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
    let (journal, _, policy_envelope, authority) = prepared();
    let policy = shadow::verify(&policy_envelope, &STANDARD.encode(authority.verifying_key().as_bytes()), 1, Utc::now()).unwrap();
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
    let (journal, _, policy_envelope, authority) = prepared();
    let policy = shadow::verify(&policy_envelope, &STANDARD.encode(authority.verifying_key().as_bytes()), 1, Utc::now()).unwrap();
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
    let (journal, _, policy_envelope, authority) = prepared();
    let policy_key = STANDARD.encode(authority.verifying_key().as_bytes());
    let policy = shadow::verify(&policy_envelope,&policy_key,1,Utc::now()).unwrap();
    let mut queue=broker::Queue::default();
    let parsed=broker::parse(&event_request(uuid::Uuid::new_v4(),3)).unwrap();
    queue.admit(&journal,&policy,&parsed).unwrap();
    let event=queue.pending[0].event.clone();
    let installation=uuid::Uuid::new_v4().to_string();
    let mut state=State {public_key:policy_key,shadow_policy:Some(policy_envelope),shadow_revision:1,
        detection:detection::Cache {revision:journal.catalog_revision,..Default::default()},..State::default()};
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
fn replay_live_response(journal: &cache::Journal, envelope: &Envelope, policy: &shadow::ShadowPolicy) -> Value {
    json!({"ok":true,"policy":crate::native::browser_policy(policy),
        "cache_policy_hash":cache::envelope_hash(envelope).unwrap(),"cache_authorization_generation":7,
        "cache_policy_content_hash":journal.policy_content_hash,
        "cache_catalog_content_hash":journal.catalog_content_hash,"cache_catalog_revision":journal.catalog_revision})
}

#[test]
fn production_observation_orders_probe_results_and_does_not_extend_an_outage() {
    use crate::cache_replay_authority::{Observation, classify};
    let (mut journal, keys, envelope, authority) = prepared();
    let policy = shadow::verify(&envelope, &STANDARD.encode(authority.verifying_key().as_bytes()), 1, Utc::now()).unwrap();
    let response = replay_live_response(&journal, &envelope, &policy);
    let boot = uuid::Uuid::new_v4().to_string(); journal.recovered(&boot, 100).unwrap();
    let mut queue = broker::Queue::default(); let mut observation = Observation::default();
    let authorized = observation.ticket().unwrap();
    observation.observe(&mut journal, &keys, &mut queue, classify(Some(response.clone())), authorized, Some(&boot), 200).unwrap();
    let captured_authorized_epoch = observation.epoch();
    let outage = observation.ticket().unwrap();
    assert!(observation.observe(&mut journal, &keys, &mut queue, classify(None), outage, Some(&boot), 300).unwrap().save);
    assert_ne!(observation.epoch(), captured_authorized_epoch, "cached authorized work could otherwise recover a later outage");
    let deadline = journal.deadline;
    let outage_epoch = observation.epoch();
    let next_outage = observation.ticket().unwrap();
    observation.observe(&mut journal, &keys, &mut queue, classify(None), next_outage, Some(&boot), 400).unwrap();
    assert_eq!(journal.deadline, deadline); assert_eq!(observation.epoch(), outage_epoch);
    let recovery = observation.ticket().unwrap();
    observation.observe(&mut journal, &keys, &mut queue, classify(Some(response)), recovery, Some(&boot), 500).unwrap();
    assert_ne!(observation.epoch(), outage_epoch, "an older unreachable transcript must not start a second outage");
}

#[test]
fn production_observation_rejects_delayed_probe_after_newer_success_or_failure() {
    use crate::cache_replay_authority::{Observation, classify};
    for newer_reachable in [true, false] {
        let (mut journal, keys, envelope, authority) = prepared();
        let policy = shadow::verify(&envelope, &STANDARD.encode(authority.verifying_key().as_bytes()), 1, Utc::now()).unwrap();
        let response = replay_live_response(&journal, &envelope, &policy);
        let boot = uuid::Uuid::new_v4().to_string(); journal.recovered(&boot, 100).unwrap();
        let mut queue = broker::Queue::default(); let mut observation = Observation::default();
        let old = observation.ticket().unwrap(); let new = observation.ticket().unwrap();
        let newest = if newer_reachable { Some(response.clone()) } else { None };
        observation.observe(&mut journal, &keys, &mut queue, classify(newest), new, Some(&boot), 200).unwrap();
        let epoch = observation.epoch(); let deadline = journal.deadline;
        let delayed = if newer_reachable { None } else { Some(response) };
        assert!(observation.observe(&mut journal, &keys, &mut queue, classify(delayed), old, Some(&boot), 300).is_err());
        assert_eq!(observation.epoch(), epoch); assert_eq!(journal.deadline, deadline);
    }
}

#[test]
fn production_local_event_preparation_is_identity_free_and_preserves_dlp_custody() {
    let (journal, _, envelope, authority) = prepared();
    let mut policy = shadow::verify(&envelope, &STANDARD.encode(authority.verifying_key().as_bytes()), 1, Utc::now()).unwrap();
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
    let(journal,_,envelope,authority)=prepared();let policy=shadow::verify(&envelope,&STANDARD.encode(authority.verifying_key().as_bytes()),1,Utc::now()).unwrap();
    let mut queue=broker::Queue::default();let parsed=broker::parse(&event_request(uuid::Uuid::new_v4(),1)).unwrap();
    let id=queue.admit(&journal,&policy,&parsed).unwrap();let mut value=serde_json::to_value(&queue).unwrap();
    value["pending"][0].as_object_mut().unwrap().remove("principal");
    let mut legacy:broker::Queue=serde_json::from_value(value).unwrap();legacy.validate().unwrap();
    assert!(!legacy.complete(&shadow::ShadowCompletion::parse_for(id,&json!({"model":"synthetic-model"})).unwrap()));
    assert!(legacy.pending[0].event.model.is_none());
}

#[test]
fn real_native_completion_receiver_reports_recoverable_quota_refusal(){
    let(journal,_,envelope,authority)=prepared();let policy=shadow::verify(&envelope,&STANDARD.encode(authority.verifying_key().as_bytes()),1,Utc::now()).unwrap();
    let base=shadow::browser_event(&policy,journal.catalog_revision,json!({"kind":"prompt","provider":"chatgpt.com","source":"browser","tool":"chrome",
        "action":"observed","characters":1,"labels":[],"prompt":"synthetic"})).unwrap();
    let mut state=State::default();crate::shadow_delivery::restore(&mut state).unwrap();let owner="sid:S-1-5-21-1000";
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
    let(journal,_,envelope,authority)=prepared();let policy=shadow::verify(&envelope,&STANDARD.encode(authority.verifying_key().as_bytes()),1,Utc::now()).unwrap();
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
    let(journal,_,envelope,authority)=prepared();let policy=shadow::verify(&envelope,&STANDARD.encode(authority.verifying_key().as_bytes()),1,Utc::now()).unwrap();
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
    Replace { envelope:Envelope, catalog:Envelope },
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
        let effect=self.observation.observe(&mut self.journal,&self.keys,&mut self.queue,input,ticket.unwrap(),Some(&self.boot),1000)?;
        if effect.save{self.save()?;}Ok(())
    }
    fn attempt(&mut self,operation:&Self::Operation,transcript:&mut crate::cache_replay::Transcript)->crate::Result<bool>{
        let input=crate::cache_replay_authority::classify(transcript.exchange(&json!({"op":"policy_v3"})).ok());
        match input{
            crate::cache_replay_authority::Input::Refused=>Ok(false),
            crate::cache_replay_authority::Input::Unreachable=>{let result=self.journal.remaining(&self.boot,1000,cache::Presence::Unreachable);self.save()?;result.map(|_|true)},
            crate::cache_replay_authority::Input::Authorized{..}=>{
                if let PortableReplayOperation::Replace{envelope,catalog}=operation{cache::prepare(&mut self.journal,&self.keys,envelope,catalog)?;}
                self.journal.recovered(&self.boot,1000)?;self.save()?;Ok(true)
            }
        }
    }
}
// Capture one exact admitted signed catalogue; its revision-one content contains a timestamp.
fn portable_replay_prepared() -> (cache::Journal, cache::Keys, Envelope, SigningKey, Envelope) {
    let policy_key = authority();
    let keys = cache::Keys::generate();
    let pin = cache::Pin {
        installation: uuid::Uuid::new_v4().to_string(),
        edition: "community".into(),
        origin: "https://example.test".into(),
        organization_anchor: STANDARD.encode(policy_key.verifying_key().as_bytes()),
        signing_key: keys.public(),
    };
    let mut journal = cache::Journal::new(pin).unwrap();
    let policy = policy(&policy_key);
    let catalogue=catalog(&policy_key);
    cache::prepare(&mut journal, &keys, &policy, &catalogue).unwrap();
    assert_eq!(cache::envelope_hash(&catalogue).unwrap(),journal.catalog_hash);
    (journal, keys, policy, policy_key, catalogue)
}

fn portable_replay_fixture()->(PortableReplayAuthority,Value,SigningKey,Envelope){
    let(mut journal,keys,envelope,authority,catalogue)=portable_replay_prepared();
    let policy=shadow::verify(&envelope,&STANDARD.encode(authority.verifying_key().as_bytes()),1,Utc::now()).unwrap();
    let response=replay_live_response(&journal,&envelope,&policy);
    let boot=uuid::Uuid::new_v4().to_string();journal.recovered(&boot,100).unwrap();
    (PortableReplayAuthority{journal,keys,catalogue,queue:broker::Queue::default(),observation:Default::default(),boot,staged:false,dirty:false,saves:0},response,authority,envelope)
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
        let(target,mut response,key,envelope)=portable_replay_fixture();let catalogue=target.catalogue.clone();let slot=Arc::new(Mutex::new(Some(target)));let a_slot=slot.clone();
        let(started,seen)=mpsc::channel();let(release,wait)=mpsc::channel();
        let a=thread::spawn(move||crate::cache_replay::drive(&a_slot,&PortableReplayOperation::Policy,portable_deadline(),||unreachable!(),|_,_|{
            started.send(()).unwrap();wait.recv().unwrap();crate::cache_replay::Reply::Value(json!({"ok":false}))
        }));
        seen.recv_timeout(std::time::Duration::from_secs(2)).unwrap();
        let operation=if replace{
            let mut policy:shadow::ShadowPolicy=serde_json::from_slice(&STANDARD.decode(envelope.payload).unwrap()).unwrap();
            policy.revision+=1;policy.issued_at+=Duration::milliseconds(1);policy.expires_at+=Duration::milliseconds(1);
            policy.config["collection"]["store_content"]=json!(false);
            let envelope=signed(&key,&policy);
            response["policy"]=crate::native::browser_policy(&policy);
            response["cache_policy_hash"]=json!(cache::envelope_hash(&envelope).unwrap());
            response["cache_policy_content_hash"]=json!(cache::policy_content_hash(&policy).unwrap());
            PortableReplayOperation::Replace{envelope,catalog:catalogue}
        }else{PortableReplayOperation::Policy};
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
        let(target,_,_key,envelope)=portable_replay_fixture();let slot=Arc::new(Mutex::new(Some(target)));let a_slot=slot.clone();
        let(started,seen)=mpsc::channel();let(release,wait)=mpsc::channel();
        let a=thread::spawn(move||crate::cache_replay::drive(&a_slot,&PortableReplayOperation::Policy,portable_deadline(),||unreachable!(),|_,_|{
            started.send(()).unwrap();wait.recv().unwrap();crate::cache_replay::Reply::Value(json!({"ok":false}))
        }));
        seen.recv_timeout(std::time::Duration::from_secs(2)).unwrap();
        {
            let mut guard=slot.lock().unwrap();
            if replace_pin{*guard=Some(portable_replay_fixture().0);}
            else{let current=guard.as_mut().unwrap();current.journal.invalidate().unwrap();
                cache::prepare(&mut current.journal,&current.keys,&envelope,&current.catalogue).unwrap();
                current.journal.recovered(&current.boot,1000).unwrap();current.save().unwrap();}
        }
        let generation=slot.lock().unwrap().as_ref().unwrap().journal.generation;
        release.send(()).unwrap();assert!(a.join().unwrap().is_err());
        let guard=slot.lock().unwrap();let current=guard.as_ref().unwrap();
        assert!(current.journal.cache.is_some());assert!(current.journal.armed);assert_eq!(current.journal.generation,generation);
    }
}


#[test]
fn uuidv7_capture_intent_preserves_namespaced_fact_and_encrypted_ack() {
    let (journal, _, envelope, signer) = prepared();
    let public = STANDARD.encode(signer.verifying_key().as_bytes());
    let policy = shadow::verify(&envelope, &public, 1, Utc::now()).unwrap();
    let delivery = uuid::Uuid::parse_str("017f22e2-79b0-7cc3-98c4-dc0c0c07398f").unwrap();
    let parsed = broker::parse(&event_for_principal("S-1-5-21-701", delivery, 3)).unwrap();
    let mut queue = broker::Queue::default();
    let fact = queue.admit(&journal, &policy, &parsed).unwrap();
    assert_eq!(fact.get_version_num(), 8, "the existing principal-bound fact namespace must not be relabeled");
    assert_eq!(queue.pending.len(), 1);
    let original = queue.pending[0].event.clone();
    assert_eq!(original.delivery_intent, Some(delivery));
    let bytes = serde_json::to_vec(&queue).unwrap();
    let mut reopened: broker::Queue = serde_json::from_slice(&bytes).unwrap();
    reopened.validate().unwrap();
    assert_eq!(reopened.admit(&journal, &policy, &parsed).unwrap(), fact);
    assert_eq!(reopened.pending.len(), 1);
    let different = broker::parse(&event_for_principal("S-1-5-21-702", delivery, 3)).unwrap();
    assert_ne!(reopened.admit(&journal, &policy, &different).unwrap(), fact);
    let changed = broker::parse(&event_for_principal("S-1-5-21-701", delivery, 4)).unwrap();
    assert!(reopened.admit(&journal, &policy, &changed).is_err());

    // Receipt eviction must not turn this capture into a different fact.
    let mut evicted = serde_json::to_value(&reopened).unwrap();
    evicted["pending"] = json!([]);
    evicted["receipts"] = json!([]);
    let mut evicted: broker::Queue = serde_json::from_value(evicted).unwrap();
    evicted.validate().unwrap();
    assert_eq!(evicted.admit(&journal, &policy, &parsed).unwrap(), fact);

    let mut state = State { public_key: public, shadow_policy: Some(envelope), shadow_revision: 1,
        detection: detection::Cache { revision: journal.catalog_revision, ..Default::default() }, ..Default::default() };
    let installation = journal.pin.installation.clone();
    let transfer = json!({"caller":{"system":true},"installation":installation,"sequence":1,"event":original});
    assert_eq!(broker::receive(&mut state, &transfer).0.unwrap()["durable"], true);
    let home = tempfile::tempdir().unwrap();
    { let store = crate::Store::open(home.path()).unwrap(); store.save(&state).unwrap(); }
    let wire = std::fs::read(home.path().join("state.bin")).unwrap();
    assert!(!wire.windows(b"synthetic local text".len()).any(|part| part == b"synthetic local text"));
    let mut restored = crate::Store::open(home.path()).unwrap().load().unwrap();
    assert_eq!(broker::receive(&mut restored, &transfer).0.unwrap()["durable"], true);
    assert_eq!(restored.shadow_queue.len(), 1);
    assert_eq!(restored.shadow_queue[0].id, fact);
    assert_eq!(restored.shadow_queue[0].delivery_intent, Some(delivery));
    assert_eq!(restored.browser_broker_receipt.as_ref().unwrap().id, fact);
}

#[test]
fn receipt_eviction_cannot_duplicate_pending_custody_or_unbind_its_payload() {
    for delivery in [uuid::Uuid::new_v4(),crate::fact_identity::new(Utc::now()).unwrap(),
        uuid::Uuid::parse_str("e368c4b5-0dc1-85dc-bdce-6bfe72582c13").unwrap()] {
        let (journal,_,envelope,signer)=prepared();
        let policy=shadow::verify(&envelope,&STANDARD.encode(signer.verifying_key().as_bytes()),1,Utc::now()).unwrap();
        let sid="S-1-5-21-901";
        let original=broker::parse(&event_for_principal(sid,delivery,3)).unwrap();
        let mut queue=broker::Queue::default();
        let fact=queue.admit(&journal,&policy,&original).unwrap();
        // Use the actual health ring, rather than deleting the event's receipt.
        for _ in 0..broker::PRINCIPAL_EVENTS {
            let now=Utc::now();
            let batch=json!({"id":uuid::Uuid::new_v4(),"tool":"chrome","extension_version":"1.0.0",
                "catalog_revision":journal.catalog_revision,"catalog_state":"ok","window_start":now-Duration::minutes(1),"window_end":now,
                "providers":[{"provider":"chatgpt","navigations":1,"prompts_network":0,"prompts_dom":0,"responses_dom":0,"candidates":0}],"candidates":[]});
            let health=broker::parse(&wrapped_for_principal(json!({"protocol":broker::PROTOCOL,"op":"browser_health",
                "challenge":STANDARD.encode([5u8;32]),"tool":"chrome","batch":batch}),sid)).unwrap();
            queue.admit_health(&journal,&policy,&health).unwrap();
        }
        let stored=serde_json::to_value(&queue).unwrap();
        assert!(!stored["receipts"].as_array().unwrap().iter().any(|receipt|receipt["id"]==fact.to_string()),"fixture did not evict the receipt");
        let sequence=queue.sequence;
        let before=serde_json::to_vec(&queue).unwrap();
        assert!(queue.admit(&journal,&policy,&original).is_err(),"evicted payload evidence cannot authorize a new submit");
        assert_eq!(queue.pending.len(),1,"receipt eviction duplicated a message still in custody");
        assert_eq!(queue.sequence,sequence,"idempotent retry allocated another transfer sequence");
        assert_eq!(serde_json::to_vec(&queue).unwrap(),before);
        let lookup=broker::parse(&wrapped_for_principal(receipt_request(delivery),sid)).unwrap();
        assert_eq!(queue.receipt(&journal,&lookup).unwrap()["durable"],true);
        assert_eq!(queue.completed(&journal,&lookup).unwrap(),Some(fact));
        let changed=broker::parse(&event_for_principal(sid,delivery,4)).unwrap();
        assert!(queue.admit(&journal,&policy,&changed).is_err(),"an evicted receipt must not authorize another payload");
        assert_eq!(serde_json::to_vec(&queue).unwrap(),before);
        let mut reopened:broker::Queue=serde_json::from_slice(&before).unwrap();reopened.validate().unwrap();
        assert!(reopened.admit(&journal,&policy,&original).is_err());
        assert!(reopened.admit(&journal,&policy,&changed).is_err());
        let other=broker::parse(&event_for_principal("S-1-5-21-902",delivery,3)).unwrap();
        assert_ne!(reopened.admit(&journal,&policy,&other).unwrap(),fact);
        assert_eq!(reopened.pending.len(),2);
        let foreign_lookup=broker::parse(&wrapped_for_principal(receipt_request(delivery),"S-1-5-21-903")).unwrap();
        assert_eq!(reopened.receipt(&journal,&foreign_lookup).unwrap()["durable"],false);
    }
}

#[test]
fn legacy_pending_without_payload_evidence_is_lookup_only_after_receipt_eviction() {
    let (journal,_,envelope,signer)=prepared();
    let policy=shadow::verify(&envelope,&STANDARD.encode(signer.verifying_key().as_bytes()),1,Utc::now()).unwrap();
    let delivery=uuid::Uuid::new_v4();let sid="S-1-5-21-901";
    let original=broker::parse(&event_for_principal(sid,delivery,3)).unwrap();
    let mut queue=broker::Queue::default();let fact=queue.admit(&journal,&policy,&original).unwrap();
    let mut legacy=serde_json::to_value(queue).unwrap();legacy["receipts"]=json!([]);
    let mut queue:broker::Queue=serde_json::from_value(legacy.clone()).unwrap();queue.validate().unwrap();
    let before=serde_json::to_vec(&queue).unwrap();
    let lookup=broker::parse(&wrapped_for_principal(receipt_request(delivery),sid)).unwrap();
    assert_eq!(queue.receipt(&journal,&lookup).unwrap()["durable"],true);
    assert_eq!(queue.completed(&journal,&lookup).unwrap(),Some(fact));
    assert!(queue.admit(&journal,&policy,&original).is_err(),"missing original payload evidence must not authorize a new submit");
    assert_eq!(serde_json::to_vec(&queue).unwrap(),before);
    legacy["pending"][0]["principal"]=json!("");
    let unattributed:broker::Queue=serde_json::from_value(legacy).unwrap();unattributed.validate().unwrap();
    assert_eq!(unattributed.receipt(&journal,&lookup).unwrap()["durable"],false,"unknown legacy principal acquired a receipt");
}

#[test]
fn legacy_duplicate_handoff_keeps_first_fact_and_does_not_block_other_accounts() {
    let (journal,_,envelope,signer)=prepared();
    let public=STANDARD.encode(signer.verifying_key().as_bytes());
    let policy=shadow::verify(&envelope,&public,1,Utc::now()).unwrap();
    let mut queue=broker::Queue::default();
    let first=broker::parse(&event_for_principal("S-1-5-21-901",uuid::Uuid::new_v4(),3)).unwrap();
    let first_id=queue.admit(&journal,&policy,&first).unwrap();
    let original=queue.pending[0].event.clone();
    let mut state=State {public_key:public,shadow_policy:Some(envelope),shadow_revision:1,
        detection:detection::Cache {revision:journal.catalog_revision,..Default::default()},..State::default()};
    let installation=journal.pin.installation.clone();
    let first_transfer=json!({"caller":{"system":true},"installation":installation,"sequence":1,
        "quota_principal":"S-1-5-21-901","event":original});
    assert_eq!(broker::receive(&mut state,&first_transfer).0.unwrap()["durable"],true);
    let held=serde_json::to_value(&state.shadow_queue).unwrap();
    let held_owners=serde_json::to_value(&state.browser_queue_owners).unwrap();
    // This is the stale second entry the previous admission bug could create.
    // The trusted SYSTEM transfer must never overwrite its already-held fact.
    let mut duplicate=first_transfer.clone();duplicate["sequence"]=json!(2);
    duplicate["event"]["occurred_at"]=json!(Utc::now());
    duplicate["event"]["characters"]=json!(4);
    duplicate["event"]["prompt"]=json!("synthetic changed legacy body");
    let (reply,changed)=broker::receive(&mut state,&duplicate);
    assert!(changed,"the advanced receipt must be saved before acknowledgement");
    assert_eq!(reply.unwrap()["durable"],true,"an existing legacy duplicate blocked the shared FIFO");
    assert_eq!(serde_json::to_value(&state.shadow_queue).unwrap(),held);
    assert_eq!(serde_json::to_value(&state.browser_queue_owners).unwrap(),held_owners);
    assert_eq!(state.browser_broker_receipt.as_ref().unwrap().sequence,2);
    assert_eq!(state.browser_broker_receipt.as_ref().unwrap().id,first_id);
    let home=tempfile::tempdir().unwrap();crate::Store::open(home.path()).unwrap().save(&state).unwrap();
    let mut reopened=crate::Store::open(home.path()).unwrap().load().unwrap();
    assert_eq!(broker::receive(&mut reopened,&duplicate).0.unwrap()["durable"],true);
    assert_eq!(serde_json::to_value(&reopened.shadow_queue).unwrap(),held);
    let other=broker::parse(&event_for_principal("S-1-5-21-902",uuid::Uuid::new_v4(),3)).unwrap();
    let other_id=queue.admit(&journal,&policy,&other).unwrap();
    let next=json!({"caller":{"system":true},"installation":installation,"sequence":3,
        "quota_principal":"S-1-5-21-902","event":queue.pending[1].event});
    assert_eq!(broker::receive(&mut reopened,&next).0.unwrap()["durable"],true);
    assert_eq!(reopened.shadow_queue.len(),2);
    assert_eq!(reopened.shadow_queue[0].id,first_id);assert_eq!(reopened.shadow_queue[1].id,other_id);
    assert!(broker::receive(&mut reopened,&first_transfer).0.is_err(),"a completed older sequence was reopened");
    let mut collision=next.clone();collision["event"]["id"]=json!(first_id);
    assert!(broker::receive(&mut reopened,&collision).0.is_err(),"same-sequence identity collision was accepted");
    let mut foreign=duplicate.clone();foreign["sequence"]=json!(4);foreign["installation"]=json!(uuid::Uuid::new_v4());
    assert!(broker::receive(&mut reopened,&foreign).0.is_err());
    let mut image=duplicate.clone();image["sequence"]=json!(4);
    image["event"]["prompt"]=json!({"type":"image","bytes":[1,2,3]});
    assert!(broker::receive(&mut reopened,&image).0.is_err(),"duplicate custody skipped event type validation");
    assert_eq!(reopened.browser_broker_receipt.as_ref().unwrap().sequence,3);
    let mut user=duplicate;user["caller"]["system"]=json!(false);
    assert!(broker::receive(&mut reopened,&user).0.is_err());
}


#[test]
fn temporal_browser_fact_requires_explicit_capture_contract() {
    let (initial,keys,envelope,signer)=prepared();
    let public=STANDARD.encode(signer.verifying_key().as_bytes());
    let mut policy=shadow::verify(&envelope,&public,1,Utc::now()).unwrap();
    policy.config["ingestion"]=json!({"delivery_intent":1,"fact_identity":2});
    let envelope=signed(&signer,&policy);
    let mut journal=cache::Journal::new(initial.pin.clone()).unwrap();
    cache::prepare(&mut journal,&keys,&envelope,&catalog(&signer)).unwrap();
    let token=crate::fact_identity::new(Utc::now()).unwrap();
    let mut body:Value=serde_json::from_slice(&STANDARD.decode(event_request(token,3)["body"].as_str().unwrap()).unwrap()).unwrap();
    body["delivery_format"]=json!(2);
    let parsed=broker::parse(&wrapped(body.clone()));
    assert!(parsed.is_ok(),"explicit temporal capture contract must be understood");
    let parsed=parsed.unwrap();
    let mut queue=broker::Queue::default();
    let id=queue.admit(&journal,&policy,&parsed).unwrap();
    assert_eq!(id.get_version(),Some(uuid::Version::Custom));
    assert_eq!(&id.as_bytes()[..6],&token.as_bytes()[..6],"fact identity lost the original intent timestamp");
    assert_eq!(serde_json::to_value(&queue.pending[0].event).unwrap()["delivery_format"],2);
    assert_eq!(queue.admit(&journal,&policy,&parsed).unwrap(),id);
    let lookup=broker::parse(&wrapped(receipt_request(token))).unwrap();
    assert_eq!(queue.receipt(&journal,&lookup).unwrap()["id"],id.to_string());
    let mut stored=serde_json::to_value(&queue).unwrap();stored["receipts"]=json!([]);
    let mut reopened:broker::Queue=serde_json::from_value(stored).unwrap();
    assert_eq!(reopened.receipt(&journal,&lookup).unwrap()["id"],id.to_string());
    assert_eq!(reopened.completed(&journal,&lookup).unwrap(),Some(id));
    assert!(reopened.admit(&journal,&policy,&parsed).is_err());
    body.as_object_mut().unwrap().remove("delivery_format");
    let legacy=broker::parse(&wrapped(body)).unwrap();
    assert!(queue.admit(&journal,&policy,&legacy).is_err(),"a nonce changed its already-bound contract");
    assert!(reopened.admit(&journal,&policy,&legacy).is_err(),"receipt eviction allowed contract substitution");
    let mut old_policy=policy.clone();old_policy.config.as_object_mut().unwrap().remove("ingestion");
    assert!(broker::Queue::default().admit(&journal,&old_policy,&parsed).is_err(),"new contract was admitted without server negotiation");
    assert_eq!(queue.admit(&journal,&old_policy,&parsed).unwrap(),id,"withdrawn negotiation renamed existing custody");
    assert_eq!(crate::native::browser_policy(&policy)["config"]["ingestion"],json!({"fact_identity":2}));
    assert!(crate::native::browser_policy(&old_policy)["config"].get("ingestion").is_none());
}


#[test]
fn temporal_browser_fact_rejects_format_spoofs_and_keeps_principal_namespace() {
    let (initial,keys,envelope,signer)=prepared();
    let public=STANDARD.encode(signer.verifying_key().as_bytes());
    let mut policy=shadow::verify(&envelope,&public,1,Utc::now()).unwrap();
    policy.config["ingestion"]=json!({"fact_identity":2});
    let envelope=signed(&signer,&policy);
    let mut journal=cache::Journal::new(initial.pin.clone()).unwrap();
    cache::prepare(&mut journal,&keys,&envelope,&catalog(&signer)).unwrap();
    let token=uuid::Uuid::parse_str("017f22e2-79b0-7cc3-98c4-dc0c0c07398f").unwrap();
    let original:Value=serde_json::from_slice(&STANDARD.decode(event_request(token,3)["body"].as_str().unwrap()).unwrap()).unwrap();
    for bad in [Value::Null,json!(0),json!(1),json!(3),json!("2"),json!([]),json!({"image":"synthetic"})] {
        let mut body=original.clone();body["delivery_format"]=bad;
        assert!(broker::parse(&wrapped(body)).is_err());
    }
    for raw in [token.to_string().to_uppercase(),uuid::Uuid::new_v4().to_string()] {
        let mut body=original.clone();body["delivery_format"]=json!(2);body["delivery_id"]=json!(raw);
        assert!(broker::parse(&wrapped(body)).is_err());
    }
    let mut body=original;body["delivery_format"]=json!(2);
    let parsed=broker::parse(&wrapped(body.clone())).unwrap();
    let mut queue=broker::Queue::default();let first=queue.admit(&journal,&policy,&parsed).unwrap();
    let mut other=wrapped(body.clone());other["caller"]["sid"]=json!("S-1-5-21-901");
    let other=broker::parse(&other).unwrap();
    assert_ne!(queue.admit(&journal,&policy,&other).unwrap(),first);
    let mut other_installation=journal.clone();other_installation.pin.installation=uuid::Uuid::new_v4().to_string();
    assert_ne!(broker::Queue::default().admit(&other_installation,&policy,&parsed).unwrap(),first);
    let mut forged=body["event"].clone();forged["delivery_format"]=json!(2);
    assert!(shadow::browser_event(&policy,journal.catalog_revision,forged).is_err());
    let mut invalid=queue.pending[0].event.clone();invalid.id=uuid::Uuid::new_v4();assert!(!invalid.delivery_intent_valid());
    invalid=queue.pending[0].event.clone();invalid.delivery_intent=None;assert!(!invalid.delivery_intent_valid());
    invalid=queue.pending[0].event.clone();invalid.delivery_format=Some(1);assert!(!invalid.delivery_intent_valid());
    invalid=queue.pending[0].event.clone();let mut raw=*first.as_bytes();raw[0]^=1;invalid.id=uuid::Uuid::from_bytes(raw);assert!(!invalid.delivery_intent_valid());
}

#[test]
fn temporal_browser_fact_survives_system_handoff_without_losing_its_contract() {
    let (initial,keys,envelope,signer)=prepared();
    let public=STANDARD.encode(signer.verifying_key().as_bytes());
    let mut policy=shadow::verify(&envelope,&public,1,Utc::now()).unwrap();
    policy.config["ingestion"]=json!({"fact_identity":2});
    let envelope=signed(&signer,&policy);
    let mut journal=cache::Journal::new(initial.pin.clone()).unwrap();
    cache::prepare(&mut journal,&keys,&envelope,&catalog(&signer)).unwrap();
    let token=crate::fact_identity::new(Utc::now()).unwrap();
    let mut body:Value=serde_json::from_slice(&STANDARD.decode(event_request(token,3)["body"].as_str().unwrap()).unwrap()).unwrap();body["delivery_format"]=json!(2);
    let parsed=broker::parse(&wrapped(body)).unwrap();let mut queue=broker::Queue::default();
    let fact=queue.admit(&journal,&policy,&parsed).unwrap();
    let mut state=State {public_key:public,shadow_policy:Some(envelope),shadow_revision:1,
        detection:detection::Cache {revision:journal.catalog_revision,..Default::default()},..State::default()};
    let request=json!({"caller":{"system":true},"installation":journal.pin.installation,"sequence":1,
        "quota_principal":parsed.principal,"event":queue.pending[0].event});
    let (reply,changed)=broker::receive(&mut state,&request);assert!(changed);assert_eq!(reply.unwrap()["durable"],true);
    assert_eq!(state.shadow_queue.len(),1);assert_eq!(state.shadow_queue[0].id,fact);
    assert_eq!(state.shadow_queue[0].delivery_intent,Some(token));assert_eq!(state.shadow_queue[0].delivery_format,Some(2));
    assert!(state.shadow_queue[0].delivery_intent_valid());
    let home=tempfile::tempdir().unwrap();crate::Store::open(home.path()).unwrap().save(&state).unwrap();
    let mut reopened=crate::Store::open(home.path()).unwrap().load().unwrap();
    assert_eq!(broker::receive(&mut reopened,&request).0.unwrap()["durable"],true);assert_eq!(reopened.shadow_queue.len(),1);
    let mut bad=request.clone();bad["sequence"]=json!(2);bad["event"]["delivery_intent"]=json!(crate::fact_identity::new(Utc::now()+Duration::days(1)).unwrap());
    assert!(broker::receive(&mut reopened,&bad).0.is_err());assert_eq!(reopened.browser_broker_receipt.as_ref().unwrap().sequence,1);

    let mut intent=*token.as_bytes();intent[15]^=1;
    let mut wrong=request.clone();wrong["event"]["delivery_intent"]=json!(uuid::Uuid::from_bytes(intent));
    assert!(broker::receive(&mut reopened,&wrong).0.is_err(),"same-sequence ACK accepted another temporal capture");
    wrong["sequence"]=json!(2);
    let mut fork:State=serde_json::from_value(serde_json::to_value(&reopened).unwrap()).unwrap();
    assert_eq!(broker::receive(&mut fork,&wrong).0.unwrap()["rejected"],"identity_conflict");
    wrong=request.clone();wrong["sequence"]=json!(2);wrong["quota_principal"]=json!("S-1-5-21-901");
    let mut fork:State=serde_json::from_value(serde_json::to_value(&reopened).unwrap()).unwrap();
    assert_eq!(broker::receive(&mut fork,&wrong).0.unwrap()["rejected"],"identity_conflict");
    assert_eq!(reopened.browser_broker_receipt.as_ref().unwrap().sequence,1);
    reopened.shadow_queue.clear();reopened.browser_queue_owners.clear();
    crate::Store::open(home.path()).unwrap().save(&reopened).unwrap();
    let mut drained=crate::Store::open(home.path()).unwrap().load().unwrap();
    wrong=request.clone();wrong["event"]["delivery_intent"]=json!(uuid::Uuid::from_bytes(intent));
    assert!(broker::receive(&mut drained,&wrong).0.is_err(),"drained custody forgot the last temporal receipt binding");
    assert_eq!(broker::receive(&mut drained,&request).0.unwrap()["durable"],true);
}


#[test]
fn temporal_browser_fact_collision_never_crosses_pending_principal_custody() {
    let (initial,keys,envelope,signer)=prepared();let public=STANDARD.encode(signer.verifying_key().as_bytes());
    let mut policy=shadow::verify(&envelope,&public,1,Utc::now()).unwrap();policy.config["ingestion"]=json!({"fact_identity":2});
    let mut journal=cache::Journal::new(initial.pin.clone()).unwrap();cache::prepare(&mut journal,&keys,&signed(&signer,&policy),&catalog(&signer)).unwrap();
    let token=crate::fact_identity::new(Utc::now()).unwrap();
    let mut body:Value=serde_json::from_slice(&STANDARD.decode(event_request(token,3)["body"].as_str().unwrap()).unwrap()).unwrap();body["delivery_format"]=json!(2);
    let parsed=broker::parse(&wrapped(body)).unwrap();let mut queue=broker::Queue::default();queue.admit(&journal,&policy,&parsed).unwrap();
    let mut stored=serde_json::to_value(&queue).unwrap();stored["receipts"]=json!([]);
    // Inject the minimum representation of a digest collision; finding a real
    // collision is neither a requirement nor an assertion of this regression.
    stored["pending"][0]["principal"]=json!("S-1-5-21-901");
    let mut queue:broker::Queue=serde_json::from_value(stored).unwrap();queue.validate().unwrap();let before=serde_json::to_vec(&queue).unwrap();
    assert!(queue.admit(&journal,&policy,&parsed).is_err(),"an occupied fact identity was reused across principals");
    assert_eq!(serde_json::to_vec(&queue).unwrap(),before);
}


#[test]
fn temporal_browser_fact_has_a_fixed_vendor_vector_and_unchanged_legacy_vector() {
    let (initial,keys,envelope,signer)=prepared();let public=STANDARD.encode(signer.verifying_key().as_bytes());
    let mut policy=shadow::verify(&envelope,&public,1,Utc::now()).unwrap();policy.config["ingestion"]=json!({"fact_identity":2});
    let mut pin=initial.pin.clone();pin.installation="00000000-0000-4000-8000-000000000010".into();
    let mut journal=cache::Journal::new(pin).unwrap();cache::prepare(&mut journal,&keys,&signed(&signer,&policy),&catalog(&signer)).unwrap();
    let token=uuid::Uuid::parse_str("017f22e2-79b0-7cc3-98c4-dc0c0c07398f").unwrap();
    let mut body:Value=serde_json::from_slice(&STANDARD.decode(event_request(token,3)["body"].as_str().unwrap()).unwrap()).unwrap();
    let legacy=broker::parse(&wrapped(body.clone())).unwrap();
    assert_eq!(broker::Queue::default().admit(&journal,&policy,&legacy).unwrap().to_string(),"f2f71c53-faae-875d-8896-f21ddad15803");
    body["delivery_format"]=json!(2);let temporal=broker::parse(&wrapped(body)).unwrap();
    assert_eq!(broker::Queue::default().admit(&journal,&policy,&temporal).unwrap().to_string(),"017f22e2-79b0-8c91-b186-d51e6de66fa0");
    // This finite vector checks framing/determinism, not a proof of collision freedom.
    let mut ids=std::collections::HashSet::new();
    for index in 0..64u64 {
        let mut raw=*token.as_bytes();raw[10..].copy_from_slice(&index.to_be_bytes()[2..]);let delivery=uuid::Uuid::from_bytes(raw);
        for sid in ["S-1-5-21-901","S-1-5-21-902"] {
            let mut request:Value=serde_json::from_slice(&STANDARD.decode(event_request(delivery,3)["body"].as_str().unwrap()).unwrap()).unwrap();request["delivery_format"]=json!(2);
            let parsed=broker::parse(&wrapped_for_principal(request,sid)).unwrap();
            let id=broker::Queue::default().admit(&journal,&policy,&parsed).unwrap();
            assert_eq!(&id.as_bytes()[..6],&token.as_bytes()[..6]);assert!(ids.insert(id));
        }
    }
}


#[test]
fn temporal_pending_lookup_never_confuses_a_colliding_capture_intent() {
    let (initial,keys,envelope,signer)=prepared();let public=STANDARD.encode(signer.verifying_key().as_bytes());
    let mut policy=shadow::verify(&envelope,&public,1,Utc::now()).unwrap();policy.config["ingestion"]=json!({"fact_identity":2});
    let mut journal=cache::Journal::new(initial.pin.clone()).unwrap();cache::prepare(&mut journal,&keys,&signed(&signer,&policy),&catalog(&signer)).unwrap();
    let token=crate::fact_identity::new(Utc::now()).unwrap();
    let mut body:Value=serde_json::from_slice(&STANDARD.decode(event_request(token,3)["body"].as_str().unwrap()).unwrap()).unwrap();body["delivery_format"]=json!(2);
    let parsed=broker::parse(&wrapped(body)).unwrap();let mut queue=broker::Queue::default();queue.admit(&journal,&policy,&parsed).unwrap();
    let mut stored=serde_json::to_value(&queue).unwrap();stored["receipts"]=json!([]);
    // Model the minimum result of a digest collision, without claiming to find
    // one: the same fact ID stands for a different intent under the same account.
    let mut raw=*token.as_bytes();raw[15]^=1;
    stored["pending"][0]["event"]["delivery_intent"]=json!(uuid::Uuid::from_bytes(raw));
    let mut queue:broker::Queue=serde_json::from_value(stored).unwrap();queue.validate().unwrap();let before=serde_json::to_vec(&queue).unwrap();
    let lookup=broker::parse(&wrapped(receipt_request(token))).unwrap();
    assert_eq!(queue.receipt(&journal,&lookup).unwrap()["durable"],false,"a colliding capture claimed another intent's custody");
    assert_eq!(queue.completed(&journal,&lookup).unwrap(),None);
    assert!(queue.admit(&journal,&policy,&parsed).is_err(),"lookup refusal must not permit reusing an occupied fact ID");
    assert_eq!(serde_json::to_vec(&queue).unwrap(),before);
}


#[test]
fn temporal_collision_has_a_durable_rejected_outcome_and_other_principals_continue() {
    let (initial,keys,envelope,signer)=prepared();let public=STANDARD.encode(signer.verifying_key().as_bytes());
    let mut policy=shadow::verify(&envelope,&public,1,Utc::now()).unwrap();policy.config["ingestion"]=json!({"fact_identity":2});
    let envelope=signed(&signer,&policy);let mut journal=cache::Journal::new(initial.pin.clone()).unwrap();
    cache::prepare(&mut journal,&keys,&envelope,&catalog(&signer)).unwrap();
    let token=crate::fact_identity::new(Utc::now()).unwrap();
    let mut body:Value=serde_json::from_slice(&STANDARD.decode(event_request(token,3)["body"].as_str().unwrap()).unwrap()).unwrap();body["delivery_format"]=json!(2);
    let parsed=broker::parse(&wrapped(body)).unwrap();let mut queue=broker::Queue::default();let first=queue.admit(&journal,&policy,&parsed).unwrap();
    let home=tempfile::tempdir().unwrap();let state=State {public_key:public,shadow_policy:Some(envelope),shadow_revision:1,
        detection:detection::Cache {revision:journal.catalog_revision,..Default::default()},..State::default()};
    crate::Store::open(home.path()).unwrap().save(&state).unwrap();
    let packet=json!({"op":"broker_event","caller":{"system":true},"installation":journal.pin.installation,"sequence":1,
        "quota_principal":parsed.principal,"event":queue.pending[0].event});
    assert_eq!(crate::native::native_message(home.path(),packet.clone()).unwrap()["durable"],true);
    let original=crate::Store::open(home.path()).unwrap().load().unwrap();
    let facts=serde_json::to_value(&original.shadow_queue).unwrap();let owners=serde_json::to_value(&original.browser_queue_owners).unwrap();
    // Inject the minimum representation of a collision, not a cryptographic search.
    let mut bytes=*token.as_bytes();bytes[15]^=1;let other_intent=uuid::Uuid::from_bytes(bytes);
    let mut collision=packet.clone();collision["sequence"]=json!(2);collision["event"]["delivery_intent"]=json!(other_intent);
    collision["quota_principal"]=json!("S-1-5-21-901");
    let terminal=crate::native::native_message(home.path(),collision.clone());
    assert!(terminal.is_ok(),"a permanent collision blocked the shared transfer FIFO");
    let terminal=terminal.unwrap();assert_eq!(terminal["ok"],false,"a rejected capture was presented as an accepted event");
    assert_eq!(terminal["durable"],true);assert_eq!(terminal["rejected"],"identity_conflict");assert_eq!(terminal["id"],first.to_string());
    assert_eq!(terminal["installation"],journal.pin.installation);assert_eq!(terminal["sequence"],2);assert_eq!(terminal["delivery_intent"],other_intent.to_string());
    let reopened=crate::Store::open(home.path()).unwrap().load().unwrap();
    assert_eq!(serde_json::to_value(&reopened.shadow_queue).unwrap(),facts);assert_eq!(serde_json::to_value(&reopened.browser_queue_owners).unwrap(),owners);
    assert_eq!(reopened.browser_broker_receipt.as_ref().unwrap().sequence,2);
    assert_eq!(crate::native::native_message(home.path(),collision.clone()).unwrap(),terminal,"lost reject ACK changed after encrypted reopen");
    let mut changed=collision;changed["event"]["delivery_intent"]=json!(token);
    assert!(crate::native::native_message(home.path(),changed).is_err(),"same-sequence rejection could be rebound to another intent");
    let next=broker::parse(&event_for_principal("S-1-5-21-902",uuid::Uuid::new_v4(),3)).unwrap();let id=queue.admit(&journal,&policy,&next).unwrap();
    let next=json!({"op":"broker_event","caller":{"system":true},"installation":journal.pin.installation,"sequence":3,
        "quota_principal":next.principal,"event":queue.pending[1].event});
    assert_eq!(crate::native::native_message(home.path(),next).unwrap()["durable"],true);
    let final_state=crate::Store::open(home.path()).unwrap().load().unwrap();assert_eq!(final_state.shadow_queue.len(),2);
    assert_eq!(final_state.shadow_queue[0].id,first);assert_eq!(final_state.shadow_queue[1].id,id);
}


#[test]
fn terminal_cache_receipt_is_bound_to_the_head_and_never_completes_a_rejected_capture() {
    for evicted in [false,true] {
        let (initial,keys,envelope,signer)=prepared();let public=STANDARD.encode(signer.verifying_key().as_bytes());
        let mut policy=shadow::verify(&envelope,&public,1,Utc::now()).unwrap();policy.config["ingestion"]=json!({"fact_identity":2});
        let mut journal=cache::Journal::new(initial.pin.clone()).unwrap();cache::prepare(&mut journal,&keys,&signed(&signer,&policy),&catalog(&signer)).unwrap();
        let first_token=crate::fact_identity::new(Utc::now()).unwrap();let mut raw=*first_token.as_bytes();raw[15]^=1;let token=uuid::Uuid::from_bytes(raw);
        let make=|token:uuid::Uuid,sid:&str,text:&str| {
            let mut body:Value=serde_json::from_slice(&STANDARD.decode(event_request(token,text.chars().count() as u32)["body"].as_str().unwrap()).unwrap()).unwrap();
            body["delivery_format"]=json!(2);body["event"]["prompt"]=json!(text);
            broker::parse(&wrapped_for_principal(body,sid)).unwrap()
        };
        let a=make(first_token,"S-1-5-21-901","synthetic-first");let b=make(token,"S-1-5-21-902","synthetic-private-rejected-body");
        let mut queue=broker::Queue::default();let first=queue.admit(&journal,&policy,&a).unwrap();
        queue.acknowledge_transfer(&journal,1,first,&json!({"ok":true,"durable":true,"id":first})).unwrap();
        queue.admit(&journal,&policy,&b).unwrap();
        let c=broker::parse(&event_for_principal("S-1-5-21-903",uuid::Uuid::new_v4(),3)).unwrap();let next=queue.admit(&journal,&policy,&c).unwrap();
        let mut encoded=serde_json::to_value(&queue).unwrap();encoded["pending"][0]["event"]["id"]=json!(first);
        for receipt in encoded["receipts"].as_array_mut().unwrap().iter_mut().filter(|receipt|receipt["principal"]==b.principal) {receipt["id"]=json!(first);}
        if evicted {encoded["receipts"].as_array_mut().unwrap().retain(|receipt|receipt["principal"]!=b.principal);}
        let mut queue:broker::Queue=serde_json::from_value(encoded).unwrap();queue.validate().unwrap();
        let answer=json!({"ok":false,"durable":true,"id":first,"rejected":"identity_conflict",
            "installation":journal.pin.installation,"sequence":2,"delivery_intent":token});
        let before=serde_json::to_vec(&queue).unwrap();
        for (key,value) in [("ok",json!(true)),("durable",json!(false)),("id",json!(next)),("sequence",json!(3)),
            ("sequence",json!({"image":"synthetic"})),("installation",json!(uuid::Uuid::new_v4())),
            ("delivery_intent",json!(first_token)),("delivery_intent",Value::Null),("rejected",json!("temporary_failure")),
            ("rejected",Value::Null),("rejected",json!([])),("raw",json!("synthetic-untrusted-extra"))] {
            let mut wrong=answer.clone();wrong[key]=value;
            assert!(queue.acknowledge_transfer(&journal,2,first,&wrong).is_err(),"invalid terminal field consumed custody: {key}");
            assert_eq!(serde_json::to_vec(&queue).unwrap(),before);
        }
        assert!(queue.acknowledge_transfer(&journal,3,next,&answer).is_err());assert_eq!(serde_json::to_vec(&queue).unwrap(),before);
        queue.acknowledge_transfer(&journal,2,first,&answer).unwrap();
        assert_eq!(queue.pending.len(),1);assert_eq!(queue.pending[0].event.id,next);
        assert!(!serde_json::to_string(&queue).unwrap().contains("synthetic-private-rejected-body"));
        let lookup=|token,sid|broker::parse(&wrapped_for_principal(receipt_request(token),sid)).unwrap();
        let rejected=lookup(token,"S-1-5-21-902");let receipt=queue.receipt(&journal,&rejected).unwrap();
        assert_eq!(receipt["durable"],false);assert_eq!(receipt["rejected"],"identity_conflict");assert_eq!(receipt["delivery_format"],2);
        assert_eq!(queue.completed(&journal,&rejected).unwrap(),None);assert!(queue.admit(&journal,&policy,&b).is_err());
        let original=lookup(first_token,"S-1-5-21-901");assert_eq!(queue.receipt(&journal,&original).unwrap()["durable"],true);
        assert_eq!(queue.completed(&journal,&original).unwrap(),Some(first));
        let mut restored:broker::Queue=serde_json::from_slice(&serde_json::to_vec(&queue).unwrap()).unwrap();restored.validate().unwrap();
        assert_eq!(restored.receipt(&journal,&rejected).unwrap(),receipt);
        let before=serde_json::to_vec(&restored).unwrap();assert!(restored.acknowledge_transfer(&journal,2,first,&answer).is_err());assert_eq!(serde_json::to_vec(&restored).unwrap(),before);
        restored.acknowledge_transfer(&journal,3,next,&json!({"ok":true,"durable":true,"id":next})).unwrap();assert!(restored.pending.is_empty());
    }
}

#[test]
fn terminal_rejections_cannot_discard_legacy_events_or_health_and_max_sequence_is_selectable() {
    for health in [false,true] {
        let (journal,_,envelope,signer)=prepared();let public=STANDARD.encode(signer.verifying_key().as_bytes());
        let policy=shadow::verify(&envelope,&public,1,Utc::now()).unwrap();let mut queue=broker::Queue::default();
        let id=if health {
            let now=Utc::now();let batch=json!({"id":uuid::Uuid::new_v4(),"tool":"chrome","extension_version":"0.7.44",
                "catalog_revision":journal.catalog_revision,"catalog_state":"ok","window_start":now-Duration::seconds(1),"window_end":now,"providers":[],"candidates":[]});
            let parsed=broker::parse(&wrapped(json!({"protocol":broker::PROTOCOL,"op":"browser_health","challenge":STANDARD.encode([4u8;32]),"tool":"chrome","batch":batch}))).unwrap();
            queue.admit_health(&journal,&policy,&parsed).unwrap();uuid::Uuid::parse_str(queue.health[0].batch["id"].as_str().unwrap()).unwrap()
        } else {queue.admit(&journal,&policy,&broker::parse(&event_request(uuid::Uuid::new_v4(),3)).unwrap()).unwrap()};
        queue.sequence=u64::MAX;if health {queue.health[0].sequence=u64::MAX;}else{queue.pending[0].sequence=u64::MAX;}
        let before=serde_json::to_vec(&queue).unwrap();let answer=json!({"ok":false,"durable":true,"id":id,"rejected":"identity_conflict",
            "installation":journal.pin.installation,"sequence":u64::MAX,"delivery_intent":crate::fact_identity::new(Utc::now()).unwrap()});
        assert!(queue.acknowledge_transfer(&journal,u64::MAX,id,&answer).is_err());assert_eq!(serde_json::to_vec(&queue).unwrap(),before);
        queue.acknowledge_transfer(&journal,u64::MAX,id,&json!({"ok":true,"durable":true,"id":id})).unwrap();assert_eq!(queue.len(),0);
    }
}


#[test]
fn temporal_native_completion_requires_its_original_capture_binding() {
    let (initial,keys,envelope,signer)=prepared();let public=STANDARD.encode(signer.verifying_key().as_bytes());
    let mut policy=shadow::verify(&envelope,&public,1,Utc::now()).unwrap();policy.config["ingestion"]=json!({"fact_identity":2});
    let envelope=signed(&signer,&policy);let mut journal=cache::Journal::new(initial.pin.clone()).unwrap();
    cache::prepare(&mut journal,&keys,&envelope,&catalog(&signer)).unwrap();let token=crate::fact_identity::new(Utc::now()).unwrap();
    let mut body:Value=serde_json::from_slice(&STANDARD.decode(event_request(token,3)["body"].as_str().unwrap()).unwrap()).unwrap();body["delivery_format"]=json!(2);
    let parsed=broker::parse(&wrapped(body)).unwrap();let mut queue=broker::Queue::default();let id=queue.admit(&journal,&policy,&parsed).unwrap();
    let home=tempfile::tempdir().unwrap();let state=State {public_key:public,shadow_policy:Some(envelope),shadow_revision:1,
        detection:detection::Cache {revision:journal.catalog_revision,..Default::default()},..State::default()};
    crate::Store::open(home.path()).unwrap().save(&state).unwrap();
    let request=json!({"op":"broker_event","caller":{"system":true},"installation":journal.pin.installation,"sequence":1,
        "quota_principal":parsed.principal,"event":queue.pending[0].event});
    assert_eq!(crate::native::native_message(home.path(),request).unwrap()["durable"],true);
    let original=crate::Store::open(home.path()).unwrap().load().unwrap();let before=serde_json::to_value(&original.shadow_queue).unwrap();
    let completion=json!({"op":"broker_complete","caller":{"system":true},"completion":{"id":id,"model":"synthetic-other-capture","conversation_id":"synthetic-other-thread"}});
    let response=crate::native::native_message(home.path(),completion.clone()).unwrap();
    assert_eq!(response["applied"],false,"an unbound completion enriched another temporal capture");
    let reopened=crate::Store::open(home.path()).unwrap().load().unwrap();assert_eq!(serde_json::to_value(&reopened.shadow_queue).unwrap(),before);
    let mut bound=completion;bound["completion"]["delivery_format"]=json!(2);
    let mut other=*token.as_bytes();other[15]^=1;
    bound["completion"]["delivery_intent"]=json!(uuid::Uuid::from_bytes(other));
    assert_eq!(crate::native::native_message(home.path(),bound.clone()).unwrap()["applied"],false);
    let reopened=crate::Store::open(home.path()).unwrap().load().unwrap();assert_eq!(serde_json::to_value(&reopened.shadow_queue).unwrap(),before);
    bound["completion"]["delivery_intent"]=json!(token);bound["completion"]["model"]=json!("synthetic-original-capture");
    assert_eq!(crate::native::native_message(home.path(),bound.clone()).unwrap()["applied"],true);
    let reopened=crate::Store::open(home.path()).unwrap().load().unwrap();assert_eq!(reopened.shadow_queue[0].model.as_deref(),Some("synthetic-original-capture"));
    bound["completion"]["model"]=json!("synthetic-retry-must-not-replace-first");
    assert_eq!(crate::native::native_message(home.path(),bound).unwrap()["applied"],true);
    let reopened=crate::Store::open(home.path()).unwrap().load().unwrap();assert_eq!(reopened.shadow_queue[0].model.as_deref(),Some("synthetic-original-capture"));

}


#[test]
fn protected_completion_binding_survives_receipt_handoff_and_never_merges_other_captures() {
    let (journal,_,envelope,signer)=prepared();let mut policy=shadow::verify(&envelope,&STANDARD.encode(signer.verifying_key().as_bytes()),1,Utc::now()).unwrap();
    policy.config["ingestion"]=json!({"fact_identity":2});let token=crate::fact_identity::new(Utc::now()).unwrap();
    let mut body:Value=serde_json::from_slice(&STANDARD.decode(event_request(token,3)["body"].as_str().unwrap()).unwrap()).unwrap();body["delivery_format"]=json!(2);
    let parsed=broker::parse(&wrapped(body)).unwrap();let mut queue=broker::Queue::default();let id=queue.admit(&journal,&policy,&parsed).unwrap();
    let completion_body=json!({"model":"synthetic-first-model"});
    let parsed_completion=broker::parse(&completion_request(token,completion_body.clone(),&parsed.principal)).unwrap();
    let completion=queue.completion(&journal,&parsed_completion,&completion_body).unwrap().unwrap();
    let wire=serde_json::to_value(&completion).unwrap();assert_eq!(wire["id"],id.to_string());assert_eq!(wire["delivery_intent"],token.to_string());assert_eq!(wire["delivery_format"],2);
    assert!(shadow::ShadowCompletion::parse_for(id,&wire).is_err(),"a page imposed a privileged capture binding");
    let unbound=shadow::ShadowCompletion::parse_for(id,&completion_body).unwrap();let before=serde_json::to_value(&queue).unwrap();
    assert!(!queue.complete(&unbound));assert_eq!(serde_json::to_value(&queue).unwrap(),before);
    assert!(queue.complete(&completion));
    queue.acknowledge_transfer(&journal,1,id,&json!({"ok":true,"durable":true,"id":id})).unwrap();
    let reopened:broker::Queue=serde_json::from_value(serde_json::to_value(&queue).unwrap()).unwrap();reopened.validate().unwrap();
    let completion=reopened.completion(&journal,&parsed_completion,&completion_body).unwrap().unwrap();assert_eq!(serde_json::to_value(&completion).unwrap(),wire);
    let mut state=State::default();assert!(shadow::complete(&mut state,completion).unwrap());let before=serde_json::to_value(&state.shadow_completions).unwrap();
    let mut other=wire.clone();let mut token_bytes=*token.as_bytes();token_bytes[15]^=1;other["delivery_intent"]=json!(uuid::Uuid::from_bytes(token_bytes));other["conversation_id"]=json!("synthetic-other-thread");
    assert!(!shadow::complete(&mut state,shadow::ShadowCompletion::parse(&other).unwrap()).unwrap());
    assert!(!shadow::complete(&mut state,unbound).unwrap());assert_eq!(serde_json::to_value(&state.shadow_completions).unwrap(),before);
    for (key,value) in [("delivery_format",json!(1)),("delivery_format",json!("2")),("delivery_intent",json!({"image":"synthetic"})),("delivery_intent",json!(null))] {
        let mut malformed=wire.clone();malformed[key]=value;assert!(shadow::ShadowCompletion::parse(&malformed).is_err());
    }
    let home=tempfile::tempdir().unwrap();crate::Store::open(home.path()).unwrap().save(&state).unwrap();let reopened=crate::Store::open(home.path()).unwrap().load().unwrap();
    assert_eq!(serde_json::to_value(&reopened.shadow_completions).unwrap(),before);
    let legacy=shadow::ShadowCompletion::parse_for(uuid::Uuid::new_v4(),&completion_body).unwrap();
    let legacy=serde_json::to_value(legacy).unwrap();assert!(legacy.get("delivery_format").is_none()&&legacy.get("delivery_intent").is_none());
}


#[test]
fn inherited_offer_fences_are_conservative_and_follow_the_exact_capture() {
    let (journal,_,envelope,signer)=prepared();let policy=shadow::verify(&envelope,&STANDARD.encode(signer.verifying_key().as_bytes()),1,Utc::now()).unwrap();
    let parsed=broker::parse(&event_request(uuid::Uuid::new_v4(),3)).unwrap();let mut queue=broker::Queue::default();queue.admit(&journal,&policy,&parsed).unwrap();
    let original=queue.pending[0].event.clone();let mut inherited=State::default();inherited.shadow_queue.push(original.clone());
    let home=tempfile::tempdir().unwrap();crate::Store::open(home.path()).unwrap().save(&inherited).unwrap();
    let mut inherited=crate::Store::open(home.path()).unwrap().load().unwrap();assert!(crate::shadow_delivery::was_offered(&inherited,&inherited.shadow_queue[0]));
    let completion=shadow::ShadowCompletion::parse_for(original.id,&json!({"model":"synthetic-inherited-model"})).unwrap();
    assert!(shadow::complete(&mut inherited,completion).unwrap());assert!(inherited.shadow_queue[0].model.is_none());assert_eq!(inherited.shadow_completions.len(),1);
    let mut fresh=State::default();crate::shadow_delivery::restore(&mut fresh).unwrap();fresh.shadow_queue.push(original.clone());
    crate::Store::open(home.path()).unwrap().save(&fresh).unwrap();let fresh=crate::Store::open(home.path()).unwrap().load().unwrap();
    assert!(!crate::shadow_delivery::was_offered(&fresh,&fresh.shadow_queue[0]),"an explicitly tracked fresh row became an inherited offer");
    let token=crate::fact_identity::new(Utc::now()).unwrap();let mut id=*token.as_bytes();id[6]=(id[6]&15)|0x80;
    let mut a=original;a.id=uuid::Uuid::from_bytes(id);a.delivery_format=Some(2);a.delivery_intent=Some(token);
    let mut fork=State::default();fork.shadow_queue.push(a);crate::shadow_delivery::restore(&mut fork).unwrap();
    let mut other=*token.as_bytes();other[15]^=1;fork.shadow_queue[0].delivery_intent=Some(uuid::Uuid::from_bytes(other));
    assert!(!crate::shadow_delivery::was_offered(&fork,&fork.shadow_queue[0]),"an old offer froze a different capture at the same ID");
    assert!(crate::shadow_delivery::prune(&mut fork));assert!(fork.shadow_offered.as_ref().unwrap().is_empty());
}

#[test]
fn offer_metadata_reserve_covers_the_configured_maximum_and_refuses_overflow_before_save() {
    let token=crate::fact_identity::new(Utc::now()).unwrap();let make=|index:u32| {
        let mut bytes=*token.as_bytes();bytes[12..].copy_from_slice(&index.to_be_bytes());let intent=uuid::Uuid::from_bytes(bytes);
        bytes[6]=(bytes[6]&15)|0x80;(uuid::Uuid::from_bytes(bytes),Some(2),Some(intent))
    };
    let limit=crate::config::MAX_QUEUE_EVENTS;let mut offered=std::collections::BTreeSet::new();
    for index in 0..limit {assert!(offered.insert(make(index.try_into().unwrap())));}
    let mut state=State::default();state.shadow_offered=Some(offered);crate::shadow_delivery::validate(&state).unwrap();
    let bytes=shadow::serialized_size(state.shadow_offered.as_ref().unwrap()).unwrap();assert!(bytes<=crate::shadow_delivery::MAX_METADATA_BYTES);
    let home=tempfile::tempdir().unwrap();let store=crate::Store::open(home.path()).unwrap();store.save(&State::default()).unwrap();
    let before=std::fs::read(home.path().join("state.bin")).unwrap();
    state.shadow_offered.as_mut().unwrap().insert(make(limit.try_into().unwrap()));
    assert!(crate::shadow_delivery::validate(&state).is_err());assert!(store.save(&state).is_err());
    assert_eq!(std::fs::read(home.path().join("state.bin")).unwrap(),before,"refused control metadata replaced durable state");
}

#[test]
fn completion_saturation_never_evicts_earlier_custody_and_existing_capture_can_still_merge() {
    let mut state=State::default();let mut first=None;
    for _ in 0..512 {
        let id=uuid::Uuid::new_v4();if first.is_none(){first=Some(id);}
        assert!(shadow::complete(&mut state,shadow::ShadowCompletion::parse_for(id,&json!({"model":"synthetic-first"})).unwrap()).unwrap());
    }
    let before=serde_json::to_value(&state.shadow_completions).unwrap();
    assert!(!shadow::complete(&mut state,shadow::ShadowCompletion::parse_for(uuid::Uuid::new_v4(),&json!({"model":"synthetic-overflow"})).unwrap()).unwrap());
    assert_eq!(serde_json::to_value(&state.shadow_completions).unwrap(),before,"a refused enrichment erased an earlier receipt");
    assert!(shadow::complete(&mut state,shadow::ShadowCompletion::parse_for(first.unwrap(),&json!({"model":"synthetic-replacement","conversation_id":"synthetic-late-thread"})).unwrap()).unwrap());
    assert_eq!(state.shadow_completions.len(),512);assert_eq!(state.shadow_completions[0].model.as_deref(),Some("synthetic-first"));
    assert_eq!(state.shadow_completions[0].conversation_id.as_deref(),Some("synthetic-late-thread"));
}
