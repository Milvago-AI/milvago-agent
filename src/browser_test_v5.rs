//! Synthetic documents for strict browser tests. Linked only by the unit-test
//! module. No sockets, disk credentials, or change to the verifier.
use super::{authority, signed};
use crate::{Envelope, State, hybrid, shadow::ShadowPolicy};
use base64::{Engine, engine::general_purpose::STANDARD};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha384};
use slh_dsa::{Sha2_256s, SigningKey as Slh};
use std::collections::BTreeMap;
use std::sync::{Mutex, OnceLock};
use zeroize::Zeroizing;

const ORG: &str = "11111111-1111-4111-8111-111111111111";
const KEYSET: &str = "browser-fixture";
const EDITION: &str = crate::extension_update::EDITION;

struct Issuer {
    durable: SigningKey,
    online: SigningKey,
    slh: Slh<Sha2_256s>,
    ml: Zeroizing<rcgen::KeyPair>,
    documents: Mutex<BTreeMap<[u8; 48], [String; 3]>>,
}

impl Issuer {
    fn local() -> &'static Self {
        static INSTANCE: OnceLock<Issuer> = OnceLock::new();
        INSTANCE.get_or_init(|| {
            let mut seeds = Zeroizing::new([0u8; 96]);
            crate::fill_random(&mut seeds[..]);
            Self {
                durable: authority(),
                online: authority(),
                slh: Slh::slh_keygen_internal(&seeds[..32], &seeds[32..64], &seeds[64..]),
                ml: Zeroizing::new(rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_87).unwrap()),
                documents: Mutex::default(),
            }
        })
    }

    fn document(&self, kind: &str, revision: u64, content: &[u8]) -> [String; 3] {
        let body = serde_json::to_vec(&[
            "milvago/v2",
            kind,
            EDITION,
            ORG,
            "endpoint",
            &revision.to_string(),
            KEYSET,
            &STANDARD.encode(content),
        ])
        .unwrap();
        if kind == "freshness" {
            let pk = rustls::pki_types::PrivatePkcs8KeyDer::from(self.ml.serialize_der());
            let key = rustls::crypto::aws_lc_rs::default_provider()
                .key_provider
                .load_private_key(pk.into())
                .unwrap();
            let signer = key
                .choose_scheme(&[rustls::SignatureScheme::ML_DSA_87])
                .unwrap();
            return [
                STANDARD.encode(&body),
                STANDARD.encode(self.online.sign(&body).to_bytes()),
                STANDARD.encode(signer.sign(&body).unwrap()),
            ];
        }
        // Reuse only identical durable documents. Freshness is always signed anew.
        let mut documents = self.documents.lock().unwrap();
        documents
            .entry(Sha384::digest(&body).into())
            .or_insert_with(|| {
                let signature = self.slh.try_sign_with_context(&body, b"", None).unwrap();
                [
                    STANDARD.encode(&body),
                    STANDARD.encode(self.durable.sign(&body).to_bytes()),
                    STANDARD.encode(signature.to_bytes()),
                ]
            })
            .clone()
    }
}

pub(crate) fn apply(
    state: &mut State,
    policy: &ShadowPolicy,
    key: &SigningKey,
    catalog: Option<&Envelope>,
) {
    let signer = Issuer::local();
    let pin: Value = serde_json::from_str(hybrid::PIN.unwrap()).unwrap();
    let profile = json!({
        "enrollment":pin["enrollment"], "operational":pin["operational"], "anchor":pin["anchor"],
        "edition":EDITION, "organization":ORG, "keyset":KEYSET,
        "durable":STANDARD.encode(signer.durable.verifying_key().as_bytes()),
        "online":STANDARD.encode(signer.online.verifying_key().as_bytes()),
        "slh":STANDARD.encode(signer.slh.as_ref().to_bytes()),
        "ml":STANDARD.encode(signer.ml.public_key_raw()),
    });
    let device = &state.device_id;
    let mut config = policy.config.clone();
    if config.get("dlp").is_none() {
        config["dlp"] = json!({"schema_version":1,"domain":"endpoint","inspection":true,
            "native_inspection":false,"journal":true,"detectors":[],"rules":[]});
        config["dlp_fingerprint"] = json!("a".repeat(64));
    }
    config["dlp_legacy_disabled"] = json!(true);
    config["dlp_context"] = json!({"organization_id":ORG,"device_id":device,"group_id":"none"});
    let revision = policy.revision;
    let raw = serde_json::to_vec(&json!({"version":5,"revision":revision,
        "config":config,"capabilities":policy.capabilities}))
    .unwrap();
    let document = serde_json::to_vec(&signer.document("policy", revision, &raw)).unwrap();
    let digest: String = Sha384::digest(&document)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let issued = policy.issued_at.timestamp();
    let attest = serde_json::to_vec(&(device, digest, issued, issued + 900)).unwrap();
    let proof = signer.document("freshness", revision, &attest);
    let catalog_proof = catalog.map(|envelope| {
        let digest = Sha384::digest(STANDARD.decode(&envelope.payload).unwrap());
        signer.document("catalog", state.detection.revision, &digest)
    });
    let signed_profile = signed(key, &("milvago/channel/v1", device, issued, &profile));
    state.server_url = pin["origin"].as_str().unwrap().into();
    state.public_key = STANDARD.encode(key.verifying_key().as_bytes());
    if !state.credential.starts_with("mtls-v1:") {
        state.credential = format!("mtls-v1:{}", state.credential);
    }
    state.shadow_revision = revision;
    state.shadow_policy = None;
    // The test exercises the read path. No operational certificate is issued.
    state.hybrid = Some(
        serde_json::from_value(json!({
            "profile":profile, "signed_profile":signed_profile,
            "current":{"device":device,"organization":ORG,"certificate":"","wrapped_key":[]},
            "cache":{"proof":proof,"document":document,"issued":issued,"revision":revision},
            "journal_id":hybrid::journal_id(&state.credential), "catalog_proof":catalog_proof
        }))
        .unwrap(),
    );
}
