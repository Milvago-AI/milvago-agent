//! Optional interop check with independently generated public test data.
//! The OpenSSL process is confined to this integration test.
use base64::{Engine, engine::general_purpose::STANDARD};
use ed25519_dalek::VerifyingKey;
use milvago_browser_agent::{
    Result,
    signed_documents::{Context, PostQuantumVerifier, Purpose, Trust},
};
use std::{fs, process::Command};

struct External {
    slh: Vec<u8>,
    ml: Vec<u8>,
}
fn check(pubkey: &[u8], message: &[u8], signature: &[u8]) -> Result<()> {
    let dir = tempfile::tempdir()?;
    for (name, data) in [
        ("public.der", pubkey),
        ("message", message),
        ("signature", signature),
    ] {
        fs::write(dir.path().join(name), data)?;
    }
    let result = Command::new("openssl")
        .current_dir(dir.path())
        .args([
            "pkeyutl",
            "-verify",
            "-rawin",
            "-pubin",
            "-inkey",
            "public.der",
            "-keyform",
            "DER",
            "-in",
            "message",
            "-sigfile",
            "signature",
        ])
        .output()?;
    if !result.status.success() {
        return Err("fixture signature rejected".into());
    }
    Ok(())
}
impl PostQuantumVerifier for External {
    fn verify_slh_sha2_256s(&self, b: &[u8], s: &[u8; 29792]) -> Result<()> {
        check(&self.slh, b, s)
    }
    fn verify_ml_dsa_87(&self, b: &[u8], s: &[u8; 4627]) -> Result<()> {
        check(&self.ml, b, s)
    }
}

// Check the cache across a restart, independently of the browser lease.
// The fixture uses a real 900-second attestation and a second proof for the
// same document, so neither the clock nor the signature verifier is mocked.
fn offline_lifecycle<V: PostQuantumVerifier>(
    trust: &Trust<V>,
    device: &str,
    full: &[u8],
    renewal: &[u8],
) -> Result<()> {
    use milvago_browser_agent::signed_documents::PolicyCache;
    let mut initial = PolicyCache::default();
    let policy = initial.accept(trust, device, 21, 1000, full)?;
    assert_eq!(policy.expires_at.timestamp(), 1900);
    let persisted = serde_json::to_vec(&initial)?;
    let mut restored: PolicyCache = serde_json::from_slice(&persisted)?;
    assert_eq!(restored.cached(trust, device, 21, 1899)?.revision, 21);
    for now in [1900, 1901] {
        assert!(restored.cached(trust, device, 21, now).is_err());
    }
    assert!(restored.accept(trust, device, 21, 1901, full).is_err());
    assert_eq!(serde_json::to_vec(&restored)?, persisted);
    let refreshed = restored.accept(trust, device, 21, 1901, renewal)?;
    assert_eq!(refreshed.expires_at.timestamp(), 2000);
    assert_eq!(refreshed.config, policy.config);
    let snapshot = serde_json::to_vec(&restored)?;
    let reopened: PolicyCache = serde_json::from_slice(&snapshot)?;
    assert!(reopened.cached(trust, device, 22, 1999).is_err());
    assert!(reopened.cached(trust, "device-b", 21, 1999).is_err());
    assert_eq!(reopened.cached(trust, device, 21, 1999)?.revision, 21);
    assert!(reopened.cached(trust, device, 21, 2000).is_err());
    Ok(())
}

#[cfg(feature = "hybrid-channel")]
fn native_trust(
    trust: &Trust<External>,
) -> Result<Trust<milvago_browser_agent::policy_keys::PolicyKeys>> {
    use milvago_browser_agent::policy_keys::PolicyKeys;
    // Accept only the two exact SPKI encodings emitted by this public fixture.
    let slh = trust
        .pq
        .slh
        .strip_prefix(b"\x30\x50\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x18\x03\x41\x00")
        .ok_or("unexpected SLH-DSA test key")?;
    let ml = trust.pq.ml.strip_prefix(b"\x30\x82\x0a\x32\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x13\x03\x82\x0a\x21\x00")
        .ok_or("unexpected ML-DSA test key")?;
    Ok(Trust {
        organization: trust.organization.clone(),
        edition: trust.edition.clone(),
        keyset: trust.keyset.clone(),
        durable: trust.durable,
        online: trust.online,
        pq: PolicyKeys::from_raw(slh.try_into()?, ml.try_into()?)?,
    })
}

#[test]
#[ignore = "requires Node 26, OpenSSL with PQ algorithms and the server fixture generator"]
fn independently_signed_public_fixture() -> Result<()> {
    let output = Command::new("node")
        .arg(std::env::var("MILVAGO_CRYPTO_FIXTURE")?)
        .output()?;
    assert!(output.status.success());
    let fields: [String; 10] = serde_json::from_slice(&output.stdout)?;
    let [
        ed,
        slh,
        online,
        ml,
        publisher_ed,
        publisher_slh,
        document,
        proof,
        anchor,
        next,
    ] = fields.map(|s| STANDARD.decode(s).unwrap());
    fn ed_key(der: &[u8]) -> Result<VerifyingKey> {
        assert_eq!(der.len(), 44);
        Ok(VerifyingKey::from_bytes(der[12..].try_into()?)?)
    }
    let trust = Trust {
        organization: "11111111-1111-4111-8111-111111111111".into(),
        edition: "community".into(),
        keyset: "v3".into(),
        durable: ed_key(&ed)?,
        online: ed_key(&online)?,
        pq: External { slh, ml },
    };
    let mut ctx = Context {
        edition: "community",
        organization: "11111111-1111-4111-8111-111111111111",
        scope: "endpoint",
        revision: 21,
        keyset: "v3",
    };
    let device = "22222222-2222-4222-8222-222222222222";
    let wire = |include_document: bool, attestation: &[u8]| {
        let doc =
            include_document.then(|| serde_json::from_slice::<[String; 3]>(&document).unwrap());
        let signed: [String; 3] = serde_json::from_slice(attestation).unwrap();
        serde_json::to_vec(&serde_json::json!({"revision":21,"document":doc,"proof":signed}))
            .unwrap()
    };
    let full = wire(true, &proof);
    let renewal = wire(false, &next);
    offline_lifecycle(&trust, device, &full, &renewal)?;
    #[cfg(feature = "hybrid-channel")]
    offline_lifecycle(&native_trust(&trust)?, device, &full, &renewal)?;
    let mut cache = milvago_browser_agent::signed_documents::PolicyCache::default();
    assert!(
        cache
            .accept(&trust, device, 21, 1000, &wire(false, &proof))
            .is_err()
    );
    assert_eq!(
        cache
            .accept(&trust, device, 21, 1000, &wire(true, &proof))?
            .version,
        5
    );
    assert_eq!(
        cache
            .accept(&trust, device, 21, 1100, &wire(false, &next))?
            .expires_at
            .timestamp(),
        2000
    );
    assert!(
        cache
            .accept(&trust, device, 21, 1100, &wire(false, &proof))
            .is_err()
    );
    assert!(
        cache
            .accept(&trust, device, 22, 1101, &wire(false, &next))
            .is_err()
    );
    assert!(
        cache
            .accept(&trust, device, 21, 1101, &wire(false, &next))
            .is_ok()
    );
    assert!(
        trust
            .policy(&ctx, "device-b", 1000, &document, &proof)
            .is_err()
    );
    assert!(trust.policy(&ctx, device, 1900, &document, &proof).is_err());
    assert!(trust.artifact(&ctx, Purpose::Policy, &document).is_err());
    ctx.organization = "org-b";
    assert!(trust.policy(&ctx, device, 1000, &document, &proof).is_err());
    ctx.organization = "publisher";
    assert!(trust.artifact(&ctx, Purpose::Anchor, &anchor).is_err());
    let trust = Trust {
        organization: "publisher".into(),
        edition: "community".into(),
        keyset: "v3".into(),
        durable: ed_key(&publisher_ed)?,
        online: ed_key(&online)?,
        pq: External {
            slh: publisher_slh,
            ml: Vec::new(),
        },
    };
    assert_eq!(
        trust.artifact(&ctx, Purpose::Anchor, &anchor)?,
        b"anchor-fixture"
    );
    let mut parts: [String; 3] = serde_json::from_slice(&anchor)?;
    let mut sig = STANDARD.decode(&parts[2])?;
    sig[0] ^= 1;
    parts[2] = STANDARD.encode(sig);
    assert!(
        trust
            .artifact(&ctx, Purpose::Anchor, &serde_json::to_vec(&parts)?)
            .is_err()
    );
    Ok(())
}
