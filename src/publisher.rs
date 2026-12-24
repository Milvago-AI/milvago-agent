//! Offline publisher trust is pinned by the release build. Organization
//! enrollment and profile data cannot substitute a publisher key.
use crate::policy_keys::PolicyKeys;
use crate::{
    Envelope, Result,
    signed_documents::{Context, Purpose, Trust},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use ed25519_dalek::VerifyingKey;

pub(crate) fn read(scope: &str, anchor: bool, document: &[u8]) -> Result<Envelope> {
    let pin = option_env!("MILVAGO_PUBLISHER_V2").ok_or("hybrid publisher key not provisioned")?;
    verify(
        pin,
        crate::extension_update::EDITION,
        scope,
        anchor,
        document,
    )
}

fn verify(
    pin: &str,
    edition: &str,
    scope: &str,
    anchor: bool,
    document: &[u8],
) -> Result<Envelope> {
    if (anchor && scope != "endpoint")
        || (!anchor && !matches!(scope, "macos" | "linux" | "windows"))
    {
        return Err("invalid publisher scope".into());
    }
    let bytes = open(
        pin,
        edition,
        scope,
        if anchor {
            Purpose::Anchor
        } else {
            Purpose::Release
        },
        document,
    )?;
    envelope(bytes)
}

#[cfg(any(target_os = "macos", all(test, unix)))]
pub(crate) fn runtime(target: &str, document: &[u8]) -> Result<Envelope> {
    let pin = option_env!("MILVAGO_PUBLISHER_V2").ok_or("missing runtime publisher trust")?;
    verify_runtime(pin, crate::extension_update::EDITION, target, document)
}

#[cfg(any(target_os = "macos", test))]
fn verify_runtime(pin: &str, edition: &str, target: &str, document: &[u8]) -> Result<Envelope> {
    if !matches!(target, "aarch64-apple-darwin" | "x86_64-apple-darwin") {
        return Err("unsupported runtime target".into());
    }
    envelope(open(pin, edition, target, Purpose::Runtime, document)?)
}

fn envelope(bytes: Vec<u8>) -> Result<Envelope> {
    let [payload, signature]: [String; 2] = serde_json::from_slice(&bytes)?;
    if payload.is_empty()
        || signature.len() != 88
        || serde_json::to_vec(&[&payload, &signature])? != bytes
    {
        return Err("invalid publisher payload".into());
    }
    Ok(Envelope { payload, signature })
}

pub(crate) fn parse_pin(pin: &str) -> Result<(&str, u64, VerifyingKey, [u8; 64])> {
    let fields: Vec<_> = pin.split(':').collect();
    let [keyset, generation, classic, slh] = fields.as_slice() else {
        return Err("invalid publisher pin".into());
    };
    let revision = generation.parse::<u64>()?;
    let public = VerifyingKey::from_bytes(
        &STANDARD
            .decode(classic)?
            .try_into()
            .map_err(|_| "invalid publisher signing key")?,
    )?;
    let pq: [u8; 64] = STANDARD
        .decode(slh)?
        .try_into()
        .map_err(|_| "invalid publisher SLH key")?;
    if public.is_weak() || pq == [0; 64] || revision == 0 || revision.to_string() != *generation {
        return Err("invalid publisher context".into());
    }
    if !crate::signed_documents::identifier(keyset) {
        return Err("invalid publisher identifier".into());
    }
    Ok((keyset, revision, public, pq))
}

fn open(
    pin: &str,
    edition: &str,
    scope: &str,
    purpose: Purpose,
    document: &[u8],
) -> Result<Vec<u8>> {
    let (keyset, revision, public, pq) = parse_pin(pin)?;
    let ctx = Context {
        organization: "publisher",
        edition,
        scope,
        revision,
        keyset,
    };
    // This trust object is private to the artifact reader. Its only entry
    // point rejects policy and freshness documents.
    let trust = Trust {
        organization: "publisher".into(),
        edition: edition.into(),
        keyset: keyset.to_string(),
        durable: public,
        online: public,
        pq: PolicyKeys::from_raw(&pq, [0; 2592])?,
    };
    trust.artifact(&ctx, purpose, document)
}

pub(crate) fn extension(
    scope: &str,
    id: &str,
    version: &str,
    package: &[u8],
    proof: &[u8],
) -> Result<()> {
    let pin = option_env!("MILVAGO_PUBLISHER_V2").ok_or("missing extension publisher trust")?;
    check_package(
        pin,
        crate::extension_update::EDITION,
        scope,
        id,
        version,
        package,
        proof,
    )
}

fn check_package(
    pin: &str,
    edition: &str,
    scope: &str,
    id: &str,
    version: &str,
    package: &[u8],
    proof: &[u8],
) -> Result<()> {
    use sha2::{Digest, Sha384};
    let digest = Sha384::digest(package)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let expected = serde_json::to_vec(&[id, version, &digest])?;
    if package.is_empty()
        || !matches!(scope, "chromium" | "firefox")
        || open(pin, edition, scope, Purpose::Extension, proof)? != expected
    {
        return Err("extension integrity check failed".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    // Node signs this short-lived fixture once for both language readers.
    #[test]
    #[ignore = "requires fresh MILVAGO_TEST_PUBLISHER_MATRIX"]
    fn publisher_rotation_interop() {
        let path = std::env::var_os("MILVAGO_TEST_PUBLISHER_MATRIX").unwrap();
        let data: serde_json::Value =
            serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        let text = |name: &str| data[name].as_str().unwrap();
        let bytes = |name: &str| STANDARD.decode(text(name)).unwrap();
        let pin = text("pin");
        let old = text("oldPin");
        let ed = crate::extension_update::EDITION;
        assert_eq!(text("edition"), ed);
        let release = |pin: &str, name: &str| verify(pin, ed, "linux", false, &bytes(name));
        let target = "aarch64-apple-darwin";
        let runtime = bytes("runtimeProof");
        let value = verify_runtime(pin, ed, target, &runtime).unwrap();
        assert_eq!(serde_json::to_value(&value).unwrap(), data["runtime"]);
        assert!(verify_runtime(old, ed, target, &runtime).is_err());
        assert!(verify_runtime(pin, ed, "x86_64-apple-darwin", &runtime).is_err());
        assert!(verify_runtime(pin, ed, target, &bytes("releaseProof")).is_err());
        assert!(release(pin, "runtimeProof").is_err());
        assert!(verify_runtime(pin, ed, target, &serde_json::to_vec(&value).unwrap()).is_err());
        let current = release(pin, "releaseProof").unwrap();
        let retired = release(pin, "retiredProof").unwrap();
        let anchor = verify(pin, ed, "endpoint", true, &bytes("anchorProof")).unwrap();
        crate::update::check_publisher_transition(
            text("previous"),
            text("active"),
            ed,
            &anchor,
            &current,
            &retired,
        );
        assert!(release(old, "oldPublisherProof").is_ok());
        assert!(release(pin, "oldPublisherProof").is_err());
        assert!(release(old, "releaseProof").is_err());
        let keys: Vec<_> = pin.split(':').collect();
        let previous: Vec<_> = old.split(':').collect();
        for index in 0..4 {
            let mut changed = keys.clone();
            changed[index] = previous[index];
            assert!(release(&changed.join(":"), "releaseProof").is_err());
        }
        let package = |pin: &str, proof: &str| {
            check_package(
                pin,
                ed,
                "firefox",
                "sample@example.test",
                "1.2.3",
                b"synthetic-release",
                &bytes(proof),
            )
        };
        assert!(package(old, "oldExtensionProof").is_ok());
        assert!(package(pin, "extensionProof").is_ok());
        assert!(package(pin, "oldExtensionProof").is_err());
        assert!(package(old, "extensionProof").is_err());
    }

    #[test]
    fn extension_identity() {
        let (pin, edition, wire): (String, String, String) =
            serde_json::from_str(include_str!("../tests/fixtures/extension-v2.json")).unwrap();
        let raw = STANDARD.decode(wire).unwrap();
        let check = |scope: &str, version: &str, bytes: &[u8]| {
            check_package(
                &pin,
                &edition,
                scope,
                "example@example.test",
                version,
                bytes,
                &raw,
            )
        };
        assert!(check("firefox", "1.2.3", b"synthetic").is_ok());
        assert!(check("chromium", "1.2.3", b"synthetic").is_err());
        assert!(check("firefox", "1.2.4", b"synthetic").is_err());
        assert!(check("firefox", "1.2.3", b"tamper").is_err());
    }
    #[test]
    fn publisher_context() {
        let (pin, edition, wire): (String, String, String) =
            serde_json::from_str(include_str!("../tests/fixtures/publisher-v2.json")).unwrap();
        let raw = STANDARD.decode(wire).unwrap();
        assert!(verify(&pin, &edition, "linux", false, &raw).is_ok());
        assert!(verify(&pin, &edition, "windows", false, &raw).is_err());
        assert!(verify(&pin, &edition, "endpoint", true, &raw).is_err());
        assert!(verify(&pin, "commercial", "linux", false, &raw).is_err());
        let mut fields: [String; 3] = serde_json::from_slice(&raw).unwrap();
        fields[2].clear();
        assert!(
            verify(
                &pin,
                &edition,
                "linux",
                false,
                &serde_json::to_vec(&fields).unwrap()
            )
            .is_err()
        );
    }
}
