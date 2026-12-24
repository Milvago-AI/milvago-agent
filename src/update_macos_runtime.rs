//! Collect the signed architecture-specific input consumed by native release admission.
//! Only the privileged installation's own release key can authorize its successor.
use super::super::{Release, Trust};
use crate::{Envelope, Result};
use base64::{Engine, engine::general_purpose::STANDARD};
use milvago_browser_agent::Timestamp;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::Deserialize;
use std::io::Read;

const HEADER: &str = "X-Milvago-Runtime-Target";
const DOMAIN: &[u8] = b"milvago.macos-runtime-release.v2\0";
const LIMIT: u64 = 16384;

pub(super) fn target() -> Result<&'static str> {
    match std::env::consts::ARCH {
        "aarch64" => Ok("aarch64-apple-darwin"),
        "x86_64" => Ok("x86_64-apple-darwin"),
        _ => Err("unsupported macOS update architecture".into()),
    }
}

#[derive(Deserialize)]
struct Destination {
    schema: u32,
    kind: String,
    platform: String,
    edition: String,
    release: String,
    architectures: Vec<String>,
    expires_at: Timestamp,
    #[serde(default)]
    helpers: RuntimeHelpers,
}

// Only the optional package binding is needed here. Native admission
// independently checks the full, canonical set of signed artifacts.
#[derive(Default, Deserialize)]
struct RuntimeHelpers {
    collector: Option<CollectorBinding>,
}

#[derive(Deserialize)]
struct CollectorBinding {
    package_sha256: String,
}

pub(super) struct Admission {
    pub(super) request: Vec<u8>,
    pub(super) expires: Timestamp,
}

fn admission(raw: &[u8], key: &str, release: &Release, target: &str) -> Result<Admission> {
    if raw.len() as u64 > LIMIT {
        return Err("oversized macOS runtime manifest".into());
    }
    let envelope: Envelope = serde_json::from_slice(raw)?;
    let payload = STANDARD.decode(&envelope.payload)?;
    if payload.is_empty() || payload.len() > 8192 {
        return Err("invalid macOS runtime manifest size".into());
    }
    let public: [u8; 32] = STANDARD
        .decode(key)?
        .try_into()
        .map_err(|_| "invalid release key")?;
    let signature = Signature::from_slice(&STANDARD.decode(&envelope.signature)?)?;
    let mut message = DOMAIN.to_vec();
    message.extend_from_slice(&payload);
    VerifyingKey::from_bytes(&public)?.verify_strict(&message, &signature)?;
    let value: Destination = serde_json::from_slice(&payload)?;
    if value.schema != 2
        || value.kind != "macos-runtime-release"
        || value.platform != "macos"
        || value.edition != release.edition
        || value.release != release.version
        || value.architectures != [target]
        || value.expires_at <= Timestamp::now()
    {
        return Err(
            "macOS runtime manifest does not authorize this release and architecture".into(),
        );
    }
    if let Some(binding) = value.helpers.collector {
        if release.edition != "commercial" || binding.package_sha256 != release.sha256 {
            return Err("macOS runtime does not match the offered package".into());
        }
    }
    let request = serde_json::to_vec(&serde_json::json!({
        "release_manifest":envelope, "release_public_key":key, "schema":1
    }))?;
    Ok(Admission {
        request,
        expires: value.expires_at,
    })
}

#[cfg(target_os = "macos")]
pub(super) fn check_installed(request: &[u8], version: &str, target: &str) -> Result<()> {
    #[cfg(feature = "portable-proxy")]
    return crate::proxy::check_staged_runtime(
        request,
        version,
        target,
        super::assessment::installed_team()?,
    );
    #[cfg(not(feature = "portable-proxy"))]
    {
        let _ = (request, version, target);
        Err("macOS installed release identity unavailable".into())
    }
}

pub(super) fn fetch(
    client: &reqwest::blocking::Client, trust: &Trust, release: &Release, target: &str,
) -> Result<Option<Admission>> {
    let response = trust.get(||Ok(client.clone()), &release.artifact)?
        .header(HEADER, target)
        .timeout(std::time::Duration::from_secs(30))
        .send()?;
    match response.status().as_u16() {
        401 | 403 | 404 | 204 => return Ok(None),
        200 => {}
        _ => return Err("macOS runtime manifest unavailable".into()),
    }
    // Authenticate the outer proof before handing the original envelope to
    // native admission. Both the service and privileged verifier fetch it.
    #[cfg(feature="hybrid-channel")]
    if trust.channel.is_some() {
        let limit=crate::signed_documents::Purpose::Runtime.wire_limit();
        let mut document=Vec::new();
        response.take(limit as u64+1).read_to_end(&mut document)?;
        let env=crate::publisher::runtime(target,&document)?;
        return admission(&serde_json::to_vec(&env)?,&trust.key,release,target).map(Some);
    }
    let mut raw = Vec::new();
    response.take(LIMIT + 1).read_to_end(&mut raw)?;
    admission(&raw, &trust.key, release, target).map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use serde_json::json;

    #[test]
    fn runtime_request_binds_release_key_domain_target_and_expiry() {
        let key = SigningKey::from_bytes(&[52; 32]);
        let public = STANDARD.encode(key.verifying_key().as_bytes());
        let release = Release {
            format: "pkg".into(),
            edition: crate::extension_update::EDITION.into(),
            platform: "macos".into(),
            version: "0.8.23".into(),
            protocol: 2,
            size: 32,
            sha256: "1".repeat(64),
            artifact: "/v2/update/artifact/test".into(),
            rollback_from: vec![],
            expires_at: Timestamp::now() + time::Duration::hours(1),
        };
        let target = "aarch64-apple-darwin";
        let value = json!({"schema":2, "kind":"macos-runtime-release", "edition":release.edition,
            "platform":"macos", "release":release.version, "architectures":[target], "expires_at":release.expires_at});
        let sign = |value: &serde_json::Value, domain: &[u8]| {
            let bytes = serde_json::to_vec(value).unwrap();
            let mut message = domain.to_vec();
            message.extend_from_slice(&bytes);
            serde_json::to_vec(&Envelope {
                payload: STANDARD.encode(bytes),
                signature: STANDARD.encode(key.sign(&message).to_bytes()),
            })
            .unwrap()
        };
        let mut suite = value.clone();
        suite["helpers"] = json!({"collector": {
            "package_sha256": release.sha256, "bundle_sha256": "2".repeat(64)
        }});
        let signed = sign(&suite, DOMAIN);
        assert_eq!(admission(&signed, &public, &release, target).is_ok(), release.edition == "commercial");
        for bad in [json!("3".repeat(64)), json!(false), json!(null)] {
            suite["helpers"]["collector"]["package_sha256"] = bad;
            assert!(admission(&sign(&suite, DOMAIN), &public, &release, target).is_err());
        }
        let raw = sign(&value, DOMAIN);
        assert!(admission(&raw, &public, &release, target).is_ok());
        assert!(admission(&raw, &public, &release, "x86_64-apple-darwin").is_err());
        assert!(admission(&raw, &STANDARD.encode([0u8; 32]), &release, target).is_err());
        assert!(admission(&sign(&value, b""), &public, &release, target).is_err());
        for (name, bad) in [
            ("schema", json!(1)),
            ("edition", json!("other")),
            ("release", json!("0.8.22")),
            ("architectures", json!([target, target])),
            ("kind", json!("macos-installer-source")),
            ("expires_at", json!("2000-01-01T00:00:00Z")),
        ] {
            let mut changed = value.clone();
            changed[name] = bad;
            assert!(admission(&sign(&changed, DOMAIN), &public, &release, target).is_err());
        }
    }
}
