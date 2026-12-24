//! Version 2 document validation. Context and keys must come from trusted local
//! provisioning, never from the envelope or an unsigned HTTP header.
use crate::Result;
use base64::{Engine, engine::general_purpose::STANDARD};
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha384};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    Policy,
    Catalog,
    Release,
    Runtime,
    Extension,
    Anchor,
    Freshness,
}
impl Purpose {
    fn profile(self) -> (&'static str, usize) {
        match self {
            Self::Policy => ("policy", 384 * 1024),
            Self::Catalog => ("catalog", 4 * 1024 * 1024),
            Self::Extension => ("extension", 1024),
            Self::Release => ("release", 32 * 1024),
            Self::Runtime => ("runtime", 16 * 1024),
            Self::Anchor => ("anchor", 32 * 1024),
            Self::Freshness => ("freshness", 1024),
        }
    }

    pub fn wire_limit(self) -> usize {
        self.profile().1 * 2 + 65536
    }
}

pub struct Context<'a> {
    pub edition: &'a str,
    pub organization: &'a str,
    pub scope: &'a str,
    pub revision: u64,
    pub keyset: &'a str,
}

pub trait PostQuantumVerifier {
    fn verify_slh_sha2_256s(&self, message: &[u8], signature: &[u8; 29792]) -> Result<()>;
    fn verify_ml_dsa_87(&self, message: &[u8], signature: &[u8; 4627]) -> Result<()>;
}

pub struct Trust<V> {
    /// Bound to these values when the local trust bundle is provisioned.
    pub organization: String,
    pub edition: String,
    pub keyset: String,
    pub durable: VerifyingKey,
    pub online: VerifyingKey,
    pub pq: V,
}

pub(crate) fn identifier(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}
fn decode(value: &str, max: usize) -> Result<Vec<u8>> {
    if value.is_empty() || value.len() > max.div_ceil(3) * 4 {
        return Err("invalid signed document length".into());
    }
    let bytes = STANDARD.decode(value)?;
    if bytes.len() > max || STANDARD.encode(&bytes) != value {
        return Err("noncanonical signed document".into());
    }
    Ok(bytes)
}
fn canonical<T: serde::de::DeserializeOwned + serde::Serialize>(bytes: &[u8]) -> Result<T> {
    let value = serde_json::from_slice(bytes)?;
    if serde_json::to_vec(&value)? != bytes {
        return Err("noncanonical signed document".into());
    }
    Ok(value)
}

impl<V: PostQuantumVerifier> Trust<V> {
    pub fn artifact(&self, ctx: &Context<'_>, purpose: Purpose, bytes: &[u8]) -> Result<Vec<u8>> {
        if matches!(purpose, Purpose::Policy | Purpose::Freshness) {
            return Err("policy needs a paired attestation".into());
        }
        self.open(ctx, purpose, bytes)
    }

    fn open(&self, ctx: &Context<'_>, purpose: Purpose, bytes: &[u8]) -> Result<Vec<u8>> {
        let (kind, max) = purpose.profile();
        let publisher = matches!(
            purpose,
            Purpose::Release | Purpose::Runtime | Purpose::Anchor | Purpose::Extension
        );
        if ctx.organization != self.organization
            || ctx.edition != self.edition
            || ctx.keyset != self.keyset
            || bytes.len() > purpose.wire_limit()
            || !matches!(ctx.edition, "community" | "commercial")
            || publisher != (ctx.organization == "publisher")
            || ![ctx.organization, ctx.scope, ctx.keyset]
                .into_iter()
                .all(identifier)
        {
            return Err("invalid document context".into());
        }
        let [body, classical, pq]: [String; 3] = canonical(bytes)?;
        let raw = decode(&body, max.div_ceil(3) * 4 + 1024)?;
        let ed = if purpose == Purpose::Freshness {
            &self.online
        } else {
            &self.durable
        };
        ed.verify_strict(&raw, &Signature::from_slice(&decode(&classical, 64)?)?)?;
        let fields: [String; 8] = canonical(&raw)?;
        let revision = ctx.revision.to_string();
        let expected = [
            "milvago/v2",
            kind,
            ctx.edition,
            ctx.organization,
            ctx.scope,
            &revision,
            ctx.keyset,
        ];
        if fields[..7] != expected {
            return Err("document context mismatch".into());
        }
        if purpose == Purpose::Freshness {
            self.pq
                .verify_ml_dsa_87(&raw, decode(&pq, 4627)?.as_slice().try_into()?)?;
        } else {
            self.pq
                .verify_slh_sha2_256s(&raw, decode(&pq, 29792)?.as_slice().try_into()?)?;
        }
        decode(&fields[7], max)
    }

    // Only the combined check authorizes a new network policy. An authenticated
    // configuration has no freshness information of its own.
    pub fn policy(
        &self,
        ctx: &Context<'_>,
        device: &str,
        now: u64,
        document: &[u8],
        proof: &[u8],
    ) -> Result<Vec<u8>> {
        Ok(self.verified_policy(ctx, device, now, document, proof)?.0)
    }
    fn verified_policy(
        &self,
        ctx: &Context<'_>,
        device: &str,
        now: u64,
        document: &[u8],
        proof: &[u8],
    ) -> Result<(Vec<u8>, u64, u64)> {
        if now == 0 || !identifier(device) || document.len() > Purpose::Policy.wire_limit() {
            return Err("invalid policy context".into());
        }
        let (issued, expires) = self.freshness(ctx, device, now, document, proof)?;
        Ok((self.open(ctx, Purpose::Policy, document)?, issued, expires))
    }
    #[cfg(feature = "hybrid-channel")]
    pub(crate) fn short_policy(
        &self,
        ctx: &Context<'_>,
        device: &str,
        now: u64,
        document: &[u8],
        proof: &[u8],
    ) -> Result<()> {
        if !matches!(
            ctx.scope,
            "legacy-browser" | "discovery" | "execution" | "browser-extensions" | "reinstallation"
        ) || ctx.revision == 0
            || (ctx.scope == "reinstallation" && ctx.revision != 5)
            || !identifier(device)
            || document.len() > 256 * 1024
            || now == 0
        {
            return Err("unbound short policy".into());
        }
        self.freshness(ctx, device, now, document, proof)
            .map(|_| ())
    }
    fn freshness(
        &self,
        ctx: &Context<'_>,
        device: &str,
        now: u64,
        document: &[u8],
        proof: &[u8],
    ) -> Result<(u64, u64)> {
        let raw = self.open(ctx, Purpose::Freshness, proof)?;
        let (subject, digest, issued, expires): (String, String, u64, u64) = canonical(&raw)?;
        if subject != device
            || issued == 0
            || issued > now.saturating_add(60)
            || issued.checked_add(900) != Some(expires)
            || expires <= now
            || digest != fingerprint(document)
        {
            return Err("policy attestation rejected".into());
        }
        Ok((issued, expires))
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply {
    revision: u64,
    document: Option<[String; 3]>,
    proof: [String; 3],
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Configuration {
    version: u32,
    revision: u64,
    config: serde_json::Value,
    capabilities: Vec<String>,
}

const MAX_REPLY: usize = 912 * 1024;

// Admission pressure is transient. Do not retry transport errors, other
// service failures, redirects, authorization failures or invalid signatures.
fn policy_retry_delay(
    status: reqwest::StatusCode,
    headers: &reqwest::header::HeaderMap,
    mut body: impl std::io::Read,
    retries: usize,
) -> Option<std::time::Duration> {
    use std::io::Read;
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Pending {
        error: String,
        #[serde(rename = "message")]
        _message: String,
    }
    let base_ms = *[1000u64, 1500, 2000, 2500, 3000].get(retries)?;
    if status != reqwest::StatusCode::SERVICE_UNAVAILABLE {
        return None;
    }
    let mut hints = headers.get_all(reqwest::header::RETRY_AFTER).iter();
    if hints.next().is_some_and(|v| v != "1") || hints.next().is_some() {
        return None;
    }
    let mut raw = Vec::new();
    body.by_ref().take(513).read_to_end(&mut raw).ok()?;
    if raw.len() > 512 || serde_json::from_slice::<Pending>(&raw).ok()?.error != "policy_pending" {
        return None;
    }
    Some(std::time::Duration::from_millis(
        base_ms + rand::random_range(0..=base_ms / 2),
    ))
}

fn fingerprint(document: &[u8]) -> String {
    Sha384::digest(document)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Cache the exact authenticated bytes. The device's persisted revision floor
/// must still be supplied after restart, even if this cache is empty.
#[derive(Clone, Default, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyCache {
    proof: Option<[String; 3]>,
    revision: u64,
    issued: u64,
    document: Vec<u8>,
}
impl PolicyCache {
    #[cfg(feature = "hybrid-channel")]
    pub(crate) fn delivery(&self) -> Result<serde_json::Value> {
        let document: [String; 3] = canonical(&self.document)?;
        let proof = self.proof.as_ref().ok_or("missing policy proof")?;
        Ok(serde_json::json!({"document":document,"proof":proof,"revision":self.revision}))
    }

    pub fn cached<V: PostQuantumVerifier>(
        &self,
        trust: &Trust<V>,
        device: &str,
        minimum: u64,
        now: u64,
    ) -> Result<crate::shadow::ShadowPolicy> {
        let proof = self.proof.as_ref().ok_or("missing policy proof")?;
        let document: [String; 3] = canonical(&self.document)?;
        let body = serde_json::to_vec(
            &serde_json::json!({"revision":self.revision,"document":document,"proof":proof}),
        )?;
        let mut verified = Self::default();
        let policy = verified.accept(trust, device, minimum, now, &body)?;
        if verified.issued != self.issued {
            return Err("cached attestation mismatch".into());
        }
        Ok(policy)
    }
    pub fn refresh<V: PostQuantumVerifier>(
        &mut self,
        client: &crate::agent_channel::AgentClient,
        trust: &Trust<V>,
        device: &str,
        minimum: u64,
    ) -> Result<crate::shadow::ShadowPolicy> {
        self.refresh_bounded(client, trust, device, minimum, &|| {
            Ok(std::time::Duration::from_secs(20))
        })
    }
    pub(crate) fn refresh_bounded<V: PostQuantumVerifier>(
        &mut self,
        client: &crate::agent_channel::AgentClient,
        trust: &Trust<V>,
        device: &str,
        minimum: u64,
        remaining: &impl Fn() -> Result<std::time::Duration>,
    ) -> Result<crate::shadow::ShadowPolicy> {
        use std::io::Read;
        use std::time::{Duration, Instant};
        // One deadline for the entire operation, including the cold signing
        // queue. The caller can impose a shorter provisioning deadline.
        let started = Instant::now();
        let limit = remaining()?.min(Duration::from_secs(if self.document.is_empty() {
            20
        } else {
            8
        }));
        let budget = || -> Result<Duration> {
            let left = remaining()?.min(limit.saturating_sub(started.elapsed()));
            if left.is_zero() {
                return Err("policy deadline expired".into());
            }
            Ok(left)
        };
        let digest = (!self.document.is_empty()).then(|| fingerprint(&self.document));
        let mut retries = 0;
        let response = loop {
            let mut req = client
                .request(reqwest::Method::GET, "/v5/policy")?
                .header("X-Milvago-Native-Services", "1");
            if let Some(value) = &digest {
                req = req.header("X-Milvago-Policy-Digest", value);
            }
            let mut response = req.timeout(budget()?).send()?;
            let Err(error) = response.error_for_status_ref() else {
                break response;
            };
            // Preserve reqwest's status error, especially for revocation.
            let status = response.status();
            let headers = response.headers().clone();
            let Some(delay) = policy_retry_delay(status, &headers, &mut response, retries) else {
                return Err(error.into());
            };
            drop(response);
            if delay >= budget()? {
                return Err(error.into());
            }
            retries += 1;
            std::thread::sleep(delay);
        };
        if response.status() != reqwest::StatusCode::OK {
            return Err("unexpected policy response".into());
        }
        let mut body = Vec::new();
        response.take(MAX_REPLY as u64 + 1).read_to_end(&mut body)?;
        budget()?;
        self.accept(
            trust,
            device,
            minimum,
            milvago_browser_agent::Timestamp::now()
                .timestamp()
                .try_into()?,
            &body,
        )
    }
    pub fn accept<V: PostQuantumVerifier>(
        &mut self,
        trust: &Trust<V>,
        device: &str,
        minimum: u64,
        now: u64,
        body: &[u8],
    ) -> Result<crate::shadow::ShadowPolicy> {
        if body.len() > MAX_REPLY {
            return Err("policy reply exceeds limit".into());
        }
        let response: Reply = serde_json::from_slice(body)?;
        if response.revision < minimum.max(self.revision) || response.revision == 0 {
            return Err("policy revision refused".into());
        }
        let ctx = Context {
            organization: &trust.organization,
            edition: &trust.edition,
            scope: "endpoint",
            revision: response.revision,
            keyset: &trust.keyset,
        };
        let candidate = response
            .document
            .map(|doc| serde_json::to_vec(&doc))
            .transpose()?;
        let document = candidate.as_deref().unwrap_or(&self.document);
        if document.is_empty() || (response.revision == self.revision && document != self.document)
        {
            return Err("policy cache mismatch".into());
        }
        let (raw, issued, expires) = trust.verified_policy(
            &ctx,
            device,
            now,
            document,
            &serde_json::to_vec(&response.proof)?,
        )?;
        let cfg: Configuration = serde_json::from_slice(&raw)?;
        if cfg.version != 5
            || cfg.revision != ctx.revision
            || issued < self.issued
            || cfg.config["dlp_context"]["device_id"] != device
            || cfg.config["dlp_context"]["organization_id"] != ctx.organization
        {
            return Err("policy subject mismatch".into());
        }
        let policy = crate::shadow::validate_configuration(crate::shadow::ShadowPolicy {
            version: 5,
            revision: ctx.revision,
            capabilities: cfg.capabilities,
            config: cfg.config,
            issued_at: milvago_browser_agent::Timestamp::from_unix(issued.try_into()?, 0)
                .ok_or("invalid issuance")?,
            expires_at: milvago_browser_agent::Timestamp::from_unix(expires.try_into()?, 0)
                .ok_or("invalid expiry")?,
        })?;
        self.proof = Some(response.proof);
        self.issued = issued;
        self.revision = ctx.revision;
        if let Some(new) = candidate {
            self.document = new;
        }
        Ok(policy)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    #[test]
    fn only_retry_bounded_policy_queue_responses() {
        use reqwest::{
            StatusCode,
            header::{HeaderMap, RETRY_AFTER},
        };
        let mut headers = HeaderMap::new();
        let pending = br#"{"error":"policy_pending","message":"wait"}"#.as_slice();
        let busy = StatusCode::SERVICE_UNAVAILABLE;
        for (retry, base) in [1000u128, 1500, 2000, 2500, 3000].into_iter().enumerate() {
            let delay = policy_retry_delay(busy, &headers, pending, retry).unwrap();
            assert!((base..=base + base / 2).contains(&delay.as_millis()));
        }
        assert!(policy_retry_delay(busy, &headers, pending, 5).is_none());
        for code in [200, 307, 400, 401, 403, 429, 500, 502, 504] {
            assert!(
                policy_retry_delay(StatusCode::from_u16(code).unwrap(), &headers, pending, 0)
                    .is_none()
            );
        }
        let mut oversized = pending.to_vec();
        oversized.resize(513, b' ');
        for invalid in [
            oversized.as_slice(),
            b"\x89PNG\r\n",
            br#"{"error":"storage_not_ready","message":"wait"}"#,
            br#"{"error":"policy_pending","message":null}"#,
            br#"{"error":"policy_pending","error":"policy_pending","message":"wait"}"#,
            br#"{"error":"policy_pending","message":"wait","extra":0}"#,
        ] {
            assert!(policy_retry_delay(busy, &headers, invalid, 0).is_none());
        }
        headers.insert(RETRY_AFTER, "3600".parse().unwrap());
        assert!(policy_retry_delay(busy, &headers, pending, 0).is_none());
        headers.insert(RETRY_AFTER, "1".parse().unwrap());
        assert!(policy_retry_delay(busy, &headers, pending, 0).is_some());
        headers.append(RETRY_AFTER, "1".parse().unwrap());
        assert!(policy_retry_delay(busy, &headers, pending, 0).is_none());
    }

    struct Reject;
    impl PostQuantumVerifier for Reject {
        fn verify_slh_sha2_256s(&self, _: &[u8], _: &[u8; 29792]) -> Result<()> {
            Err("SLH refused".into())
        }
        fn verify_ml_dsa_87(&self, _: &[u8], _: &[u8; 4627]) -> Result<()> {
            Err("ML refused".into())
        }
    }
    #[test]
    fn ed25519_alone_cannot_authorize_policy() {
        let key = SigningKey::from_bytes(&[24; 32]);
        let trust = Trust {
            organization: "org".into(),
            edition: "community".into(),
            keyset: "v1".into(),
            durable: key.verifying_key(),
            online: key.verifying_key(),
            pq: Reject,
        };
        let ctx = Context {
            edition: "community",
            organization: "org",
            scope: "web",
            revision: 7,
            keyset: "v1",
        };
        let body = serde_json::to_vec(&[
            "milvago/v2",
            "policy",
            "community",
            "org",
            "web",
            "7",
            "v1",
            "e30=",
        ])
        .unwrap();
        let signed = |pq: &[u8]| {
            serde_json::to_vec(&[
                STANDARD.encode(&body),
                STANDARD.encode(key.sign(&body).to_bytes()),
                STANDARD.encode(pq),
            ])
            .unwrap()
        };
        let wire = signed(&[0; 29792]);
        assert_eq!(
            trust
                .open(&ctx, Purpose::Policy, &wire)
                .unwrap_err()
                .to_string(),
            "SLH refused"
        );
        assert!(
            trust
                .open(&ctx, Purpose::Policy, &signed(&[0; 29791]))
                .is_err()
        );
        assert!(trust.open(&ctx, Purpose::Catalog, &wire).is_err());
        assert!(
            trust
                .open(&ctx, Purpose::Policy, &[wire.as_slice(), b" "].concat())
                .is_err()
        );
        for malformed in [b"null".as_slice(), b"[]", b"\x89PNG", b"[1,2,3]"] {
            assert!(trust.open(&ctx, Purpose::Policy, malformed).is_err());
        }
        assert_eq!(Purpose::Anchor.wire_limit(), 128 * 1024);
    }
}
