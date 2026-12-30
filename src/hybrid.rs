//! A provisioned server and tenant. Never infer these trust anchors from a reply.
use crate::{
    Result,
    agent_channel::{AgentClient, DeviceIdentity},
    policy_keys::PolicyKeys,
    signed_documents::Trust,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use ed25519_dalek::VerifyingKey;
use reqwest::{Method, StatusCode, Url};
use rustls::{crypto::aws_lc_rs::default_provider, pki_types::PrivatePkcs8KeyDer};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};
#[path = "first_contact.rs"]
mod first_contact;
pub use first_contact::FirstContact;
pub(crate) use first_contact::PIN;
#[path = "maintenance_command.rs"]
mod maintenance_command;
pub use maintenance_command::run_maintenance;
#[path = "server_root.rs"]
mod server_root;
pub use server_root::rotate_server_root;
pub(crate) use server_root::ServerRootChange;
#[path = "machine_identity.rs"]
mod machine;
#[cfg(any(target_os = "macos", test))]
pub(crate) use machine::KeychainFailure;
#[path = "certificate_recovery.rs"]
mod recovery;
#[cfg(all(feature = "portable-proxy", any(target_os = "macos", all(test, unix))))]
#[path = "retained_identity.rs"]
pub(crate) mod retained;
#[cfg(debug_assertions)]
pub use machine::use_ephemeral_probe_key;
pub use recovery::{finish_recovery, request_recovery};

fn device_context(org: &str, device: &str, cert: &str) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec(&(
        "milvago/device-key/v1",
        EDITION,
        org,
        device,
        crate::sha256_hex(cert),
    ))?)
}

#[derive(Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    enrollment: String,
    operational: String,
    anchor: String,
    edition: String,
    organization: String,
    keyset: String,
    durable: String,
    online: String,
    slh: String,
    ml: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    device: String,
    organization: String,
    certificate: String,
    wrapped_key: Vec<u8>,
}
impl Identity {
    fn expires(&self) -> Result<i64> {
        let der = STANDARD.decode(&self.certificate)?;
        let (rest, cert) =
            x509_parser::parse_x509_certificate(&der).map_err(|_| "invalid device certificate")?;
        if !rest.is_empty() {
            return Err("unexpected certificate data".into());
        }
        let validity = cert.validity();
        Ok(validity.not_after.timestamp())
    }
}
impl Drop for Identity {
    fn drop(&mut self) {
        self.wrapped_key.zeroize();
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Issued {
    device_id: String,
    organization_id: String,
    certificate: String,
}

fn fixed<const N: usize>(encoded: &str) -> Result<[u8; N]> {
    STANDARD
        .decode(encoded)?
        .try_into()
        .map_err(|_| "invalid pinned key".into())
}

impl Profile {
    pub fn trust(&self) -> Result<Trust<PolicyKeys>> {
        let durable = VerifyingKey::from_bytes(&fixed(&self.durable)?)?;
        let online = VerifyingKey::from_bytes(&fixed(&self.online)?)?;
        if online == durable
            || online.is_weak()
            || durable.is_weak()
            || !matches!(self.edition.as_str(), "community" | "commercial")
            || uuid::Uuid::parse_str(&self.organization)?.to_string() != self.organization
            || !crate::signed_documents::identifier(&self.keyset)
            || crate::trusted_url(&self.enrollment)?.origin()
                == crate::trusted_url(&self.operational)?.origin()
            || !self.enrollment.starts_with("https://")
            || !self.operational.starts_with("https://")
        {
            return Err("invalid hybrid profile".into());
        }
        Ok(Trust {
            organization: self.organization.clone(),
            edition: self.edition.clone(),
            keyset: self.keyset.clone(),
            durable,
            online,
            pq: PolicyKeys::from_raw(&fixed(&self.slh)?, fixed(&self.ml)?)?,
        })
    }

    pub fn client(
        &self,
        device: &str,
        identity: &Identity,
        proxy: Option<Url>,
    ) -> Result<AgentClient> {
        if identity.device != device || identity.organization != self.organization {
            return Err("wrong local certificate binding".into());
        }
        AgentClient::new(
            &self.operational,
            default_provider(),
            STANDARD.decode(&self.anchor)?.into(),
            DeviceIdentity {
                certificate: STANDARD.decode(&identity.certificate)?.into(),
                key: PrivatePkcs8KeyDer::from(machine::open(
                    &identity.wrapped_key,
                    &device_context(&identity.organization, device, &identity.certificate)?,
                )?)
                .into(),
            },
            proxy,
        )
    }

    pub fn stage(
        &self,
        device: &str,
        previous: Credential<'_>,
        proxy: Option<Url>,
    ) -> Result<Identity> {
        self.stage_bounded(device, previous, proxy, &|| {
            Ok(std::time::Duration::from_secs(8))
        })
    }
    fn stage_bounded(
        &self,
        device: &str,
        previous: Credential<'_>,
        proxy: Option<Url>,
        remaining: &impl Fn() -> Result<std::time::Duration>,
    ) -> Result<Identity> {
        self.trust()?;
        if uuid::Uuid::parse_str(device)?.to_string() != device {
            return Err("invalid device".into());
        }
        let path = "/v5/certificates";
        let request = match previous {
            Credential::Enrollment(bearer) => {
                if bearer.len() != 43
                    || !bearer
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                {
                    return Err("invalid device credential".into());
                }
                AgentClient::bootstrap(
                    &self.enrollment,
                    STANDARD.decode(&self.anchor)?.into(),
                    proxy,
                )?
                .request(Method::POST, path)?
                .bearer_auth(bearer)
            }
            Credential::Renew(current) => self
                .client(device, current, proxy)?
                .request(Method::POST, path)?,
        };
        let key = Zeroizing::new(rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_87)?);
        let mut params = rcgen::CertificateParams::default();
        params.distinguished_name = rcgen::DistinguishedName::new();
        let csr = params.serialize_request(&*key)?;
        let response = request
            .json(&serde_json::json!({"csr":STANDARD.encode(csr.der().as_ref())}))
            .timeout(remaining()?.min(std::time::Duration::from_secs(8)))
            .send()?
            .error_for_status()?;
        if response.status() != StatusCode::CREATED {
            return Err("unexpected certificate response".into());
        }
        let issued: Issued = crate::bounded_json(response, 32768)?;
        if issued.device_id != device || issued.organization_id != self.organization {
            return Err("unexpected certificate subject".into());
        }
        let secret = key.serialized_der();
        let wrapped_key = machine::seal(
            secret,
            &device_context(&self.organization, device, &issued.certificate)?,
        )?;
        let identity = Identity {
            device: device.into(),
            organization: self.organization.clone(),
            certificate: issued.certificate,
            wrapped_key,
        };
        // rustls checks the key against the returned leaf before persistence.
        self.client(device, &identity, None)?;
        let lifetime = identity
            .expires()?
            .saturating_sub(milvago_browser_agent::Timestamp::now().timestamp());
        if !(7 * 86400..=31 * 86400).contains(&lifetime) {
            return Err("unexpected certificate lifetime".into());
        }
        Ok(identity)
    }

    /// The caller must persist the pending key before switching the server pin.
    /// A lost acknowledgement is recoverable by repeating this operation.
    pub fn activate(
        &self,
        device: &str,
        pending: &Identity,
        proxy: Option<Url>,
    ) -> Result<AgentClient> {
        self.activate_bounded(device, pending, proxy, &|| {
            Ok(std::time::Duration::from_secs(8))
        })
    }
    fn activate_bounded(
        &self,
        device: &str,
        pending: &Identity,
        proxy: Option<Url>,
        remaining: &impl Fn() -> Result<std::time::Duration>,
    ) -> Result<AgentClient> {
        let client = self.client(device, pending, proxy)?;
        let response = client
            .request(Method::POST, "/v5/certificates/activate")?
            .json(&serde_json::json!({"organization_id":self.organization,"device_id":device}))
            .timeout(remaining()?.min(std::time::Duration::from_secs(8)))
            .send()?
            .error_for_status()?;
        if response.status() != StatusCode::NO_CONTENT {
            return Err("unexpected activation response".into());
        }
        Ok(client)
    }
}

pub enum Credential<'a> {
    Enrollment(&'a str),
    Renew(&'a Identity),
}

use crate::{State, Store, shadow::ShadowPolicy, signed_documents::PolicyCache};
use std::path::Path;

/// Stored only in the authenticated, encrypted agent state.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    profile: Profile,
    signed_profile: crate::Envelope,
    upgrade_credential: Option<String>,
    current: Option<Identity>,
    pending: Option<Identity>,
    proxy: Option<String>,
    cache: PolicyCache,
    #[serde(default)]
    pub(crate) catalog_proof: Option<[String; 3]>,
    #[serde(default)]
    pub(crate) legacy_proof: Option<[String; 3]>,
    #[serde(default)]
    retired: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    retired_roots: Vec<String>,
    journal_id: String,
    #[serde(default)]
    renewal_after: i64,
    #[serde(default)]
    recovery: Option<recovery::Recovery>,
}

pub(crate) fn journal_id(credential: &str) -> String {
    use sha2::{Digest, Sha384};
    let mut hash = Sha384::new();
    hash.update(b"milvago/journal/v1\0");
    hash.update(credential.as_bytes());
    format!("journal-v1:{}", STANDARD.encode(hash.finalize()))
}

impl Binding {
    pub(crate) fn journal_id(&self) -> &str {
        &self.journal_id
    }
    fn proxy(&self) -> Result<Option<Url>> {
        Ok(self.proxy.as_ref().map(|p| Url::parse(p)).transpose()?)
    }
    pub(crate) fn client(&self, state: &State) -> Result<AgentClient> {
        validate_binding(state)?;
        self.profile.client(
            &state.device_id,
            self.current.as_ref().ok_or("pending certificate")?,
            self.proxy()?,
        )
    }
    pub(crate) fn privileged_client(&self, state: &State) -> Result<AgentClient> {
        validate_binding(state)?;
        // A privileged applier must never inherit an agent-writable proxy.
        self.profile.client(
            &state.device_id,
            self.current.as_ref().ok_or("missing current certificate")?,
            None,
        )
    }
    pub(crate) fn cached(&self, state: &State) -> Result<ShadowPolicy> {
        validate_binding(state)?;
        self.cache.cached(
            &self.profile.trust()?,
            &state.device_id,
            state.shadow_revision,
            milvago_browser_agent::Timestamp::now().timestamp().try_into()?,
        )
    }
    #[cfg(feature = "portable-proxy")]
    pub(crate) fn evidence(&self) -> Result<[u8; 32]> {
        use sha2::{Digest, Sha256};
        let raw = serde_json::to_vec(&(
            &self.signed_profile,
            &self.profile,
            &self.cache,
            &self.catalog_proof,
        ))?;
        Ok(Sha256::digest(&raw).into())
    }
    pub(crate) fn verify_catalog(
        &self,
        revision: u64,
        envelope: &crate::Envelope,
        proof: &[String; 3],
    ) -> Result<()> {
        verify_catalog_document(&self.profile, revision, envelope, proof)
    }
    pub(crate) fn browser_source(&self, state: &State) -> Result<serde_json::Value> {
        // Only public material crosses the broker boundary. Never serialize
        // Binding itself, even when the recipient runs with higher privileges.
        Ok(
            serde_json::json!({"hybrid":self.cache.delivery()?,"profile":self.signed_profile,"device":state.device_id,"catalog_proof":self.catalog_proof}),
        )
    }
    pub(crate) fn clear_policy(&mut self) {
        self.catalog_proof = None;
        self.legacy_proof = None;
        self.cache = PolicyCache::default();
    }
    pub(crate) fn merge_policy(&mut self, snapshot: &mut Self) {
        self.cache = std::mem::take(&mut snapshot.cache);
    }
}

// Revalidate the provisioned keys against the installation anchor on disk
// reads. The short enrollment window is checked only at first acceptance.
fn verified_profile(snapshot: &State, signed: &crate::Envelope, initial: bool) -> Result<Profile> {
    verified_profile_for(snapshot, signed, initial, None)
}

fn verified_profile_for(
    snapshot: &State,
    signed: &crate::Envelope,
    initial: bool,
    change: Option<&ServerRootChange>,
) -> Result<Profile> {
    if signed.payload.len() > 65536 {
        return Err("profile exceeds limit".into());
    }
    let key = VerifyingKey::from_bytes(&fixed(&snapshot.public_key)?)?;
    let raw = STANDARD.decode(&signed.payload)?;
    key.verify_strict(
        &raw,
        &ed25519_dalek::Signature::from_bytes(&fixed(&signed.signature)?),
    )?;
    let (purpose, device, issued, profile): (String, String, i64, Profile) =
        serde_json::from_slice(&raw)?;
    let now = milvago_browser_agent::Timestamp::now().timestamp();
    if purpose != "milvago/channel/v1"
        || device != snapshot.device_id
        || (initial && !(now - 300..=now + 60).contains(&issued))
        || profile.edition != EDITION
    {
        return Err("migration profile rejected".into());
    }
    // A replacement build pins the successor. Authenticate the old signed
    // state, but match the bootstrap against the independently selected
    // successor before opening a socket. Ordinary loads stay exact.
    let proposed = change.map(|c| c.proposed(&profile)).transpose()?;
    if let Some(raw) = PIN {
        FirstContact::parse(raw)?.check(snapshot, proposed.as_ref().unwrap_or(&profile))?;
    }
    Ok(profile)
}
pub(crate) fn validate_binding(state: &State) -> Result<()> {
    validate_binding_for(state, None)
}

pub(crate) fn validate_binding_for(state: &State, change: Option<&ServerRootChange>) -> Result<()> {
    if state.credential.starts_with("mtls-v1:") != state.hybrid.is_some() {
        return Err("certificate state missing".into());
    }
    if let Some(b) = &state.hybrid {
        if verified_profile_for(state, &b.signed_profile, false, change)? != b.profile
            || state.shadow_policy.is_some()
            || !b.journal_id.starts_with("journal-v1:")
        {
            return Err("untrusted installation profile".into());
        }
        if b.current.is_none() && b.pending.is_none() {
            return Err("empty certificate state".into());
        }
        for id in b.current.iter().chain(&b.pending) {
            if id.device != state.device_id || id.organization != b.profile.organization {
                return Err("certificate binding changed".into());
            }
        }
    }
    Ok(())
}

pub(crate) fn refresh(state: &mut State) -> Result<ShadowPolicy> {
    refresh_bounded(state, &|| Ok(std::time::Duration::from_secs(20)))
}

fn refresh_bounded(
    state: &mut State,
    remaining: &impl Fn() -> Result<std::time::Duration>,
) -> Result<ShadowPolicy> {
    let b = state.hybrid.as_ref().ok_or("missing identity")?;
    let client = b.client(state)?;
    let trust = b.profile.trust()?;
    let result = state
        .hybrid
        .as_mut()
        .ok_or("missing identity")?
        .cache
        .refresh_bounded(
            &client,
            &trust,
            &state.device_id,
            state.shadow_revision,
            remaining,
        );
    match result {
        Ok(p) => {
            state.shadow_revision = p.revision;
            crate::shadow::discard_unpermitted(state);
            Ok(p)
        }
        Err(e) => {
            if e.downcast_ref::<reqwest::Error>()
                .and_then(|e| e.status())
                .is_some_and(|s| matches!(s.as_u16(), 401 | 403))
            {
                crate::shadow::revoke_authorization(state);
            }
            Err(e)
        }
    }
}

/// Profile and proxy must be supplied by trusted local provisioning. The
/// deployment token is never a certificate enrollment credential.
fn stage_upgrade(
    home: &Path,
    snapshot: &State,
    profile: Profile,
    signed_profile: crate::Envelope,
    proxy: Option<Url>,
) -> Result<()> {
    if snapshot.hybrid.is_some() || snapshot.credential.is_empty() {
        return Err("upgrade requires existing enrollment".into());
    }
    let new = profile.stage(
        &snapshot.device_id,
        Credential::Enrollment(&snapshot.credential),
        proxy.clone(),
    )?;
    let store = Store::open(home)?;
    let mut current = store.load()?;
    same_installation(&current, &snapshot)?;
    bind_pending(&mut current, profile, signed_profile, new, proxy);
    store.save(&current)
}

fn bind_pending(
    current: &mut State,
    profile: Profile,
    signed_profile: crate::Envelope,
    new: Identity,
    proxy: Option<Url>,
) {
    current.hybrid = Some(Binding {
        profile,
        signed_profile,
        upgrade_credential: Some(current.credential.clone()),
        current: None,
        pending: Some(new),
        proxy: proxy.map(|p| p.to_string()),
        cache: PolicyCache::default(),
        catalog_proof: None,
        legacy_proof: None,
        retired: Vec::new(),
        retired_roots: Vec::new(),
        journal_id: journal_id(&current.credential),
        renewal_after: 0,
        recovery: None,
    });
    // A non-secret generation marker fences old network results. It must not
    // have the shape of an accepted bearer.
    current.credential.zeroize();
    current.credential = format!("mtls-v1:{}", uuid::Uuid::new_v4());
    current.shadow_policy = None;
    current.detection.envelope = None;
    current.detection.attempted_at = None;
    current.policy = None;
    current.shadow_online = false;
}

fn same_installation(current: &State, snapshot: &State) -> Result<()> {
    if current.credential != snapshot.credential
        || current.device_id != snapshot.device_id
        || current.server_url != snapshot.server_url
        || current.public_key != snapshot.public_key
        || current.authorization_generation != snapshot.authorization_generation
    {
        return Err("installation changed during certificate operation".into());
    }
    Ok(())
}

fn renewal_due(expiry: i64, now: i64, retry: i64) -> bool {
    expiry > now
        && expiry.saturating_sub(now) <= 7 * 86400
        && (retry <= now || retry.saturating_sub(now) > 3600)
}

/// Reserve one attempt per hour under the state lock. The current credential
/// remains usable if staging failed. An activation must always be reconciled
/// before polling with the potentially retired old certificate.
pub fn maintain(home: &Path) -> Result<()> {
    {
        let store = Store::open(home)?;
        let mut state = store.load()?;
        let Some(binding) = state.hybrid.as_mut() else {
            if PIN.is_some() && !state.credential.is_empty() {
                drop(store);
                return upgrade(home);
            }
            return Ok(());
        };
        if binding.recovery.as_ref().is_some_and(|r| !r.activating) {
            return Ok(());
        }
        if binding.pending.is_none() {
            let expiry = binding
                .current
                .as_ref()
                .ok_or("missing device certificate")?
                .expires()?;
            let now = milvago_browser_agent::Timestamp::now().timestamp();
            if !renewal_due(expiry, now, binding.renewal_after) {
                return Ok(());
            }
            binding.renewal_after = now + 3600;
            store.save(&state)?;
            drop(store);
            if stage_renewal(home).is_err() {
                crate::log::info("certificate renewal deferred until next retry");
            }
        }
    }
    resume_activation(home)
}

// Call only on the payload of an already authenticated profile.
fn profile_time(payload: &str) -> Result<i64> {
    let (_, _, issued, _): (String, String, i64, serde::de::IgnoredAny) =
        serde_json::from_slice(&STANDARD.decode(payload)?)?;
    Ok(issued)
}
fn check_successor(old: &Profile, previous: i64, profile: &Profile, issued: i64) -> Result<()> {
    if profile.keyset == old.keyset
        || issued <= previous
        || profile.organization != old.organization
        || profile.anchor != old.anchor
        || profile.enrollment != old.enrollment
        || profile.operational != old.operational
        || [&profile.durable, &profile.online]
            .iter()
            .any(|k| **k == old.online || **k == old.durable)
        || profile.slh == old.slh
        || profile.ml == old.ml
    {
        return Err("policy key transition refused".into());
    }
    Ok(())
}

/// Change only the policy signing keys. The administrator supplies the old
/// and new labels independently. The authenticated channel and organization
/// key must still agree. A label cannot be reactivated after removal.
pub fn rotate_policy_keys(home: &Path, previous: &str, next: &str) -> Result<()> {
    let snapshot = Store::open(home)?.load()?;
    let b = snapshot.hybrid.as_ref().ok_or("missing hybrid identity")?;
    if b.pending.is_some()
        || b.recovery.is_some()
        || !crate::signed_documents::identifier(next)
        || previous != b.profile.keyset
        || next == previous
        || b.retired.len() >= 256
        || b.retired.iter().any(|label| label == next)
    {
        return Err("invalid policy key transition".into());
    }
    let response = b
        .client(&snapshot)?
        .request(Method::GET, "/v5/profile")?
        .send()?
        .error_for_status()?;
    if response.status() != StatusCode::OK {
        return Err("unexpected rotation response".into());
    }
    let signed: crate::Envelope = crate::bounded_json(response, 65536)?;
    let profile = verified_profile(&snapshot, &signed, true)?;
    let old = &b.profile;
    profile.trust()?;
    if profile.keyset != next {
        return Err("unrequested policy keyset".into());
    }
    check_successor(
        old,
        profile_time(&b.signed_profile.payload)?,
        &profile,
        profile_time(&signed.payload)?,
    )?;
    let store = Store::open(home)?;
    let mut current = store.load()?;
    same_installation(&current, &snapshot)?;
    let live = current.hybrid.as_mut().ok_or("missing hybrid identity")?;
    if live.recovery.is_some()
        || live.pending.is_some()
        || live.profile != *old
        || live.retired != b.retired
    {
        return Err("key transition superseded".into());
    }
    live.retired.push(previous.into());
    live.profile = profile;
    live.signed_profile = signed;
    // Retain revision floors and the certificate. While authorization is
    // absent, the usual privacy rules strip sensitive queued content.
    current.credential = format!("mtls-v1:{}", uuid::Uuid::new_v4());
    current.shadow_synced_at = None;
    current.detection.envelope = None;
    current.detection.attempted_at = None;
    crate::shadow::revoke_authorization(&mut current);
    store.save(&current)
}

pub fn stage_renewal(home: &Path) -> Result<()> {
    let snapshot = Store::open(home)?.load()?;
    let b = snapshot.hybrid.as_ref().ok_or("missing hybrid profile")?;
    if b.recovery.is_some() {
        return Err("certificate recovery in progress".into());
    }
    if b.pending.is_some() {
        return Err("activation already pending".into());
    }
    let next = b.profile.stage(
        &snapshot.device_id,
        Credential::Renew(b.current.as_ref().ok_or("missing active certificate")?),
        b.proxy()?,
    )?;
    let store = Store::open(home)?;
    let mut current = store.load()?;
    same_installation(&current, &snapshot)?;
    current
        .hybrid
        .as_mut()
        .ok_or("missing hybrid profile")?
        .pending = Some(next);
    current.credential = format!("mtls-v1:{}", uuid::Uuid::new_v4());
    store.save(&current)
}

pub fn resume_activation(home: &Path) -> Result<()> {
    let snapshot = Store::open(home)?.load()?;
    let Some(b) = &snapshot.hybrid else {
        return Ok(());
    };
    // A prior renewal may already be staged when the machine key is lost.
    // Leave it intact until the operator supplies a replacement or cancels.
    if b.recovery.as_ref().is_some_and(|r| !r.activating) {
        return Err("waiting for certificate recovery".into());
    }
    let Some(pending) = &b.pending else {
        return Ok(());
    };
    if let Err(err) = b.profile.activate(&snapshot.device_id, pending, b.proxy()?) {
        if err
            .downcast_ref::<reqwest::Error>()
            .and_then(|e| e.status())
            != Some(StatusCode::UNAUTHORIZED)
        {
            return Err(err);
        }
        if b.recovery.is_some() {
            // The old identity is suspended after approval. Re-authorize
            // the same CSR out of band instead of renewing with that identity.
            let store = Store::open(home)?;
            let mut current = store.load()?;
            same_installation(&current, &snapshot)?;
            let live = current.hybrid.as_mut().ok_or("missing hybrid identity")?;
            live.recovery
                .as_mut()
                .ok_or("missing recovery request")?
                .activating = false;
            live.pending = None;
            current.credential = format!("mtls-v1:{}", uuid::Uuid::new_v4());
            store.save(&current)?;
            return Err("recovery activation refused, request a fresh approval".into());
        }
        // A staged pin can expire during an outage. Only the still-authorized
        // previous identity can obtain another one, never an old deployment token.
        let previous = match (&b.current, &b.upgrade_credential) {
            (Some(current), None) => Credential::Renew(current),
            (None, Some(old)) => Credential::Enrollment(old),
            _ => return Err("invalid activation recovery state".into()),
        };
        let next = b.profile.stage(&snapshot.device_id, previous, b.proxy()?)?;
        let store = Store::open(home)?;
        let mut current = store.load()?;
        same_installation(&current, &snapshot)?;
        current
            .hybrid
            .as_mut()
            .ok_or("missing hybrid profile")?
            .pending = Some(next);
        current.credential = format!("mtls-v1:{}", uuid::Uuid::new_v4());
        store.save(&current)?;
        return Err("replacement certificate pending activation".into());
    }
    let store = Store::open(home)?;
    let mut current = store.load()?;
    same_installation(&current, &snapshot)?;
    finish_activation(&mut current)?;
    store.save(&current)
}

fn finish_activation(current: &mut State) -> Result<()> {
    let binding = current.hybrid.as_mut().ok_or("missing hybrid profile")?;
    let next = binding.pending.take().ok_or("missing staged certificate")?;
    if let Some(mut old) = binding.upgrade_credential.take() {
        old.zeroize();
    }
    binding.current = Some(next);
    binding.recovery = None;
    current.credential = format!("mtls-v1:{}", uuid::Uuid::new_v4());
    Ok(())
}

/// Resolve a short-lived migration profile using the current authenticated
/// origin. The returned host is used only after verification of the signed body.
pub fn upgrade(home: &Path) -> Result<()> {
    let snapshot = Store::open(home)?.load()?;
    if snapshot.hybrid.is_some() {
        return resume_activation(home);
    }
    if crate::trusted_url(&snapshot.server_url)?.scheme() != "https"
        || snapshot.credential.len() != 43
    {
        return Err("HTTPS enrollment required".into());
    }
    let proxy = crate::config::current().proxy.transpose()?;
    if let Some(raw) = PIN {
        let signed = FirstContact::parse(raw)?.fetch(&snapshot, proxy.clone())?;
        stage_signed(home, &snapshot, signed, proxy)?;
        return resume_activation(home);
    }
    let response = crate::device_request(&snapshot, Method::GET, "/v5/profile")?
        .send()?
        .error_for_status()?;
    if response.status() != StatusCode::OK {
        return Err("unexpected migration response".into());
    }
    let signed: crate::Envelope = crate::bounded_json(response, 65536)?;
    stage_signed(home, &snapshot, signed, proxy)?;
    resume_activation(home)
}

pub fn stage_signed(
    home: &Path,
    snapshot: &State,
    signed: crate::Envelope,
    proxy: Option<Url>,
) -> Result<()> {
    let profile = verified_profile(snapshot, &signed, true)?;
    let current = Store::open(home)?.load()?;
    same_installation(&current, snapshot)?;
    stage_upgrade(home, snapshot, profile, signed, proxy)
}

pub(crate) const EDITION: &str = "community";

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn device_identity_uses_the_compiled_package_edition() {
        let context = device_context("org", "device", "certificate").unwrap();
        let fields: serde_json::Value = serde_json::from_slice(&context).unwrap();
        assert_eq!(fields[1], crate::extension_update::EDITION);
        assert_eq!(EDITION, crate::extension_update::EDITION);
    }

    #[test]
    fn successor_requires_new_keys_and_preserves_every_transport_anchor() {
        let profile = |label: &str| Profile {
            enrollment: "https://setup.invalid".into(),
            operational: "https://devices.invalid".into(),
            anchor: "authority".into(),
            edition: EDITION.into(),
            organization: "synthetic".into(),
            keyset: label.into(),
            durable: format!("{label}-durable"),
            online: format!("{label}-online"),
            slh: format!("{label}-slh"),
            ml: format!("{label}-ml"),
        };
        let old = profile("first");
        assert!(check_successor(&old, 10, &profile("second"), 11).is_ok());
        for stamp in [0, 9, 10] {
            assert!(check_successor(&old, 10, &profile("second"), stamp).is_err());
        }
        for field in [
            "organization",
            "anchor",
            "enrollment",
            "operational",
            "keyset",
            "durable",
            "online",
            "slh",
            "ml",
        ] {
            let mut changed = serde_json::to_value(profile("second")).unwrap();
            changed[field] = if matches!(
                field,
                "organization" | "anchor" | "enrollment" | "operational"
            ) {
                serde_json::json!("unrelated")
            } else {
                serde_json::to_value(&old).unwrap()[field].clone()
            };
            assert!(
                check_successor(&old, 10, &serde_json::from_value(changed).unwrap(), 11).is_err(),
                "{field}"
            );
        }
    }

    #[test]
    fn renewal_window_and_retry_fence() {
        let now = 2_000_000;
        assert!(!renewal_due(now, now, 0));
        assert!(!renewal_due(now + 7 * 86400 + 1, now, 0));
        assert!(renewal_due(now + 7 * 86400, now, 0));
        assert!(!renewal_due(now + 20000, now, now + 3600));
        assert!(renewal_due(now + 20000, now, now + 3601));
        assert!(renewal_due(now + 20000, now, now));
    }
}

pub(crate) fn verify_short_policy(
    state: &State,
    scope: &str,
    env: &crate::Envelope,
    proof: &[String; 3],
) -> Result<()> {
    validate_binding(state)?;
    let binding = state
        .hybrid
        .as_ref()
        .ok_or("short policy requires certificate")?;
    let trust = binding.profile.trust()?;
    let raw = STANDARD.decode(&env.payload)?;
    let key = VerifyingKey::from_bytes(&fixed(&state.public_key)?)?;
    key.verify_strict(
        &raw,
        &ed25519_dalek::Signature::from_bytes(&fixed(&env.signature)?),
    )?;
    #[derive(Deserialize)]
    struct Header {
        revision: u64,
    }
    let revision = serde_json::from_slice::<Header>(&raw)?.revision;
    let ctx = crate::signed_documents::Context {
        organization: &trust.organization,
        edition: &trust.edition,
        scope,
        revision,
        keyset: &trust.keyset,
    };
    trust.short_policy(
        &ctx,
        &state.device_id,
        milvago_browser_agent::Timestamp::now().timestamp().try_into()?,
        &serde_json::to_vec(&[&env.payload, &env.signature])?,
        &serde_json::to_vec(proof)?,
    )
}

fn verify_catalog_document(
    profile: &Profile,
    revision: u64,
    envelope: &crate::Envelope,
    proof: &[String; 3],
) -> Result<()> {
    use crate::signed_documents::{Context, Purpose};
    use sha2::{Digest, Sha384};
    let trust = profile.trust()?;
    let ctx = Context {
        organization: &trust.organization,
        edition: &trust.edition,
        scope: "endpoint",
        revision,
        keyset: &trust.keyset,
    };
    let expected = trust.artifact(&ctx, Purpose::Catalog, &serde_json::to_vec(proof)?)?;
    let digest = Sha384::digest(STANDARD.decode(&envelope.payload)?);
    if expected.as_slice() != &digest[..] {
        return Err("catalog proof mismatch".into());
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BrowserSource {
    hybrid: serde_json::Value,
    profile: crate::Envelope,
    device: String,
    catalog_proof: [String; 3],
}

pub(crate) fn browser_documents(
    journal: &crate::browser_cache::Journal,
    source: &serde_json::Value,
    catalog: &crate::Envelope,
) -> Result<(
    ShadowPolicy,
    crate::detection::Catalog,
    crate::browser_cache::ProfileFloor,
)> {
    let input: BrowserSource = serde_json::from_value(source.clone())?;
    let pinned = State {
        server_url: journal.pin.origin.clone(),
        public_key: journal.pin.organization_anchor.clone(),
        device_id: input.device,
        ..Default::default()
    };
    let profile = verified_profile(&pinned, &input.profile, false)?;
    if profile.edition != journal.pin.edition {
        return Err("browser profile edition mismatch".into());
    }
    let now = milvago_browser_agent::Timestamp::now();
    let policy = PolicyCache::default().accept(
        &profile.trust()?,
        &pinned.device_id,
        journal.policy_revision,
        now.timestamp().try_into()?,
        &serde_json::to_vec(&input.hybrid)?,
    )?;
    let parsed = crate::detection::verify(
        catalog,
        &pinned.public_key,
        journal.catalog_revision,
        &journal.catalog_content_hash,
        now,
    )?;
    verify_catalog_document(
        &profile,
        parsed.header.revision,
        catalog,
        &input.catalog_proof,
    )?;
    let floor = crate::browser_cache::ProfileFloor {
        device: pinned.device_id,
        issued: profile_time(&input.profile.payload)?,
        digest: crate::sha256_hex(serde_json::to_vec(&profile)?),
    };
    Ok((policy, parsed, floor))
}
