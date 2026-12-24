//! Planned rollover uses an independently provisioned DER certificate.
//! The network can confirm the requested transition but cannot select a root.
use super::{
    Profile, Result, Store, profile_time, same_installation, validate_binding, verified_profile,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use reqwest::{Method, StatusCode};
use sha2::{Digest, Sha384};
use std::path::Path;

pub(crate) struct ServerRootChange {
    previous: String,
    next: String,
    next_key: String,
}

fn fingerprint(bytes: &[u8]) -> String {
    Sha384::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn public_key_id(der: &[u8]) -> Result<String> {
    let (tail, cert) =
        x509_parser::parse_x509_certificate(der).map_err(|_| "invalid server authority")?;
    if !tail.is_empty() {
        return Err("trailing certificate data".into());
    }
    Ok(fingerprint(cert.public_key().raw))
}

impl ServerRootChange {
    fn new(previous: &str, next: &str, der: &[u8]) -> Result<Self> {
        if der.len() > 16384
            || previous.len() != 96
            || !previous
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            || next != fingerprint(der)
            || previous == next
        {
            return Err("invalid server root fingerprints".into());
        }
        crate::agent_channel::validate_authority(der)?;
        Ok(Self {
            previous: previous.into(),
            next: STANDARD.encode(der),
            next_key: public_key_id(der)?,
        })
    }

    pub(super) fn proposed(&self, old: &Profile) -> Result<Profile> {
        let der = STANDARD.decode(&old.anchor)?;
        if self.previous != fingerprint(&der) || public_key_id(&der)? == self.next_key {
            return Err("server root predecessor mismatch".into());
        }
        Ok(Profile {
            anchor: self.next.clone(),
            ..old.clone()
        })
    }

    fn load(&self, store: &Store) -> Result<crate::State> {
        let state = store.load_checked(Some(self))?;
        let b = state.hybrid.as_ref().ok_or("missing hybrid identity")?;
        if b.current.is_none()
            || b.upgrade_credential.is_some()
            || b.pending.is_some()
            || b.recovery.is_some()
            || state.pending_installation.is_some()
            || b.retired_roots.len() >= 256
            || b.retired_roots.contains(&self.next_key)
        {
            return Err("server root transition refused".into());
        }
        Ok(state)
    }
}

/// Confirm the new endpoint over mTLS before replacing the signed profile.
/// No credential is sent under the previous root, even for an expired predecessor.
pub fn rotate_server_root(home: &Path, previous: &str, next: &str, der: &[u8]) -> Result<()> {
    let change = ServerRootChange::new(previous, next, der)?;
    let snapshot = change.load(&Store::open(home)?)?;
    let b = snapshot.hybrid.as_ref().ok_or("missing hybrid identity")?;
    let expected = change.proposed(&b.profile)?;
    expected.trust()?;
    let client = expected.client(
        &snapshot.device_id,
        b.current.as_ref().ok_or("missing certificate")?,
        b.proxy()?,
    )?;
    let response = client
        .request(Method::GET, "/v5/profile")?
        .send()?
        .error_for_status()?;
    if response.status() != StatusCode::OK {
        return Err("unexpected server root response".into());
    }
    let signed: crate::Envelope = crate::bounded_json(response, 65536)?;
    let profile = verified_profile(&snapshot, &signed, true)?;
    if profile != expected
        || profile_time(&signed.payload)? <= profile_time(&b.signed_profile.payload)?
    {
        return Err("unexpected server root profile".into());
    }
    // Never hold the state lock over a network round trip. Revalidate under
    // lock so a concurrent activation, revocation or rollover wins.
    let store = Store::open(home)?;
    let mut current = change.load(&store)?;
    same_installation(&current, &snapshot)?;
    let live = current.hybrid.as_mut().ok_or("missing hybrid identity")?;
    if live.profile != b.profile
        || live.signed_profile.payload != b.signed_profile.payload
        || live.retired_roots != b.retired_roots
    {
        return Err("server root transition superseded".into());
    }
    live.retired_roots
        .push(public_key_id(&STANDARD.decode(&live.profile.anchor)?)?);
    live.profile = profile;
    live.signed_profile = signed;
    current.credential = format!("mtls-v1:{}", uuid::Uuid::new_v4());
    current.shadow_synced_at = None;
    current.detection.envelope = None;
    current.detection.attempted_at = None;
    validate_binding(&current)?;
    crate::shadow::revoke_authorization(&mut current);
    store.save(&current)
}
