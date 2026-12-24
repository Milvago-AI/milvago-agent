//! An operator carries the public CSR and response. The private key remains
//! bound to this installation, including across a service restart.
use super::*;
use sha2::{Digest, Sha384};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Recovery {
    csr: String,
    wrapped: Vec<u8>,
    #[serde(default)]
    pub(super) activating: bool,
}

fn context(org: &str, device: &str, csr: &str) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec(&(
        "milvago/recovery/v1",
        EDITION,
        org,
        device,
        crate::sha256_hex(csr),
    ))?)
}

impl Drop for Recovery {
    fn drop(&mut self) {
        self.wrapped.zeroize();
    }
}

impl Recovery {
    fn generate(id: &Identity) -> Result<Self> {
        let key = Zeroizing::new(rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_87)?);
        let mut params = rcgen::CertificateParams::default();
        params.distinguished_name = rcgen::DistinguishedName::new();
        let csr = STANDARD.encode(params.serialize_request(&*key)?.der());
        let wrapped = machine::seal(
            key.serialized_der(),
            &context(&id.organization, &id.device, &csr)?,
        )?;
        Ok(Self {
            csr,
            wrapped,
            activating: false,
        })
    }

    fn key(&self, id: &Identity) -> Result<Zeroizing<Vec<u8>>> {
        Ok(Zeroizing::new(machine::open(
            &self.wrapped,
            &context(&id.organization, &id.device, &self.csr)?,
        )?))
    }

    fn request(&self, id: &Identity) -> Result<Vec<u8>> {
        let previous = STANDARD.encode(Sha384::digest(STANDARD.decode(&id.certificate)?));
        Ok(serde_json::to_vec(&serde_json::json!({
            "device_id": id.device, "organization_id": id.organization,
            "previous_sha384": previous, "csr": self.csr
        }))?)
    }
}

pub fn request_recovery(home: &Path) -> Result<Vec<u8>> {
    let store = Store::open(home)?;
    let mut state = store.load()?;
    let b = state.hybrid.as_mut().ok_or("missing hybrid identity")?;
    let id = b.current.as_ref().ok_or("initial activation required")?;
    if let Some(existing) = &b.recovery {
        // A retry after lost output must not invalidate an operator's copy.
        // Do not export a request whose private key is no longer available.
        drop(existing.key(id)?);
        return existing.request(id);
    }
    let pending = Recovery::generate(id)?;
    let request = pending.request(id)?;
    b.recovery = Some(pending);
    // Fence any renewal or activation that started before the state lock.
    state.credential = format!("mtls-v1:{}", uuid::Uuid::new_v4());
    store.save(&state)?;
    Ok(request)
}

// This only abandons the local CSR. A previously staged activation might
// already have committed on the server, so never discard its certificate.
pub(super) fn discard_request(home: &Path) -> Result<()> {
    let store = Store::open(home)?;
    let mut state = store.load()?;
    let b = state.hybrid.as_mut().ok_or("missing hybrid identity")?;
    b.recovery.take().ok_or("no recovery request to discard")?;
    state.credential = format!("mtls-v1:{}", uuid::Uuid::new_v4());
    store.save(&state)
}

pub fn finish_recovery(home: &Path, response: &[u8]) -> Result<()> {
    if response.len() > 32768 {
        return Err("recovery response too large".into());
    }
    let issued: Issued = serde_json::from_slice(response)?;
    let store = Store::open(home)?;
    let mut state = store.load()?;
    let b = state.hybrid.as_mut().ok_or("missing hybrid identity")?;
    let id = b.current.as_ref().ok_or("initial activation required")?;
    if issued.device_id != id.device || issued.organization_id != id.organization {
        return Err("wrong recovery identity".into());
    }
    let pending = b.recovery.as_mut().ok_or("request a new recovery first")?;
    let key = pending.key(id)?;
    let wrapped_key = machine::seal(
        &key,
        &device_context(&id.organization, &id.device, &issued.certificate)?,
    )?;
    let candidate = Identity {
        device: id.device.clone(),
        organization: id.organization.clone(),
        certificate: issued.certificate,
        wrapped_key,
    };
    if candidate.expires()? <= milvago_browser_agent::Timestamp::now().timestamp() {
        return Err("expired recovery certificate".into());
    }
    b.profile.client(&id.device, &candidate, None)?;
    // Keep the CSR and its protected key until the server confirms the
    // activation. A failed transfer can be retried with the authentic file.
    pending.activating = true;
    b.pending = Some(candidate);
    state.credential = format!("mtls-v1:{}", uuid::Uuid::new_v4());
    store.save(&state)?;
    drop(store);
    resume_activation(home)
}
