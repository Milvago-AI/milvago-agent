//! Certificate enrollment for the Mac coordinator that already holds the
//! registration directory and its lock. Never reopen the state by path.
use super::*;
use crate::{Envelope, detection};
use std::time::Duration;

pub(crate) fn preflight() -> Result<()> {
    FirstContact::parse(PIN.ok_or("missing first-contact profile")?)?;
    machine::available()
}

#[cfg(target_os = "macos")]
pub(crate) fn check_initial_keychain() -> Result<()> {
    if PIN.is_some() {
        machine::check_install_keychain()?;
    }
    Ok(())
}

#[cfg(target_os = "macos")]
pub(crate) fn first_install(
    policy: &crate::proxy::peer::MacPeerPolicy,
    deadline: std::time::Instant,
    lease: &impl Fn() -> Result<()>,
) -> Result<()> {
    FirstContact::parse(PIN.ok_or("missing first-contact profile")?)?;
    machine::prepare_first_install(policy, deadline, lease)
}

pub(crate) fn check(state: &State, allow_pending: bool) -> Result<()> {
    validate_binding(state)?;
    let b = state
        .hybrid
        .as_ref()
        .ok_or("missing protected certificate")?;
    let marker = state
        .credential
        .strip_prefix("mtls-v1:")
        .ok_or("certificate marker missing")?;
    let id = uuid::Uuid::parse_str(marker)?;
    if id.is_nil() || id.to_string() != marker || b.recovery.is_some() {
        return Err("invalid registration identity".into());
    }
    match (&b.current, &b.pending, &b.upgrade_credential) {
        (Some(_), None, None) => Ok(()),
        (None, Some(_), Some(previous)) if allow_pending && previous.len() == 43 => Ok(()),
        _ => Err("unfinished certificate transition".into()),
    }
}

/// Each successful stage requires a durable write before the next request.
pub(crate) fn stage(
    state: &mut State,
    proxy: Option<Url>,
    remaining: &impl Fn() -> Result<Duration>,
) -> Result<()> {
    if state.hybrid.is_some() || state.pending_installation.is_some() || state.device_id.is_empty()
    {
        return Err("initial enrollment required".into());
    }
    let signed = FirstContact::parse(PIN.ok_or("missing bootstrap profile")?)?.fetch_bounded(
        state,
        proxy.clone(),
        remaining,
    )?;
    let profile = verified_profile(state, &signed, true)?;
    let pending = profile.stage_bounded(
        &state.device_id,
        Credential::Enrollment(&state.credential),
        proxy.clone(),
        remaining,
    )?;
    bind_pending(state, profile, signed, pending, proxy);
    check(state, true)
}

/// A false result means a replacement was staged after the temporary pin
/// expired. Persist the replacement and retry from this step.
pub(crate) fn activate(
    state: &mut State,
    remaining: &impl Fn() -> Result<Duration>,
) -> Result<bool> {
    check(state, true)?;
    let b = state.hybrid.as_mut().ok_or("missing registration")?;
    let Some(pending) = b.pending.as_ref() else {
        return Ok(true);
    };
    if let Err(err) = b
        .profile
        .activate_bounded(&state.device_id, pending, b.proxy()?, remaining)
    {
        if err
            .downcast_ref::<reqwest::Error>()
            .and_then(|e| e.status())
            != Some(StatusCode::UNAUTHORIZED)
        {
            return Err(err);
        }
        let old = b
            .upgrade_credential
            .as_deref()
            .ok_or("previous credential unavailable")?;
        b.pending = Some(b.profile.stage_bounded(
            &state.device_id,
            Credential::Enrollment(old),
            b.proxy()?,
            remaining,
        )?);
        state.credential = format!("mtls-v1:{}", uuid::Uuid::new_v4());
        return Ok(false);
    }
    finish_activation(state)?;
    check(state, false)?;
    Ok(true)
}

pub(crate) fn fetch(
    state: &mut State,
    policy: bool,
    remaining: &impl Fn() -> Result<Duration>,
) -> Result<()> {
    check(state, false)?;
    if policy {
        refresh_bounded(state, remaining)?;
        return Ok(());
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Delivery {
        catalog: Envelope,
        proof: [String; 3],
    }
    let response = crate::device_request(state, Method::GET, "/v3/detection-catalog")?
        .header("X-Milvago-Native-Services", "1")
        .timeout(remaining()?.min(Duration::from_secs(20)))
        .send()?;
    if matches!(response.status().as_u16(), 401 | 403) {
        crate::shadow::revoke_authorization(state);
        state.detection.envelope = None;
    }
    let value: Delivery = crate::bounded_json(response.error_for_status()?, 1400 * 1024)?;
    let parsed = detection::verify(
        &value.catalog,
        &state.public_key,
        state.detection.revision,
        &state.detection.content_hash,
        milvago_browser_agent::Timestamp::now(),
    )?;
    let b = state.hybrid.as_mut().ok_or("missing certificate")?;
    b.verify_catalog(parsed.header.revision, &value.catalog, &value.proof)?;
    b.catalog_proof = Some(value.proof);
    state.detection.revision = parsed.header.revision;
    state.detection.content_hash = parsed.header.content_hash;
    state.detection.envelope = Some(value.catalog);
    Ok(())
}

// The seed is encrypted with a new service state key. The only TLS private
// material it inherits is still wrapped by the machine credential.
pub(crate) fn service_identity(state: &State) -> Result<Binding> {
    check(state, false)?;
    let b = state.hybrid.as_ref().ok_or("missing protected identity")?;
    Ok(Binding {
        profile: b.profile.clone(),
        signed_profile: b.signed_profile.clone(),
        current: b.current.clone(),
        pending: None,
        upgrade_credential: None,
        recovery: None,
        proxy: b.proxy.clone(),
        cache: b.cache.clone(),
        catalog_proof: b.catalog_proof.clone(),
        legacy_proof: None,
        retired: b.retired.clone(),
        retired_roots: b.retired_roots.clone(),
        journal_id: b.journal_id.clone(),
        renewal_after: 0,
    })
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Evidence {
    delivery: serde_json::Value,
    catalog_proof: [String; 3],
}

pub(crate) fn export(state: &State) -> Result<(Envelope, Evidence)> {
    validate_binding(state)?;
    let b = state.hybrid.as_ref().ok_or("missing proxy certificate")?;
    Ok((
        b.signed_profile.clone(),
        Evidence {
            delivery: b.cache.delivery()?,
            catalog_proof: b
                .catalog_proof
                .clone()
                .ok_or("missing proxy catalog proof")?,
        },
    ))
}

pub(crate) type Epoch = (i64, [u8; 32]);

pub(crate) fn project(
    original: &State,
    signed: &Envelope,
    evidence: &Evidence,
    catalog: &detection::Catalog,
    envelope: &Envelope,
    historical: bool,
) -> Result<(Binding, ShadowPolicy, Epoch)> {
    use sha2::{Digest, Sha256};
    let mut b = service_identity(original)?;
    let profile = verified_profile(original, signed, false)?;
    let issued = profile_time(&signed.payload)?;
    let previous = profile_time(&b.signed_profile.payload)?;
    if issued < previous || issued <= 0 || issued > milvago_browser_agent::Timestamp::now().timestamp() + 60 {
        return Err("invalid proxy signing profile epoch".into());
    }
    if b.profile != profile {
        check_successor(&b.profile, previous, &profile, issued)?;
        if b.retired.len() >= 256 || b.retired.contains(&profile.keyset) {
            return Err("retired proxy keyset".into());
        }
        b.retired.push(b.profile.keyset.clone());
    }
    let epoch = (issued, Sha256::digest(serde_json::to_vec(&profile)?).into());
    // Historical comparisons may authenticate expired inputs only at their
    // own signed time. The ordinary admission path always uses the live clock.
    let now = if historical {
        let wire = evidence.delivery["proof"][0]
            .as_str()
            .ok_or("missing historical proof")?;
        let body: [String; 8] = serde_json::from_slice(&STANDARD.decode(wire)?)?;
        let (_, _, start, _): (String, String, u64, u64) =
            serde_json::from_slice(&STANDARD.decode(&body[7])?)?;
        start
    } else {
        milvago_browser_agent::Timestamp::now().timestamp().try_into()?
    };
    let mut cache = PolicyCache::default();
    let policy = cache.accept(
        &profile.trust()?,
        &original.device_id,
        original.shadow_revision,
        now,
        &serde_json::to_vec(&evidence.delivery)?,
    )?;
    verify_catalog_document(
        &profile,
        catalog.header.revision,
        envelope,
        &evidence.catalog_proof,
    )?;
    b.signed_profile = signed.clone();
    b.profile = profile;
    b.cache = cache;
    b.catalog_proof = Some(evidence.catalog_proof.clone());
    Ok((b, policy, epoch))
}

#[cfg(all(debug_assertions, target_os = "macos"))]
pub(crate) fn probe_only() -> bool {
    machine::probe_active()
        && PIN
            .and_then(|raw| serde_json::from_str::<serde_json::Value>(raw).ok())
            .is_some_and(|pins| {
                ["enrollment", "operational"].iter().all(|name| {
                    pins[*name]
                        .as_str()
                        .and_then(|v| Url::parse(v).ok())
                        .is_some_and(|url| url.host_str() == Some("127.0.0.1"))
                })
            })
}

pub(crate) fn clear_upgrade(binding: &mut Binding) {
    if let Some(previous) = &mut binding.upgrade_credential {
        previous.zeroize();
    }
}
