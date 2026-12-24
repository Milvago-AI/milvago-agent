//! Loopback qualification only. No installation paths, service keys or system
//! Keychain access. The caller has already enrolled a disposable test device.
use super::*;
use crate::{Store, hybrid::retained};
use std::path::Path;

pub fn exercise(home: &Path) -> Result<()> {
    if !retained::probe_only() {
        return Err("isolated Mac probe required".into());
    }
    let mut state = Store::open(home)?.load()?;
    if state.server_url != "https://legacy.invalid" {
        return Err("isolated Mac probe required".into());
    }
    let budget = BootstrapBudget::capture(std::time::Duration::from_secs(45))?;
    let remaining = || budget.remaining();
    retained::preflight()?;
    retained::stage(&mut state, None, &remaining)?;
    if retained::check(&state, false).is_ok() {
        return Err("pending identity published".into());
    }
    Store::open(home)?.save(&state)?;
    // Lose the first acknowledgement and restart from the encrypted stage.
    if !retained::activate(&mut state, &remaining)? {
        return Err("activation deferred".into());
    }
    let mut root = Store::open(home)?.load()?;
    if !retained::activate(&mut root, &remaining)? {
        return Err("activation not idempotent".into());
    }
    retained::fetch(&mut root, true, &remaining)?;
    retained::fetch(&mut root, false, &remaining)?;
    let binding = Binding {
        schema: 1,
        platform: "macos".into(),
        enrollment: Enrollment {
            version: 1,
            edition: crate::extension_update::EDITION.into(),
            installation_id: uuid::Uuid::new_v4().to_string(),
            agent_uid: 501,
            agent_gid: 502,
            device_id: root.device_id.clone(),
            origin: root.server_url.clone(),
            organization_anchor: root.public_key.clone(),
        },
    };
    // The local clone fence runs again during repair. Keep its real binding
    // inside the disposable encrypted state only.
    let machine = crate::bootstrap::machine_fingerprint().ok_or("Mac identity unavailable")?;
    let seed = super::seed::project(&root, &machine)?;
    let bytes = export(&seed.0, &binding)?;
    let json = std::str::from_utf8(&bytes)?;
    for key in [
        "wrapped_key",
        "upgrade_credential",
        "bootstrap_token",
        "journal_id",
        "credential",
        "certificate",
        "installation_secret",
    ] {
        if json.contains(&format!("\"{key}\":")) {
            return Err("secret field in public snapshot".into());
        }
    }
    let value = parse_request(&bytes)?;
    let (_, baseline) = projection(&value, &root, &binding, true)?;
    let (fresh, next) = projection(&value, &root, &binding, false)?;
    baseline.admits(&next)?;
    if value.schema != 2
        || document_digests(&root)? != document_digests(&fresh.0)?
        || document_digests(&seed.0)? != document_digests(&fresh.0)?
    {
        return Err("service projection lost signed evidence".into());
    }
    let (inputs, _) = crate::proxy::policy::VerifiedInputs::observe_binding(
        &fresh.0,
        crate::proxy::policy::BindingRef::Mac(&binding),
        None,
    )?;
    inputs.remaining_at(Instant::now(), milvago_browser_agent::Timestamp::now())?;
    for pointer in [
        "/hybrid/delivery/document/2",
        "/hybrid/delivery/proof/2",
        "/hybrid/catalog_proof/2",
        "/policy/signature",
        "/installation",
    ] {
        let mut bad = serde_json::to_value(&value)?;
        *bad.pointer_mut(pointer).ok_or("missing proof component")? =
            serde_json::json!("A".repeat(88));
        let changed: Request = serde_json::from_value(bad)?;
        for historical in [true, false] {
            if projection(&changed, &root, &binding, historical).is_ok() {
                return Err("invalid snapshot accepted".into());
            }
        }
    }
    let mut stripped = parse_request(&bytes)?;
    stripped.schema = 1;
    stripped.hybrid = None;
    if projection(&stripped, &root, &binding, false).is_ok() {
        return Err("v4 downgrade accepted".into());
    }
    let mut earlier = next.clone();
    earlier.epoch.as_mut().ok_or("missing epoch")?.0 -= 1;
    if next.admits(&earlier).is_ok() {
        return Err("earlier signing profile admitted".into());
    }
    Store::open(home)?.save(&seed.0)?;
    Ok(())
}
