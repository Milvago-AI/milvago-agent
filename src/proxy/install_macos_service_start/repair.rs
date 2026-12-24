//! A signed successor can finish an enrolled predecessor's interrupted start.
//! The old agent acknowledgement binds configuration only. The caller probes
//! the signed agent on this boot before restarting the published maintenance job.
use super::*;

#[derive(Serialize)]
struct MaintenanceIntent {
    schema: u32,
    boot: uuid::Uuid,
    job: Job,
    preparation: [u8; 32],
    publication: [[u8; 32]; 2],
    agent_acceptance: [u8; 32],
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct BootstrapAcceptance {
    schema: u32,
    intent: [u8; 32],
    boot: uuid::Uuid,
}

pub(super) fn recorded_boot(bytes: &[u8]) -> Result<uuid::Uuid> {
    #[derive(Deserialize)]
    struct Header { boot: uuid::Uuid }
    let boot = serde_json::from_slice::<Header>(bytes)?.boot;
    if boot.is_nil() || boot == uuid::Uuid::max() { return Err(refused()); }
    Ok(boot)
}

pub(super) fn agent_boot(root: &RootDirectory, manager: &impl ServiceManager, current: uuid::Uuid) -> Result<uuid::Uuid> {
    if !manager.enrolled_repair() { return Ok(current); }
    let record = root.record_exact(names(Job::Agent).0, 4096, 0o600)?;
    let boot = recorded_boot(record.bytes())?;
    record.check_bytes(root)?;
    record.close()?;
    Ok(boot)
}

fn maintenance_intent(boot: uuid::Uuid, preparation: [u8; 32], publication: [[u8; 32]; 2], agent: [u8; 32]) -> Result<Vec<u8>> {
    if agent == [0; 32] { return Err(refused()); }
    Ok(serde_json::to_vec(&MaintenanceIntent {
        schema: 2, boot, job: Job::Maintenance, preparation, publication, agent_acceptance: agent,
    })?)
}

pub(super) fn is_repair_intent(bytes: &[u8]) -> Result<bool> {
    #[derive(Deserialize)]
    struct Header { schema: u32 }
    Ok(serde_json::from_slice::<Header>(bytes)?.schema == 2)
}

/// Only the boot is recovered from the private intent. Reconstruct all other
/// fields from the retained agent, preparation and published system jobs.
pub(super) fn maintenance_bytes(store: &RootDirectory, current: uuid::Uuid, preparation: [u8; 32],
    publication: [[u8; 32]; 2], agent: &Record) -> Result<Vec<u8>> {
    let name = names(Job::Maintenance).0;
    let boot = if store.has_entry(name)? {
        let record = store.record_exact(name, 4096, 0o600)?;
        let boot = recorded_boot(record.bytes())?;
        record.check_bytes(store)?;
        record.close()?;
        boot
    } else { current };
    maintenance_intent(boot, preparation, publication, agent.witness())
}

pub(super) fn check_state(store: &RootDirectory, state: &Attempt) -> Result<()> {
    let (intent, accepted) = names(Job::Maintenance);
    store.check()?;
    if store.has_entry(intent)? != !state.fresh() || store.has_entry(accepted)? != matches!(state, Attempt::Accepted(_)) {
        return Err(refused());
    }
    match state {
        Attempt::Fresh => Ok(()),
        Attempt::Pending(record) => record.check_bytes(store),
        Attempt::Accepted(done) => done.check(store),
    }
}

pub(super) fn reopen(store: &RootDirectory, expected: &[u8]) -> Result<Attempt> {
    let (intent_name, accepted_name) = names(Job::Maintenance);
    let state = if store.has_entry(intent_name)? {
        let intent = store.record_exact(intent_name, 4096, 0o600)?;
        if intent.bytes() != expected { return Err(refused()); }
        if store.has_entry(accepted_name)? {
            let accepted = store.record_exact(accepted_name, 4096, 0o600)?;
            verify_acceptance(accepted.bytes(), intent.witness())?;
            Attempt::Accepted(Accepted { intent, accepted })
        } else { Attempt::Pending(intent) }
    } else { Attempt::Fresh };
    check_state(store, &state)?;
    Ok(state)
}

pub(super) fn verify_acceptance(bytes: &[u8], intent: [u8; 32]) -> Result<()> {
    let value: BootstrapAcceptance = serde_json::from_slice(bytes)?;
    if value.schema != 3 || value.intent != intent || value.boot.is_nil() || value.boot == uuid::Uuid::max()
        || serde_json::to_vec(&value)? != bytes { return Err(refused()); }
    Ok(())
}

// After a successful bootout or bootstrap, only retry a valid snapshot
// showing the previous state. Never retry the command or an inventory error.
fn wait_registration(manager: &impl ServiceManager, loaded: bool, deadline: Instant,
    guard: &mut impl FnMut() -> Result<()>) -> Result<()> {
    let until = deadline.min(Instant::now() + Duration::from_secs(2));
    loop {
        guard()?;
        if loaded { authorize(manager, Job::Maintenance, false)?; }
        if Instant::now() >= until { return Err(refused()); }
        let observed = manager.maintenance_loaded(until)?;
        guard()?;
        if loaded { authorize(manager, Job::Maintenance, false)?; }
        let now = Instant::now();
        if now >= until { return Err(refused()); }
        if observed == loaded { return Ok(()); }
        std::thread::sleep((until - now).min(Duration::from_millis(100)));
    }
}

pub(super) fn maintenance(root: &RootDirectory, manager: &impl ServiceManager, state: Attempt, bytes: &[u8],
    boot: uuid::Uuid, deadline: Instant, check: &mut impl FnMut() -> Result<()>, lease: &impl Fn() -> Result<()>) -> Result<Accepted> {
    let job = Job::Maintenance;
    let (intent_name, accepted_name) = names(job);
    check()?;
    if !manager.enrolled_repair() || !is_repair_intent(bytes)? { return Err(refused()); }
    let intent = match state {
        Attempt::Accepted(done) => {
            authorize(manager, job, false)?;
            if !manager.maintenance_loaded(deadline)? { return Err(refused()); }
            done.check(root)?;
            check()?;
            return Ok(done);
        }
        Attempt::Pending(intent) => intent,
        Attempt::Fresh => root.create_leased(intent_name, bytes, 0o600, lease)?,
    };
    // launchd can load this plist during boot before the installer creates its
    // receipt. Re-bootstrap from the retained, verified plist. A dictionary
    // lookup or approval status alone never creates a bootstrap acknowledgement.
    let effect_lease = || {
        lease()?;
        if manager.boot_session()? != boot { return Err(refused()); }
        authorize(manager, job, true)?;
        intent.check_bytes(root)?;
        lease()
    };
    let mut guard = || {
        check()?;
        if root.has_entry(accepted_name)? { return Err(refused()); }
        effect_lease()
    };
    guard()?;
    intent.durable(root)?;
    guard()?;
    if manager.maintenance_loaded(deadline)? {
        authorize(manager, job, false)?;
        guard()?;
        manager.stop_maintenance(&effect_lease)?;
        wait_registration(manager, false, deadline, &mut guard)?;
    }
    guard()?;
    manager.bootstrap(job, &effect_lease)?;
    wait_registration(manager, true, deadline, &mut guard)?;
    let ack = serde_json::to_vec(&BootstrapAcceptance { schema: 3, intent: intent.witness(), boot })?;
    let accepted = root.create_leased(accepted_name, &ack, 0o600, &|| {
        effect_lease()?;
        authorize(manager, job, false)?;
        lease()
    })?;
    let done = Accepted { intent, accepted };
    done.check(root)?;
    check()?;
    Ok(done)
}
