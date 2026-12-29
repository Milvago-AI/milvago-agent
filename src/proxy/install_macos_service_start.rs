//! Start exactly the published system jobs and retain their bootstrap evidence.
use super::*;
use crate::proxy::{policy::VerifiedInputs, service_check::JobState, service_launchd::Job};
use preflight::bound::{self, Inspector, Launcher};
use serde::{Deserialize, Serialize};
use std::time::Duration;
#[path="install_macos_release_start.rs"]
pub(super) mod archive;
#[path = "install_macos_service_start/repair.rs"]
mod repair;

#[cfg(target_os = "macos")]
#[path = "install_macos_service_start/native.rs"]
mod native;

#[cfg(target_os = "macos")]
pub(super) fn native_boot_session() -> Result<uuid::Uuid> { native::NORMAL.boot_session() }

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Authorization {
    Enabled,
    Unregistered,
    RequiresApproval,
    Unknown,
}

pub(super) trait ServiceManager {
    fn enrolled_repair(&self) -> bool { false }
    fn maintenance_loaded(&self, _deadline: Instant) -> Result<bool> { Err(refused()) }
    fn stop_maintenance(&self, _lease: &dyn Fn() -> Result<()>) -> Result<()> { Err(refused()) }
    fn root_manager(&self, predecessor: Option<EnrolledProbe>) -> Result<Box<dyn network_job::Manager>>;
    fn boot_session(&self) -> Result<uuid::Uuid>;
    fn authorization(&self, job: Job) -> Result<Authorization>;
    fn bootstrap(&self, job: Job, lease: &dyn Fn() -> Result<()>) -> Result<()>;
    /// A readiness acknowledgement from the installed signed service identity.
    fn agent_health(&self, identity: &Identity, facts: [u8; 32], deadline: Instant) -> Result<[u8; 32]>;
}

pub(super) fn names(job: Job) -> (&'static str, &'static str) {
    match job {
        Job::Agent => ("service-start-agent.intent.json", "service-start-agent.accepted.json"),
        Job::Maintenance => ("service-start-maintenance.intent.json", "service-start-maintenance.accepted.json"),
    }
}

#[derive(Serialize)]
struct Intent {
    schema: u32,
    boot: uuid::Uuid,
    job: Job,
    preparation: [u8; 32],
    publication: [[u8; 32]; 2],
}

#[derive(Serialize)]
struct Acceptance {
    schema: u32,
    intent: [u8; 32],
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ReadinessAcceptance {
    schema: u32,
    intent: [u8; 32],
    facts: [u8; 32],
    process: [u8; 32],
}

struct Accepted {
    intent: Record,
    accepted: Record,
}
enum Attempt {
    Fresh,
    Pending(Record),
    Accepted(Accepted),
}
impl Attempt {
    fn reopen(root: &RootDirectory, job: Job, expected: &[u8], facts: [u8; 32]) -> Result<Self> {
        let (intent_name, accepted_name) = names(job);
        if !root.has_entry(intent_name)? && !root.has_entry(accepted_name)? { return Ok(Self::Fresh); }
        let intent = root.record_exact(intent_name, 4096, 0o600)?;
        if intent.bytes() != expected { return Err(refused()); }
        if !root.has_entry(accepted_name)? { return Ok(Self::Pending(intent)); }
        let accepted = root.record_exact(accepted_name, 4096, 0o600)?;
        if accepted.bytes() != acceptance(&intent)? {
            let observed: ReadinessAcceptance = serde_json::from_slice(accepted.bytes())?;
            if job != Job::Agent || observed.schema != 2 || observed.intent != intent.witness()
                || facts == [0; 32] || observed.facts != facts || observed.process == [0; 32]
                || serde_json::to_vec(&observed)? != accepted.bytes()
            {
                return Err(refused());
            }
        }
        let accepted = Accepted { intent, accepted };
        accepted.check(root)?;
        Ok(Self::Accepted(accepted))
    }

    fn fresh(&self) -> bool { matches!(self, Self::Fresh) }

    fn durable(&self, root: &RootDirectory, lease: &impl Fn() -> Result<()>) -> Result<()> {
        match self {
            Self::Fresh => Ok(()),
            Self::Pending(intent) => {
                lease()?;
                intent.durable(root)?;
                lease()
            }
            Self::Accepted(accepted) => accepted.durable(root, lease),
        }
    }
}
impl Accepted {
    fn check(&self, root: &RootDirectory) -> Result<()> {
        self.intent.check_bytes(root)?;
        self.accepted.check_bytes(root)
    }
    fn durable(&self, root: &RootDirectory, lease: &impl Fn() -> Result<()>) -> Result<()> {
        lease()?;
        self.intent.durable(root)?;
        #[cfg(test)] files::fault(files::Fault::ServiceStartResumeBarrier)?;
        lease()?;
        self.accepted.durable(root)?;
        self.check(root)?;
        lease()
    }
    fn close(self) -> Result<()> {
        self.intent.close().and(self.accepted.close())
    }
}

fn acceptance(intent: &Record) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec(&Acceptance { schema: 1, intent: intent.witness() })?)
}

fn authorize(manager: &impl ServiceManager, job: Job, new: bool) -> Result<()> {
    match manager.authorization(job)? {
        Authorization::Enabled => Ok(()),
        Authorization::Unregistered if new => Ok(()),
        _ => Err(refused()),
    }
}

fn start_job(
    root: &RootDirectory, manager: &impl ServiceManager, job: Job, expected: &[u8],
    check: &mut impl FnMut() -> Result<()>, lease: &impl Fn() -> Result<()>,
) -> Result<Accepted> {
    let (intent, accepted) = names(job);
    check()?;
    authorize(manager, job, true)?;
    check()?;
    if root.has_entry(intent)? || root.has_entry(accepted)? { return Err(refused()); }
    let intent = root.create_leased(intent, expected, 0o600, lease)?;
    check()?;
    authorize(manager, job, true)?;
    check()?;
    intent.check_bytes(root)?;
    if root.has_entry(accepted)? { return Err(refused()); }
    manager.bootstrap(job, lease)?;
    check()?;
    intent.check_bytes(root)?;
    // Write acceptance only for a terminal successful bootstrap of this job.
    let accepted = root.create_leased(accepted, &acceptance(&intent)?, 0o600, lease)?;
    let value = Accepted { intent, accepted };
    value.check(root)?;
    Ok(value)
}

fn wait_agent(
    manager: &impl ServiceManager, identity: &Identity, facts: [u8; 32], deadline: Instant,
    check: &mut impl FnMut() -> Result<()>,
) -> Result<[u8; 32]> {
    loop {
        check()?;
        let now = Instant::now();
        if now >= deadline { return Err(refused()); }
        let probe_deadline = deadline.min(now + Duration::from_secs(5));
        let response = manager.agent_health(identity, facts, probe_deadline);
        let observed_in_time = Instant::now() < probe_deadline;
        check()?;
        if observed_in_time {
            if let Ok(process) = response {
                if process != [0; 32] { return Ok(process); }
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn admit_ready_agent(
    identity: &Identity, manager: &impl ServiceManager, intent: Record,
    facts: [u8; 32], deadline: Instant, check: &mut impl FnMut() -> Result<()>,
    lease: &impl Fn() -> Result<()>,
) -> Result<Accepted> {
    let root = &identity.installation;
    let process = wait_agent(manager, identity, facts, deadline, &mut || {
        check()?;
        intent.check_bytes(root)?;
        authorize(manager, Job::Agent, false)
    })?;
    check()?;
    intent.check_bytes(root)?;
    authorize(manager, Job::Agent, false)?;
    check()?;
    intent.check_bytes(root)?;
    let record = ReadinessAcceptance { schema: 2, intent: intent.witness(), facts, process };
    let accepted = root.create_leased(names(Job::Agent).1, &serde_json::to_vec(&record)?, 0o600, lease)?;
    let admitted = Accepted { intent, accepted };
    admitted.check(root)?;
    lease()?;
    Ok(admitted)
}

/// The old parent only understands its original startup transaction. Before
/// preparing an assisted exchange, its signed successor authenticates any
/// separate repair journal it created. An interrupted bootstrap cannot advance.
pub(super) fn verify_repair_for_exchange(identity: &Identity, global: &RootDirectory,
    boot: uuid::Uuid, guard: &impl Fn() -> Result<()>) -> Result<()> {
    guard()?;
    let root = &identity.installation;
    let original = root.record_exact(names(Job::Agent).1, 4096, 0o600)?;
    let lease = || identity.operation().check();
    let store = root.maintenance_repair_store(&original, false, guard, &lease)?;
    let evidence = preparation::RetirementEvidence::capture(identity)?.ok_or_else(refused)?;
    let bundle = identity.runtime_binding.service_jobs(identity.public.directory())?;
    let publication = files::service_launchd::reopen(&identity.public, root, global, service_launchd::stamp(identity),
        evidence.witness(), &bundle)?;
    let check = || {
        guard()?;
        identity.check()?;
        retirement::require_active(&identity.public, root)?;
        original.check_bytes(root)?;
        evidence.check(identity)?;
        publication.check_at(&identity.public, root, global, &bundle)?;
        if store.is_some() && (root.has_entry(names(Job::Maintenance).0)? || root.has_entry(names(Job::Maintenance).1)?) {
            return Err(refused());
        }
        lease()
    };
    check()?;
    if store.is_none() {
        // A predecessor which completed startup through its own installer has
        // all four canonical receipts. A missing repair directory by itself
        // cannot certify an unfinished startup.
        let (records, stamp) = archive::capture(identity, publication.witnesses(), &check)?;
        if records.len() != 4 || stamp != evidence.witness() || records[1].1.witness() != original.witness() {
            return Err(refused());
        }
        for (_, record) in records { record.durable(root)?; record.close()?; }
        check()?;
        return publication.close().and(evidence.close()).and(original.close()).and(guard());
    }
    let agent_intent = root.record_exact(names(Job::Agent).0, 4096, 0o600)?;
    let expected = serde_json::to_vec(&Intent { schema: 1, boot: repair::recorded_boot(agent_intent.bytes())?,
        job: Job::Agent, preparation: evidence.witness(), publication: publication.witnesses() })?;
    let Attempt::Accepted(agent) = Attempt::reopen(root, Job::Agent, &expected, evidence.archived_service_facts())? else { return Err(refused()); };
    if agent.accepted.witness() != original.witness() || agent.intent.witness() != agent_intent.witness() { return Err(refused()); }
    let directory = store.as_ref().ok_or_else(refused)?;
    let bytes = repair::maintenance_bytes(directory, boot, evidence.witness(), publication.witnesses(), &original)?;
    let Attempt::Accepted(done) = repair::reopen(directory, &bytes)? else { return Err(refused()); };
    done.durable(directory, &check)?;
    agent.check(root)?;
    check()?;
    done.close().and(agent.close()).and(agent_intent.close()).and(publication.close())
        .and(evidence.close()).and(store.ok_or_else(refused)?.close()).and(original.close()).and(guard())
}

// Recover the specific interruption between accepting the Agent and starting
// Maintenance. Only verified policy data can be written here. perform() must
// independently verify components and the fresh service response before launch.
pub(super) fn refresh_partial(identity: &Identity, global: &RootDirectory, manager: impl ServiceManager,
    mut observe: impl FnMut() -> Result<(Account, String)>) -> Result<()> {
    let root = &identity.installation;
    let (maintenance_intent, maintenance_ack) = names(Job::Maintenance);
    let has_intent = root.has_entry(maintenance_intent)?;
    if !root.has_entry(names(Job::Agent).1)? || root.has_entry(maintenance_ack)?
        || has_intent && !manager.enrolled_repair() { return Ok(()); }
    retirement::require_active(&identity.public, root)?;
    let evidence = preparation::RetirementEvidence::capture(identity)?.ok_or_else(refused)?;
    let bundle = identity.runtime_binding.service_jobs(identity.public.directory())?;
    let publication = files::service_launchd::reopen(&identity.public, root, global, service_launchd::stamp(identity),
        evidence.witness(), &bundle)?;
    let boot = manager.boot_session()?;
    if boot.is_nil() || boot == uuid::Uuid::max() { return Err(refused()); }
    let origin_boot = repair::agent_boot(root, &manager, boot)?;
    let expected = serde_json::to_vec(&Intent { schema: 1, boot: origin_boot, job: Job::Agent, preparation: evidence.witness(),
        publication: publication.witnesses() })?;
    let Attempt::Accepted(agent) = Attempt::reopen(root, Job::Agent, &expected, evidence.archived_service_facts())?
        else { return Err(refused()); };
    if has_intent { return Err(refused()); }
    let store = root.maintenance_repair_store(&agent.accepted, false, &|| identity.check(), &|| identity.operation().check())?;
    let state = if let Some(store) = &store {
        if !manager.enrolled_repair() { return Err(refused()); }
        let bytes = repair::maintenance_bytes(store, boot, evidence.witness(), publication.witnesses(), &agent.accepted)?;
        Some(repair::reopen(store, &bytes)?)
    } else { None };
    let anchor = Anchor::capture_identity(identity)?;
    let mailbox = tls_maintenance::reopen(identity, &anchor)?;
    let verify = || -> Result<()> {
        identity.check()?;
        retirement::require_active(&identity.public, root)?;
        evidence.check(identity)?;
        publication.check_at(&identity.public, root, global, &bundle)?;
        agent.check(root)?;
        anchor.check(identity)?;
        mailbox.check(&identity.public, root)?;
        if let (Some(store), Some(state)) = (&store, &state) {
            repair::check_state(store, state)?;
        }
        if manager.boot_session()? != boot || root.has_entry(maintenance_intent)? != has_intent
            || root.has_entry(maintenance_ack)? { return Err(refused()); }
        authorize(&manager, Job::Agent, false)?;
        identity.operation().check()
    };
    let result = (|| {
        verify()?;
        if let Some(bytes) = crate::proxy::tls_policy_mailbox::read_optional(identity.public.directory(), identity.account.gid)? {
            verify()?;
            let binding = Binding::parse(anchor.private.bytes(), crate::extension_update::EDITION)?;
            let successor = if identity.runtime_binding.version() == env!("CARGO_PKG_VERSION") {
                None
            } else if manager.enrolled_repair() {
                Some(identity.runtime_binding.replacement()?)
            } else {
                return Err(refused());
            };
            tls_policy::refresh_for_start(identity, &binding, &bytes, evidence.document_digests()?,
                successor.as_ref(), &verify, &mut observe)?;
        }
        verify()
    })();
    let closed = store.map(RootDirectory::close).transpose().map(|_| ()).and(mailbox.close()).and(anchor.close()).and(agent.close()).and(publication.close()).and(evidence.close());
    result.and(closed).and(identity.operation().check())
}

pub(super) struct EnrolledProbe {
    agent: milvago_macos_artifact_identity::ExpectedInstalledBinary,
    pins: crate::proxy::lifecycle_service::Pins,
}

impl EnrolledProbe {
    pub(super) fn agent_for(&self, pins: &crate::proxy::lifecycle_service::Pins)
        -> Result<&milvago_macos_artifact_identity::ExpectedInstalledBinary> {
        if &self.pins != pins { return Err(refused()); }
        Ok(&self.agent)
    }
}

pub(super) fn predecessor_probe_agent(source: &Source, repair: bool) -> Result<Option<EnrolledProbe>> {
    if source.runtime_binding.version() == env!("CARGO_PKG_VERSION") { return Ok(None); }
    if !repair { return Err(refused()); }
    source.runtime_binding.replacement()?.check()?;
    let [agent, _] = source.runtime_binding.installed_binaries()?;
    let peers = source.runtime_binding.lifecycle_peers()?;
    let pins = network_coordinator::pins(&peers, network_lifecycle::Context::capture(source)?)?;
    Ok(Some(EnrolledProbe { agent, pins }))
}

pub(super) fn perform(
    source: Source, global: RootDirectory,
    mut select: impl FnMut(&VerifiedInputs) -> Result<Vec<String>>,
    mut observe: impl FnMut() -> Result<(Account, String)>,
    mut inspector: impl Inspector, mut launcher: impl Launcher, manager: impl ServiceManager,
) -> Result<()> {
    // Network startup releases the enrollment locks and may wait for a
    // fresh response. The earlier bootstrap receipt cannot establish that
    // maintenance is still registered when the coordinator answers.
    let deadline = source.operation().deadline;
    let check_repair = |budget: &ObservationBudget, repair_boot: Option<uuid::Uuid>| -> Result<()> {
        budget.check()?;
        if let Some(boot) = repair_boot {
            authorize(&manager, Job::Agent, false)?;
            authorize(&manager, Job::Maintenance, false)?;
            if !manager.maintenance_loaded(deadline)? || manager.boot_session()? != boot {
                return Err(refused());
            }
            // Inventory can finish after approval was withdrawn, including
            // on the final pass after the coordinator has answered.
            authorize(&manager, Job::Agent, false)?;
            authorize(&manager, Job::Maintenance, false)?;
        }
        budget.check()
    };
    let result = (|| -> Result<(ObservationBudget,network_job::Pending,Option<uuid::Uuid>)> {
        let budget = ObservationBudget::capture(&source)?;
        let repair_boot = if manager.enrolled_repair() { Some(manager.boot_session()?) } else { None };
        // Only the deposited successor can requalify an already enrolled
        // installation. Obtain current facts from its pinned predecessor before
        // using the archived preparation or modifying any service.
        let previous_agent = predecessor_probe_agent(&source, manager.enrolled_repair())?;
        let observation = if previous_agent.is_some() {
            if !source.installation.has_entry(names(Job::Agent).1)? { return Err(refused()); }
            Some(bound::verify_retained(&source, JobState::Published, &mut select, &mut observe,
                &mut inspector, &mut launcher, &|| budget.check(), |_| Ok(()))?)
        } else { None };
        let evidence = match &observation {
            Some(observation) => preparation::PreparedEvidence::capture_for_repair(&source, observation)?,
            None => preparation::PreparedEvidence::capture_for_start(&source)?,
        };
        let bundle = source.runtime_binding.service_jobs(source.public.directory())?;
        let publication = files::service_launchd::reopen(&source.public, &source.installation, &global,
            service_launchd::stamp(&source), evidence.witness(), &bundle)?;
        let root_manager = manager.root_manager(previous_agent)?;
        let result = perform_retained(&source, &global, &evidence, &publication, &budget,
            &mut select, &mut observe, &mut inspector, &mut launcher, &manager, observation);
        let checked = source.check().and(evidence.check(&source))
            .and(publication.check_at(&source.public, &source.installation, &global, &bundle));
        let budget=result?; checked?;
        check_repair(&budget, repair_boot)?;
        let root=network_job::Pending::capture(&source,&global,&evidence,publication,budget,None,root_manager)?;
        evidence.close()?;
        Ok((budget,root,repair_boot))
    })();
    let closed = global.close().and(source.finish());
    let (budget,root,repair_boot)=result?;closed?;
    check_repair(&budget, repair_boot)?;
    root.finish()?;
    check_repair(&budget, repair_boot)
}

pub(super) fn perform_retained(
    source: &Source, global: &RootDirectory, evidence: &preparation::PreparedEvidence,
    publication: &files::service_launchd::Published, budget: &ObservationBudget,
    select: &mut impl FnMut(&VerifiedInputs) -> Result<Vec<String>>,
    observe: &mut impl FnMut() -> Result<(Account, String)>,
    inspector: &mut impl Inspector, launcher: &mut impl Launcher, manager: &impl ServiceManager,
    observation: Option<bound::Observation>,
) -> Result<ObservationBudget> {
    let lease = || { budget.check()?; phase_lease(source, None) };
    lease()?;
    let bundle = source.runtime_binding.service_jobs(source.public.directory())?;
    let boot = manager.boot_session()?;
    if boot.is_nil() || boot == uuid::Uuid::max() { return Err(refused()); }
    let check_source = || {
        lease()?;
        if manager.boot_session()? != boot { return Err(refused()); }
        source.check()?;
        evidence.check(&source)?;
        publication.check_at(&source.public, &source.installation, &global, &bundle)?;
        lease()
    };
    check_source()?;
    let observation = match observation {
        Some(value) => value,
        None => bound::verify_retained(
            source, JobState::Published, |inputs| evidence.select(inputs, select),
            || preparation::observe_checked(source, observe, &check_source),
            inspector, launcher, &lease, |facts| { evidence.check_facts(facts)?; check_source() },
        )?,
    };
    let measured = observation.published_facts(source)?;
    evidence.check_facts(measured)?;
    let facts = measured.commitment()?;
    check_source()?;
    let budget = budget.with_tls(observation.tls_budget());
    let live_lease = || budget.check();
    let deadline = source.operation().deadline;
    let mut check = || {
        live_lease()?;
        preparation::observe_checked(&source, observe, &check_source)?;
        observation.check(&source)?;
        live_lease()
    };
    let agent_boot = repair::agent_boot(&source.installation, manager, boot)?;
    let agent_bytes = serde_json::to_vec(&Intent { schema: 1, boot: agent_boot, job: Job::Agent,
        preparation: evidence.witness(), publication: publication.witnesses() })?;
    let prepared = evidence.service_facts();
    // Previously written acceptance refers to the originally prepared facts.
    // A live probe always attests the current signed documents.
    let agent = Attempt::reopen(&source.installation, Job::Agent, &agent_bytes, prepared)?;
    if (facts != prepared || manager.enrolled_repair()) && !matches!(agent, Attempt::Accepted(_)) { return Err(refused()); }
    let maintenance_bytes = serde_json::to_vec(&Intent { schema: 1, boot: agent_boot, job: Job::Maintenance,
        preparation: evidence.witness(), publication: publication.witnesses() })?;
    let maintenance = Attempt::reopen(&source.installation, Job::Maintenance, &maintenance_bytes, facts)?;
    if matches!(maintenance, Attempt::Pending(_))
        || matches!(maintenance, Attempt::Accepted(_)) && !matches!(agent, Attempt::Accepted(_)) { return Err(refused()); }
    authorize(manager, Job::Agent, agent.fresh())?;
    authorize(manager, Job::Maintenance, maintenance.fresh())?;
    check()?;
    publication.durable_at(&source.public, &source.installation, &global, &bundle, &live_lease)?;
    for retained in [&agent, &maintenance] {
        retained.durable(&source.installation, &live_lease)?;
    }
    check()?;
    // Both health checks compare the signed inputs retained before bootstrap.
    // Keep the new agent's first refresh from replacing them between probes.
    // Existing processes and repairs are never asked to pause.
    let startup = if agent.fresh() && !manager.enrolled_repair() {
        // Use the existing Root-owned policy mailbox. Maintenance can still
        // read it. No access to the private service state is required.
        let reader = source.public.directory().tls_policy_input(source.account.gid, false)?;
        fs2::FileExt::try_lock_shared(&reader)?;
        check()?;
        Some(reader)
    } else { None };
    let agent = match agent {
        Attempt::Accepted(value) => value,
        Attempt::Fresh => start_job(&source.installation, manager, Job::Agent, &agent_bytes, &mut check, &live_lease)?,
        Attempt::Pending(intent) => admit_ready_agent(source, manager, intent,
            facts, deadline, &mut check, &live_lease)?,
    };
    let mut check_agent = || {
        check()?;
        authorize(manager, Job::Agent, false)?;
        agent.check(&source.installation)?;
        live_lease()
    };
    wait_agent(manager, source, facts, deadline, &mut check_agent)?;
    let repair = manager.enrolled_repair() && maintenance.fresh();
    let journal_guard = || {
        check_source()?;
        authorize(manager, Job::Agent, false)?;
        agent.check(&source.installation)?;
        live_lease()
    };
    let store = source.installation.maintenance_repair_store(&agent.accepted, repair, &journal_guard, &live_lease)?;
    if store.is_some() != repair { return Err(refused()); }
    let maintenance_root = store.as_ref().unwrap_or(&source.installation);
    let original_namespace = || -> Result<()> {
        if repair && (source.installation.has_entry(names(Job::Maintenance).0)?
            || source.installation.has_entry(names(Job::Maintenance).1)?) { return Err(refused()); }
        journal_guard()
    };
    let maintenance = if repair {
        let bytes = repair::maintenance_bytes(maintenance_root, boot, evidence.witness(), publication.witnesses(), &agent.accepted)?;
        let state = repair::reopen(maintenance_root, &bytes)?;
        state.durable(maintenance_root, &original_namespace)?;
        repair::maintenance(maintenance_root, manager, state, &bytes, boot, deadline,
            &mut check_agent, &original_namespace)?
    } else {
        match maintenance {
            Attempt::Accepted(value) => {
                if manager.enrolled_repair() && !manager.maintenance_loaded(deadline)? { return Err(refused()); }
                value
            }
            Attempt::Fresh => start_job(&source.installation, manager, Job::Maintenance, &maintenance_bytes, &mut check_agent, &live_lease)?,
            Attempt::Pending(_) => return Err(refused()),
        }
    };
    wait_agent(manager, source, facts, deadline, &mut || {
        check_agent()?;
        authorize(manager, Job::Maintenance, false)?;
        maintenance.check(maintenance_root)?;
        original_namespace()
    })?;
    agent.close().and(maintenance.close()).and(observation.close())?;
    if let Some(reader) = startup { crate::proxy::tls_policy_mailbox::close(reader)?; }
    if let Some(store) = store { store.close()?; }
    live_lease()?;
    Ok(budget)

}

#[cfg(target_os = "macos")]
pub(super) fn native_manager() -> impl ServiceManager { native::NORMAL }

#[cfg(target_os = "macos")]
pub(super) fn repair_manager() -> impl ServiceManager { native::REPAIR }

#[cfg(target_os = "macos")]
pub(super) fn installed(source: Source, observe: impl FnMut() -> Result<(Account, String)>) -> Result<()> {
    installed_with(source, observe, native::NORMAL)
}

#[cfg(target_os = "macos")]
pub(super) fn installed_with(source: Source, observe: impl FnMut() -> Result<(Account, String)>, manager: impl ServiceManager) -> Result<()> {
    let global = RootDirectory::open(std::path::Path::new(crate::proxy::service_launchd::DIRECTORY), false)?;
    perform(source, global, |inputs| crate::proxy::routing_scope::RoutingScope::installed_tls_hosts(inputs).map_err(|_| refused()),
        observe, bound::Native, bound::Native, manager)
}
