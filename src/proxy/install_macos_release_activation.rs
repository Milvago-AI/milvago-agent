//! Re-admit ordinary startup after the committed update fence has moved.
//! The activation record identifies fixed filesystem evidence; the enrolled
//! Source and ordinary startup still enforce service policy and code identity.
use super::*;
#[path="install_macos_release_terminal_history.rs"]
mod terminal;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::proxy::policy::installation) struct Activation {
    pub schema: u32,
    pub edition: String,
    pub operation: uuid::Uuid,
    pub previous: [u8; 32],
    pub current: [u8; 32],
    pub decision: [u8; 32],
    pub publication: [u8; 32],
    pub archive: crate::macos_file_identity::PersistentIdentity,
    pub fence: [u8; 32],
    pub service_records: [[u8; 32]; 6],
    pub service_marker: [u8; 32],
    pub provider_marker: [u8; 32],
    #[serde(default, skip_serializing_if="Option::is_none")]
    pub metadata: Option<files::release_metadata_history::Index>,
    #[serde(default, skip_serializing_if="Option::is_none")]
    pub code: Option<files::release_code_history::Index>,
    #[serde(default, skip_serializing_if="Option::is_none")]
    pub layouts: Option<files::release_layout_history::Index>,
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(in crate::proxy::policy::installation) struct ActivatedRelease {
    schema: u32,
    operation: uuid::Uuid,
    current: [u8; 32],
    decision: [u8; 32],
    activation: [u8; 32],
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Running {
    startup: ActivatedRelease,
    request: [u8; 32],
    campaign: Option<release_transition::history::Inventory>,
}

impl ActivatedRelease {
    fn from_activation(parsed: &Activation, record: &Record) -> Self {
        Self { schema: 1, operation: parsed.operation, current: parsed.current,
            decision: parsed.decision, activation: record.witness() }
    }

    // This inexpensive observation only schedules the worker. Archiving an
    // earlier campaign independently verifies enrollment and its signed pair.
    pub(in crate::proxy::policy::installation) fn recorded(root: &RootDirectory) -> Result<bool> {
        Ok(Self::completed_request(root)?.is_some())
    }

    pub(in crate::proxy::policy::installation) fn supervisor_archive_due(root: &RootDirectory) -> Result<bool> {
        let r = root.record_exact(files::release_origin::ACTIVATION, LIMIT, 0o600)?;
        let a: Activation = serde_json::from_slice(r.bytes())?;
        let count = a.code.as_ref().map(|index| index.saved(root, a.operation)).transpose()?;
        r.check_bytes(root)?; r.close()?;
        Ok(count.is_some_and(|v| v >= 3) && a.layouts.is_some())
    }

    pub(in crate::proxy::policy::installation) fn request_digest(request: &[u8]) -> [u8; 32] {
        crate::proxy::policy::digest(b"milvago.macos.completed-campaign-request.v1", &[request])
    }

    pub(in crate::proxy::policy::installation) fn completed_request(root: &RootDirectory) -> Result<Option<[u8; 32]>> {
        use files::release_origin;
        if !root.has_entry(release_origin::RUNNING)? { return Ok(None); }
        if root.has_entry(release_origin::RUNNING_STAGE)? || root.has_entry(release_origin::ACTIVATION_STAGE)? { return Err(denied()); }
        let checkpoint = root.record_exact(release_origin::ACTIVATION, LIMIT, 0o600)?;
        let completed = root.record_exact(release_origin::RUNNING, LIMIT, 0o600)?;
        let activation: Activation = serde_json::from_slice(checkpoint.bytes())?;
        let running: Running = serde_json::from_slice(completed.bytes())?;
        if activation.schema != 2 || activation.edition != crate::extension_update::EDITION
            || serde_json::to_vec(&activation)? != checkpoint.bytes()
            || running.startup != Self::from_activation(&activation, &checkpoint)
            || serde_json::to_vec(&running)? != completed.bytes() { return Err(denied()); }
        let archived = running.campaign.as_ref().map(|v| v.archived(root, activation.operation)).transpose()?.unwrap_or(true);
        let result = completed.check_bytes(root).and(checkpoint.check_bytes(root));
        result.and(completed.close()).and(checkpoint.close())?;
        let metadata = activation.metadata.as_ref().map(|index| index.completed(root, activation.operation)).transpose()?.unwrap_or(true);
        let saved = activation.code.as_ref().map(|index| index.saved(root, activation.operation)).transpose()?.unwrap_or(4);
        Ok((archived && metadata && saved >= 3).then_some(running.request))
    }
}

struct RetiredArchive {
    archive: files::release_retirement_archive::Archive,
    records: Vec<Record>,
}

impl RetiredArchive {
    fn open(source: &Source, activation: &Activation) -> Result<Self> {
        let root = &source.installation;
        let archive = files::release_retirement_archive::Archive::open(root, activation.operation)?.ok_or_else(denied)?;
        let slots = previous::slots(source);
        if archive.durable_node(root)? != activation.archive || archive.prefix(&slots)? != slots.len() {
            return Err(denied());
        }
        let expected = activation.service_records.into_iter().chain([activation.service_marker, activation.provider_marker, activation.fence]);
        let mut records = Vec::with_capacity(slots.len());
        for (index, ((_, name), witness)) in slots.into_iter().zip(expected).enumerate() {
            let mode = if index < activation.service_records.len() { 0o600 } else { 0o644 };
            let record = archive.directory().record_exact(name, LIMIT, mode)?;
            if record.witness() != witness { return Err(denied()); }
            record.durable(archive.directory())?;
            records.push(record);
        }
        let fence = records.last().ok_or_else(denied)?;
        if super::super::release_runtime::fence_scope(fence.bytes())? != (activation.operation, (activation.previous, activation.current)) {
            return Err(denied());
        }
        Ok(Self { archive, records })
    }

    fn check(&self, source: &Source) -> Result<()> {
        let slots = previous::slots(source);
        if self.archive.prefix(&slots)? != slots.len() { return Err(denied()); }
        for record in &self.records { record.check_bytes(self.archive.directory())?; }
        source.operation().check()
    }

    fn close(self) -> Result<()> {
        let checked = self.records.into_iter().fold(Ok(()), |done, record| done.and(record.close()));
        checked.and(self.archive.close())
    }
}

pub(in crate::proxy::policy::installation) fn check_activated(source: &Source, global: &RootDirectory, guard: &impl Fn() -> Result<()>) -> Result<ActivatedRelease> {
    use crate::proxy::service_jobs::{self, CoordinatorJob};
    use files::{release_commit, release_origin, release_runtime};
    let root = &source.installation;
    guard()?; source.check()?;
    if source.runtime_binding.version() != env!("CARGO_PKG_VERSION") || root.has_entry(release_origin::ACTIVATION_STAGE)?
        || root.has_entry(release_commit::STAGE)? { return Err(denied()); }
    let checkpoint = root.record_exact(release_origin::ACTIVATION, LIMIT, 0o600)?;
    let parsed: Activation = serde_json::from_slice(checkpoint.bytes())?;
    if parsed.schema != 2 || parsed.edition != crate::extension_update::EDITION || parsed.previous == parsed.current
        || parsed.current != source.runtime_binding.release_commitment() || serde_json::to_vec(&parsed)? != checkpoint.bytes() { return Err(denied()); }
    let retired = RetiredArchive::open(source, &parsed)?;
    let decision = root.record_exact(release_commit::NAME, LIMIT, 0o600)?;
    let facts = release_commit::observed_facts(&decision)?;
    let selected = files::network_generation::VerifiedSelection::open(root)?;
    let job = global.record_exact(CoordinatorJob::names().1, service_jobs::LIMIT, 0o644)?;
    let expected_publication = crate::proxy::policy::digest(b"milvago.macos.decided-coordinator-publication.v1", &[&decision.witness(), &selected.witness()]);
    let result = (|| {
        if decision.witness() != parsed.decision || expected_publication != parsed.publication || facts.operation != parsed.operation
            || (facts.previous, facts.current, facts.fence) != (parsed.previous, parsed.current, parsed.fence)
            || facts.roots != release_commit::roots(source)? || facts.runtime != source.runtime_record.witness()
            || facts.bootstrap != source.runtime_binding.intent_witness() || Some(facts.origin) != source.origin.as_ref().map(super::super::release_origin::Origin::witness) { return Err(denied()); }
        let mut held = Vec::with_capacity(3);
        for (location, name, size, mode, expected) in [
            (root, "release-mutation.intent.json", 49152, 0o600, facts.intent),
            (root, release_runtime::BOOTSTRAP_OLD, 16384, 0o600, facts.original_bootstrap),
            (&source.public, release_runtime::RUNTIME_OLD, 16384, 0o644, facts.original_runtime),
        ] {
            let record = location.record_exact(name, size, mode)?;
            if record.witness() != expected { return Err(denied()); }
            record.check_bytes(location)?; held.push((record, location));
        }
        // A crash may leave a completed rename visible before the originating
        // public directory was synced. Finish the durable boundary before startup.
        source.runtime_record.durable(&source.public)?;
        guard()?; source.check()?; checkpoint.check_bytes(root)?; decision.check_bytes(root)?;
        selected.check_file(root, global, &job)?;
        if root.has_entry(release_origin::ACTIVATION_STAGE)? || root.has_entry(release_commit::STAGE)?
            || global.has_entry(CoordinatorJob::names().0)? { return Err(denied()); }
        let mut checked = retired.check(source);
        for (record, location) in held { checked = checked.and(record.check_bytes(location)).and(record.close()); }
        checked.and(source.operation().check())
    })();
    let completion = ActivatedRelease::from_activation(&parsed, &checkpoint);
    result.and(job.close()).and(selected.close()).and(decision.close()).and(retired.close()).and(checkpoint.close())?;
    Ok(completion)
}

pub(in crate::proxy::policy::installation) fn start_activated(source: Source, global: RootDirectory,
    guard: &impl Fn() -> Result<()>, start: impl FnOnce(Source) -> Result<()>) -> Result<()> {
    let expected = check_activated(&source, &global, guard)?;
    let budget = source.operation();
    let (public, installation, registration) = (source.public.reopen()?, source.installation.reopen()?, source.registration.reopen()?);
    let (account, machine) = (source.account, source.machine.clone());
    // The coordinator exchanges its health proof only after the original
    // Source drops both locks. Retain directory identities across that gap.
    start(source)?;
    guard()?; budget.check()?;
    let identity = Identity::load_inner(public, installation, registration, account, machine, None, Some(budget))?;
    let source = Source::from_identity(identity)?;
    let result = (|| {
        if check_activated(&source, &global, guard)? != expected { return Err(denied()); }
        let checkpoint = source.installation.record_exact(files::release_origin::ACTIVATION, LIMIT, 0o600)?;
        let decision = source.installation.record_exact(files::release_commit::NAME, LIMIT, 0o600)?;
        if checkpoint.witness() != expected.activation || decision.witness() != expected.decision { return Err(denied()); }
        let verify = || {
            guard()?; source.check()?; checkpoint.check_bytes(&source.installation)?;
            decision.check_bytes(&source.installation)?; budget.check()
        };
        let pair: Activation = serde_json::from_slice(checkpoint.bytes())?;
        let release = release_transition::history::Release::installed(&source, pair.operation, pair.previous, pair.current)?;
        let root = &source.installation;
        let request = ActivatedRelease::request_digest(&source.runtime_binding.origin_request()?);
        let running = if root.has_entry(files::release_origin::RUNNING)? {
            let previous = root.record_exact(files::release_origin::RUNNING, LIMIT, 0o600)?;
            let running: Running = serde_json::from_slice(previous.bytes())?;
            if running.startup != expected || running.request != request || serde_json::to_vec(&running)? != previous.bytes() { return Err(denied()); }
            previous.close()?; running
        } else {
            let campaign = release_transition::history::Inventory::capture(&source, &release, &verify, &|| budget.check())?;
            Running { startup: expected, request, campaign }
        };
        let record = files::release_origin::running(root, &serde_json::to_vec(&running)?, &verify, &|| budget.check())?;
        if let Some(inventory) = &running.campaign {
            release_transition::history::archive_completed(&source, &release, inventory,
                &|| { verify()?; record.check_bytes(root) }, &|| budget.check())?;
        }
        if let Some(metadata) = pair.metadata {
            metadata.retire(&source, &global, pair.operation, &|| { verify()?; record.check_bytes(root) }, &|| budget.check())?;
        }
        if let Some(code) = pair.code {
            code.retire(&source, pair.operation, false, &|| { verify()?; record.check_bytes(root) }, &|| budget.check())?;
        }
        let checked = record.check_bytes(&source.installation);
        checked.and(record.close()).and(verify()).and(decision.close()).and(checkpoint.close())
    })();
    result.and(source.finish()).and(global.close()).and(guard()).and(budget.check())
}

// This separate worker runs only after the normal update supervisor released
// its executable guard. It never bootstraps jobs or changes the active bin.
pub(in crate::proxy::policy::installation) fn finish_activated(source: Source, global: RootDirectory,
    guard: &impl Fn() -> Result<()>) -> Result<()> {
    let result = (|| {
        if source.installation.has_entry(files::release_origin::FINALIZING)? {
            return terminal::finish(&source, &global, guard);
        }
        let expected = check_activated(&source, &global, guard)?;
        let root = &source.installation;
        if !ActivatedRelease::recorded(root)? { return Err(denied()); }
        let checkpoint = root.record_exact(files::release_origin::ACTIVATION, LIMIT, 0o600)?;
        let running = root.record_exact(files::release_origin::RUNNING, LIMIT, 0o600)?;
        let decision = root.record_exact(files::release_commit::NAME, LIMIT, 0o600)?;
        let a: Activation = serde_json::from_slice(checkpoint.bytes())?;
        let completed: Running = serde_json::from_slice(running.bytes())?;
        if completed.startup != expected || completed.request != ActivatedRelease::request_digest(&source.runtime_binding.origin_request()?)
            || checkpoint.witness() != expected.activation || decision.witness() != expected.decision { return Err(denied()); }
        let verify = || {
            guard()?; source.check()?; checkpoint.check_bytes(root)?;
            running.check_bytes(root)?; decision.check_bytes(root)?; source.operation().check()
        };
        verify()?;
        if let Some(layouts) = a.layouts {
            layouts.retire(&source, a.operation, &verify, &|| source.operation().check())?;
        }
        let code = a.code.ok_or_else(denied)?;
        code.retire(&source, a.operation, true, &verify, &|| source.operation().check())?;
        terminal::prepare(&source, a.operation, &verify)?;
        verify().and(decision.close()).and(running.close()).and(checkpoint.close())?;
        terminal::finish(&source, &global, guard)
    })();
    result.and(global.close()).and(source.finish()).and(guard())
}
