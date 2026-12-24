//! Read the exact historical retirement, including a partially archived prefix.
use super::*;
use files::release_retirement_archive::Archive;

pub(in crate::proxy::policy::installation) struct Previous {
    completed: Completed,
    provider: Record,
    archive: Option<Archive>,
    moved: usize,
    operation: uuid::Uuid,
}

fn record_names() -> [&'static str; 6] {
    let (maintenance, maintenance_ack) = names(Job::Maintenance);
    let (agent, agent_ack) = names(Job::Agent);
    [INTENT, maintenance, maintenance_ack, agent, agent_ack, COMPLETE]
}

pub(super) fn slots(identity: &Identity) -> [(&RootDirectory, &'static str); 9] {
    let private = &identity.installation;
    let public = &identity.public;
    let [intent, a, b, c, d, complete] = record_names();
    [(private, intent), (private, a), (private, b), (private, c), (private, d), (private, complete),
        (public, crate::proxy::service_launchd::RETIREMENT), (public, crate::proxy::service_launchd::PROVIDER_RETIREMENT),
        (public, crate::proxy::service_launchd::RELEASE_MUTATION)]
}

impl Previous {
    pub(in crate::proxy::policy::installation) fn open(identity: &Identity, layout: &runtime::RecoveryLayoutData, publication: [[u8; 32]; 2]) -> Result<Self> {
        if layout.pair.0 == layout.pair.1 || layout.pair.1 != identity.runtime_binding.release_commitment() { return Err(denied()); }
        let root = &identity.installation;
        let archive = Archive::open(root, layout.operation)?;
        let moved = archive.as_ref().map(|dir| dir.prefix(&slots(identity))).transpose()?.unwrap_or(0);
        if moved > 8 || (moved > 0 && !root.has_entry(files::release_origin::ACTIVATION)?)
            || (archive.is_none() && (root.has_entry(files::release_origin::ACTIVATION)? || root.has_entry(files::release_origin::ACTIVATION_STAGE)?)) { return Err(denied()); }
        let source = service_launchd::stamp_data(identity, layout.pair.0, &layout.runtimes[0]);
        let marker_root = |index| -> Result<&RootDirectory> {
            if index < moved { Ok(archive.as_ref().ok_or_else(denied)?.directory()) } else { Ok(&identity.public) }
        };
        let provider = marker_root(7)?.record_exact(crate::proxy::service_launchd::PROVIDER_RETIREMENT, LIMIT, 0o644)?;
        let completed = Completed::from_source(identity, source, layout.pair.0, publication, marker_root(6)?, &|index, name| {
            let dir = if index < moved { archive.as_ref().ok_or_else(denied)?.directory() } else { root };
            dir.record_exact(name, LIMIT, 0o600)
        })?;
        let value = Self { completed, provider, archive, moved, operation: layout.operation };
        value.completed.request_boot(value.provider.bytes())?;
        value.check(identity)?;
        Ok(value)
    }

    pub(in crate::proxy::policy::installation) fn check(&self, identity: &Identity) -> Result<()> {
        identity.check()?;
        let root = &identity.installation;
        if let Some(archive) = &self.archive {
            if archive.prefix(&slots(identity))? != self.moved { return Err(denied()); }
        } else if root.has_entry(&self.operation.to_string())? { return Err(denied()); }
        for (index, record) in self.completed.proofs.private.iter().enumerate() {
            let dir = if index < self.moved { self.archive.as_ref().ok_or_else(denied)?.directory() } else { root };
            record.check_bytes(dir)?;
        }
        let marker_root = |index| -> Result<&RootDirectory> {
            if index < self.moved { Ok(self.archive.as_ref().ok_or_else(denied)?.directory()) } else { Ok(&identity.public) }
        };
        for record in &self.completed.proofs.public { record.check_bytes(marker_root(6)?)?; }
        self.provider.check_bytes(marker_root(7)?)?;
        if identity.public.has_entry(crate::proxy::service_launchd::PROVIDER_RETIREMENT_STAGE)? { return Err(denied()); }
        Ok(())
    }

    pub(in crate::proxy::policy::installation) fn prepare_directory(&mut self, identity: &Identity, guard: &impl Fn() -> Result<()>, pure: &impl Fn() -> Result<()>) -> Result<crate::macos_file_identity::PersistentIdentity> {
        if self.archive.is_none() {
            self.check(identity)?;
            let before = || { guard()?; self.completed.check(identity) };
            self.archive = Some(Archive::create(&identity.installation, self.operation, &before, pure)?);
        }
        self.check(identity)?;
        self.archive.as_ref().ok_or_else(denied)?.durable_node(&identity.installation)
    }

    pub(in crate::proxy::policy::installation) fn records(&self, identity: &Identity) -> Result<([[u8; 32]; 6], [u8; 32])> {
        self.check(identity)?;
        let [marker] = self.completed.proofs.public.as_slice() else { return Err(denied()) };
        let records: Vec<_> = self.completed.proofs.private.iter().map(Record::witness).collect();
        Ok((records.try_into().map_err(|_| denied())?, marker.witness()))
    }

    pub(in crate::proxy::policy::installation) fn provider_witness(&self) -> [u8; 32] { self.provider.witness() }

    pub(in crate::proxy::policy::installation) fn archive_receipts(&mut self, identity: &Identity, checkpoint: &Record,
        guard: &impl Fn() -> Result<()>, pure: &impl Fn() -> Result<()>) -> Result<()> {
        let root = &identity.installation;
        let archive = self.archive.as_ref().ok_or_else(denied)?;
        while self.moved < self.completed.proofs.private.len() {
            let check = || { guard()?; self.check(identity)?; checkpoint.check_bytes(root)?; pure() };
            let mut record = self.completed.proofs.private[self.moved].duplicate()?;
            archive.move_record(root, &mut record, &check, pure)?;
            let old = std::mem::replace(&mut self.completed.proofs.private[self.moved], record);
            self.moved += 1;
            old.close()?;
        }
        guard()?; self.check(identity)?; checkpoint.check_bytes(root)?; pure()
    }

    pub(in crate::proxy::policy::installation) fn close(self) -> Result<()> {
        self.completed.close().and(self.provider.close()).and(self.archive.map(Archive::close).transpose().map(|_| ()))
    }
}

// This owner is passed across the successful close of the service read that
// witnessed the old public names. The update fence stays in place throughout.
pub(in crate::proxy::policy::installation) struct MarkerRelease {
    services: Previous,
    checkpoint: Record,
    decision: Record,
    fence: Record,
    selection: files::network_generation::VerifiedSelection,
    global: RootDirectory,
    job: Record,
    jobs: Bundle,
    publication: files::service_launchd::Published,
}

impl MarkerRelease {
    pub(in crate::proxy::policy::installation) fn capture(identity: &Identity, services: Previous, checkpoint: Record,
        global: RootDirectory, decision_witness: [u8; 32], publication: [u8; 32], fence_witness: [u8; 32], preparation: [u8; 32]) -> Result<Self> {
        use crate::proxy::service_jobs::{self, CoordinatorJob};
        let root = &identity.installation;
        let decision = root.record_exact(files::release_commit::NAME, 4096, 0o600)?;
        let fence = identity.public.record_exact(crate::proxy::service_launchd::RELEASE_MUTATION, 4096, 0o644)?;
        let selection = files::network_generation::VerifiedSelection::open(root)?;
        let job = global.record_exact(CoordinatorJob::names().1, service_jobs::LIMIT, 0o644)?;
        let selected = crate::proxy::policy::digest(b"milvago.macos.decided-coordinator-publication.v1", &[&decision.witness(), &selection.witness()]);
        if services.moved < 6 || decision.witness() != decision_witness || fence.witness() != fence_witness || selected != publication { return Err(denied()); }
        let jobs = identity.runtime_binding.service_jobs(identity.public.directory())?;
        let publication = files::service_launchd::reopen(&identity.public, root, &global,
            service_launchd::stamp(identity), preparation, &jobs)?;
        let value = Self { services, checkpoint, decision, fence, selection, global, job, jobs, publication };
        value.check(identity)?;
        Ok(value)
    }

    fn check(&self, identity: &Identity) -> Result<()> {
        let root = &identity.installation;
        self.services.check(identity)?;
        self.fence.check_bytes(&identity.public)?;
        self.decision.check_bytes(root)?;
        self.checkpoint.check_bytes(root)?;
        if root.has_entry(files::release_origin::ACTIVATION_STAGE)? || root.has_entry(files::release_commit::STAGE)?
            || self.global.has_entry(crate::proxy::service_jobs::CoordinatorJob::names().0)? { return Err(denied()); }
        self.publication.check_at(&identity.public, root, &self.global, &self.jobs)?;
        self.selection.check_file(root, &self.global, &self.job)
    }

    pub(in crate::proxy::policy::installation) fn apply(mut self, identity: &Identity, guard: &impl Fn() -> Result<()>,
        retired: &impl Fn() -> Result<()>, pure: &impl Fn() -> Result<()>) -> Result<Option<Self>> {
        // A new service-account read must have witnessed both public requests
        // already archived before this invocation can release the final fence.
        let ready = self.services.moved == 8;
        let result = (|| {
            while self.services.moved < 8 {
                let check = || { guard()?; retired()?; guard()?; self.check(identity)?; pure() };
                let service = self.services.moved == 6;
                let mut held = if service { self.services.completed.proofs.public[0].duplicate()? } else { self.services.provider.duplicate()? };
                self.services.archive.as_ref().ok_or_else(denied)?.move_record(&identity.public, &mut held, &check, pure)?;
                let slot = if service { &mut self.services.completed.proofs.public[0] } else { &mut self.services.provider };
                let old = std::mem::replace(slot, held);
                self.services.moved += 1;
                old.close()?;
            }
            guard()?; retired()?; guard()?; self.check(identity)?; pure()
        })();
        match result {
            Ok(()) if ready => Ok(Some(self)),
            checked => checked.and(self.close()).map(|()| None),
        }
    }

    pub(in crate::proxy::policy::installation) fn close(self) -> Result<()> {
        self.publication.close().and(self.job.close()).and(self.global.close()).and(self.selection.close()).and(self.checkpoint.close())
            .and(self.decision.close()).and(self.fence.close()).and(self.services.close())
    }
}

pub(in crate::proxy::policy::installation) struct ActivationFence {
    pub(in crate::proxy::policy::installation) markers: MarkerRelease,
    pub(in crate::proxy::policy::installation) budget: preflight::release::bound::ReadBudget,
}
impl ActivationFence {
    pub(in crate::proxy::policy::installation) fn release(self, identity: &Identity, guard: &impl Fn() -> Result<()>,
        retired: &impl Fn() -> Result<()>, lease: &impl Fn() -> Result<()>) -> Result<()> {
        let markers = self.markers;
        let pure = || { self.budget.check()?; lease()?; identity.operation().check() };
        let result = (|| {
            if markers.services.moved != 8 { return Err(denied()); }
            let check = || { guard()?; retired()?; guard()?; markers.check(identity)?; pure() };
            let archive = markers.services.archive.as_ref().ok_or_else(denied)?;
            let mut fence = markers.fence.duplicate()?;
            archive.move_record(&identity.public, &mut fence, &check, &pure)?;
            // After exclusive publication a cold invocation can re-admit the
            // new active Source and verify the same archived decision.
            let checked = (|| {
                fence.check_bytes(archive.directory())?;
                if archive.prefix(&slots(identity))? != 9 { return Err(denied()); }
                identity.check()?; pure()
            })();
            checked.and(fence.close())
        })();
        result.and(markers.close())
    }
}
