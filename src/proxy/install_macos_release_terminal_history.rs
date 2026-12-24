//! Close the update transaction after ordinary startup and rollback archival.
//! The finalizing receipt moves last, so a cold invocation can always find
//! the operation while any fixed slot is still occupied.
use super::*;
use files::{release_commit, release_origin, release_retirement_archive::{Archive, terminal_store}, release_runtime};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Seal {
    schema: u32,
    operation: uuid::Uuid,
    current: [u8; 32],
    archive: crate::macos_file_identity::PersistentIdentity,
    receipts: [[u8; 32]; 6],
}

fn slots(source: &Source) -> [(&RootDirectory, &'static str, usize, u32); 6] {
    let root = &source.installation;
    [(root, release_runtime::BOOTSTRAP_OLD, 16384, 0o600), (&source.public, release_runtime::RUNTIME_OLD, 16384, 0o644),
     (root, "release-mutation.intent.json", 49152, 0o600), (root, release_commit::NAME, LIMIT, 0o600),
     (root, release_origin::ACTIVATION, LIMIT, 0o600), (root, release_origin::RUNNING, LIMIT, 0o600)]
}

pub(super) fn prepare(source: &Source, operation: uuid::Uuid, guard: &impl Fn() -> Result<()>) -> Result<()> {
    let root = &source.installation;
    let pure = || source.operation().check();
    let store = terminal_store(root, true, guard, &pure)?;
    let archive = match Archive::open(&store, operation)? {
        Some(v) => v, None => Archive::create(&store, operation, guard, &pure)?,
    };
    let result = (|| {
        let slots = slots(source);
        if archive.prefix(&slots.map(|(root, name, _, _)| (root, name)))? != 0 { return Err(denied()); }
        let mut records = Vec::new();
        for (dir, name, limit, mode) in slots { records.push(dir.record_exact(name, limit, mode)?); }
        let receipts = records.iter().map(Record::witness).collect::<Vec<_>>().try_into().map_err(|_|denied())?;
        let bytes = serde_json::to_vec(&Seal { schema: 1, operation, current: source.runtime_binding.release_commitment(),
            archive: archive.durable_node(&store)?, receipts })?;
        let check = || {
            guard()?; source.check()?;
            for (r, (dir, _, _, _)) in records.iter().zip(slots) { r.check_bytes(dir)?; }
            pure()
        };
        let record = release_origin::finalizing(root, &bytes, &check, &pure)?;
        let checked = check().and(record.check_bytes(root));
        let closed = records.into_iter().fold(Ok(()), |done, r| done.and(r.close()));
        checked.and(record.close()).and(closed)
    })();
    result.and(archive.close()).and(store.close()).and(pure())
}

pub(super) fn finish(source: &Source, global: &RootDirectory, guard: &impl Fn() -> Result<()>) -> Result<()> {
    let root = &source.installation;
    let pure = || source.operation().check();
    let mut record = root.record_exact(release_origin::FINALIZING, LIMIT, 0o600)?;
    let seal: Seal = serde_json::from_slice(record.bytes())?;
    if seal.schema != 1 || seal.current != source.runtime_binding.release_commitment() || serde_json::to_vec(&seal)? != record.bytes()
        || source.runtime_binding.version() != env!("CARGO_PKG_VERSION") || root.has_entry(release_origin::FINALIZING_STAGE)? { return Err(denied()); }
    let store = terminal_store(root, false, guard, &pure)?;
    let archive = Archive::open(&store, seal.operation)?.ok_or_else(denied)?;
    let slots = slots(source);
    let mut positions = slots.map(|(dir, name, _, _)| (dir, name)).to_vec();
    positions.push((root, release_origin::FINALIZING));
    let mut moved = archive.prefix(&positions)?;
    if moved > slots.len() || archive.durable_node(&store)? != seal.archive { return Err(denied()); }
    let mut records = Vec::new();
    for (i, &(dir, name, limit, mode)) in slots.iter().enumerate() {
        let location = if i < moved { archive.directory() } else { dir };
        let r = location.record_exact(name, limit, mode)?;
        if r.witness() != seal.receipts[i] { return Err(denied()); }
        records.push(r);
    }
    let check = |records: &[Record], prefix| -> Result<()> {
        source.check()?; global.check()?;
        if archive.durable_node(&store)? != seal.archive || archive.prefix(&positions)? != prefix { return Err(denied()); }
        for (i, r) in records.iter().enumerate() {
            r.check_bytes(if i < prefix { archive.directory() } else { slots[i].0 })?;
        }
        pure()
    };
    let selected = files::network_generation::VerifiedSelection::open(root)?;
    let job = global.record_exact(crate::proxy::service_jobs::CoordinatorJob::names().1, crate::proxy::service_jobs::LIMIT, 0o644)?;
    let verify = || { guard()?; source.check()?; selected.check_file(root, global, &job)?; pure() };
    let result = (|| {
        verify()?; check(&records, moved)?; record.check_bytes(root)?;
        let facts = release_commit::observed_facts(&records[3])?;
        let activation: Activation = serde_json::from_slice(records[4].bytes())?;
        let running: Running = serde_json::from_slice(records[5].bytes())?;
        if serde_json::to_vec(&activation)? != records[4].bytes() || serde_json::to_vec(&running)? != records[5].bytes()
            || activation.schema != 2 || activation.edition != crate::extension_update::EDITION
            || activation.previous == activation.current || activation.operation != seal.operation || facts.operation != seal.operation || activation.current != seal.current
            || (facts.previous, facts.current, facts.fence) != (activation.previous, activation.current, activation.fence)
            || facts.roots != release_commit::roots(source)? || facts.runtime != source.runtime_record.witness()
            || facts.bootstrap != source.runtime_binding.intent_witness() || Some(facts.origin) != source.origin.as_ref().map(super::super::super::release_origin::Origin::witness)
            || [facts.original_bootstrap, facts.original_runtime, facts.intent, activation.decision] != seal.receipts[..4]
            || running.startup != ActivatedRelease::from_activation(&activation, &records[4])
            || running.request != ActivatedRelease::request_digest(&source.runtime_binding.origin_request()?)
            || activation.publication != crate::proxy::policy::digest(b"milvago.macos.decided-coordinator-publication.v1",
                &[&activation.decision, &selected.witness()]) { return Err(denied()); }
        let retired = RetiredArchive::open(source, &activation)?;
        let verify_history = || {
            verify()?;
            if global.has_entry(crate::proxy::service_jobs::CoordinatorJob::names().0)?
                || root.has_entry(release_commit::STAGE)? || root.has_entry(release_origin::ACTIVATION_STAGE)?
                || root.has_entry(release_origin::RUNNING_STAGE)? || root.has_entry(release_origin::FINALIZING_STAGE)? {
                return Err(denied());
            }
            retired.check(source)
        };
        if !activation.metadata.as_ref().ok_or_else(denied)?.completed(root, seal.operation)?
            || activation.code.as_ref().ok_or_else(denied)?.saved(root, seal.operation)? != 4 { return Err(denied()); }
        if let Some(inventory) = &running.campaign { if !inventory.archived(root, seal.operation)? { return Err(denied()); } }
        activation.layouts.as_ref().ok_or_else(denied)?.retire(source, seal.operation, &verify, &pure)?;
        while moved < slots.len() {
            check(&records, moved)?; record.check_bytes(root)?;
            archive.move_record(slots[moved].0, &mut records[moved], &|| { verify_history()?; record.check_bytes(root) }, &pure)?;
            moved += 1;
            #[cfg(test)] if moved == 3 { files::fault(files::Fault::ReleaseHistoryThird)?; }
        }
        check(&records, moved)?; record.check_bytes(root)?;
        for (i, r) in records.iter().enumerate() { r.durable(archive.directory())?; slots[i].0.sync_directory()?; }
        let before_seal = || { verify_history()?; check(&records, slots.len()) };
        archive.move_record(root, &mut record, &before_seal, &pure)?;
        verify_history()?; check(&records, slots.len() + 1)?;
        record.durable(archive.directory())?;
        retired.close()
    })();
    let closed = records.into_iter().fold(Ok(()), |done, r| done.and(r.close()));
    result.and(closed).and(job.close()).and(selected.close()).and(record.close()).and(archive.close()).and(store.close()).and(pure())
}
