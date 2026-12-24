//! Release the fixed admission slots after the enrolled successor starts.
//! Each historical request stays with its original operation on the same volume.
use super::*;
use files::release_retirement_archive::{campaign_store, Archive};

const SLOTS: [(&str, usize); 6] = [
    (INTENT, LIMIT), (RECEIPT, 4096), ("release-transition.imported.json", 4096),
    ("release-transition.staged.json", 4096), ("release-transition.handoff.json", 16384),
    (release_executable::RECEIPT, 4096),
];

pub(in crate::proxy::policy::installation) struct Release {
    operation: uuid::Uuid,
    previous: [u8; 32],
    current: [u8; 32],
    request: Vec<u8>,
}

impl Release {
    pub(in crate::proxy::policy::installation) fn installed(source: &Source, operation: uuid::Uuid,
        previous: [u8; 32], current: [u8; 32]) -> Result<Self> {
        source.check()?;
        if operation.is_nil() || operation == uuid::Uuid::max() || current != source.runtime_binding.release_commitment()
            || previous == current { return Err(refused()); }
        Ok(Self { operation, previous, current, request: source.runtime_binding.origin_request()? })
    }

    // This isolated file-protocol test uses the six receipts from real campaign
    // preparation before replacing the installed binaries. Startup has its own
    // integrated fixture and production always verifies the installed runtime.
    #[cfg(test)]
    pub(in crate::proxy::policy::installation) fn admitted_fixture(source: &Source, admission: &Admission) -> Result<Self> {
        Ok(Self { operation: admission.operation(source)?, previous: source.runtime_binding.release_commitment(),
            current: admission.successor_commitment(source)?, request: admission.successor.encoded()? })
    }
}

fn check_receipts(source: &Source, records: &[Record; 6], release: &Release) -> Result<()> {
    let (operation, previous, current) = (release.operation, release.previous, release.current);
    let [intent, admitted, imported, staged, handoff, executable] = records;
    let request: Intent = canonical(intent)?;
    let receipt: Receipt = canonical(admitted)?;
    if request.schema != 1 || request.operation != operation || request.previous != previous
        || request.successor.as_bytes() != release.request
        || receipt.schema != 1 || receipt.intent != intent.witness() || receipt.successor != current { return Err(refused()); }
    let admission = crate::proxy::policy::digest(b"milvago.macos.release-admission.v1",
        &[&intent.witness(), &admitted.witness(), &current]);
    let (format, tree, parts) = release_import::historical(imported, operation, admission)?;
    release_staging::check_historical(staged, format, operation, admission, imported.witness(), tree, parts)?;
    release_handoff::check_historical(source, handoff, operation, admission, staged.witness())?;
    release_executable::check_historical(executable, format, operation, admission, staged.witness(), handoff.witness())
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::proxy::policy::installation) struct Inventory {
    directory: crate::macos_file_identity::PersistentIdentity,
    receipts: [[u8; 32]; 6],
}

impl Inventory {
    pub(in crate::proxy::policy::installation) fn capture(source: &Source, release: &Release, guard: &impl Fn() -> Result<()>, pure: &impl Fn() -> Result<()>) -> Result<Option<Self>> {
        let root = &source.installation;
        let operation = release.operation;
        guard()?; source.check()?; pure()?;
        let mut present = 0;
        for (name, _) in SLOTS { if root.has_entry(name)? { present += 1; } }
        if present == 0 {
            if let Some(store) = campaign_store(root, false, guard, pure)? {
                if Archive::open(&store, operation)?.is_some() { return Err(refused()); }
                store.close()?;
            }
            return Ok(None);
        }
        if present != SLOTS.len() { return Err(refused()); }
        let mut records = Vec::with_capacity(SLOTS.len());
        for (name, limit) in SLOTS { records.push(root.record_exact(name, limit, 0o600)?); }
        let records: [Record; 6] = records.try_into().map_err(|_| refused())?;
        check_receipts(source, &records, release)?;
        let store = campaign_store(root, true, guard, pure)?.ok_or_else(refused)?;
        let archive = match Archive::open(&store, operation)? {
            Some(archive) => archive, None => Archive::create(&store, operation, guard, pure)?,
        };
        let result = (|| -> Result<Self> {
            if archive.prefix(&SLOTS.map(|(name, _)| (root, name)))? != 0 { return Err(refused()); }
            let directory = archive.durable_node(&store)?;
            guard()?;
            for record in &records { record.check_bytes(root)?; }
            let receipts = records.each_ref().map(Record::witness);
            pure()?; Ok(Self { directory, receipts })
        })();
        let closed = records.into_iter().fold(Ok(()), |result, record| result.and(record.close()));
        let closed = closed.and(archive.close()).and(store.close());
        let value = result?; closed?; Ok(Some(value))
    }

    pub(in crate::proxy::policy::installation) fn archived(&self, root: &RootDirectory, operation: uuid::Uuid) -> Result<bool> {
        let store = campaign_store(root, false, &|| Ok(()), &|| Ok(()))?.ok_or_else(refused)?;
        let archive = Archive::open(&store, operation)?.ok_or_else(refused)?;
        let result = (|| -> Result<bool> {
            if archive.directory().directory().persistent_identity()? != self.directory { return Err(refused()); }
            if archive.prefix(&SLOTS.map(|(name, _)| (root, name)))? != SLOTS.len() { return Ok(false); }
            for ((name, limit), witness) in SLOTS.into_iter().zip(self.receipts) {
                let held = archive.directory().record_exact(name, limit, 0o600)?;
                if held.witness() != witness { return Err(refused()); }
                held.close()?;
            }
            Ok(true)
        })();
        let closed = archive.close().and(store.close()); let ready = result?; closed?; Ok(ready)
    }
}

pub(in crate::proxy::policy::installation) fn archive_completed(source: &Source, release: &Release, inventory: &Inventory, guard: &impl Fn() -> Result<()>, pure: &impl Fn() -> Result<()>) -> Result<()> {
    let root = &source.installation;
    let operation = release.operation;
    let store = campaign_store(root, false, guard, pure)?.ok_or_else(refused)?;
    let archive = Archive::open(&store, operation)?.ok_or_else(refused)?;
    let slots = SLOTS.map(|(name, _)| (root, name));
    let mut moved = archive.prefix(&slots)?;
    let directory = archive.durable_node(&store)?;
    let where_at = |i: usize, prefix: usize| if i < prefix { archive.directory() } else { root };
    let mut records = Vec::with_capacity(SLOTS.len());
    for (index, (name, limit)) in SLOTS.into_iter().enumerate() {
        records.push(where_at(index, moved).record_exact(name, limit, 0o600)?);
    }
    let mut records: [Record; 6] = records.try_into().map_err(|_| refused())?;
    let verify = |records: &[Record; 6], prefix| -> Result<()> {
        guard()?; source.check()?; store.check()?;
        if directory != inventory.directory || archive.durable_node(&store)? != directory || archive.prefix(&slots)? != prefix { return Err(refused()); }
        for (i, record) in records.iter().enumerate() {
            if record.witness() != inventory.receipts[i] { return Err(refused()); }
            record.check_bytes(where_at(i, prefix))?;
        }
        pure()
    };
    let result = (|| {
        check_receipts(source, &records, release)?;
        verify(&records, moved)?;
        while moved < records.len() {
            archive.move_record(root, &mut records[moved], guard, pure)?;
            moved += 1;
            verify(&records, moved)?;
        }
        for record in &records { record.durable(archive.directory())?; }
        verify(&records, moved)
    })();
    let closed = records.into_iter().fold(Ok(()), |result, record| result.and(record.close()));
    result.and(closed).and(archive.close()).and(store.close()).and(pure())
}
