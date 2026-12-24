//! Per-operation custody of the predecessor's fixed metadata slots. The
//! activated release still uses the live receipts under their normal names.
use super::*;
use super::release_retirement_archive::Archive;
use serde::{Deserialize, Serialize};

pub(super) const STORE: &str = "release-metadata-history";
const LIMIT: usize = 49152;

#[derive(Clone, Copy)]
enum Location { Installation, Public, LaunchDaemons }
use Location::*;

fn entries() -> [(Location, &'static str); 28] {
    let global = super::service_launchd::release::global_names().map(|(_, original)| original);
    [(Installation, ".release-binaries-intent.original"), (Installation, ".release-binaries-complete.original"),
     (Installation, ".release-review-intent.original"), (Installation, ".release-review-complete.original"),
     (Installation, ".release-application-intent.original"), (Installation, ".release-application-complete.original"),
     (Installation, ".release-layout-intent.original"), (Installation, ".release-layout-prepared.original"),
     (Installation, ".release-layout-delegated.original"), (Installation, ".release-layout-complete.original"),
     (Installation, ".release-service-jobs-intent.original"),
     (Installation, ".release-components-intent.original"), (Installation, ".release-components-complete.original"),
     (Installation, ".release-preparation-intent.original"), (Installation, ".release-preparation-complete.original"),
     (Installation, ".release-launchd-intent.original"), (Installation, ".release-launchd-prepared.original"),
     (Installation, ".release-launchd-ready.original"), (Installation, ".release-start-agent-intent.original"),
     (Installation, ".release-start-agent-accepted.original"), (Installation, ".release-start-maintenance-intent.original"),
     (Installation, ".release-start-maintenance-accepted.original"), (Installation, ".release-lifecycle.original"),
     (Public, ".release-application-runtime.original"), (Public, ".release-launchd-receipt.original"),
     (LaunchDaemons, global[0]), (LaunchDaemons, global[1]), (Installation, "release-coordinator-plan.json")]
}

impl Location {
    fn mode(self) -> u32 { match self { Installation => 0o600, _ => 0o644 } }
    fn root<'a>(self, identity: &'a super::super::Identity, global: &'a RootDirectory) -> &'a RootDirectory {
        match self { Installation => &identity.installation, Public => &identity.public, LaunchDaemons => global }
    }
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(in crate::proxy::policy::installation) struct Index {
    present: u32,
    digest: [u8; 32],
    archive: crate::macos_file_identity::PersistentIdentity,
}

fn digest(mask: u32, records: &[Record]) -> [u8; 32] {
    let mut bytes = Vec::with_capacity(4 + 32 * records.len());
    bytes.extend_from_slice(&mask.to_be_bytes());
    for r in records { bytes.extend_from_slice(&r.witness()); }
    crate::proxy::policy::digest(b"milvago.macos.release-backup-metadata.v1", &[&bytes])
}

fn open(root: &RootDirectory, operation: uuid::Uuid, create: bool, guard: &impl Fn() -> Result<()>,
    pure: &impl Fn() -> Result<()>) -> Result<(RootDirectory, Archive)> {
    if operation.is_nil() || operation == uuid::Uuid::max() { return Err(refused()); }
    let store = if root.has_entry(STORE)? { network_generation::child(root, STORE)? }
        else if create { network_generation::create_child(root, STORE, guard, pure)? } else { return Err(refused()); };
    let archive = match Archive::open(&store, operation)? {
        Some(archive) => archive, None if create => Archive::create(&store, operation, guard, pure)?, None => return Err(refused()),
    };
    Ok((store, archive))
}

impl Index {
    pub(in crate::proxy::policy::installation) fn capture(identity: &super::super::Identity, global: &RootDirectory,
        operation: uuid::Uuid, guard: &impl Fn() -> Result<()>, pure: &impl Fn() -> Result<()>) -> Result<Self> {
        guard()?; pure()?;
        let (store, archive) = open(&identity.installation, operation, true, guard, pure)?;
        let mut records = Vec::new();
        let mut mask = 0;
        let slots = entries();
        for (i, (scope, name)) in slots.into_iter().enumerate() {
            let root = scope.root(identity, global);
            if root.has_entry(name)? {
                records.push((root, root.record_exact(name, LIMIT, scope.mode())?));
                mask |= 1 << i;
            }
        }
        let names: Vec<_> = records.iter().map(|(root, record)| (*root, record.name)).collect();
        if archive.prefix(&names)? != 0 { return Err(refused()); }
        let directory = archive.durable_node(&store)?;
        guard()?;
        for (root, r) in &records { r.check_bytes(root)?; }
        for (i, (scope, name)) in slots.into_iter().enumerate() {
            if scope.root(identity, global).has_entry(name)? != (mask & (1 << i) != 0) { return Err(refused()); }
        }
        let records: Vec<_> = records.into_iter().map(|(_,record)| record).collect();
        let value = Self { present: mask, digest: digest(mask, &records), archive: directory };
        let closed = records.into_iter().fold(Ok(()), |done, r| done.and(r.close()));
        closed.and(archive.close()).and(store.close()).and(pure())?;
        Ok(value)
    }

    fn selected(&self) -> Result<Vec<(Location, &'static str)>> {
        let slots = entries();
        if self.present >> slots.len() != 0 { return Err(refused()); }
        Ok(slots.into_iter().enumerate().filter(|(i, _)| self.present & (1 << i) != 0).map(|(_, item)| item).collect())
    }

    pub(in crate::proxy::policy::installation) fn completed(&self, root: &RootDirectory, operation: uuid::Uuid) -> Result<bool> {
        let (store, archive) = open(root, operation, false, &|| Ok(()), &|| Ok(()))?;
        let selected = self.selected()?;
        let result = (|| -> Result<bool> {
            if archive.directory().directory().persistent_identity()? != self.archive { return Err(refused()); }
            let mut records = Vec::new();
            for (scope, name) in selected {
                if !archive.directory().has_entry(name)? { return Ok(false); }
                records.push(archive.directory().record_exact(name, LIMIT, scope.mode())?);
            }
            let names: Vec<_> = records.iter().map(|r| r.name).collect();
            service_layout::inventory(&archive.directory().file, &names)?;
            if digest(self.present, &records) != self.digest { return Err(refused()); }
            for r in records { r.check_bytes(archive.directory())?; r.close()?; }
            Ok(true)
        })();
        let closed = archive.close().and(store.close()); let done = result?; closed?; Ok(done)
    }

    pub(in crate::proxy::policy::installation) fn retire(&self, identity: &super::super::Identity, global: &RootDirectory,
        operation: uuid::Uuid, guard: &impl Fn() -> Result<()>, pure: &impl Fn() -> Result<()>) -> Result<()> {
        let (store, archive) = open(&identity.installation, operation, false, guard, pure)?;
        let selected = self.selected()?;
        let slots: Vec<_> = selected.iter().map(|(scope, name)| (scope.root(identity, global), *name)).collect();
        let mut moved = archive.prefix(&slots)?;
        let mut records = Vec::new();
        for (i, (scope, name)) in selected.iter().enumerate() {
            let root = if i < moved { archive.directory() } else { scope.root(identity, global) };
            records.push(root.record_exact(name, LIMIT, scope.mode())?);
        }
        let check = |records: &[Record], prefix| -> Result<()> {
            guard()?; identity.check()?;
            if archive.durable_node(&store)? != self.archive || archive.prefix(&slots)? != prefix
                || digest(self.present, records) != self.digest { return Err(refused()); }
            for (i, (scope, name)) in entries().into_iter().enumerate() {
                if self.present & (1 << i) == 0 && scope.root(identity, global).has_entry(name)? { return Err(refused()); }
            }
            for (i, r) in records.iter().enumerate() {
                r.check_bytes(if i < prefix { archive.directory() } else { slots[i].0 })?;
            }
            pure()
        };
        let result = (|| {
            check(&records, moved)?;
            while moved < slots.len() {
                archive.move_record(slots[moved].0, &mut records[moved], guard, pure)?;
                moved += 1;
                check(&records, moved)?;
            }
            // A previous process may have exited between rename and fsync.
            for (i, r) in records.iter().enumerate() { r.durable(archive.directory())?; sync(&slots[i].0.file)?; }
            check(&records, moved)
        })();
        let closed = records.into_iter().fold(Ok(()), |done, r| done.and(r.close()));
        result.and(closed).and(archive.close()).and(store.close()).and(pure())
    }
}
