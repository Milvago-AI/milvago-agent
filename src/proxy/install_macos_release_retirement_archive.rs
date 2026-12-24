//! Private, operation-scoped archive for the six retired job receipts.
use super::*;

pub(super) const HISTORY: &str = "release-campaign-history";
pub(super) const TRANSACTIONS: &str = "release-transaction-history";
pub(in crate::proxy::policy::installation) fn terminal_store(root: &RootDirectory, create: bool,
    guard: &impl Fn() -> Result<()>, pure: &impl Fn() -> Result<()>) -> Result<RootDirectory> {
    guard()?; pure()?;
    if root.has_entry(TRANSACTIONS)? { return network_generation::child(root, TRANSACTIONS); }
    if create { network_generation::create_child(root, TRANSACTIONS, guard, pure) } else { Err(refused()) }
}

pub(in crate::proxy::policy::installation) fn campaign_store(root: &RootDirectory, create: bool,
    guard: &impl Fn() -> Result<()>, pure: &impl Fn() -> Result<()>) -> Result<Option<RootDirectory>> {
    guard()?; pure()?;
    if root.has_entry(HISTORY)? { return Ok(Some(network_generation::child(root, HISTORY)?)); }
    if create { return Ok(Some(network_generation::create_child(root, HISTORY, guard, pure)?)); }
    Ok(None)
}

pub(in crate::proxy::policy::installation) struct Archive {
    directory: RootDirectory,
}

impl Archive {
    pub(in crate::proxy::policy::installation) fn open(root: &RootDirectory, id: uuid::Uuid) -> Result<Option<Self>> {
        if id.is_nil() || id == uuid::Uuid::max() { return Err(refused()); }
        let name = id.to_string();
        if !root.has_entry(&name)? { return Ok(None); }
        Ok(Some(Self { directory: network_generation::child(root, &name)? }))
    }

    pub(in crate::proxy::policy::installation) fn create(root: &RootDirectory, id: uuid::Uuid, guard: &impl Fn() -> Result<()>, pure: &impl Fn() -> Result<()>) -> Result<Self> {
        if id.is_nil() || id == uuid::Uuid::max() { return Err(refused()); }
        Ok(Self { directory: network_generation::create_child(root, &id.to_string(), guard, pure)? })
    }

    pub(in crate::proxy::policy::installation) fn durable_node(&self, root: &RootDirectory) -> Result<crate::macos_file_identity::PersistentIdentity> {
        self.directory.check()?;
        sync(&self.directory.file)?;
        sync(&root.file)?;
        root.check()?;
        self.directory.check()?;
        Ok(crate::macos_file_identity::capture(&self.directory.file)?)
    }

    pub(in crate::proxy::policy::installation) fn prefix(&self, slots: &[(&RootDirectory, &str)]) -> Result<usize> {
        self.directory.check()?;
        let device = self.directory.file.metadata()?.dev();
        let mut names = Vec::with_capacity(slots.len());
        for (index, &(root, name)) in slots.iter().enumerate() {
            root.check()?;
            if root.file.metadata()?.dev() != device { return Err(refused()); }
            let archived = self.directory.has_entry(name)?;
            if archived == root.has_entry(name)? || archived && index != names.len() { return Err(refused()); }
            if archived { names.push(name); }
        }
        service_layout::inventory(&self.directory.file, &names)?;
        Ok(names.len())
    }

    pub(in crate::proxy::policy::installation) fn directory(&self) -> &RootDirectory { &self.directory }

    pub(in crate::proxy::policy::installation) fn move_record(&self, root: &RootDirectory, record: &mut Record,
        guard: &impl Fn() -> Result<()>, pure: &impl Fn() -> Result<()>) -> Result<()> {
        network_generation::move_same_name(root, &self.directory, record, guard, pure)
    }

    pub(in crate::proxy::policy::installation) fn close(self) -> Result<()> { self.directory.close() }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    #[ignore = "requires an isolated root-owned temporary directory"]
    fn private_retirement_archive_requires_an_exclusive_ordered_prefix() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
        let root = RootDirectory::fixture(path, true).unwrap();
        let names = ["intent", "first-job", "first-ack", "second-job", "second-ack", "complete"];
        for name in names {
            std::fs::write(path.join(name), name).unwrap();
            std::fs::set_permissions(path.join(name), std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let slots = names.map(|name| (&root, name));
        let id = uuid::Uuid::new_v4();
        let archive = Archive::create(&root, id, &|| Ok(()), &|| Ok(())).unwrap();
        let dir = path.join(id.to_string());
        let node = archive.durable_node(&root).unwrap();
        assert_eq!(archive.prefix(&slots).unwrap(), 0);
        std::fs::write(dir.join("unexpected"), b"fixture").unwrap();
        assert!(archive.prefix(&slots).is_err());
        std::fs::remove_file(dir.join("unexpected")).unwrap();
        std::fs::rename(path.join(names[1]), dir.join(names[1])).unwrap();
        assert!(archive.prefix(&slots).is_err());
        std::fs::rename(dir.join(names[1]), path.join(names[1])).unwrap();
        let mut record = root.record_exact(names[0], 128, 0o600).unwrap();
        let original = record.witness();
        std::fs::write(dir.join(names[0]), b"occupied").unwrap();
        assert!(archive.prefix(&slots).is_err());
        assert!(archive.move_record(&root, &mut record, &|| Ok(()), &|| Ok(())).is_err());
        assert_eq!(std::fs::read(dir.join(names[0])).unwrap(), b"occupied");
        std::fs::remove_file(dir.join(names[0])).unwrap();
        archive.move_record(&root, &mut record, &|| Ok(()), &|| Ok(())).unwrap();
        assert_eq!(record.witness(), original);
        record.close().unwrap();
        archive.close().unwrap();
        let reopened = Archive::open(&root, id).unwrap().unwrap();
        assert_eq!(reopened.durable_node(&root).unwrap(), node);
        assert_eq!(reopened.prefix(&slots).unwrap(), 1);
        reopened.close().unwrap();
        root.close().unwrap();
    }
}
