//! Preserve the actual predecessor directories. Moving a rollback copy never
//! authorizes executing it. All parent directories and names are closed roles.
use super::*;
use super::release_retirement_archive::Archive;
use crate::macos_file_identity::PersistentIdentity as Node;
use serde::{Deserialize, Serialize};

pub(super) const STORE: &str = "release-code-history";
const NAMES: [&str; 3] = [".release-service-jobs.original", ".release-review.original", ".release-bin.original"];

fn app_name() -> &'static str {
    if crate::extension_update::EDITION == "community" { ".milvago-community-application.original" }
    else { ".milvago-commercial-application.original" }
}
fn names() -> [&'static str; 4] { [NAMES[0], NAMES[1], app_name(), NAMES[2]] }

fn directory(parent: &File, name: &str) -> Result<Option<File>> {
    let name = std::ffi::CString::new(name)?;
    let raw = unsafe { libc::openat(parent.as_raw_fd(), name.as_ptr(),
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC) };
    if raw < 0 {
        let error = std::io::Error::last_os_error();
        return if error.kind() == std::io::ErrorKind::NotFound { Ok(None) } else { Err(error.into()) };
    }
    let file = unsafe { File::from_raw_fd(raw) };
    let m = protected_unix::acl_metadata(&file)?;
    if !m.is_dir() || m.uid() != 0 || m.gid() != 0 || m.mode() & 0o7777 != 0o755 { return Err(refused()); }
    Ok(Some(file))
}

struct Parents<'a> {
    public: &'a RootDirectory,
    applications: application_bundle::Applications,
    store: RootDirectory,
    archive: Archive,
}
impl<'a> Parents<'a> {
    fn open(i: &'a super::super::Identity, op: uuid::Uuid, create: bool, guard: &impl Fn() -> Result<()>,
        pure: &impl Fn() -> Result<()>) -> Result<Self> {
        guard()?; pure()?;
        let root = &i.installation;
        let store = if root.has_entry(STORE)? { network_generation::child(root, STORE)? }
            else if create { network_generation::create_child(root, STORE, guard, pure)? } else { return Err(refused()); };
        let archive = match Archive::open(&store, op)? {
            Some(v) => v, None if create => Archive::create(&store, op, guard, pure)?, None => return Err(refused()),
        };
        #[cfg(target_os="macos")] let applications = application_bundle::Applications::installed()?;
        #[cfg(all(test,target_os="linux"))] let applications = application_bundle::Applications::fixture(&i.public.path.join("Applications"))?;
        Ok(Self { public: &i.public, applications, store, archive })
    }
    fn parent(&self, index: usize) -> Result<&File> {
        if index == 2 { self.applications.descriptor() } else { self.public.check()?; Ok(&self.public.file) }
    }
    fn prefix(&self, index: &Index) -> Result<usize> {
        self.public.check()?; self.applications.check()?; self.store.check()?;
        let target = self.archive.directory();
        if target.directory().persistent_identity()? != index.archive
            || crate::macos_file_identity::capture(self.applications.descriptor()?)? != index.applications { return Err(refused()); }
        let mut moved = Vec::new();
        for (i, name) in names().into_iter().enumerate() {
            let old = directory(self.parent(i)?, name)?;
            let saved = directory(&target.file, name)?;
            let current = match (old, saved) {
                (Some(f), None) => f,
                (None, Some(f)) if i == moved.len() => { moved.push(name); f },
                _ => return Err(refused()),
            };
            if crate::macos_file_identity::capture(&current)? != index.nodes[i] { return Err(refused()); }
            close(current)?;
        }
        service_layout::inventory(&target.file, &moved)?;
        Ok(moved.len())
    }
    fn close(self) -> Result<()> { self.archive.close().and(self.store.close()).and(self.applications.close()) }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::proxy::policy::installation) struct Index { archive: Node, applications: Node, nodes: [Node; 4] }

impl Index {
    pub(in crate::proxy::policy::installation) fn capture(i: &super::super::Identity, op: uuid::Uuid,
        guard: &impl Fn() -> Result<()>, pure: &impl Fn() -> Result<()>) -> Result<Self> {
        let parents = Parents::open(i, op, true, guard, pure)?;
        let result = (|| -> Result<Self> {
            let jobs = service_layout::sub(&i.public, NAMES[0], false)?;
            let publication = jobs.record_exact(crate::proxy::service_jobs::RECEIPT, 4096, 0o644)?;
            let job: crate::proxy::service_jobs::Publication = serde_json::from_slice(publication.bytes())?;
            let intent = i.installation.record_exact(".release-service-jobs-intent.original", 4096, 0o600)?;
            if job.schema != 2 || serde_json::to_vec(&job)? != publication.bytes() || job.intent_sha256 != crate::sha256_hex(intent.bytes())
                || job.node != jobs.directory().persistent_identity()? { return Err(refused()); }
            let mut nodes = vec![job.node];
            let closed = publication.close().and(jobs.close()).and(intent.close());
            closed?;
            for name in [".release-review-complete.original", ".release-application-complete.original", ".release-binaries-complete.original"] {
                let r = i.installation.record_exact(name, 16384, 0o600)?;
                let value: serde_json::Value = serde_json::from_slice(r.bytes())?;
                if value.get("schema").and_then(|v|v.as_u64()) != Some(2) { return Err(refused()); }
                let node: Node = serde_json::from_value(value.get("directory").ok_or_else(refused)?.clone())?;
                if !node.is_valid() { return Err(refused()); }
                nodes.push(node); r.close()?;
            }
            let index = Self { nodes: nodes.try_into().map_err(|_|refused())?, archive: parents.archive.durable_node(&parents.store)?,
                applications: crate::macos_file_identity::capture(parents.applications.descriptor()?)? };
            guard()?;
            if parents.prefix(&index)? != 0 { return Err(refused()); }
            pure()?; Ok(index)
        })();
        let closed = parents.close(); let value = result?; closed?; Ok(value)
    }

    pub(in crate::proxy::policy::installation) fn saved(&self, root: &RootDirectory, op: uuid::Uuid) -> Result<usize> {
        let store = network_generation::child(root, STORE)?;
        let archive = Archive::open(&store, op)?.ok_or_else(refused)?;
        let target = archive.directory();
        let result = (|| -> Result<usize> {
            if target.directory().persistent_identity()? != self.archive { return Err(refused()); }
            let mut moved = Vec::new();
            for (i, name) in names().into_iter().enumerate() {
                if let Some(held) = directory(&target.file, name)? {
                    if i != moved.len() || crate::macos_file_identity::capture(&held)? != self.nodes[i] { return Err(refused()); }
                    moved.push(name); close(held)?;
                }
            }
            service_layout::inventory(&target.file, &moved)?;
            Ok(moved.len())
        })();
        let closed = archive.close().and(store.close()); let count = result?; closed?; Ok(count)
    }

    pub(in crate::proxy::policy::installation) fn retire(&self, identity: &super::super::Identity, operation: uuid::Uuid,
        supervisor_reaped: bool, guard: &impl Fn() -> Result<()>, pure: &impl Fn() -> Result<()>) -> Result<()> {
        let parents = Parents::open(identity, operation, false, guard, pure)?;
        let target = parents.archive.directory();
        let result = (|| {
            let mut moved = parents.prefix(self)?;
            if supervisor_reaped && moved < 3 { return Err(refused()); }
            let count = if supervisor_reaped { 4 } else { 3 };
            while moved < count {
                guard()?; identity.check()?; pure()?;
                if parents.prefix(self)? != moved { return Err(refused()); }
                let name = names()[moved];
                let from = parents.parent(moved)?;
                let held = directory(from, name)?.ok_or_else(refused)?;
                let id = crate::macos_file_identity::capture(&held)?;
                if id != self.nodes[moved] || id.volume != self.archive.volume { return Err(refused()); }
                let n = std::ffi::CString::new(name)?;
                pure()?;
                #[cfg(target_os="macos")] let status = unsafe { libc::renameatx_np(from.as_raw_fd(), n.as_ptr(), target.file.as_raw_fd(), n.as_ptr(), libc::RENAME_EXCL) };
                #[cfg(all(test,target_os="linux"))] let status = unsafe { libc::renameat2(from.as_raw_fd(), n.as_ptr(), target.file.as_raw_fd(), n.as_ptr(), libc::RENAME_NOREPLACE) };
                if status != 0 { return Err(std::io::Error::last_os_error().into()); }
                sync(from)?; sync(&target.file)?; sync(&held)?;
                moved += 1;
                if parents.prefix(self)? != moved || crate::macos_file_identity::capture(&held)? != id { return Err(refused()); }
                close(held)?; guard()?; pure()?;
            }
            for (i, name) in names().into_iter().take(moved).enumerate() {
                let held = directory(&target.file, name)?.ok_or_else(refused)?;
                sync(&held)?; close(held)?; sync(parents.parent(i)?)?;
            }
            sync(&target.file)?; guard()?;
            if parents.prefix(self)? != moved { return Err(refused()); }
            pure()
        })();
        result.and(parents.close())
    }
}
