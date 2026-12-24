//! Archive the signed predecessor's resource-layout receipts per user. Active
//! user directories, delegated resources, and the current journals stay live.
use super::*;
use super::release_retirement_archive::Archive;
use crate::proxy::service_layout::Kind;
use serde::{Deserialize, Serialize};

pub(super) const STORE: &str = "release-layout-history";
const PUBLIC: &str = ".release-layout.original";
const PRIVATE: [&str; 4] = [".release-layout-intent.original", ".release-layout-prepared.original",
    ".release-layout-delegated.original", ".release-layout-complete.original"];
const LIMIT: usize = 16384;
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::proxy::policy::installation) struct Index { digest: [u8; 32] }

struct Scope { user: u32, public: RootDirectory, journal: RootDirectory, store: RootDirectory, archive: Archive }
impl Scope {
    fn open(i: &super::super::Identity, op: uuid::Uuid, user: u32, create: bool, guard: &impl Fn() -> Result<()>,
        pure: &impl Fn() -> Result<()>) -> Result<Option<Self>> {
        let service = user == 0;
        let name = if service { Kind::Service.name(i.account.uid) } else { Kind::Review.name(user) };
        let public = service_layout::sub(&i.public, &name, false)?;
        let journal = if service { i.installation.reopen()? } else { service_layout::sub(&i.installation, &name, true)? };
        let mut any = public.has_entry(PUBLIC)?;
        if !service { for n in PRIVATE { any |= journal.has_entry(n)?; } }
        let store = if journal.has_entry(STORE)? { network_generation::child(&journal, STORE)? }
            else if any && create { network_generation::create_child(&journal, STORE, guard, pure)? }
            else if any { return Err(refused()); } else { public.close().and(journal.close())?; return Ok(None); };
        let archive = match Archive::open(&store, op)? {
            Some(v) => v, None if any && create => Archive::create(&store, op, guard, pure)?,
            None if !any => { public.close().and(journal.close()).and(store.close())?; return Ok(None); },
            None => return Err(refused()),
        };
        Ok(Some(Self { user, public, journal, store, archive }))
    }
    fn slots(&self) -> Vec<(&RootDirectory, &'static str)> {
        let mut slots = Vec::with_capacity(5);
        if self.user != 0 { slots.extend(PRIVATE.map(|name| (&self.journal, name))); }
        slots.push((&self.public, PUBLIC)); slots
    }
    fn observe(&self, only_original: bool) -> Result<(usize, Vec<Record>, [u8; 32])> {
        let slots = self.slots();
        let prefix = self.archive.prefix(&slots)?;
        if only_original && prefix != 0 { return Err(refused()); }
        let mut records = Vec::new();
        for (i, (root, name)) in slots.iter().enumerate() {
            let location = if i < prefix { self.archive.directory() } else { root };
            records.push(location.record_exact(name, LIMIT, if *name == PUBLIC { 0o644 } else { 0o600 })?);
        }
        let dirs = [self.public.directory().persistent_identity()?, self.journal.directory().persistent_identity()?,
            self.archive.durable_node(&self.store)?];
        let mut bytes = Vec::new();
        for r in &records { bytes.extend_from_slice(&r.witness()); }
        let digest = crate::proxy::policy::digest(b"milvago.macos.previous-user-layout.v1", &[&self.user.to_be_bytes(), &serde_json::to_vec(&dirs)?, &bytes]);
        Ok((prefix, records, digest))
    }
    fn close(self) -> Result<()> { self.archive.close().and(self.store.close()).and(self.journal.close()).and(self.public.close()) }
}

impl Index {
    fn scopes(i: &super::super::Identity, op: uuid::Uuid, create: bool, guard: &impl Fn() -> Result<()>, pure: &impl Fn() -> Result<()>)
        -> Result<(Vec<(u32, [u8; 32])>, [u8; 32])> {
        guard()?;
        let users = review_profiles::Inventory::capture(&i.public, &i.installation, i.account.uid, pure)?;
        let mut groups = Vec::new(); let mut bytes = Vec::new();
        for uid in std::iter::once(0).chain(users.uids()) {
            pure()?;
            if let Some(scope) = Scope::open(i, op, uid, create, guard, pure)? {
                let (_, records, fact) = scope.observe(create)?;
                for r in records { r.close()?; }
                bytes.extend_from_slice(&fact);
                scope.close()?; groups.push((uid, fact));
            }
        }
        guard()?; users.check(&i.public, &i.installation, pure)?;
        Ok((groups, crate::proxy::policy::digest(b"milvago.macos.previous-layouts.v1", &[op.as_bytes(), &bytes])))
    }
    pub(in crate::proxy::policy::installation) fn capture(i: &super::super::Identity, op: uuid::Uuid, guard: &impl Fn() -> Result<()>,
        pure: &impl Fn() -> Result<()>) -> Result<Self> {
        let (_, digest) = Self::scopes(i, op, true, guard, pure)?;
        pure()?; Ok(Self { digest })
    }
    pub(in crate::proxy::policy::installation) fn retire(&self, i: &super::super::Identity, op: uuid::Uuid, guard: &impl Fn() -> Result<()>,
        pure: &impl Fn() -> Result<()>) -> Result<()> {
        let (groups, digest) = Self::scopes(i, op, false, guard, pure)?;
        if digest != self.digest { return Err(refused()); }
        for (uid, expected) in groups {
            let scope = Scope::open(i, op, uid, false, guard, pure)?.ok_or_else(refused)?;
            let (mut moved, mut records, actual) = scope.observe(false)?;
            if actual != expected { return Err(refused()); }
            let slots = scope.slots();
            let check = |records: &[Record], prefix| -> Result<()> {
                guard()?; i.check()?;
                if scope.archive.prefix(&slots)? != prefix { return Err(refused()); }
                for (n, r) in records.iter().enumerate() {
                    r.check_bytes(if n < prefix { scope.archive.directory() } else { slots[n].0 })?;
                }
                pure()
            };
            check(&records, moved)?;
            while moved < records.len() {
                scope.archive.move_record(slots[moved].0, &mut records[moved], guard, pure)?;
                moved += 1; check(&records, moved)?;
            }
            for (n, r) in records.into_iter().enumerate() { r.durable(scope.archive.directory())?; sync(&slots[n].0.file)?; r.close()?; }
            scope.close()?;
        }
        let (groups, digest) = Self::scopes(i, op, false, guard, pure)?;
        if digest != self.digest { return Err(refused()); }
        for (uid, expected) in groups {
            let scope = Scope::open(i, op, uid, false, guard, pure)?.ok_or_else(refused)?;
            let (_, records, actual) = scope.observe(false)?;
            if actual != expected { return Err(refused()); }
            for r in records { r.close()?; }
            let slots = scope.slots();
            if scope.archive.prefix(&slots)? != slots.len() { return Err(refused()); }
            scope.close()?;
        }
        pure()
    }
}
