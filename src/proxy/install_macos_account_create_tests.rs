// Native directory calls are substituted; private filesystem journals are real.
use super::*;
use std::{fs, os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt, symlink}, path::PathBuf};
const MACHINE: &str = "macos|ab123456-1234-4321-abcd-0123456789ab";
struct Fixture { path: PathBuf }
impl Fixture {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("account-create-{}", uuid::Uuid::new_v4()));
        fs::DirBuilder::new().mode(0o755).create(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        fs::DirBuilder::new().mode(0o700).create(path.join("installation")).unwrap();
        Self { path }
    }
    fn record(&self, name: &str) -> PathBuf { self.path.join("installation").join(name) }
    fn context(&self, started: Instant) -> Result<Context> {
        Context::load(RootDirectory::strict_fixture(&self.path, false)?,
            RootDirectory::strict_fixture(&self.path.join("installation"), true)?, MACHINE.into(), started)
    }
    fn run(&self, backend: &mut Directory, observe: impl FnMut() -> Result<String>) -> Result<()> {
        perform(self.context(Instant::now())?, &Request::parse(br#"{"schema":1,"uid":1000,"gid":1001}"#)?, backend, observe)
    }
    fn saved_account(&self) -> Account {
        let value: Intent = serde_json::from_slice(&fs::read(self.record(INTENT)).unwrap()).unwrap();
        value.account(&Request::parse(br#"{"schema":1,"uid":1000,"gid":1001}"#).unwrap(), MACHINE).unwrap()
    }
}
impl Drop for Fixture { fn drop(&mut self) { fs::remove_dir_all(&self.path).unwrap(); } }
struct Directory {
    private: PathBuf, account: Option<Account>, group: bool, user: bool,
    calls: Vec<&'static str>, fail_after: Option<&'static str>, foreign: bool, replace_intent: bool,
}
impl Directory {
    fn new(f: &Fixture) -> Self {
        Self { private: f.path.join("installation"), account: None, group: false, user: false,
            calls: Vec::new(), fail_after: None, foreign: false, replace_intent: false }
    }
    fn effect(&mut self, account: Account, role: &'static str) -> Result<()> {
        // The real write must be preceded by the original durable intent.
        let intent: Intent = serde_json::from_slice(&fs::read(self.private.join(INTENT))?)?;
        assert!(intent.account(&Request { schema: 1, uid: account.uid, gid: account.gid }, MACHINE)? == account);
        self.account = Some(account); self.calls.push(role);
        if role == "group" { self.group = true; } else { assert!(self.group); self.user = true; }
        if self.replace_intent {
            let path = self.private.join(INTENT); let old = path.with_extension("original");
            fs::rename(&path, &old)?; fs::copy(&old, &path)?; self.replace_intent = false;
        }
        if self.fail_after == Some(role) { self.fail_after = None; return Err("fixture native result uncertain after effect".into()); }
        Ok(())
    }
}
impl Backend for &mut Directory {
    fn inspect(&mut self, account: Account) -> Result<Presence> {
        if self.foreign || self.account.is_some_and(|expected| expected != account) || self.user && !self.group {
            return Err("fixture foreign or inconsistent account".into());
        }
        Ok(if self.user { Presence::Complete } else if self.group { Presence::Group } else { Presence::Empty })
    }
    fn create_group(&mut self, account: Account) -> Result<()> { assert!(!self.group && !self.user); self.effect(account, "group") }
    fn create_user(&mut self, account: Account) -> Result<()> { assert!(self.group && !self.user); self.effect(account, "user") }
}

#[test]
#[ignore = "Root private account-creation journal fixture"]
fn macos_account_creation_root_creates_disabled_pair_after_original_intent() {
    let f = Fixture::new(); let mut directory = Directory::new(&f);
    f.run(&mut directory, || Ok(MACHINE.into())).unwrap();
    assert_eq!(directory.calls, ["group", "user"]);
    assert!(directory.account.unwrap() == f.saved_account());
    let original = fs::read(f.record(INTENT)).unwrap(); let complete = fs::read(f.record(COMPLETE)).unwrap();
    let intent_inode = fs::metadata(f.record(INTENT)).unwrap().ino(); let complete_inode = fs::metadata(f.record(COMPLETE)).unwrap().ino();
    for name in [INTENT, COMPLETE] {
        let m = fs::metadata(f.record(name)).unwrap(); assert_eq!((m.uid(), m.gid(), m.mode() & 0o7777, m.nlink()), (0, 0, 0o600, 1));
    }
    f.run(&mut directory, || Ok(MACHINE.into())).unwrap();
    assert_eq!(directory.calls, ["group", "user"]);
    assert_eq!(fs::read(f.record(INTENT)).unwrap(), original); assert_eq!(fs::read(f.record(COMPLETE)).unwrap(), complete);
    assert_eq!(fs::metadata(f.record(INTENT)).unwrap().ino(), intent_inode); assert_eq!(fs::metadata(f.record(COMPLETE)).unwrap().ino(), complete_inode);
}

#[test]
#[ignore = "Root private account-creation journal fixture"]
fn macos_account_creation_root_resumes_uncertain_group_without_recreating_it() {
    let f = Fixture::new(); let mut directory = Directory::new(&f); directory.fail_after = Some("group");
    assert!(f.run(&mut directory, || Ok(MACHINE.into())).is_err());
    let account = f.saved_account(); let bytes = fs::read(f.record(INTENT)).unwrap();
    assert!(directory.group && !directory.user && !f.record(COMPLETE).exists());
    f.run(&mut directory, || Ok(MACHINE.into())).unwrap();
    assert!(f.saved_account() == account); assert_eq!(fs::read(f.record(INTENT)).unwrap(), bytes); assert_eq!(directory.calls, ["group", "user"]);
}

#[test]
#[ignore = "Root private account-creation journal fixture"]
fn macos_account_creation_root_resumes_uncertain_user_without_new_guid_or_write() {
    let f = Fixture::new(); let mut directory = Directory::new(&f); directory.fail_after = Some("user");
    assert!(f.run(&mut directory, || Ok(MACHINE.into())).is_err());
    let account = f.saved_account(); assert!(directory.group && directory.user && !f.record(COMPLETE).exists());
    f.run(&mut directory, || Ok(MACHINE.into())).unwrap();
    assert!(f.saved_account() == account); assert_eq!(directory.calls, ["group", "user"]);
}

#[test]
#[ignore = "Root private account-creation journal fixture"]
fn macos_account_creation_root_foreign_names_ids_or_guids_create_no_intent() {
    let f = Fixture::new(); let mut directory = Directory::new(&f); directory.foreign = true;
    assert!(f.run(&mut directory, || Ok(MACHINE.into())).is_err());
    assert!(directory.calls.is_empty() && !f.record(INTENT).exists() && !f.record(COMPLETE).exists());
}

#[test]
#[ignore = "Root private account-creation journal fixture"]
fn macos_account_creation_root_changed_request_preserves_original_pending_group() {
    let f = Fixture::new(); let mut directory = Directory::new(&f); directory.fail_after = Some("group");
    assert!(f.run(&mut directory, || Ok(MACHINE.into())).is_err());
    let original = fs::read(f.record(INTENT)).unwrap();
    let request = Request::parse(br#"{"schema":1,"uid":1002,"gid":1001}"#).unwrap();
    assert!(perform(f.context(Instant::now()).unwrap(), &request, &mut directory, || Ok(MACHINE.into())).is_err());
    assert_eq!(directory.calls, ["group"]); assert_eq!(fs::read(f.record(INTENT)).unwrap(), original); assert!(!f.record(COMPLETE).exists());
}

#[test]
#[ignore = "Root private account-creation journal fixture"]
fn macos_account_creation_root_resynchronizes_intent_before_resuming_native_effects() {
    let f = Fixture::new(); let mut directory = Directory::new(&f); directory.fail_after = Some("group");
    assert!(f.run(&mut directory, || Ok(MACHINE.into())).is_err());
    let metadata = fs::metadata(f.record(INTENT)).unwrap(); files::inject_sync_fault(metadata.dev(), metadata.ino());
    assert!(f.run(&mut directory, || Ok(MACHINE.into())).is_err()); assert!(files::sync_fault_consumed());
    assert_eq!(directory.calls, ["group"]); assert!(!f.record(COMPLETE).exists());
}

#[test]
#[ignore = "Root private account-creation journal fixture"]
fn macos_account_creation_root_refuses_same_byte_intent_replacement_after_native_effect() {
    let f = Fixture::new(); let mut directory = Directory::new(&f); directory.replace_intent = true;
    assert!(f.run(&mut directory, || Ok(MACHINE.into())).is_err());
    assert_eq!(directory.calls, ["group"]); assert!(!f.record(COMPLETE).exists());
    assert!(f.record(INTENT).with_extension("original").is_file());
}

#[test]
#[ignore = "Root private account-creation journal fixture"]
fn macos_account_creation_root_changed_machine_stops_before_user_or_completion() {
    let f = Fixture::new(); let mut directory = Directory::new(&f); let mut calls = 0;
    assert!(f.run(&mut directory, || { calls += 1; Ok(if calls >= 6 { "macos|bb123456-1234-4321-abcd-0123456789ab".into() } else { MACHINE.into() }) }).is_err());
    assert_eq!(directory.calls, ["group"]); assert!(!f.record(COMPLETE).exists()); assert!(!directory.user);
}

#[test]
#[ignore = "Root private account-creation journal fixture"]
fn macos_account_creation_root_existing_runtime_and_expired_budget_have_no_effect() {
    let f = Fixture::new(); let mut directory = Directory::new(&f);
    assert!(f.context(Instant::now() - BUDGET).is_err()); assert!(directory.calls.is_empty());
    fs::write(f.path.join("runtime.json"), b"existing runtime").unwrap();
    assert!(f.run(&mut directory, || Ok(MACHINE.into())).is_err()); assert!(directory.calls.is_empty() && !f.record(INTENT).exists());
}

#[test]
#[ignore = "Root private account-creation journal fixture"]
fn macos_account_creation_root_partial_or_unpaired_completion_is_preserved_and_refused() {
    for paired in [false, true] {
        let f = Fixture::new(); let mut directory = Directory::new(&f);
        if paired { f.run(&mut directory, || Ok(MACHINE.into())).unwrap(); }
        fs::write(f.record(COMPLETE), b"{partial").unwrap(); fs::set_permissions(f.record(COMPLETE), fs::Permissions::from_mode(0o600)).unwrap();
        let before = directory.calls.clone();
        assert!(f.run(&mut directory, || Ok(MACHINE.into())).is_err());
        assert_eq!(directory.calls, before); assert_eq!(fs::read(f.record(COMPLETE)).unwrap(), b"{partial");
    }
}

#[test]
#[ignore = "Root private account-creation journal fixture"]
fn macos_account_creation_root_links_and_unsafe_private_record_modes_are_refused() {
    for linked in [false, true] {
        let f = Fixture::new(); let mut directory = Directory::new(&f);
        if linked { symlink("missing", f.record(INTENT)).unwrap(); }
        else { fs::write(f.record(INTENT), b"{}").unwrap(); fs::set_permissions(f.record(INTENT), fs::Permissions::from_mode(0o644)).unwrap(); }
        assert!(f.run(&mut directory, || Ok(MACHINE.into())).is_err()); assert!(directory.calls.is_empty());
    }
}

#[test]
fn macos_account_creation_input_refuses_images_non_scalars_duplicate_and_reserved_ids() {
    assert!(Request::parse(br#"{"schema":1,"uid":1000,"gid":1001}"#).is_ok());
    for input in [b"image/png".as_slice(), b"[]", b"null", b"\x89PNG\0", b"{\"schema\":1,\"uid\":1000,\"gid\":1001,\"extra\":1}",
        b"{\"schema\":1,\"uid\":1000,\"uid\":1001,\"gid\":1001}", b"{\"schema\":1,\"uid\":[],\"gid\":1001}",
        b"{\"schema\":1,\"uid\":0,\"gid\":1001}", b"{\"schema\":1,\"uid\":1000,\"gid\":0}", b"{\"schema\":1,\"uid\":2147483648,\"gid\":1001}",
        b"{\"schema\":2,\"uid\":1000,\"gid\":1001}", b"{\"schema\":1,\"uid\":true,\"gid\":1001}", b"{\"schema\":1,\"uid\":1.5,\"gid\":1001}"]
    { assert!(Request::parse(input).is_err()); }
    assert!(Request::parse(&[b' '; 257]).is_err());
}
