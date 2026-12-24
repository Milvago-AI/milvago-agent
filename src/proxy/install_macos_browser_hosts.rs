//! Native Messaging files are shared system names. Only publish into empty
//! slots. Keep administrator storage separate from Milvago-owned defaults.
use super::{Identity, Source, files, refused, service_artifacts};
use crate::{Result, extension_update as bundle, macos_file_identity::PersistentIdentity as Node,
    protected_unix::{self, Leaf}};
use serde_json::json;
use std::{ffi::CString, fs::File, io::{self, Read, Write},
    os::{fd::{AsRawFd, FromRawFd}, unix::fs::MetadataExt}, path::Path};

const TAG: &std::ffi::CStr = c"app.milvago.native-messaging.v1";
const HOST: &str = "app.milvago.browser.json";
const MAX: usize = 65536;

#[derive(Clone, Copy, PartialEq)]
enum Action { Publish, Verify, Withdraw }

struct Document {
    parents: &'static [&'static str],
    name: String,
    pending: &'static str,
    bytes: Vec<u8>,
    storage: bool,
}

fn documents(chrome: &str, firefox: &str) -> Result<[Document; 3]> {
    let expected = match bundle::EDITION {
        "community" => "browser-community@milvago.app",
        "commercial" => "browser-enterprise@milvago.app",
        _ => return Err(refused()),
    };
    if firefox != expected || chrome.len() != 32 || !chrome.bytes().all(|b| (b'a'..=b'p').contains(&b)) {
        return Err(refused());
    }
    let encode = |value: serde_json::Value| {
        let mut bytes = value.to_string().into_bytes();
        bytes.push(b'\n');
        bytes
    };
    let path = crate::proxy::service_release_job::program();
    let host = json!({"name":"app.milvago.browser","description":"Milvago browser policy bridge",
        "path":path,"type":"stdio"});
    let mut chromium = host.clone();
    chromium["allowed_origins"] = json!([format!("chrome-extension://{chrome}/")]);
    let mut gecko = host;
    gecko["allowed_extensions"] = json!([firefox]);
    // The managed storage default must exist before Firefox can use the relay.
    Ok([
        Document { parents: &["Application Support","Mozilla","ManagedStorage"],
            name: format!("{firefox}.json"), pending: ".browser-storage.pending", storage: true,
            bytes: encode(json!({"name":firefox,"description":"Milvago browser configuration",
                "type":"storage","data":{}})) },
        Document { parents: &["Application Support","Mozilla","NativeMessagingHosts"],
            name: HOST.into(), pending: ".browser-firefox.pending", storage: false, bytes: encode(gecko) },
        Document { parents: &["Google","Chrome","NativeMessagingHosts"],
            name: HOST.into(), pending: ".browser-chrome.pending", storage: false, bytes: encode(chromium) },
    ])
}

struct Roots {
    library: File,
    private: File,
    owner: u32,
}

fn child(parent: &File, name: &str, flags: i32) -> io::Result<File> {
    let name = CString::new(name)?;
    let fd = unsafe { libc::openat(parent.as_raw_fd(), name.as_ptr(),
        flags | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC, 0o600) };
    if fd < 0 { return Err(io::Error::last_os_error()); }
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn same(a: &File, b: &File) -> Result<()> {
    let a = protected_unix::acl_metadata(a)?;
    let b = protected_unix::acl_metadata(b)?;
    if (a.dev(), a.ino()) != (b.dev(), b.ino()) { return Err(refused()); }
    Ok(())
}

impl Roots {
    fn open(identity: &Identity) -> Result<Self> {
        if unsafe { libc::getuid() } != 0 || unsafe { libc::geteuid() } != 0 { return Err(refused()); }
        let path = Path::new("/Library/Application Support/Milvago").join(bundle::EDITION).join("installation");
        let private = protected_unix::verify(&path, Leaf::Directory {owner:0, private:true})?;
        let m = private.metadata()?;
        if identity.installation.directory().object_identity()? != (m.dev(), m.ino()) { return Err(refused()); }
        let library = protected_unix::verify(Path::new("/Library"), Leaf::Directory {owner:0, private:false})?;
        Ok(Self { library, private, owner:0 })
    }

    fn directory(&self, doc: &Document, create: bool, guard: &impl Fn() -> Result<()>) -> Result<Option<File>> {
        let mut parent = self.library.try_clone()?;
        let flags = libc::O_RDONLY | libc::O_DIRECTORY;
        for &name in doc.parents {
            guard()?;
            let dir = match child(&parent, name, flags) {
                Ok(f) => f,
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    if !create { return Ok(None); }
                    let leaf = CString::new(name)?;
                    if unsafe { libc::mkdirat(parent.as_raw_fd(), leaf.as_ptr(), 0o700) } != 0 {
                        return Err(io::Error::last_os_error().into());
                    }
                    let f = child(&parent, name, flags)?;
                    let m = protected_unix::acl_metadata(&f)?;
                    if m.uid() != self.owner || m.mode() & 0o7777 != 0o700 { return Err(refused()); }
                    if unsafe { libc::fchmod(f.as_raw_fd(), 0o755) } != 0 {
                        return Err(io::Error::last_os_error().into());
                    }
                    files::sync(&f)?;
                    files::sync(&parent)?;
                    f
                }
                Err(e) => return Err(e.into()),
            };
            let m = protected_unix::acl_metadata(&dir)?;
            if !m.is_dir() || m.uid() != self.owner || m.mode() & 0o7777 != 0o755 {
                return Err(refused());
            }
            parent = dir;
        }
        Ok(Some(parent))
    }

    // The marker is evidence of ownership only under the verified root-owned
    // path. Copying an xattr onto a different APFS object cannot transfer it.
    fn marker(&self, doc: &Document, file: &File) -> Result<String> {
        Ok(crate::sha256_hex(serde_json::to_vec(&(
            "milvago.browser-host.v1", bundle::EDITION, doc.pending, Node::of_file(&self.private)?,
            Node::of_file(file)?, crate::sha256_hex(&doc.bytes),
        ))?))
    }

    fn owned(&self, doc: &Document, file: &File, bytes: &[u8]) -> Result<bool> {
        if bytes != doc.bytes { return Ok(false); }
        let mut tag = [0u8; 64];
        let count = unsafe { libc::fgetxattr(file.as_raw_fd(), TAG.as_ptr(), tag.as_mut_ptr().cast(),
            tag.len(), 0, 0) };
        if count < 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::ENOATTR) { return Ok(false); }
            return Err(e.into());
        }
        Ok(count == 64 && self.marker(doc, file)?.as_bytes() == tag)
    }

    fn inspect(&self, dir: &File, doc: &Document, action: Action) -> Result<Option<File>> {
        let mut file = match child(dir, &doc.name, libc::O_RDONLY) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let m = protected_unix::acl_metadata(&file)?;
        if !m.is_file() || m.uid() != self.owner || m.mode() & 0o7777 != 0o644 ||
            m.nlink() != 1 || m.len() > MAX as u64 { return Err(refused()); }
        let mut bytes = Vec::new();
        (&mut file).take((MAX + 1) as u64).read_to_end(&mut bytes)?;
        let owned = self.owned(doc, &file, &bytes)?;
        if bytes.len() as u64 != m.len() || files::identity(&m) != files::identity(&protected_unix::acl_metadata(&file)?) {
            return Err(refused());
        }
        if !owned {
            if action == Action::Withdraw { return Ok(None); }
            if !doc.storage { return Err(refused()); }
            // Existing administrator configuration must remain untouched.
            #[derive(serde::Deserialize)]
            struct Managed { name: String, r#type: String, data: serde_json::Map<String, serde_json::Value> }
            let value: Managed = serde_json::from_slice(&bytes).map_err(|_| refused())?;
            if value.name != doc.name.trim_end_matches(".json") || value.r#type != "storage" {
                return Err(refused());
            }
            drop(value.data);
        }
        Ok(Some(file))
    }

    fn publish(&self, dir: &File, doc: &Document, guard: &impl Fn() -> Result<()>) -> Result<()> {
        // Fixed temporary names live in the private installation directory.
        // The enrollment lock serializes publishers. Recover an interrupted write.
        let scratch = CString::new(doc.pending)?;
        match child(&self.private, doc.pending, libc::O_RDONLY) {
            Ok(stale) => {
                let m = protected_unix::acl_metadata(&stale)?;
                if !m.is_file() || m.uid()!=self.owner || m.nlink()!=1 || m.len()>MAX as u64 ||
                    !matches!(m.mode() & 0o7777, 0o600 | 0o644) { return Err(refused()); }
                guard()?;
                same(&stale, &child(&self.private, doc.pending, libc::O_RDONLY)?)?;
                if unsafe { libc::unlinkat(self.private.as_raw_fd(), scratch.as_ptr(), 0) } != 0 {
                    return Err(io::Error::last_os_error().into());
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        guard()?;
        let mut file = child(&self.private, doc.pending, libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL)?;
        let m = protected_unix::acl_metadata(&file)?;
        if !m.is_file() || m.uid()!=self.owner || m.nlink()!=1 || m.mode() & 0o7777 != 0o600 { return Err(refused()); }
        file.write_all(&doc.bytes)?;
        let tag = self.marker(doc, &file)?;
        if unsafe { libc::fsetxattr(file.as_raw_fd(), TAG.as_ptr(), tag.as_ptr().cast(), tag.len(), 0, libc::XATTR_CREATE) } != 0 ||
            unsafe { libc::fchmod(file.as_raw_fd(), 0o644) } != 0 {
            return Err(io::Error::last_os_error().into());
        }
        files::sync(&file)?;
        let dest = CString::new(doc.name.as_str())?;
        guard()?;
        same(dir, &self.directory(doc, false, guard)?.ok_or_else(refused)?)?;
        same(&file, &child(&self.private, doc.pending, libc::O_RDONLY)?)?;
        if unsafe { libc::renameatx_np(self.private.as_raw_fd(), scratch.as_ptr(),
            dir.as_raw_fd(), dest.as_ptr(), libc::RENAME_EXCL) } != 0 {
            return Err(io::Error::last_os_error().into());
        }
        files::sync(dir)?;
        files::sync(&self.private)?;
        same(&file, &self.inspect(dir, doc, Action::Verify)?.ok_or_else(refused)?)
    }

    fn apply(&self, docs: &[Document;3], action: Action, guard: impl Fn() -> Result<()>) -> Result<()> {
        guard()?;
        let mut slots = Vec::new();
        for doc in docs {
            let parent = self.directory(doc, false, &guard)?;
            let previous = match &parent {
                Some(dir) => self.inspect(dir, doc, action)?,
                None => None,
            };
            if action == Action::Verify && previous.is_none() { return Err(refused()); }
            slots.push((doc, parent, previous));
        }
        if action == Action::Withdraw { slots.reverse(); }
        for (doc, parent, previous) in slots {
            guard()?;
            match (action, previous) {
                (Action::Publish, None) => {
                    let dir = self.directory(doc, true, &guard)?.ok_or_else(refused)?;
                    if let Some(old) = parent { same(&old, &dir)?; }
                    self.publish(&dir, doc, &guard)?;
                }
                (_, Some(file)) => {
                    let dir = self.directory(doc, false, &guard)?.ok_or_else(refused)?;
                    same(&parent.ok_or_else(refused)?, &dir)?;
                    let current = self.inspect(&dir, doc, action)?.ok_or_else(refused)?;
                    same(&file, &current)?;
                    if action == Action::Withdraw {
                        let name = CString::new(doc.name.as_str())?;
                        if unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), 0) } != 0 {
                            return Err(io::Error::last_os_error().into());
                        }
                        files::sync(&dir)?;
                    }
                }
                _ => {}
            }
        }
        guard()
    }
}

fn embedded() -> Result<Option<[Document;3]>> {
    if bundle::CRX.is_empty() && bundle::XPI.is_empty() { return Ok(None); }
    bundle::info()?;
    Ok(Some(documents(bundle::CHROMIUM_ID, bundle::FIREFOX_ID)?))
}

pub(super) fn publish(source: &Source, check: impl Fn() -> Result<()>) -> Result<()> {
    let Some(docs) = embedded()? else { return Ok(()); };
    check()?;
    source.check()?;
    let [agent,_] = source.runtime_binding.installed_binaries()?;
    // A package executable and the installed copy can have different paths.
    // Require the very same signed bytes before exporting its compiled IDs.
    let caller = protected_unix::verify(&std::env::current_exe()?, Leaf::Executable)?;
    let checked = service_artifacts::hash(&caller, &agent, source.operation());
    checked.and(files::close(caller))?;
    let public = source.public.directory();
    let held = service_artifacts::HeldAgent::open(public, agent, source.operation())?;
    let result = (|| {
        held.revalidate(public, service_artifacts::native)?;
        let roots = Roots::open(source)?;
        let guard = || {
            check()?;
            source.installation.check()?;
            source.installation.check_lock("enrollment.lock", &source._enrollment_lock)?;
            source.registration.check_lock("state.lock", &source._state_lock)?;
            source.operation().check()
        };
        roots.apply(&docs, Action::Publish, guard)?;
        roots.apply(&docs, Action::Verify, guard)?;
        held.check(public)?;
        source.check()?;
        check()
    })();
    result.and(held.close())
}

pub(super) fn verify(source: &Source) -> Result<()> {
    let Some(docs) = embedded()? else { return Ok(()); };
    Roots::open(source)?.apply(&docs, Action::Verify, || source.operation().check())
}

pub(super) fn withdraw(identity: &Identity) -> Result<()> {
    let Some(docs) = embedded()? else { return Ok(()); };
    identity.check()?;
    Roots::open(identity)?.apply(&docs, Action::Withdraw, || {
        identity.installation.check()?;
        identity.installation.check_lock("enrollment.lock", &identity._enrollment_lock)?;
        identity.registration.check_lock("state.lock", &identity._state_lock)?;
        identity.operation().check()
    })?;
    identity.check()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::{PermissionsExt, symlink}, path::PathBuf};

    fn docs() -> [Document;3] {
        let addon = if bundle::EDITION=="community" { "browser-community@milvago.app" } else { "browser-enterprise@milvago.app" };
        documents(&"a".repeat(32), addon).unwrap()
    }

    fn fixture() -> (tempfile::TempDir, Roots) {
        let home = tempfile::tempdir().unwrap();
        let private = home.path().join("private");
        fs::create_dir(&private).unwrap();
        let roots = Roots { library:File::open(home.path()).unwrap(), private:File::open(private).unwrap(),
            owner:unsafe {libc::geteuid()} };
        (home, roots)
    }

    fn path(home:&Path, doc:&Document) -> PathBuf {
        doc.parents.iter().fold(home.to_owned(), |base, name| base.join(name)).join(&doc.name)
    }

    #[test]
    fn native_browser_hosts_publish_verify_replay_and_withdraw() {
        let (home, roots) = fixture();
        let docs = docs();
        assert!(roots.apply(&docs, Action::Verify, || Ok(())).is_err());
        roots.apply(&docs, Action::Publish, || Ok(())).unwrap();
        roots.apply(&docs, Action::Verify, || Ok(())).unwrap();
        let nodes = docs.each_ref().map(|d|fs::metadata(path(home.path(),d)).unwrap().ino());
        roots.apply(&docs, Action::Publish, || Ok(())).unwrap();
        for (doc,inode) in docs.iter().zip(nodes) {
            let p = path(home.path(),doc);
            let meta=fs::metadata(&p).unwrap();
            assert_eq!(meta.ino(),inode);
            assert_eq!(meta.mode() & 0o7777,0o644);
            assert_eq!(fs::read(p).unwrap(),doc.bytes);
        }
        for _ in 0..2 {
            roots.apply(&docs, Action::Withdraw, || Ok(())).unwrap();
            assert!(docs.iter().all(|d|!path(home.path(),d).exists()));
        }
    }

    #[test]
    fn native_browser_hosts_preserve_managed_storage_and_replaced_files() {
        let (home, roots) = fixture();
        let docs = docs();
        let storage=&docs[0];
        let policy=path(home.path(),storage);
        roots.directory(storage,true,&||Ok(())).unwrap();
        let mut value:serde_json::Value=serde_json::from_slice(&storage.bytes).unwrap();
        value["data"]=json!({"existing":true});
        let data=serde_json::to_vec(&value).unwrap();
        fs::write(&policy,&data).unwrap();
        fs::set_permissions(&policy,fs::Permissions::from_mode(0o644)).unwrap();
        roots.apply(&docs, Action::Publish, || Ok(())).unwrap();
        let replaced=path(home.path(),&docs[2]);
        let original=File::open(&replaced).unwrap();
        fs::remove_file(&replaced).unwrap();
        fs::write(&replaced,&docs[2].bytes).unwrap();
        fs::set_permissions(&replaced,fs::Permissions::from_mode(0o644)).unwrap();
        assert_ne!(original.metadata().unwrap().ino(),fs::metadata(&replaced).unwrap().ino());
        assert!(roots.apply(&docs, Action::Verify, || Ok(())).is_err());
        roots.apply(&docs, Action::Withdraw, || Ok(())).unwrap();
        assert_eq!(fs::read(&policy).unwrap(),data);
        assert!(replaced.exists());
        assert!(!path(home.path(),&docs[1]).exists());
    }

    #[test]
    fn native_browser_hosts_recover_partial_install_and_partial_withdrawal() {
        let (home, roots) = fixture();
        let docs = docs();
        let first = path(home.path(), &docs[0]);
        let last = path(home.path(), &docs[2]);
        let partial = home.path().join("private").join(docs[1].pending);
        fs::write(&partial,b"interrupted").unwrap();
        fs::set_permissions(&partial,fs::Permissions::from_mode(0o600)).unwrap();
        let value=roots.apply(&docs,Action::Publish,|| {
            if first.exists() { return Err(refused()); }
            Ok(())
        });
        assert!(value.is_err() && first.exists() && !last.exists());
        let before=fs::metadata(&first).unwrap().ino();
        roots.apply(&docs,Action::Publish,|| Ok(())).unwrap();
        assert_eq!(before,fs::metadata(&first).unwrap().ino());
        assert!(!partial.exists());
        let value=roots.apply(&docs,Action::Withdraw,|| {
            if !last.exists() { return Err(refused()); }
            Ok(())
        });
        assert!(value.is_err() && first.exists() && !last.exists());
        roots.apply(&docs,Action::Withdraw,|| Ok(())).unwrap();
        assert!(!first.exists());
    }

    #[test]
    fn native_browser_hosts_different_installation_cannot_adopt_or_remove_files() {
        let (home, roots) = fixture();
        let docs = docs();
        roots.apply(&docs,Action::Publish,|| Ok(())).unwrap();
        let alt=home.path().join("other");
        fs::create_dir(&alt).unwrap();
        let other=Roots{library:roots.library.try_clone().unwrap(),private:File::open(alt).unwrap(),owner:roots.owner};
        assert!(other.apply(&docs,Action::Publish,|| Ok(())).is_err());
        other.apply(&docs,Action::Withdraw,|| Ok(())).unwrap();
        roots.apply(&docs,Action::Verify,|| Ok(())).unwrap();
        let storage=path(home.path(),&docs[0]);
        let mut data:serde_json::Value=serde_json::from_slice(&docs[0].bytes).unwrap();
        data["data"]=json!({"administrator":true});
        fs::write(&storage,data.to_string()).unwrap();
        roots.apply(&docs,Action::Withdraw,|| Ok(())).unwrap();
        assert_eq!(fs::read_to_string(storage).unwrap(),data.to_string());
    }

    #[test]
    fn native_browser_hosts_preflight_all_slots_before_any_publication() {
        let (home, roots) = fixture();
        let docs = docs();
        roots.directory(&docs[2],true,&||Ok(())).unwrap();
        let other=path(home.path(),&docs[2]);
        fs::write(&other,&docs[2].bytes).unwrap();
        fs::set_permissions(&other,fs::Permissions::from_mode(0o644)).unwrap();
        assert!(roots.apply(&docs,Action::Publish,|| Ok(())).is_err());
        assert!(!home.path().join("Application Support").exists());
        assert_eq!(fs::read(&other).unwrap(),docs[2].bytes);
        fs::remove_file(&other).unwrap();
        symlink("missing",&other).unwrap();
        assert!(roots.apply(&docs,Action::Publish,|| Ok(())).is_err());
        assert!(!home.path().join("Application Support").exists());
        assert!(other.is_symlink());
    }

    #[test]
    fn native_browser_hosts_reject_unsafe_or_redirected_parents_and_files() {
        let (home, roots) = fixture();
        let docs = docs();
        let chrome = home.path().join("Google");
        symlink("private",&chrome).unwrap();
        assert!(roots.apply(&docs,Action::Publish,|| Ok(())).is_err());
        fs::remove_file(&chrome).unwrap();
        fs::create_dir(&chrome).unwrap();
        fs::set_permissions(&chrome,fs::Permissions::from_mode(0o777)).unwrap();
        assert!(roots.apply(&docs,Action::Publish,|| Ok(())).is_err());
        assert_eq!(fs::metadata(&chrome).unwrap().mode() & 0o7777,0o777);
        fs::set_permissions(&chrome,fs::Permissions::from_mode(0o755)).unwrap();
        roots.apply(&docs,Action::Publish,|| Ok(())).unwrap();
        let target=path(home.path(),&docs[1]);
        fs::hard_link(&target,home.path().join("alias")).unwrap();
        assert!(roots.apply(&docs,Action::Withdraw,|| Ok(())).is_err());
        assert!(docs.iter().all(|d|path(home.path(),d).exists()));
    }

    #[test]
    fn native_browser_hosts_invalid_storage_does_not_install_any_host() {
        let (home, roots) = fixture();
        let docs=docs();
        roots.directory(&docs[0],true,&||Ok(())).unwrap();
        let storage=path(home.path(),&docs[0]);
        for invalid in [b"not-json".to_vec(),vec![0;MAX+1],br#"{"name":"other","type":"storage","data":{}}"#.to_vec()] {
            fs::write(&storage,&invalid).unwrap();
            fs::set_permissions(&storage,fs::Permissions::from_mode(0o644)).unwrap();
            assert!(roots.apply(&docs,Action::Publish,|| Ok(())).is_err());
            assert_eq!(fs::read(&storage).unwrap(),invalid);
            assert!(!path(home.path(),&docs[1]).exists());
        }
    }

    #[test]
    fn native_browser_hosts_follow_the_embedded_pair_or_skip_safari() {
        if bundle::CRX.is_empty() && bundle::XPI.is_empty() {
            assert!(embedded().unwrap().is_none());
        } else {
            let docs=embedded().unwrap().unwrap();
            let (home, roots) = fixture();
            roots.apply(&docs,Action::Publish,||Ok(())).unwrap();
            for doc in &docs {
                println!("HOST_RECEIPT {} {}",doc.pending,crate::sha256_hex(fs::read(path(home.path(),doc)).unwrap()));
            }
            roots.apply(&docs,Action::Withdraw,||Ok(())).unwrap();
        }
    }
}
