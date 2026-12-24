//! Privileged package custody. The existing installation lock serializes this
//! fixed cache. Apple tools only receive names beneath the checked private root.
use super::{File, Path, Result, RootDirectory, protected_unix, refused};
use crate::update::{Release, copy_verified_package};
use std::ffi::CStr;
use std::io::{self, Seek};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::MetadataExt;

const PACKAGE: &CStr = c"campaign-package.pkg";
const PARTIAL: &CStr = c".campaign-partial.pkg";
const MAX: u64 = 128 * 1024 * 1024;

pub(super) fn open(root: &RootDirectory, name: &CStr, create: bool) -> Result<Option<File>> {
    root.check()?;
    let flags = if create {
        libc::O_EXCL | libc::O_CREAT | libc::O_RDWR
    } else {
        libc::O_RDONLY
    };
    let fd = unsafe {
        libc::openat(
            root.file.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
            0o600 as libc::c_int,
        )
    };
    if fd < 0 {
        let error = io::Error::last_os_error();
        if !create && error.kind() == io::ErrorKind::NotFound {
            return Ok(None);
        }
        return Err(error.into());
    }
    let file = unsafe { File::from_raw_fd(fd) };
    if create {
        super::directories::fresh_group_leased(&file, &|| Ok(()))?;
    }
    let meta = protected_unix::acl_metadata(&file)?;
    if !meta.is_file()
        || meta.uid() != 0
        || meta.gid() != 0
        || meta.mode() & 0o7777 != 0o600
        || meta.nlink() != 1
        || meta.len() > MAX
    {
        return Err(refused());
    }
    Ok(Some(file))
}

pub(super) fn same(root: &RootDirectory, name: &CStr, file: &File) -> Result<()> {
    let held = protected_unix::acl_metadata(file)?;
    let named = open(root, name, false)?.ok_or_else(refused)?.metadata()?;
    if (held.dev(), held.ino()) != (named.dev(), named.ino()) {
        return Err(refused());
    }
    root.check()
}

pub(super) fn remove_partial(root: &RootDirectory, name: &CStr) -> Result<()> {
    if let Some(file) = open(root, name, false)? {
        same(root, name, &file)?;
        if unsafe { libc::unlinkat(root.file.as_raw_fd(), name.as_ptr(), 0) } != 0 {
            return Err(io::Error::last_os_error().into());
        }
        root.file.sync_all()?;
    }
    Ok(())
}

pub(in crate::proxy::policy::installation) fn with_verified(
    root: &RootDirectory,
    release: &Release,
    guard: &impl Fn() -> Result<()>,
    apply: impl FnOnce(&Path) -> Result<()>,
) -> Result<()> {
    guard()?;
    if !root.is_private() || !(1..=MAX).contains(&release.size) {
        return Err(refused());
    }
    let mut file = open(root, PACKAGE, false)?.ok_or_else(refused)?;
    copy_verified_package(release, &mut file, io::sink())?;
    same(root, PACKAGE, &file)?;
    guard()?;
    apply(&root.path.join("campaign-package.pkg"))?;
    same(root, PACKAGE, &file)?;
    guard()
}

pub(in crate::proxy::policy::installation) fn stage(
    root: &RootDirectory,
    source: File,
    release: &Release,
    guard: &impl Fn() -> Result<()>,
    assess: impl FnOnce(&Path) -> Result<()>,
) -> Result<()> {
    guard()?;
    if !root.private
        || release.format != "pkg"
        || release.platform != "macos"
        || release.edition != crate::extension_update::EDITION
        || !(1..=MAX).contains(&release.size)
    {
        return Err(refused());
    }
    remove_partial(root, PARTIAL)?;
    let package_path = root.path.join("campaign-package.pkg");
    if let Some(mut cached) = open(root, PACKAGE, false)? {
        if cached.metadata()?.len() == release.size
            && copy_verified_package(release, &mut cached, io::sink()).is_ok()
        {
            guard()?;
            same(root, PACKAGE, &cached)?;
            assess(&package_path)?;
            same(root, PACKAGE, &cached)?;
            return guard();
        }
    }
    let mut partial = open(root, PARTIAL, true)?.ok_or_else(refused)?;
    let result = (|| -> Result<()> {
        copy_verified_package(release, source, &mut partial)?;
        partial.sync_all()?;
        partial.rewind()?;
        copy_verified_package(release, &mut partial, io::sink())?;
        same(root, PARTIAL, &partial)?;
        guard()?;
        assess(&root.path.join(".campaign-partial.pkg"))?;
        guard()?;
        same(root, PARTIAL, &partial)?;
        if unsafe {
            libc::renameat(
                root.file.as_raw_fd(),
                PARTIAL.as_ptr(),
                root.file.as_raw_fd(),
                PACKAGE.as_ptr(),
            )
        } != 0
        {
            return Err(io::Error::last_os_error().into());
        }
        root.file.sync_all()?;
        same(root, PACKAGE, &partial)?;
        guard()
    })();
    if result.is_err() {
        remove_partial(root, PARTIAL)?;
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::PermissionsExt};
    #[test]
    fn root_campaign_package_keeps_verified_bytes_across_failure_and_retry() {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let root = RootDirectory::fixture(dir.path(), true).unwrap();
        let bytes = b"xar!fixture";
        let release = Release {
            format: "pkg".into(),
            version: "0.8.23".into(),
            edition: crate::extension_update::EDITION.into(),
            platform: "macos".into(),
            protocol: 2,
            size: bytes.len() as u64,
            sha256: crate::sha256_hex(bytes),
            expires_at: milvago_browser_agent::Timestamp::now() + time::Duration::hours(1),
            artifact: String::new(),
            rollback_from: vec![],
        };
        let incoming = dir.path().join("input");
        fs::write(&incoming, bytes).unwrap();
        let run = |release: &Release, allow: bool| {
            stage(
                &root,
                File::open(&incoming).unwrap(),
                release,
                &|| Ok(()),
                |path| {
                    assert!(path.starts_with(dir.path()));
                    if allow { Ok(()) } else { Err(refused()) }
                },
            )
        };
        assert!(run(&release, false).is_err());
        assert!(!dir.path().join(".campaign-partial.pkg").exists());
        run(&release, true).unwrap();
        let final_path = dir.path().join("campaign-package.pkg");
        let ino = fs::metadata(&final_path).unwrap().ino();
        run(&release, true).unwrap();
        assert_eq!(fs::metadata(&final_path).unwrap().ino(), ino);
        let mut next = release.clone();
        next.sha256 = crate::sha256_hex(b"other bytes");
        assert!(run(&next, true).is_err());
        assert_eq!(fs::read(&final_path).unwrap(), bytes);
        assert!(!dir.path().join(".campaign-partial.pkg").exists());
        std::os::unix::fs::symlink(&final_path, dir.path().join(".campaign-partial.pkg")).unwrap();
        assert!(run(&release, true).is_err());
        assert_eq!(fs::metadata(&final_path).unwrap().ino(), ino);
        root.close().unwrap();
    }
}
