//! Linux update transaction. Only caller-approved, local executable bytes
//! can be restored. The service account never supplies a rollback path.
use super::{OpenOptions, Path, Result, fs};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

pub(super) struct Temporary<'a>(pub(super) Option<&'a Path>);
impl Drop for Temporary<'_> {
    fn drop(&mut self) {
        if let Some(path) = self.0 {
            let _ = fs::remove_file(path);
        }
    }
}

fn identity(path: &Path) -> Result<(u64, u64)> {
    let m = path.symlink_metadata()?;
    if !m.is_file() || m.nlink() != 1 {
        return Err("unsafe update transaction file".into());
    }
    Ok((m.dev(), m.ino()))
}

pub(super) fn publish(
    target: &Path,
    staged: &Path,
    backup: &Path,
    activate: impl FnOnce() -> Result<bool>,
    sync_directory: impl Fn(&fs::File) -> std::io::Result<()>,
) -> Result<bool> {
    let directory = fs::File::open(target.parent().ok_or("missing installation directory")?)?;
    let old = identity(target)?;
    let new = identity(staged)?;
    let mut source = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(target)?;
    let mut saved = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(backup)?;
    let mut cleanup = Temporary(Some(backup));
    let metadata = source.metadata()?;
    if (metadata.dev(), metadata.ino()) != old
        || std::io::copy(&mut source, &mut saved)? != metadata.len()
    {
        return Err("installed executable changed during backup".into());
    }
    saved.set_permissions(fs::Permissions::from_mode(metadata.mode() & 0o777))?;
    saved.sync_all()?;
    let saved_id = identity(backup)?;
    drop(saved);
    // Persist the recovery name before the first destructive rename.
    sync_directory(&directory)?;
    if identity(target)? != old || identity(staged)? != new || identity(backup)? != saved_id {
        return Err("update paths changed before commit".into());
    }
    fs::rename(staged, target)?;
    cleanup.0 = None;
    // Once rename succeeds, retrying it loses the distinction between an
    // uncommitted update and a committed update with an uncertain flush.
    let outcome = sync_directory(&directory)
        .map_err(Into::into)
        .and_then(|_| activate());
    if matches!(outcome, Ok(true)) {
        return outcome;
    }
    if identity(target)? != new || identity(backup)? != saved_id {
        return Err("update paths changed before recovery".into());
    }
    fs::rename(backup, target)?;
    sync_directory(&directory)?;
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn failure_at_each_directory_flush_preserves_previous_bytes() {
        for failure in 1..=3 {
            let dir = tempfile::tempdir().unwrap();
            let [target, staged, backup] = ["active", "new", "saved"].map(|p| dir.path().join(p));
            fs::write(&target, b"old").unwrap();
            fs::set_permissions(&target, fs::Permissions::from_mode(0o755)).unwrap();
            fs::write(&staged, b"candidate").unwrap();
            let calls = Cell::new(0);
            let result = publish(
                &target,
                &staged,
                &backup,
                || {
                    assert_eq!(failure, 3);
                    Ok(false)
                },
                |directory| {
                    calls.set(calls.get() + 1);
                    if calls.get() == failure {
                        Err(std::io::Error::other("test flush failure"))
                    } else {
                        directory.sync_all()
                    }
                },
            );
            assert!(
                result
                    .unwrap_err()
                    .to_string()
                    .contains("test flush failure")
            );
            assert_eq!(calls.get(), if failure == 1 { 1 } else { 3 });
            assert_eq!(fs::read(&target).unwrap(), b"old");
            assert_eq!(target.metadata().unwrap().mode() & 0o777, 0o755);
            assert!(!backup.exists());
        }
    }

    #[test]
    fn restart_rejection_or_spawn_error_restores_the_original() {
        for spawn_error in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let [target, staged, backup] = ["active", "new", "saved"].map(|p| dir.path().join(p));
            fs::write(&target, b"previous").unwrap();
            fs::write(&staged, b"next").unwrap();
            let result = publish(
                &target,
                &staged,
                &backup,
                || {
                    assert_eq!(fs::read(&target).unwrap(), b"next");
                    assert_eq!(fs::read(&backup).unwrap(), b"previous");
                    if spawn_error {
                        Err("spawn rejected".into())
                    } else {
                        Ok(false)
                    }
                },
                fs::File::sync_all,
            );
            if spawn_error {
                assert_eq!(result.unwrap_err().to_string(), "spawn rejected");
            } else {
                assert!(!result.unwrap());
            }
            assert_eq!(fs::read(&target).unwrap(), b"previous");
            assert!(!backup.exists() && !staged.exists());
        }
    }

    #[test]
    fn recovery_never_overwrites_a_concurrent_installation() {
        let dir = tempfile::tempdir().unwrap();
        let [target, staged, backup, other] =
            ["active", "new", "saved", "other"].map(|p| dir.path().join(p));
        fs::write(&target, b"old").unwrap();
        fs::write(&staged, b"next").unwrap();
        fs::write(&other, b"other").unwrap();
        assert!(
            publish(
                &target,
                &staged,
                &backup,
                || {
                    fs::rename(&other, &target)?;
                    Ok(false)
                },
                fs::File::sync_all
            )
            .is_err()
        );
        assert_eq!(fs::read(target).unwrap(), b"other");
        assert_eq!(fs::read(backup).unwrap(), b"old");
    }

    #[test]
    fn preexisting_backup_is_not_followed_or_deleted() {
        let dir = tempfile::tempdir().unwrap();
        let [target, staged, backup, other] =
            ["active", "new", "saved", "other"].map(|p| dir.path().join(p));
        fs::write(&target, b"old").unwrap();
        fs::write(&staged, b"next").unwrap();
        fs::write(&other, b"other").unwrap();
        std::os::unix::fs::symlink(&other, &backup).unwrap();
        assert!(
            publish(
                &target,
                &staged,
                &backup,
                || panic!("activated"),
                fs::File::sync_all
            )
            .is_err()
        );
        assert_eq!(fs::read(target).unwrap(), b"old");
        assert!(backup.is_symlink());
        assert_eq!(fs::read(other).unwrap(), b"other");
    }
}
