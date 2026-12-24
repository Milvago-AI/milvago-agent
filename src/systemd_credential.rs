//! Linux systemd uses service ownership or a root-owned credential with
//! a POSIX ACL for exactly one service UID. Never accept group mode alone.
use super::{Directory, identity, refused};
use std::{
    fs::File,
    io::{self, Read},
    os::{fd::AsRawFd, unix::fs::MetadataExt},
    path::Path,
};

// Linux UAPI linux/{posix_acl,posix_acl_xattr}.h. Match the entire canonical
// ACL, including mask and undefined IDs. No extra principals or permissions.
fn service_acl(uid: u32, permissions: u16) -> [u8; 44] {
    let mut bytes = [0; 44];
    bytes[..4].copy_from_slice(&2u32.to_le_bytes());
    let entries = [
        (0x01u16, permissions, u32::MAX), // owner (root)
        (0x02, permissions, uid),         // named service user
        (0x04, 0, u32::MAX),              // owning group
        (0x10, permissions, u32::MAX),    // effective mask
        (0x20, 0, u32::MAX),              // others
    ];
    for (out, (tag, mode, id)) in bytes[4..].chunks_exact_mut(8).zip(entries) {
        out[..2].copy_from_slice(&tag.to_le_bytes());
        out[2..4].copy_from_slice(&mode.to_le_bytes());
        out[4..].copy_from_slice(&id.to_le_bytes());
    }
    bytes
}

fn check_acl(file: &File, uid: u32, permissions: u16) -> io::Result<()> {
    let mut bytes = [0u8; 44];
    // SAFETY: the descriptor stays open and the writable buffer has the given length.
    let size = unsafe {
        libc::fgetxattr(
            file.as_raw_fd(),
            c"system.posix_acl_access".as_ptr(),
            bytes.as_mut_ptr().cast(),
            bytes.len(),
        )
    };
    if size != bytes.len() as isize || bytes != service_acl(uid, permissions) {
        return Err(refused());
    }
    Ok(())
}

pub(crate) fn read(dir: &Path, name: &str, output: &mut [u8]) -> io::Result<()> {
    let uid = unsafe { libc::geteuid() };
    // This metadata only selects the ownership model. Directory::open checks
    // the owner and every ancestor again on retained, no-follow descriptors.
    let owner = dir.symlink_metadata()?.uid();
    if (owner != uid && owner != 0) || output.len() != 32 {
        return Err(refused());
    }
    let delegated = owner != uid;
    let directory = Directory::open(dir, owner, false)?;
    let parent = directory.file.metadata()?;
    let file = directory.open_regular(name, output.len(), !delegated)?;
    let meta = file.metadata()?;
    let expected_mode = if delegated { 0o440 } else { 0o400 };
    if parent.uid() != owner
        || parent.mode() & 0o6022 != 0
        || meta.uid() != owner
        || meta.nlink() != 1
        || meta.mode() & 0o7777 != expected_mode
        || meta.len() != 32
    {
        return Err(refused());
    }
    let validate = || -> io::Result<()> {
        if delegated {
            if parent.mode() & 0o7777 != 0o550 || parent.gid() != 0 || meta.gid() != 0 {
                return Err(refused());
            }
            check_acl(&directory.file, uid, 0o5)?;
            check_acl(&file, uid, 0o4)?;
        }
        if identity(&parent) != identity(&directory.file.metadata()?)
            || identity(&meta) != identity(&file.metadata()?)
        {
            return Err(refused());
        }
        Ok(())
    };
    validate()?;
    (&file).read_exact(output)?;
    validate()
}
