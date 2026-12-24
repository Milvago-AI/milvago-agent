//! Atomically publish fixed private installation metadata under the live lease.
use super::*;
pub(in crate::proxy::policy::installation) const ACTIVATION:&str="release-activation.intent.json";
pub(in crate::proxy::policy::installation) const ACTIVATION_STAGE:&str=".release-activation.pending";
pub(in crate::proxy::policy::installation) fn publish(parent:&RootDirectory,bytes:&[u8],guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>)->Result<Record>{
    publish_private(parent, bytes, ("release-origin.json", ".release-origin.pending", 32768), guard, lease)
}
pub(in crate::proxy::policy::installation) fn activation(parent:&RootDirectory,bytes:&[u8],guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>)->Result<Record>{
    checkpoint(parent, bytes, (ACTIVATION, ACTIVATION_STAGE, 4096), guard, lease)
}

pub(in crate::proxy::policy::installation) const RUNNING: &str = "release-activation.running.json";
pub(in crate::proxy::policy::installation) const RUNNING_STAGE: &str = ".release-activation.running.pending";
pub(in crate::proxy::policy::installation) fn running(parent: &RootDirectory, bytes: &[u8],
    guard: &impl Fn() -> Result<()>, lease: &impl Fn() -> Result<()>) -> Result<Record> {
    checkpoint(parent, bytes, (RUNNING, RUNNING_STAGE, 4096), guard, lease)
}

pub(in crate::proxy::policy::installation) const FINALIZING: &str = "release-finalize.intent.json";
pub(in crate::proxy::policy::installation) const FINALIZING_STAGE: &str = ".release-finalize.pending";
pub(in crate::proxy::policy::installation) fn finalizing(parent: &RootDirectory, bytes: &[u8],
    guard: &impl Fn() -> Result<()>, lease: &impl Fn() -> Result<()>) -> Result<Record> {
    checkpoint(parent, bytes, (FINALIZING, FINALIZING_STAGE, 4096), guard, lease)
}

fn checkpoint(parent: &RootDirectory, bytes: &[u8], slot: (&'static str, &'static str, usize),
    guard: &impl Fn() -> Result<()>, lease: &impl Fn() -> Result<()>) -> Result<Record> {
    let (name, stage, limit) = slot;
    guard()?; lease()?;
    if !parent.private || bytes.is_empty() || bytes.len() > limit { return Err(refused()); }
    if parent.has_entry(name)? {
        if parent.has_entry(stage)? { return Err(refused()); }
        let held = parent.record_exact(name, limit, 0o600)?;
        if held.bytes() != bytes { return Err(refused()); }
        held.durable(parent)?; guard()?; held.check_bytes(parent)?;
        if parent.has_entry(stage)? { return Err(refused()); }
        lease()?; return Ok(held);
    }
    publish_private(parent, bytes, slot, guard, lease)
}

fn publish_private(parent:&RootDirectory,bytes:&[u8],(final_name,stage,limit):(&'static str,&'static str,usize),
    guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>)->Result<Record>{
    parent.check()?;guard()?;lease()?;
    if !parent.private||bytes.is_empty()||bytes.len()>limit||parent.has_entry(final_name)?{return Err(refused());}
    let pending=if parent.has_entry(stage)?{
        let value=parent.record_exact(stage,limit,0o600)?;
        // Only the complete bytes derived again from the held original Source
        // may resume. A partial or different file is preserved and refused.
        if value.bytes()!=bytes{return Err(refused());}value
    }else{parent.create_leased(stage,bytes,0o600,lease)?};
    pending.check_bytes(parent)?;pending.durable(parent)?;
    guard()?;pending.check_bytes(parent)?;lease()?;
    let from=std::ffi::CString::new(stage)?;let to=std::ffi::CString::new(final_name)?;
    #[cfg(target_os="macos")]
    let renamed=unsafe{libc::renameatx_np(parent.file.as_raw_fd(),from.as_ptr(),parent.file.as_raw_fd(),to.as_ptr(),libc::RENAME_EXCL)};
    #[cfg(all(test,target_os="linux"))]
    let renamed=unsafe{libc::renameat2(parent.file.as_raw_fd(),from.as_ptr(),parent.file.as_raw_fd(),to.as_ptr(),libc::RENAME_NOREPLACE)};
    #[cfg(not(any(target_os="macos",all(test,target_os="linux"))))]
    let renamed=-1;
    if renamed!=0{return Err(std::io::Error::last_os_error().into());}
    sync(&parent.file)?;sync(&pending.file)?;guard()?;lease()?;
    let current=parent.record_exact(final_name,limit,0o600)?;
    if current.bytes()!=bytes||current.metadata.dev()!=pending.metadata.dev()||current.metadata.ino()!=pending.metadata.ino()
        ||identity(&current.metadata)!=identity(&pending.file.metadata()?){return Err(refused());}
    current.check_bytes(parent)?;current.durable(parent)?;pending.close()?;
    guard()?;current.check_bytes(parent)?;if parent.has_entry(stage)?{return Err(refused());}lease()?;Ok(current)
}
