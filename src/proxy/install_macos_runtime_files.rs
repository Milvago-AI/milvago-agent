//! Fresh public requirements publication; no replacement or deletion recovery.
use super::*;
const FINAL:&str="runtime.json";
const STAGED:&str=".runtime.pending";
fn optional(parent:&RootDirectory,name:&'static str)->Result<Option<Record>>{
    if !parent.has_entry(name)?{return Ok(None);}
    let record=parent.record(name,LIMIT,false)?;
    if record.metadata.mode()&0o7777!=0o644{return Err(refused());}Ok(Some(record))
}
pub(super) fn publish(parent:&RootDirectory,bytes:&[u8],mut guard:impl FnMut()->Result<()>,lease:&impl Fn()->Result<()>)->Result<()>{
    let record=publish_retained(parent,bytes,&mut guard,lease)?;let closed=record.close();
    #[cfg(test)]
    let closed=closed.and(fault(Fault::RuntimeClose));
    closed?;parent.check()?;guard()
}
pub(super) fn publish_retained(parent:&RootDirectory,bytes:&[u8],mut guard:impl FnMut()->Result<()>,lease:&impl Fn()->Result<()>)->Result<Record>{
    parent.check()?;if parent.private||bytes.is_empty()||bytes.len()>LIMIT{return Err(refused());}guard()?;
    if let Some(current)=optional(parent,FINAL)?{
        if parent.has_entry(STAGED)?||current.bytes()!=bytes{return Err(refused());}
        current.durable(parent)?;guard()?;parent.check()?;guard()?;return Ok(current);
    }
    let pending=match optional(parent,STAGED)?{
        Some(value)=>{if value.bytes()!=bytes{return Err(refused());}value.durable(parent)?;value},
        None=>parent.create_leased(STAGED,bytes,0o644,lease)?,
    };
    #[cfg(test)]
    fault(Fault::RuntimeStaged)?;
    guard()?;pending.check(parent)?;parent.check()?;guard()?;
    #[cfg(test)]
    fault(Fault::RuntimeBeforeRename)?;
    lease()?;
    #[cfg(target_os="macos")]
    let renamed=unsafe{libc::renameatx_np(parent.file.as_raw_fd(),c".runtime.pending".as_ptr(),parent.file.as_raw_fd(),c"runtime.json".as_ptr(),libc::RENAME_EXCL)};
    #[cfg(all(test,target_os="linux"))]
    let renamed=unsafe{libc::renameat2(parent.file.as_raw_fd(),c".runtime.pending".as_ptr(),parent.file.as_raw_fd(),c"runtime.json".as_ptr(),libc::RENAME_NOREPLACE)};
    #[cfg(not(any(target_os="macos",all(test,target_os="linux"))))]
    let renamed=-1;
    if renamed!=0{return Err(std::io::Error::last_os_error().into());}
    #[cfg(test)]
    fault(Fault::RuntimeAfterRename)?;
    sync(&parent.file)?;sync(&pending.file)?;guard()?;
    #[cfg(test)]
    fault(Fault::RuntimeSynced)?;
    let current=optional(parent,FINAL)?.ok_or_else(refused)?;let renamed_metadata=pending.file.metadata()?;
    if current.bytes()!=bytes||current.metadata.dev()!=pending.metadata.dev()||current.metadata.ino()!=pending.metadata.ino()||identity(&current.metadata)!=identity(&renamed_metadata){return Err(refused());}
    current.durable(parent)?;guard()?;pending.close()?;
    parent.check()?;guard()?;Ok(current)
}
