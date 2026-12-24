//! Replace one authenticated data snapshot. Enrollment, credentials, issuer
//! inputs, keys and every fresh-only installation journal remain unchanged.
use super::*;
const CURRENT:&str="tls-policy.json";
const PENDING:&str=".tls-policy.pending";
pub(super) fn record(parent:&RootDirectory,name:&'static str)->Result<Record>{
    if !parent.private||!matches!(name,CURRENT|PENDING){return Err(refused());}
    let record=parent.record(name,crate::proxy::policy::installation::tls_policy::INPUT_LIMIT,true)?;
    if record.metadata.mode()&0o7777!=0o600||record.metadata.gid()!=0{return Err(refused());}Ok(record)
}
pub(in crate::proxy::policy::installation) fn renew_pending(parent: &RootDirectory, pending: &Record, bytes: &[u8],
    mut guard: impl FnMut() -> Result<()>) -> Result<()> {
    if !parent.private || pending.name != PENDING { return Err(refused()); }
    pending.check_bytes(parent)?;
    parent.directory.renew_retained_private(PENDING, &pending.metadata, bytes,
        crate::proxy::policy::installation::tls_policy::INPUT_LIMIT, || {
            guard().map_err(|_| std::io::Error::other("policy renewal authorization changed"))
        })?;
    Ok(())
}
pub(super) fn publish(parent:&RootDirectory,old:Option<&Record>,bytes:&[u8],mut guard:impl FnMut()->Result<()>)->Result<()>{
    if !parent.private||bytes.is_empty()||bytes.len()>crate::proxy::policy::installation::tls_policy::INPUT_LIMIT{return Err(refused());}
    let current=||->Result<()>{parent.check()?;match old{Some(old)=>{if old.name!=CURRENT{return Err(refused());}old.check(parent)},None=>{if parent.has_entry(CURRENT)?{Err(refused())}else{Ok(())}}}};
    guard()?;current()?;
    // This command explicitly updates signed policy DATA. Exact-current replay
    // is a no-op, not installation recovery or permission to repeat key effects.
    if let Some(value)=old.filter(|value|value.bytes()==bytes){guard()?;current()?;value.durable(parent)?;guard()?;current()?;return Ok(());}
    let pending=if parent.has_entry(PENDING)?{
        let value=record(parent,PENDING)?;
        // Resume only the exact independently verified current request. Foreign,
        // partial or different pending data is retained for explicit recovery.
        if value.bytes()!=bytes{return Err(refused());}value
    }else{parent.create(PENDING,bytes,0o600)?};
    pending.durable(parent)?;
    #[cfg(test)]fault(Fault::TlsPolicyStaged)?;
    guard()?;current()?;pending.check(parent)?;
    #[cfg(test)]fault(Fault::TlsPolicyBeforeRename)?;
    // The directory is Root-private and all cooperative writers hold the same
    // enrollment lock. A retained old inode must still be the named file.
    current()?;pending.check(parent)?;
    #[cfg(target_os="macos")]
    let result=unsafe{if old.is_some(){libc::renameat(parent.file.as_raw_fd(),c".tls-policy.pending".as_ptr(),parent.file.as_raw_fd(),c"tls-policy.json".as_ptr())}
        else{libc::renameatx_np(parent.file.as_raw_fd(),c".tls-policy.pending".as_ptr(),parent.file.as_raw_fd(),c"tls-policy.json".as_ptr(),libc::RENAME_EXCL)}};
    #[cfg(all(test,target_os="linux"))]
    let result=unsafe{if old.is_some(){libc::renameat(parent.file.as_raw_fd(),c".tls-policy.pending".as_ptr(),parent.file.as_raw_fd(),c"tls-policy.json".as_ptr())}
        else{libc::renameat2(parent.file.as_raw_fd(),c".tls-policy.pending".as_ptr(),parent.file.as_raw_fd(),c"tls-policy.json".as_ptr(),libc::RENAME_NOREPLACE)}};
    #[cfg(not(any(target_os="macos",all(test,target_os="linux"))))]let result=-1;
    if result!=0{return Err(std::io::Error::last_os_error().into());}
    #[cfg(test)]fault(Fault::TlsPolicyBeforeSync)?;
    sync(&pending.file)?;sync(&parent.file)?;
    #[cfg(test)]fault(Fault::TlsPolicyPublished)?;
    let published=record(parent,CURRENT)?;
    if identity(&published.metadata)!=identity(&pending.file.metadata()?)||published.bytes()!=bytes{return Err(refused());}
    published.check(parent)?;guard()?;
    let a=published.close();let b=pending.close();a.and(b)?;
    #[cfg(test)]fault(Fault::TlsPolicyAck)?;
    parent.check()?;guard()
}
