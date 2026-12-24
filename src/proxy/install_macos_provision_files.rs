//! Private staged provision publication. No deletion or replacement recovery.
use super::*;
const FINAL:&str="provision.json";
const STAGED:&str=".provision.pending";

pub(super) fn empty(parent:&RootDirectory)->Result<()>{
    parent.check()?;if !parent.private{return Err(refused());}
    let raw=unsafe{libc::fcntl(parent.file.as_raw_fd(),libc::F_DUPFD_CLOEXEC,0)};
    if raw<0{return Err(std::io::Error::last_os_error().into());}
    let directory=unsafe{libc::fdopendir(raw)};
    if directory.is_null(){close(unsafe{File::from_raw_fd(raw)})?;return Err(refused());}
    unsafe{libc::rewinddir(directory)};
    let mut end=false;let mut valid=true;
    for _ in 0..4{
        #[cfg(target_os="macos")]
        unsafe{*libc::__error()=0;}
        #[cfg(target_os="linux")]
        unsafe{*libc::__errno_location()=0;}
        let entry=unsafe{libc::readdir(directory)};
        if entry.is_null(){
            end=true;
            #[cfg(target_os="macos")]
            {valid=unsafe{*libc::__error()==0};}
            #[cfg(target_os="linux")]
            {valid=unsafe{*libc::__errno_location()==0};}
            break;
        }
        let name=unsafe{std::ffi::CStr::from_ptr((*entry).d_name.as_ptr())}.to_bytes();
        if name!=b"."&&name!=b".."{valid=false;break;}
    }
    let closed=unsafe{libc::closedir(directory)}==0;
    if !valid||!end||!closed{return Err(refused());}parent.check()
}
fn optional(parent:&RootDirectory,name:&'static str)->Result<Option<Record>>{
    if !parent.has_entry(name)?{return Ok(None);}
    let record=parent.record(name,LIMIT,true)?;
    if record.metadata.mode()&0o7777!=0o600{return Err(refused());}Ok(Some(record))
}
pub(super) fn publish(parent:&RootDirectory,bytes:&[u8],mut guard:impl FnMut()->Result<()>,lease:&impl Fn()->Result<()>)->Result<()>{
    let current=publish_retained(parent,bytes,&mut guard,lease)?;current.close()?;
    #[cfg(test)]
    fault(Fault::ProvisionClose)?;
    parent.check()?;guard()?;lease()
}
pub(super) fn publish_retained(parent:&RootDirectory,bytes:&[u8],mut guard:impl FnMut()->Result<()>,lease:&impl Fn()->Result<()>)->Result<Record>{
    parent.check()?;if !parent.private||bytes.is_empty()||bytes.len()>LIMIT{return Err(refused());}guard()?;
    lease()?;
    if let Some(current)=optional(parent,FINAL)?{
        if parent.has_entry(STAGED)?||current.bytes()!=bytes{return Err(refused());}
        current.durable(parent)?;guard()?;parent.check()?;guard()?;lease()?;return Ok(current);
    }
    let pending=match optional(parent,STAGED)?{
        Some(value)=>{if value.bytes()!=bytes{return Err(refused());}value.durable(parent)?;value},
        None=>parent.create_leased(STAGED,bytes,0o600,lease)?,
    };
    #[cfg(test)]
    fault(Fault::ProvisionStaged)?;
    guard()?;pending.check(parent)?;parent.check()?;guard()?;
    #[cfg(test)]
    fault(Fault::ProvisionBeforeRename)?;
    lease()?;
    #[cfg(target_os="macos")]
    let renamed=unsafe{libc::renameatx_np(parent.file.as_raw_fd(),c".provision.pending".as_ptr(),parent.file.as_raw_fd(),c"provision.json".as_ptr(),libc::RENAME_EXCL)};
    #[cfg(all(test,target_os="linux"))]
    let renamed=unsafe{libc::renameat2(parent.file.as_raw_fd(),c".provision.pending".as_ptr(),parent.file.as_raw_fd(),c"provision.json".as_ptr(),libc::RENAME_NOREPLACE)};
    #[cfg(not(any(target_os="macos",all(test,target_os="linux"))))]
    let renamed=-1;
    if renamed!=0{return Err(std::io::Error::last_os_error().into());}
    #[cfg(test)]
    fault(Fault::ProvisionAfterRename)?;
    sync(&parent.file)?;sync(&pending.file)?;guard()?;
    #[cfg(test)]
    fault(Fault::ProvisionSynced)?;
    let current=optional(parent,FINAL)?.ok_or_else(refused)?;
    let renamed_metadata=pending.file.metadata()?;
    if current.bytes()!=bytes||current.metadata.dev()!=pending.metadata.dev()||current.metadata.ino()!=pending.metadata.ino()
        ||identity(&current.metadata)!=identity(&renamed_metadata){return Err(refused());}
    current.durable(parent)?;guard()?;
    pending.close()?;
    parent.check()?;guard()?;lease()?;Ok(current)
}
