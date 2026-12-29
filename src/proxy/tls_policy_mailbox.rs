//! Signed-data transport only. The Root verifier grants no authority to this
//! file's owner, group, lock, inode or preparation receipt.
use crate::{Result,protected_unix::Directory};
#[cfg_attr(not(target_os = "macos"), allow(unused_imports))]
use std::{fs::{File,Metadata},io::{Read,Seek,SeekFrom,Write},os::{fd::{AsRawFd,IntoRawFd},unix::fs::MetadataExt},sync::Mutex,time::{Duration,Instant}};
use zeroize::Zeroizing;
pub(in crate::proxy) const NAME:&str="tls-policy.request.json";
pub(in crate::proxy) const LIMIT:usize=2*1024*1024;
#[derive(Clone,Copy,PartialEq,Eq)]
struct Version{device:u64,inode:u64,size:u64,modified:i64,modified_ns:i64,changed:i64,changed_ns:i64}
fn version(value:&Metadata)->Version{Version{device:value.dev(),inode:value.ino(),size:value.len(),modified:value.mtime(),modified_ns:value.mtime_nsec(),changed:value.ctime(),changed_ns:value.ctime_nsec()}}
fn refused()->Box<dyn std::error::Error+Send+Sync>{"macOS signed TLS policy transport unavailable".into()}
pub(in crate::proxy) fn close(file:File)->Result<()>{if unsafe{libc::close(file.into_raw_fd())}!=0{Err(std::io::Error::last_os_error().into())}else{Ok(())}}
pub(in crate::proxy) fn verify_writer(parent:&Directory,gid:u32)->Result<()>{
    close(parent.tls_policy_input(gid,true)?)
}
fn sync(file:&File)->Result<()>{file.sync_all()?;#[cfg(target_os="macos")]if unsafe{libc::fcntl(file.as_raw_fd(),libc::F_FULLFSYNC)}!=0{return Err(std::io::Error::last_os_error().into());}Ok(())}
fn named(parent:&Directory,file:&File,gid:u32,write:bool)->Result<Version>{
    let current=parent.tls_policy_input(gid,write)?;let expected=version(&file.metadata()?);if expected!=version(&current.metadata()?){return Err(refused());}close(current)?;Ok(expected)
}
pub(in crate::proxy) fn read(parent:&Directory,gid:u32)->Result<Zeroizing<Vec<u8>>>{
    read_optional(parent,gid)?.ok_or_else(refused)
}
pub(in crate::proxy) fn read_optional(parent:&Directory,gid:u32)->Result<Option<Zeroizing<Vec<u8>>>>{
    let mut file=parent.tls_policy_input(gid,false)?;fs2::FileExt::try_lock_shared(&file)?;let before=named(parent,&file,gid,false)?;
    if before.size==0{close(file)?;return Ok(None);}let mut bytes=Zeroizing::new(Vec::new());Read::by_ref(&mut file).take(LIMIT as u64+1).read_to_end(&mut bytes)?;
    if bytes.len()>LIMIT||bytes.len()as u64!=before.size||named(parent,&file,gid,false)?!=before{return Err(refused());}close(file)?;Ok(Some(bytes))
}
type Last=((u64,u64),Version,[u8;32]);
static LAST:Mutex<Option<Last>>=Mutex::new(None);
#[cfg(test)]
std::thread_local!{static INTERRUPT:std::cell::Cell<Option<usize>>=const{std::cell::Cell::new(None)};}
#[cfg(test)]
pub(in crate::proxy) fn interrupt_for_test(offset:usize){INTERRUPT.with(|value|{assert!(value.get().is_none());value.set(Some(offset));});}
pub(in crate::proxy) fn publish(parent:&Directory,uid:u32,gid:u32,bytes:&[u8],mut guard:impl FnMut()->Result<()>)->Result<()>{
    use sha2::{Digest,Sha256};
    if uid==0||gid==0||uid>i32::MAX as u32||gid>i32::MAX as u32||unsafe{libc::getuid()}!=uid||unsafe{libc::geteuid()}!=uid||unsafe{libc::getgid()}!=gid||unsafe{libc::getegid()}!=gid||bytes.is_empty()||bytes.len()>LIMIT{return Err(refused());}
    let deadline=Instant::now()+Duration::from_secs(2);let mut cached=LAST.try_lock().map_err(|_|refused())?;guard()?;
    let parent_id=parent.object_identity()?;let digest:[u8;32]=Sha256::digest(bytes).into();let mut file=parent.tls_policy_input(gid,true)?;
    // Opening never truncates. A busy writer or reader preserves existing data.
    fs2::FileExt::try_lock_exclusive(&file)?;let before=named(parent,&file,gid,true)?;
    if *cached==Some((parent_id,before,digest)){guard()?;close(file)?;if Instant::now()>=deadline{return Err(refused());}return Ok(());}
    guard()?;if Instant::now()>=deadline{return Err(refused());}
    // Discard the previous suffix only after locking. Otherwise an interrupted
    // overwrite can splice two independently valid signed document pairs.
    file.set_len(0)?;file.seek(SeekFrom::Start(0))?;
    #[cfg(test)]
    if let Some(offset)=INTERRUPT.with(|value|value.take()){if offset==0||offset>=bytes.len(){return Err(refused());}file.write_all(&bytes[..offset])?;sync(&file)?;return Err(refused());}
    file.write_all(bytes)?;file.set_len(bytes.len()as u64)?;sync(&file)?;
    let after=named(parent,&file,gid,true)?;if after.size!=bytes.len()as u64||parent.object_identity()?!=parent_id{return Err(refused());}
    guard()?;close(file)?;if Instant::now()>=deadline{return Err(refused());}*cached=Some((parent_id,after,digest));Ok(())
}
