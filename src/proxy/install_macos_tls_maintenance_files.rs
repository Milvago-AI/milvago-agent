//! A Root-owned, write-only-for-service signed-data inlet. Preparation records
//! witness this object only; neither its bytes nor a record authorize execution.
use super::*;
use crate::proxy::{tls_policy_mailbox as mailbox,tls_material::generation::Node};
use serde::{Deserialize,Serialize};
const INTENT:&str="tls-maintenance.intent.json";
const COMPLETE:&str="tls-maintenance.complete.json";
const STAGE:&str=".tls-policy.request.pending";
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Intent{schema:u32,edition:String,release:String,source:[u8;32],uid:u32,gid:u32,node:Node}
fn node(file:&File)->Result<Node>{Ok(Node::of_file(file)?)}
fn record(parent:&RootDirectory,name:&'static str)->Result<Record>{
    if !parent.private||!matches!(name,INTENT|COMPLETE){return Err(refused());}let value=parent.record(name,4096,true)?;
    if value.metadata.mode()&0o7777!=0o600{return Err(refused());}Ok(value)
}
fn parse(record:&Record,source:[u8;32],uid:u32,gid:u32,release:&str)->Result<Intent>{
    let value:Intent=serde_json::from_slice(record.bytes())?;
    if value.schema!=2||value.edition!=crate::extension_update::EDITION||value.release!=release||value.source!=source||source==[0;32]||value.uid!=uid||value.gid!=gid||uid==0||gid==0||uid>i32::MAX as u32||gid>i32::MAX as u32||value.node.inode==0||serde_json::to_vec(&value)?.as_slice()!=record.bytes(){return Err(refused());}Ok(value)
}
fn open(public:&RootDirectory,staged:bool,value:&Intent)->Result<File>{
    public.check()?;
    let name=if staged{c".tls-policy.request.pending"}else{c"tls-policy.request.json"};
    let raw=unsafe{libc::openat(public.file.as_raw_fd(),name.as_ptr(),libc::O_RDONLY|libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC)};
    if raw<0{return Err(std::io::Error::last_os_error().into());}let file=unsafe{File::from_raw_fd(raw)};let metadata=file.metadata()?;
    let initial=metadata.mode()&0o7777==0o600&&(metadata.gid()==0||!staged&&metadata.gid()==value.gid)&&metadata.len()==0;
    let delegated=!staged&&metadata.mode()&0o7777==0o620&&metadata.gid()==value.gid&&metadata.len()<=mailbox::LIMIT as u64;
    if !metadata.is_file()||metadata.uid()!=0||metadata.nlink()!=1||node(&file)?!=value.node||!initial&&!delegated{return Err(refused());}
    if delegated{let current=public.directory.tls_policy_input(value.gid,false)?;if node(&current)?!=value.node{return Err(refused());}close(current)?;}
    else{let current=public.directory.open_regular(if staged{STAGE}else{mailbox::NAME},1,true)?;if node(&current)?!=value.node{return Err(refused());}close(current)?;}
    public.check()?;Ok(file)
}
pub(in crate::proxy::policy::installation) struct Prepared{intent:Record,complete:Record,value:Intent}
impl Prepared{
    pub(in crate::proxy::policy::installation) fn check(&self,public:&RootDirectory,private:&RootDirectory)->Result<()>{
        self.intent.check_bytes(private)?;self.complete.check_bytes(private)?;if self.intent.bytes()!=self.complete.bytes()||public.has_entry(STAGE)?{return Err(refused());}
        let file=public.directory.tls_policy_input(self.value.gid,false)?;if node(&file)?!=self.value.node{return Err(refused());}close(file)
    }
    pub(in crate::proxy::policy::installation) fn witnesses(&self)->[[u8;32];2]{
        [&self.intent,&self.complete].map(Record::witness)
    }
    pub(in crate::proxy::policy::installation) fn close(self)->Result<()>{let a=self.intent.close();let b=self.complete.close();a.and(b)}
}
pub(in crate::proxy::policy::installation) fn prepared(public:&RootDirectory,private:&RootDirectory,source:[u8;32],uid:u32,gid:u32,origin_release:&str)->Result<Prepared>{
    let intent=record(private,INTENT)?;let value=parse(&intent,source,uid,gid,origin_release)?;let complete=record(private,COMPLETE)?;let result=Prepared{intent,complete,value};result.check(public,private)?;Ok(result)
}
pub(in crate::proxy::policy::installation) fn require_absent(public:&RootDirectory,private:&RootDirectory)->Result<()>{
    if private.has_entry(INTENT)? || private.has_entry(COMPLETE)? || public.has_entry(STAGE)? || public.has_entry(mailbox::NAME)? {
        return Err(refused());
    }
    Ok(())
}
pub(in crate::proxy::policy::installation) fn prepare(
    public:&RootDirectory,private:&RootDirectory,source:[u8;32],uid:u32,gid:u32,fresh:bool,
    mut guard:impl FnMut()->Result<()>,lease:&impl Fn()->Result<()>,
)->Result<Prepared>{
    guard()?;public.check()?;private.check()?;
    if public.private||!private.private||source==[0;32]||uid==0||gid==0||uid>i32::MAX as u32||gid>i32::MAX as u32{return Err(refused());}
    let intent=if !fresh && private.has_entry(INTENT)?{record(private,INTENT)?}else{
        require_absent(public,private)?;
        lease()?;
        let raw=unsafe{libc::openat(public.file.as_raw_fd(),c".tls-policy.request.pending".as_ptr(),libc::O_RDWR|libc::O_CREAT|libc::O_EXCL|libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC,0o600)};
        if raw<0{return Err(std::io::Error::last_os_error().into());}let file=unsafe{File::from_raw_fd(raw)};
        lease()?;
        if unsafe{libc::fchown(file.as_raw_fd(),0,0)}!=0{return Err(std::io::Error::last_os_error().into());}
        let metadata=file.metadata()?;if !metadata.is_file()||metadata.uid()!=0||metadata.gid()!=0||metadata.nlink()!=1||metadata.mode()&0o7777!=0o600||metadata.len()!=0{return Err(refused());}
        sync(&file)?;sync(&public.file)?;
        #[cfg(test)]fault(Fault::MaintenanceStage)?;
        guard()?;
        if private.has_entry(COMPLETE)?||public.has_entry(mailbox::NAME)?{return Err(refused());}
        let value=Intent{schema:2,edition:crate::extension_update::EDITION.into(),release:env!("CARGO_PKG_VERSION").into(),source,uid,gid,node:node(&file)?};
        let current=open(public,true,&value)?;close(current)?;
        let intent=private.create_leased(INTENT,&serde_json::to_vec(&value)?,0o600,lease)?;intent.durable(private)?;close(file)?;intent
    };
    let value=parse(&intent,source,uid,gid,env!("CARGO_PKG_VERSION"))?;intent.durable(private)?;guard()?;
    #[cfg(test)]fault(Fault::MaintenanceIntent)?;
    let staged=public.has_entry(STAGE)?;if staged&&public.has_entry(mailbox::NAME)?{return Err(refused());}
    let file=open(public,staged,&value)?;
    if staged{
        guard()?;intent.check_bytes(private)?;let current=open(public,true,&value)?;close(current)?;
        lease()?;
        #[cfg(target_os="macos")]
        let changed=unsafe{libc::renameatx_np(public.file.as_raw_fd(),c".tls-policy.request.pending".as_ptr(),public.file.as_raw_fd(),c"tls-policy.request.json".as_ptr(),libc::RENAME_EXCL)};
        #[cfg(all(test,target_os="linux"))]
        let changed=unsafe{libc::renameat2(public.file.as_raw_fd(),c".tls-policy.request.pending".as_ptr(),public.file.as_raw_fd(),c"tls-policy.request.json".as_ptr(),libc::RENAME_NOREPLACE)};
        #[cfg(not(any(target_os="macos",all(test,target_os="linux"))))]let changed=-1;
        if changed!=0{return Err(std::io::Error::last_os_error().into());}sync(&public.file)?;
    }
    #[cfg(test)]fault(Fault::MaintenancePublished)?;
    guard()?;intent.check_bytes(private)?;let current=open(public,false,&value)?;close(current)?;
    if file.metadata()?.mode()&0o7777==0o600{
        lease()?;
        if unsafe{libc::fchown(file.as_raw_fd(),0,gid)}!=0{return Err(std::io::Error::last_os_error().into());}sync(&file)?;
        #[cfg(test)]fault(Fault::MaintenanceGroup)?;
        guard()?;intent.check_bytes(private)?;let current=open(public,false,&value)?;close(current)?;
        lease()?;
        if unsafe{libc::fchmod(file.as_raw_fd(),0o620)}!=0{return Err(std::io::Error::last_os_error().into());}
    }
    sync(&file)?;sync(&public.file)?;
    #[cfg(test)]fault(Fault::MaintenanceDelegated)?;
    guard()?;intent.check_bytes(private)?;let current=public.directory.tls_policy_input(gid,false)?;if node(&current)?!=value.node{return Err(refused());}close(current)?;close(file)?;
    let complete=if !fresh && private.has_entry(COMPLETE)?{record(private,COMPLETE)?}else{private.create_leased(COMPLETE,intent.bytes(),0o600,lease)?};
    if complete.bytes()!=intent.bytes(){return Err(refused());}complete.durable(private)?;
    #[cfg(test)]fault(Fault::MaintenanceComplete)?;
    let result=Prepared{intent,complete,value};guard()?;result.check(public,private)?;lease()?;Ok(result)
}
