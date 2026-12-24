//! Closed, same-filesystem job withdrawal. Provenance never follows a rename.
use super::*;
use crate::proxy::{service_jobs::Bundle,service_launchd::{self,Job,Node}};
use super::service_launchd::Origin;
use serde::{Deserialize,Serialize};

pub(in crate::proxy::policy::installation) fn private_name(job:Job)->&'static str {
    match job {Job::Agent=>"retired-service-agent.plist",Job::Maintenance=>"retired-tls-maintenance.plist"}
}
fn parent<'a>(private:bool,global:&'a RootDirectory,installation:&'a RootDirectory)->&'a RootDirectory {if private{installation}else{global}}
#[derive(Clone,Copy,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub(in crate::proxy::policy::installation) struct Stamp {
    node:Node, modified:[i64;2], changed:[i64;2], bytes:u64, mode:u32,uid:u32,gid:u32,links:u64,
}
impl Stamp {
    fn of(record:&Record)->Self {let m=&record.metadata;Self{node:record.persistent,modified:[m.mtime(),m.mtime_nsec()],changed:[m.ctime(),m.ctime_nsec()],bytes:m.len(),mode:m.mode(),uid:m.uid(),gid:m.gid(),links:m.nlink()}}
    fn stable(&self,other:&Self)->bool {let mut value=*other;value.changed=self.changed;*self==value}
    pub(in crate::proxy::policy::installation) fn node(self)->Node{self.node}
}
pub(in crate::proxy::policy::installation) struct Slot {job:Job,private:bool,record:Option<Record>}
impl Slot {
    pub(in crate::proxy::policy::installation) fn load(job:Job,global:&RootDirectory,installation:&RootDirectory,origin:&Origin,bundle:&Bundle,allow_private:bool)->Result<Self> {
        if global.private ||!installation.private{return Err(refused());}
        let old=service_launchd::names()[job.index()].1;let retired=private_name(job);
        let present=global.has_entry(old)?;let moved=installation.has_entry(retired)?;
        if present==moved ||moved&&!allow_private{return Err(refused());}
        let record=parent(moved,global,installation).record_exact(if moved{retired}else{old},crate::proxy::service_jobs::LIMIT,0o644)?;
        origin.matches_job(job.index(),&record,bundle)?;
        let slot=Self{job,private:moved,record:Some(record)};slot.check(global,installation,origin,bundle)?;Ok(slot)
    }
    pub(in crate::proxy::policy::installation) fn private(&self)->bool{self.private}
    pub(in crate::proxy::policy::installation) fn stamp(&self)->Result<Stamp>{Ok(Stamp::of(self.record.as_ref().ok_or_else(refused)?))}
    pub(in crate::proxy::policy::installation) fn matches_before(&self,before:Stamp)->Result<()> {
        let now=self.stamp()?;
        if !(if self.private{before.stable(&now)}else{before==now}){return Err(refused());}Ok(())
    }
    pub(in crate::proxy::policy::installation) fn check(&self,global:&RootDirectory,installation:&RootDirectory,origin:&Origin,bundle:&Bundle)->Result<()> {
        global.check()?;installation.check()?;let record=self.record.as_ref().ok_or_else(refused)?;
        let old=service_launchd::names()[self.job.index()].1;let retired=private_name(self.job);
        let expected=if self.private{retired}else{old};
        if record.name!=expected ||global.has_entry(old)?==self.private ||installation.has_entry(retired)?!=self.private {return Err(refused());}
        record.check_bytes(parent(self.private,global,installation))?;origin.matches_job(self.job.index(),record,bundle)
    }
    pub(in crate::proxy::policy::installation) fn withdraw(&mut self,global:&RootDirectory,installation:&RootDirectory,origin:&Origin,bundle:&Bundle,lease:&impl Fn()->Result<()>)->Result<()> {
        self.check(global,installation,origin,bundle)?;lease()?;
        if self.private{return self.durable(global,installation,origin,bundle,lease);}
        if global.file.metadata()?.dev()!=installation.file.metadata()?.dev(){return Err(refused());}
        let mut previous=self.record.take().ok_or_else(refused)?;
        let result=(||->Result<Record>{
            previous.check_bytes(global)?;origin.matches_job(self.job.index(),&previous,bundle)?;lease()?;
            let old=std::ffi::CString::new(service_launchd::names()[self.job.index()].1)?;let new=std::ffi::CString::new(private_name(self.job))?;
            #[cfg(target_os="macos")]
            let status=unsafe{libc::renameatx_np(global.file.as_raw_fd(),old.as_ptr(),installation.file.as_raw_fd(),new.as_ptr(),libc::RENAME_EXCL)};
            #[cfg(all(test,target_os="linux"))]
            let status=unsafe{libc::renameat2(global.file.as_raw_fd(),old.as_ptr(),installation.file.as_raw_fd(),new.as_ptr(),libc::RENAME_NOREPLACE)};
            #[cfg(not(any(target_os="macos",all(test,target_os="linux"))))]
            let status=-1;
            if status!=0{return Err(std::io::Error::last_os_error().into());}
            let current=installation.record_exact(private_name(self.job),crate::proxy::service_jobs::LIMIT,0o644)?;
            if !Stamp::of(&previous).stable(&Stamp::of(&current)) ||previous.bytes()!=current.bytes()
                ||identity(&previous.file.metadata()?)!=identity(&current.metadata)
                ||global.has_entry(service_launchd::names()[self.job.index()].1)? {return Err(refused());}
            origin.matches_job(self.job.index(),&current,bundle)?;lease()?;Ok(current)
        })();
        match result {
            Ok(current)=>{
                // Keep the original open-file description. Only the verified
                // locator and post-rename snapshot change; Origin never does.
                previous.name=private_name(self.job);previous.metadata=current.metadata.clone();
                self.record=Some(previous);self.private=true;current.close()?;
            },
            Err(error)=>{self.record=Some(previous);return Err(error);},
        }
        self.check(global,installation,origin,bundle)?;
        #[cfg(test)] fault(Fault::UnpublishAfterRename)?;
        self.durable(global,installation,origin,bundle,lease)
    }
    pub(in crate::proxy::policy::installation) fn durable(&self,global:&RootDirectory,installation:&RootDirectory,origin:&Origin,bundle:&Bundle,lease:&impl Fn()->Result<()>)->Result<()> {
        self.check(global,installation,origin,bundle)?;lease()?;
        sync(&self.record.as_ref().ok_or_else(refused)?.file)?;lease()?;
        sync(&global.file)?;lease()?;sync(&installation.file)?;lease()?;
        self.check(global,installation,origin,bundle)
    }
    #[cfg(test)]
    pub(in crate::proxy::policy::installation) fn fixture_file(&self)->Result<&File>{Ok(&self.record.as_ref().ok_or_else(refused)?.file)}
    pub(in crate::proxy::policy::installation) fn close(self)->Result<()>{self.record.ok_or_else(refused)?.close()}
}
pub(in crate::proxy::policy::installation) fn parents(global:&RootDirectory,installation:&RootDirectory)->Result<(Node,Node)> {
    if global.private||!installation.private{return Err(refused());}global.check()?;installation.check()?;
    let a=Node::of_file(&global.file)?;let b=Node::of_file(&installation.file)?;
    if global.file.metadata()?.dev()!=installation.file.metadata()?.dev()||a.volume!=b.volume||a==b||a.inode==0||b.inode==0{return Err(refused());}Ok((a,b))
}
