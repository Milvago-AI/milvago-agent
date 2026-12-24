//! Durable choice data for one retained release operation. Neither parsed
//! bytes nor this journal authorize activation, recovery ownership or clocks.
use super::*;
use super::super::Identity;
use serde::{Deserialize,Serialize};
use crate::{protected_unix,proxy::service_launchd::Node};
use std::os::{fd::AsRawFd,unix::fs::MetadataExt};
pub(in crate::proxy::policy::installation) const NAME:&str="release-mutation.commit.json";
pub(in crate::proxy::policy::installation) const STAGE:&str=".release-mutation.commit.pending";
const LIMIT:usize=4096;
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::proxy::policy::installation) struct Facts{
    pub(in crate::proxy::policy::installation) operation:uuid::Uuid,pub(in crate::proxy::policy::installation) roots:[Node;3],
    pub(in crate::proxy::policy::installation) previous:[u8;32],pub(in crate::proxy::policy::installation) current:[u8;32],
    pub(in crate::proxy::policy::installation) intent:[u8;32],pub(in crate::proxy::policy::installation) fence:[u8;32],pub(in crate::proxy::policy::installation) origin:[u8;32],
    pub(in crate::proxy::policy::installation) original_runtime:[u8;32],pub(in crate::proxy::policy::installation) original_bootstrap:[u8;32],
    pub(in crate::proxy::policy::installation) runtime:[u8;32],pub(in crate::proxy::policy::installation) bootstrap:[u8;32],
    pub(in crate::proxy::policy::installation) service:[u8;32],pub(in crate::proxy::policy::installation) preparation:[u8;32],pub(in crate::proxy::policy::installation) publication:[[u8;32];2],
    pub(in crate::proxy::policy::installation) starts:[u8;32],pub(in crate::proxy::policy::installation) coordinator:[u8;32],pub(in crate::proxy::policy::installation) lifecycle:[u8;32],
}
#[derive(Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
enum Kind{MacosReleaseCommit}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope{schema:u32,kind:Kind,edition:String,facts:Facts}
impl Facts{
    fn validate(&self)->Result<()>{
        if self.operation.is_nil()||self.operation==uuid::Uuid::max()||self.previous==self.current{return Err(refused());}
        for h in [self.previous,self.current,self.intent,self.fence,self.origin,self.original_runtime,self.original_bootstrap,
            self.runtime,self.bootstrap,self.service,self.preparation,self.publication[0],self.publication[1],self.starts,self.coordinator,self.lifecycle]{
            if h==[0;32]||h==[u8::MAX;32]{return Err(refused());}
        }Ok(())
    }
    fn bytes(&self)->Result<Vec<u8>>{
        self.validate()?;let bytes=serde_json::to_vec(&Envelope{schema:1,kind:Kind::MacosReleaseCommit,edition:crate::extension_update::EDITION.into(),facts:self.clone()})?;
        if bytes.len()>LIMIT{return Err(refused());}Ok(bytes)
    }
    fn check_bytes(&self,bytes:&[u8])->Result<()>{
        if bytes.is_empty()||bytes.len()>LIMIT{return Err(refused());}let e:Envelope=serde_json::from_slice(bytes)?;
        e.facts.validate()?;
        if e.schema!=1||e.edition!=crate::extension_update::EDITION||e.facts!=*self||self.bytes()?!=bytes{return Err(refused());}Ok(())
    }
}
pub(in crate::proxy::policy::installation) fn observed_facts(record: &Record) -> Result<Facts> {
    let envelope: Envelope = serde_json::from_slice(record.bytes())?;
    envelope.facts.check_bytes(record.bytes())?;
    Ok(envelope.facts)
}
pub(in crate::proxy::policy::installation) fn roots(i:&Identity)->Result<[Node;3]>{
    i.check()?;let value=[Node::of_file(&i.public.file)?,Node::of_file(&i.installation.file)?,Node::of_file(&i.registration.file)?];i.check()?;Ok(value)
}
pub(in crate::proxy::policy::installation) struct Decision{record:Record,facts:Facts}
impl Decision{
    pub(in crate::proxy::policy::installation) fn create(root:&RootDirectory,facts:Facts,guard:&dyn Fn()->Result<()>,lease:&dyn Fn()->Result<()>)->Result<Self>{
        guard()?;lease()?;root.check()?;
        if !root.private||root.has_entry(NAME)?||root.has_entry(STAGE)?{return Err(refused());}
        let bytes=facts.bytes()?;let mut record=root.create_leased(STAGE,&bytes,0o600,&||lease())?;
        let result=(||{
            record.check_bytes(root)?;facts.check_bytes(record.bytes())?;guard()?;lease()?;record.durable(root)?;guard()?;
            root.check()?;record.check_bytes(root)?;if root.has_entry(NAME)?{return Err(refused());}lease()?;
            #[cfg(test)]super::fault(super::Fault::ReleaseCommitBeforeRename)?;
            #[cfg(target_os="macos")]
            let status=unsafe{libc::renameatx_np(root.file.as_raw_fd(),c".release-mutation.commit.pending".as_ptr(),root.file.as_raw_fd(),c"release-mutation.commit.json".as_ptr(),libc::RENAME_EXCL)};
            #[cfg(all(test,target_os="linux"))]
            let status=unsafe{libc::renameat2(root.file.as_raw_fd(),c".release-mutation.commit.pending".as_ptr(),root.file.as_raw_fd(),c"release-mutation.commit.json".as_ptr(),libc::RENAME_NOREPLACE)};
            #[cfg(not(any(target_os="macos",all(test,target_os="linux"))))]let status=-1;
            if status!=0{return Err(std::io::Error::last_os_error().into());}
            // Remember the real move before any subsequent fallible check.
            record.name=NAME;let after=protected_unix::acl_metadata(&record.file)?;
            let stable=|m:&std::fs::Metadata|(m.dev(),m.ino(),m.uid(),m.gid(),m.mode(),m.nlink(),m.len(),m.mtime(),m.mtime_nsec());
            if stable(&after)!=stable(&record.metadata){return Err(refused());}record.metadata=after;
            #[cfg(test)]super::fault(super::Fault::ReleaseCommitAfterRename)?;
            record.check_bytes(root)?;record.durable(root)?;guard()?;record.check_bytes(root)?;lease()
        })();
        match result{Ok(())=>{let value=Self{record,facts};value.check(root)?;Ok(value)},Err(error)=>Err::<(),_>(error).and(record.close()).and_then(|_|Err(refused()))}
    }
    // The caller must independently reconstruct retained facts. Reading a
    // valid published choice never grants execution or cold-recovery authority.
    pub(in crate::proxy::policy::installation) fn open(root:&RootDirectory,facts:Facts,guard:&dyn Fn()->Result<()>,lease:&dyn Fn()->Result<()>)->Result<Self>{
        guard()?;lease()?;root.check()?;if !root.private||root.has_entry(STAGE)?{return Err(refused());}
        let record=root.record_exact(NAME,LIMIT,0o600)?;let value=Self{record,facts};
        let result=value.check(root).and_then(|_|{guard()?;value.check(root)?;lease()});
        match result{Ok(())=>Ok(value),Err(error)=>Err::<(),_>(error).and(value.close(root)).and_then(|_|Err(refused()))}
    }
    pub(in crate::proxy::policy::installation) fn check(&self,root:&RootDirectory)->Result<()>{
        root.check()?;if !root.private||self.record.name!=NAME||root.has_entry(STAGE)?{return Err(refused());}
        self.record.check_bytes(root)?;self.facts.check_bytes(self.record.bytes())
    }
    pub(in crate::proxy::policy::installation) fn matches(&self,facts:&Facts)->bool{self.facts==*facts}
    pub(in crate::proxy::policy::installation) fn witness(&self,root:&RootDirectory)->Result<[u8;32]>{self.check(root)?;Ok(self.record.witness())}
    pub(in crate::proxy::policy::installation) fn close(self,root:&RootDirectory)->Result<()>{let checked=self.check(root);checked.and(self.record.close())}
}
