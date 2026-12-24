//! Data-only, read-only observation of an installation kept behind its update
//! fence. This snapshot grants no startup, mutation or policy authority.
use crate::{protected_unix::Directory,Result};
use serde::{Deserialize,Serialize};
use std::{fs::File,io::Read,os::{fd::IntoRawFd,unix::fs::MetadataExt}};

pub(super) const MARKERS:[&str;4]=[
    super::service_launchd::RETIREMENT,super::service_launchd::PROVIDER_RETIREMENT,
    super::service_launchd::PROVIDER_RETIREMENT_STAGE,super::service_launchd::RELEASE_MUTATION,
];
fn refused()->Box<dyn std::error::Error+Send+Sync>{"release read-only observation changed".into()}
fn close(file:File)->Result<()>{if unsafe{libc::close(file.into_raw_fd())}!=0{Err(std::io::Error::last_os_error().into())}else{Ok(())}}
#[derive(Clone,Debug,PartialEq,Eq,Serialize)]
struct Object{device:u64,inode:u64,mode:u32,uid:u32,gid:u32,links:u64,bytes:u64,mtime:i64,mtime_ns:i64,ctime:i64,ctime_ns:i64}
impl Object{
    fn of(file:&File)->Result<Self>{
        let m=file.metadata()?;
        if !m.is_file()||m.uid()!=0||m.gid()!=0||m.nlink()!=1||m.mode()&0o7777!=0o644{return Err(refused());}
        Ok(Self{device:m.dev(),inode:m.ino(),mode:m.mode(),uid:m.uid(),gid:m.gid(),links:m.nlink(),bytes:m.len(),mtime:m.mtime(),mtime_ns:m.mtime_nsec(),ctime:m.ctime(),ctime_ns:m.ctime_nsec()})
    }
}
#[derive(Clone,Debug,PartialEq,Eq,Serialize)]
struct Record{object:Object,digest:[u8;32]}
fn record(root:&Directory,name:&str,limit:usize)->Result<(Record,Vec<u8>)>{
    let mut file=root.open_regular(name,limit,false)?;
    let result=(||{
        let object=Object::of(&file)?;
        if object.bytes==0||object.bytes>limit as u64{return Err(refused());}
        let mut bytes=Vec::new();Read::by_ref(&mut file).take(limit as u64+1).read_to_end(&mut bytes)?;
        if bytes.len()as u64!=object.bytes||Object::of(&file)?!=object{return Err(refused());}
        // Check the named entry as well as the retained description. An equal
        // replacement is still a different object and cannot settle this read.
        let named=root.open_regular(name,limit,false)?;
        let same=Object::of(&named).map(|value|value==object);
        let closed=close(named);if !same?{return Err(refused());}closed?;
        Ok((Record{object,digest:super::service_check::public_digest(&bytes)},bytes))
    })();
    let closed=close(file);let value=result?;closed?;Ok(value)
}
#[derive(Clone,Deserialize,Serialize)]
#[serde(deny_unknown_fields)]
struct Fence{schema:u32,operation:uuid::Uuid,intent:[u8;32],previous:[u8;32],current:[u8;32]}
fn fence(bytes:&[u8])->Result<Fence>{
    let value:Fence=serde_json::from_slice(bytes)?;
    if value.schema!=1||value.operation.is_nil()||value.operation==uuid::Uuid::max()
        ||[value.intent,value.previous,value.current].contains(&[0;32])||value.previous==value.current
        ||serde_json::to_vec(&value)?!=bytes{return Err(refused());}Ok(value)
}

#[derive(Clone,Debug,PartialEq,Eq,Serialize)]
pub(super) struct Snapshot{directory:(u64,u64),runtime:Record,markers:[Option<Record>;4]}
impl Snapshot{
    pub(super) fn capture(root:&Directory)->Result<Self>{
        Self::capture_for(root,&|_|{super::runtime::read_client(root)?;Ok(())})
    }
    fn capture_for(root:&Directory,validate:&impl Fn(&[u8])->Result<()>)->Result<Self>{
        let directory=root.object_identity()?;
        let(runtime,bytes)=record(root,"runtime.json",16384)?;validate(&bytes)?;
        let mut markers:[Option<Record>;4]=[None,None,None,None];
        for(index,name)in MARKERS.into_iter().enumerate(){
            match record(root,name,4096){
                Ok((value,bytes))=>{if index==3{fence(&bytes)?;}markers[index]=Some(value);},
                Err(error) if error.downcast_ref::<std::io::Error>().is_some_and(|e|e.kind()==std::io::ErrorKind::NotFound)=>root.require_absent(name)?,
                Err(error)=>return Err(error),
            }
        }
        if markers[3].is_none()||root.object_identity()?!=directory{return Err(refused());}
        let value=Self{directory,runtime,markers};value.check_records(root)?;Ok(value)
    }
    fn check_records(&self,root:&Directory)->Result<()>{
        if root.object_identity()?!=self.directory{return Err(refused());}
        if record(root,"runtime.json",16384)?.0!=self.runtime{return Err(refused());}
        for(name,expected)in MARKERS.into_iter().zip(&self.markers){
            if let Some(expected)=expected{if record(root,name,4096)?.0!=*expected{return Err(refused());}}
            else{root.require_absent(name)?;}
        }
        if root.object_identity()?!=self.directory{return Err(refused());}Ok(())
    }
    pub(super) fn check(&self,root:&Directory)->Result<()>{
        self.check_records(root)?;super::runtime::read_client(root)?;self.check_records(root)
    }
    pub(super) fn commitment(&self)->Result<[u8;32]>{Ok(super::policy::digest(b"milvago.service-release-read.v1",&[&serde_json::to_vec(self)?]))}
    pub(super) fn runtime_digest(&self)->[u8;32]{self.runtime.digest}
    fn captured_fence(&self,root:&Directory)->Result<Fence>{
        let(actual,bytes)=record(root,MARKERS[3],4096)?;
        if self.markers[3].as_ref()!=Some(&actual){return Err(refused());}fence(&bytes)
    }
    pub(super) fn mutation_context(&self,root:&Directory)->Result<(uuid::Uuid,[u8;32],[u8;32])>{
        self.check(root)?;let gate=self.captured_fence(root)?;self.check(root)?;Ok((gate.operation,gate.previous,gate.current))
    }
    pub(super) fn inspect_prepared(&self,root:&Directory,uid:u32,gid:u32)->Result<()>{
        if uid==0||gid==0||[unsafe{libc::getuid()},unsafe{libc::geteuid()}]!=[uid;2]
            ||[unsafe{libc::getgid()},unsafe{libc::getegid()}]!=[gid;2]{return Err(refused());}
        #[cfg(target_os="macos")]
        super::policy::installation::verify_service_credentials(uid,gid)?;
        self.check(root)?;
        let pins=super::runtime::read_client(root)?;
        if pins.service_uid()!=uid{return Err(refused());}
        let(team,_,_)=pins.agent().worker_parts();
        super::service_layout::verify(root,pins.digest(),uid,gid)?;
        super::service_jobs::verify(root,pins.digest(),team,uid,gid)?;
        super::tls_policy_mailbox::verify_writer(root,gid)?;
        // Prepared files only: global launchd publication, live processes and
        // activation still require the retained native coordinator.
        self.check(root)
    }
}

/// Expected snapshot data held by the old parent, not a current Snapshot or
/// an active service reader. Only the sealed exact successor can construct it.
pub(super) struct ProspectiveSnapshot{snapshot:Snapshot,gate:Fence}
impl ProspectiveSnapshot{
    fn runtime(bytes:&[u8],future:&super::policy::installation::ProspectiveRuntime<'_>)->Result<()>{
        future.version_for(bytes)?;super::runtime::prospective_client_bytes(bytes,future)?;future.version_for(bytes)?;Ok(())
    }
    pub(super) fn capture(root:&Directory,future:&super::policy::installation::ProspectiveRuntime<'_>,operation:uuid::Uuid)->Result<Self>{
        let snapshot=Snapshot::capture_for(root,&|bytes|Self::runtime(bytes,future))?;
        let gate=snapshot.captured_fence(root)?;let value=Self{snapshot,gate};value.check(root,future,operation)?;Ok(value)
    }
    pub(super) fn check(&self,root:&Directory,future:&super::policy::installation::ProspectiveRuntime<'_>,operation:uuid::Uuid)->Result<()>{
        if operation.is_nil()||operation==uuid::Uuid::max()||self.gate.operation!=operation
            ||(self.gate.previous,self.gate.current)!=future.release_pair()?{return Err(refused());}
        self.snapshot.check_records(root)?;
        let(_,bytes)=record(root,"runtime.json",16384)?;Self::runtime(&bytes,future)?;
        let gate=self.snapshot.captured_fence(root)?;
        if serde_json::to_vec(&gate)?!=serde_json::to_vec(&self.gate)?{return Err(refused());}
        self.snapshot.check_records(root)?;future.release_pair()?;Ok(())
    }
    pub(super) fn commitment(&self)->Result<[u8;32]>{self.snapshot.commitment()}
    pub(super) fn runtime_digest(&self)->[u8;32]{self.snapshot.runtime_digest()}
    pub(super) fn mutation_context(&self)->(uuid::Uuid,[u8;32],[u8;32]){(self.gate.operation,self.gate.previous,self.gate.current)}
}

#[cfg(test)]
#[path="service_release_read_tests.rs"]
mod tests;
