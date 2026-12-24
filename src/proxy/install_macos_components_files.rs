//! Fixed Root-private coordinator records. These are progress witnesses, never
//! service-loading, signer, TLS-trust or OS-activation authority.
use super::*;
use super::super::{Source,Identity,components::{self as coordinator,Step}};
use serde::Serialize;
use sha2::{Digest,Sha256};
use std::os::unix::fs::FileExt;
pub(in crate::proxy::policy::installation) const INTENT:&str="component-install.intent.json";
pub(in crate::proxy::policy::installation) const COMPLETE:&str="component-install.complete.json";
#[path="install_macos_release_components_files.rs"]
mod replacement;
pub(in crate::proxy::policy::installation) use replacement::Replacement;
#[path="install_macos_release_recovery_components_files.rs"]
mod recovery;
pub(in crate::proxy::policy::installation) use recovery::Captured as Recovery;
struct Snapshot{node:crate::macos_file_identity::PersistentIdentity,bytes:Vec<u8>}
impl Snapshot{
    fn read(root:&RootDirectory,name:&'static str)->Result<Self>{
        let record=root.record_exact(name,16384,0o600)?;
        let checked=record.check_bytes(root);let value=Self{node:record.persistent,bytes:record.bytes().to_vec()};
        checked.and(record.close())?;Ok(value)
    }
    fn at(&self,root:&RootDirectory,name:&'static str)->Result<()>{
        let actual=Self::read(root,name)?;
        if actual.node!=self.node||actual.bytes!=self.bytes{return Err(refused());}Ok(())
    }
}
// Original fixed coordinator records, observed before mutation. No descriptor
// or private record field escapes this owning module.
pub(in crate::proxy::policy::installation) struct Originals{old:Option<[Snapshot;2]>}
impl Originals{
    pub(in crate::proxy::policy::installation) fn capture(source:&Identity,guard:&dyn Fn()->Result<()>)->Result<Self>{
        guard()?;source.check()?;let root=&source.installation;
        for name in replacement::NEXT.into_iter().chain(replacement::ORIGINAL){if root.has_entry(name)?{return Err(refused());}}
        let old=match(root.has_entry(INTENT)?,root.has_entry(COMPLETE)?){
            (false,false)=>None,
            (true,true)=>{
                let a=root.record_exact(INTENT,16384,0o600)?;let b=root.record_exact(COMPLETE,16384,0o600)?;
                let checked=coordinator::verify_record_data(source,&a,&b,guard);
                let snapshots=[&a,&b].map(|r|Snapshot{node:r.persistent,bytes:r.bytes().to_vec()});
                checked.and(a.close()).and(b.close())?;
                for(index,name)in [INTENT,COMPLETE].into_iter().enumerate(){snapshots[index].at(root,name)?;}
                Some(snapshots)
            },
            _=>return Err(refused()),
        };
        source.check()?;guard()?;Ok(Self{old})
    }
    pub(in crate::proxy::policy::installation) fn check_applied(&self,root:&RootDirectory)->Result<()>{
        root.check()?;if !root.private{return Err(refused());}
        for name in replacement::NEXT{if root.has_entry(name)?{return Err(refused());}}
        for(index,name)in replacement::ORIGINAL.into_iter().enumerate(){
            if let Some(old)=&self.old{old[index].at(root,name)?;}else if root.has_entry(name)?{return Err(refused());}
        }root.check()
    }
}
pub(in crate::proxy::policy::installation) fn publish(source:&Source,complete:bool,bytes:&[u8],lease:&impl Fn()->Result<()>)->Result<Record>{
    source.check()?;let record=source.installation.create_leased(if complete{COMPLETE}else{INTENT},bytes,0o600,lease)?;record.durable(&source.installation)?;Ok(record)
}
#[derive(Clone,Serialize)]
pub(in crate::proxy::policy::installation) struct Value{location:u32,name:&'static str,node:crate::macos_file_identity::PersistentIdentity,bytes:u64,sha256:String}
struct Held{record:Record,location:u32,value:Value}
pub(in crate::proxy::policy::installation) struct Captures{records:Vec<Held>,jobs:Option<RootDirectory>}
impl Captures{
    pub(in crate::proxy::policy::installation) fn new()->Self{Self{records:Vec::new(),jobs:None}}
    fn parent<'a>(&'a self,source:&'a Identity,location:u32)->Result<&'a RootDirectory>{match location{0=>Ok(&source.installation),1=>Ok(&source.public),2=>self.jobs.as_ref().ok_or_else(refused),_=>Err(refused())}}
    pub(in crate::proxy::policy::installation) fn capture(&mut self,source:&Source,step:Step)->Result<()>{
        source.check()?;self.capture_data(source,step,&||source.check())?;source.check()
    }
    pub(in crate::proxy::policy::installation) fn capture_data(&mut self,source:&Identity,step:Step,lease:&dyn Fn()->Result<()>)->Result<()>{
        // Called immediately after a successful direct producer return, with
        // no new observer callback between the return and this capture. Every
        // selected destination was absent under this same locked Source.
        self.capture_checked(source,step,&||{lease()?;source.check()})
    }
    // The old parent retains its historical Identity after runtime renames.
    // Its caller supplies the actual applied View and original leases instead
    // of manufacturing a current Source to read these fixed metadata roles.
    pub(in crate::proxy::policy::installation) fn capture_parent(&mut self,source:&Identity,step:Step,guard:&dyn Fn()->Result<()>)->Result<()>{
        self.capture_checked(source,step,&||{guard()?;source.public.check()?;source.installation.check()?;guard()})
    }
    fn capture_checked(&mut self,source:&Identity,step:Step,check:&dyn Fn()->Result<()>)->Result<()>{
        check()?;
        for(location,name)in match step{
            Step::Binaries=>vec![(0,"service-binaries.intent.json"),(0,"service-binaries.complete.json")],
            Step::Review=>vec![(0,"review-bundle.intent.json"),(0,"review-bundle.complete.json")],
            Step::Application=>vec![(0,"application-bundle.intent.json"),(0,"application-bundle.complete.json"),(1,"application-runtime.expected")],
            Step::Layout=>vec![(0,"service-layout.intent.json"),(0,"service-layout.prepared.json"),(0,"service-layout.delegated.json"),(0,"service-layout.complete.json")],
            Step::Jobs=>vec![(0,"service-jobs.intent.json"),(2,"publication.json")],
            Step::Launchd=>vec![(0,"service-launchd.intent.json"),(1,"service-launchd.json")],
        }{
            check()?;
            if self.records.iter().any(|v|v.location==location&&v.value.name==name){return Err(refused());}
            if location==2&&self.jobs.is_none(){
                let raw=unsafe{libc::openat(source.public.file.as_raw_fd(),c"service-jobs".as_ptr(),libc::O_RDONLY|libc::O_DIRECTORY|libc::O_NOFOLLOW|libc::O_CLOEXEC|libc::O_NONBLOCK)};
                if raw<0{return Err(std::io::Error::last_os_error().into());}
                let file=unsafe{File::from_raw_fd(raw)};let directory=source.public.directory.directory("service-jobs",0,false)?;
                let jobs=RootDirectory{file,directory,path:source.public.path.join("service-jobs"),private:false,path_guard:std::sync::Mutex::new(None),#[cfg(test)]fixture:source.public.fixture};jobs.check()?;self.jobs=Some(jobs);
            }
            let parent=self.parent(source,location)?;let record=parent.record(name,16384,location==0)?;let m=protected_unix::acl_metadata(&record.file)?;
            if m.uid()!=0||m.gid()!=0||m.nlink()!=1||m.mode()&0o7777!=if location==0{0o600}else{0o644}{return Err(refused());}
            let value=Value{location,name,node:record.persistent,bytes:m.len(),sha256:crate::sha256_hex(record.bytes())};self.records.push(Held{record,location,value});
        }
        self.check_checked(source,check)
    }
    pub(in crate::proxy::policy::installation) fn check(&self,source:&Source)->Result<()>{
        source.check()?;self.check_data(source,&||source.check())?;source.check()
    }
    fn check_data(&self,source:&Identity,lease:&dyn Fn()->Result<()>)->Result<()>{
        self.check_checked(source,&||{lease()?;source.check()})
    }
    pub(in crate::proxy::policy::installation) fn check_parent(&self,source:&Identity,guard:&dyn Fn()->Result<()>)->Result<()>{
        self.check_checked(source,&||{guard()?;source.public.check()?;source.installation.check()?;guard()})
    }
    fn check_checked(&self,source:&Identity,check:&dyn Fn()->Result<()>)->Result<()>{
        check()?;
        for held in &self.records{
            let parent=self.parent(source,held.location)?;held.record.check(parent)?;let mut hash=Sha256::new();let mut bytes=[0;4096];let mut at=0;
            while at<held.value.bytes{check()?;let count=(held.value.bytes-at).min(bytes.len()as u64)as usize;let got=held.record.file.read_at(&mut bytes[..count],at)?;if got==0||got>count{return Err(refused());}hash.update(&bytes[..got]);at+=got as u64;}
            let mut extra=[0];if held.record.file.read_at(&mut extra,at)?!=0||<[u8;32]>::from(hash.finalize())!=<[u8;32]>::from(Sha256::digest(held.record.bytes())){return Err(refused());}held.record.check(parent)?;
        }check()
    }
    pub(in crate::proxy::policy::installation) fn values(&self)->Vec<Value>{self.records.iter().map(|v|v.value.clone()).collect()}
    pub(in crate::proxy::policy::installation) fn close(self)->Result<()>{let mut result=Ok(());for held in self.records{result=result.and(held.record.close());}let jobs=self.jobs.map(RootDirectory::close).transpose().map(|_|());result.and(jobs)}
}
