//! Two fixed private preparation records, published only from the retained
//! current service observation. Originals and the mutation fence are preserved.
use super::*;
use super::super::{Identity,preparation,preflight::release::bound::Observation,BootstrapBudget};
pub(in crate::proxy::policy::installation) const CURRENT:[&str;2]=["installation-preparation.intent.json","installation-preparation.complete.json"];
const NEXT:[&str;2]=[".release-preparation-intent.next",".release-preparation-complete.next"];
const ORIGINAL:[&str;2]=[".release-preparation-intent.original",".release-preparation-complete.original"];
// Only the actual fixed archive roles may project their original data witness.
pub(in crate::proxy::policy::installation) fn original_witness(record:&Record,index:usize)->Result<[u8;32]>{
    if index>=2||!record.private||record.name!=ORIGINAL[index]{return Err(refused());}
    Ok(crate::proxy::policy::digest(b"milvago.macos.preparation-record.v2",&[CURRENT[index].as_bytes(),&record.persistent.volume,&record.persistent.inode.to_be_bytes(),record.bytes()]))
}
struct Snapshot{node:crate::macos_file_identity::PersistentIdentity,bytes:Vec<u8>}
impl Snapshot{
    fn at(&self,root:&RootDirectory,name:&'static str)->Result<()>{
        let record=root.record_exact(name,16384,0o600)?;
        let checked=(||{record.check_bytes(root)?;if record.persistent!=self.node||record.bytes()!=self.bytes{return Err(refused());}Ok(())})();
        checked.and(record.close())
    }
}
// Fixed original preparation slots only; no descriptor or private field getter.
pub(in crate::proxy::policy::installation) struct ParentOriginals{old:Option<[Snapshot;2]>}
impl ParentOriginals{
    pub(in crate::proxy::policy::installation) fn capture(i:&Identity,guard:&dyn Fn()->Result<()>)->Result<Self>{
        guard()?;i.check()?;let root=&i.installation;
        for name in NEXT.into_iter().chain(ORIGINAL){if root.has_entry(name)?{return Err(refused());}}
        let old=match preparation::RetirementEvidence::capture(i)?{
            None=>None,
            Some(evidence)=>{
                let a=root.record_exact(CURRENT[0],16384,0o600)?;let b=root.record_exact(CURRENT[1],16384,0o600)?;
                let checked=evidence.check(i).and_then(|_|if evidence.witness()==b.witness(){Ok(())}else{Err(refused())});
                let values=[&a,&b].map(|r|Snapshot{node:r.persistent,bytes:r.bytes().to_vec()});
                let closed=a.close().and(b.close()).and(evidence.close());checked.and(closed)?;
                for(index,name)in CURRENT.into_iter().enumerate(){values[index].at(root,name)?;}Some(values)
            },
        };
        i.check()?;guard()?;Ok(Self{old})
    }
    pub(in crate::proxy::policy::installation) fn check_applied(&self,root:&RootDirectory)->Result<()>{
        root.check()?;if !root.private{return Err(refused());}
        for name in NEXT{if root.has_entry(name)?{return Err(refused());}}
        for(index,name)in ORIGINAL.into_iter().enumerate(){
            if let Some(old)=&self.old{old[index].at(root,name)?;}else if root.has_entry(name)?{return Err(refused());}
        }root.check()
    }
}
#[derive(Clone,Copy,PartialEq,Eq)]enum State{Original,Preparing,Prepared,Applied,Restored,Failed}
pub(in crate::proxy::policy::installation) struct Replacement{old:Option<[Record;2]>,next:Vec<Record>,state:State,started:BootstrapBudget}
impl Replacement{
    pub(in crate::proxy::policy::installation) fn capture(identity:&Identity,guard:&dyn Fn()->Result<()>,lease:&dyn Fn()->Result<()>)->Result<Self>{
        guard()?;identity.check()?;lease()?;let root=&identity.installation;
        for name in NEXT.into_iter().chain(ORIGINAL){if root.has_entry(name)?{return Err(refused());}}
        let old=match preparation::RetirementEvidence::capture(identity)?{
            None=>None,
            Some(evidence)=>{
                let records=[root.record_exact(CURRENT[0],16384,0o600)?,root.record_exact(CURRENT[1],16384,0o600)?];
                let checked=evidence.check(identity).and_then(|_|if evidence.witness()==records[1].witness(){Ok(())}else{Err(refused())});
                let closed=evidence.close();checked.and(closed)?;Some(records)
            }
        };
        let value=Self{old,next:Vec::new(),state:State::Original,started:identity.operation()};value.check(root)?;guard()?;value.check(root)?;lease()?;Ok(value)
    }
    pub(in crate::proxy::policy::installation) fn applied(&self)->bool{self.state==State::Applied}
    pub(in crate::proxy::policy::installation) fn witness(&self,identity:&Identity,observation:&Observation,lease:&dyn Fn()->Result<()>)->Result<[u8;32]>{
        if !self.applied()||self.next.len()!=2{return Err(refused());}self.check(&identity.installation)?;
        preparation::release::verify_data(identity,observation,&self.next[0],&self.next[1],lease)?;Ok(self.next[1].witness())
    }
    pub(in crate::proxy::policy::installation) fn check(&self,root:&RootDirectory)->Result<()>{
        self.started.check()?;root.check()?;if !root.private||self.next.len()>2{return Err(refused());}
        for r in self.old.iter().flatten().chain(&self.next){r.check_bytes(root)?;}
        for i in 0..2{
            let owned=|name|self.old.iter().flatten().chain(&self.next).any(|r|r.name==name);
            for name in [CURRENT[i],ORIGINAL[i]]{if !owned(name)&&root.has_entry(name)?{return Err(refused());}}
            if self.state==State::Original&&!owned(NEXT[i])&&root.has_entry(NEXT[i])?{return Err(refused());}
        }self.started.check()
    }
    fn guarded(&self,root:&RootDirectory,guard:&dyn Fn()->Result<()>,lease:&dyn Fn()->Result<()>)->Result<()>{self.check(root)?;guard()?;self.check(root)?;lease()}
    pub(in crate::proxy::policy::installation) fn prepare(&mut self,identity:&Identity,observation:&Observation,guard:&dyn Fn()->Result<()>,lease:&dyn Fn()->Result<()>)->Result<()>{
        if self.state!=State::Original{return Err(refused());}self.state=State::Preparing;
        let result:Result<()>=(||{
            self.guarded(&identity.installation,guard,lease)?;
            for name in NEXT{if identity.installation.has_entry(name)?{return Err(refused());}}
            let bytes=preparation::release::intent_data(identity,observation,lease)?;
            let intent=identity.installation.create_leased(NEXT[0],&bytes,0o600,&||lease())?;self.next.push(intent);
            self.next[0].durable(&identity.installation)?;self.guarded(&identity.installation,guard,lease)?;
            let bytes=preparation::release::complete_data(identity,observation,&self.next[0],lease)?;
            let complete=identity.installation.create_leased(NEXT[1],&bytes,0o600,&||lease())?;self.next.push(complete);
            self.next[1].durable(&identity.installation)?;
            preparation::release::verify_data(identity,observation,&self.next[0],&self.next[1],lease)?;
            self.guarded(&identity.installation,guard,lease)
        })();self.state=if result.is_ok(){State::Prepared}else{State::Failed};result
    }
    fn move_record(&mut self,root:&RootDirectory,next:bool,index:usize,to:&'static str,lease:&dyn Fn()->Result<()>)->Result<()>{
        let record=if next{self.next.get_mut(index)}else{self.old.as_mut().and_then(|v|v.get_mut(index))}.ok_or_else(refused)?;
        if !(0..2).any(|i|[(CURRENT[i],ORIGINAL[i]),(ORIGINAL[i],CURRENT[i]),(NEXT[i],CURRENT[i]),(CURRENT[i],NEXT[i])].contains(&(record.name,to))){return Err(refused());}
        record.check_bytes(root)?;let before=protected_unix::acl_metadata(&record.file)?;
        if !root.private||before.uid()!=0||before.gid()!=0||before.mode()&0o7777!=0o600||before.nlink()!=1||root.has_entry(to)?{return Err(refused());}
        let from=std::ffi::CString::new(record.name)?;let target=std::ffi::CString::new(to)?;lease()?;
        #[cfg(target_os="macos")]let moved=unsafe{libc::renameatx_np(root.file.as_raw_fd(),from.as_ptr(),root.file.as_raw_fd(),target.as_ptr(),libc::RENAME_EXCL)};
        #[cfg(all(test,target_os="linux"))]let moved=unsafe{libc::renameat2(root.file.as_raw_fd(),from.as_ptr(),root.file.as_raw_fd(),target.as_ptr(),libc::RENAME_NOREPLACE)};
        #[cfg(not(any(target_os="macos",all(test,target_os="linux"))))]let moved=-1;
        if moved!=0{return Err(std::io::Error::last_os_error().into());}record.name=to;let after=protected_unix::acl_metadata(&record.file)?;record.metadata=after.clone();
        if(before.dev(),before.ino(),before.uid(),before.gid(),before.mode(),before.nlink(),before.len(),before.mtime(),before.mtime_nsec())
            !=(after.dev(),after.ino(),after.uid(),after.gid(),after.mode(),after.nlink(),after.len(),after.mtime(),after.mtime_nsec()){return Err(refused());}
        record.check_bytes(root)?;record.durable(root)?;lease()
    }
    pub(in crate::proxy::policy::installation) fn apply(&mut self,identity:&Identity,observation:&Observation,guard:&dyn Fn()->Result<()>,lease:&dyn Fn()->Result<()>)->Result<()>{
        if self.state!=State::Prepared||self.next.len()!=2{return Err(refused());}self.state=State::Failed;let root=&identity.installation;self.guarded(root,guard,lease)?;
        if self.old.is_some(){for(i,name)in ORIGINAL.into_iter().enumerate(){self.move_record(root,false,i,name,lease)?;self.guarded(root,guard,lease)?;}}
        for(i,name)in CURRENT.into_iter().enumerate(){self.move_record(root,true,i,name,lease)?;self.guarded(root,guard,lease)?;}
        preparation::release::verify_data(identity,observation,&self.next[0],&self.next[1],lease)?;
        self.guarded(root,guard,lease)?;self.state=State::Applied;Ok(())
    }
    pub(in crate::proxy::policy::installation) fn rollback(&mut self,root:&RootDirectory,guard:&dyn Fn()->Result<()>,lease:&dyn Fn()->Result<()>)->Result<()>{
        if self.state==State::Restored{return self.guarded(root,guard,lease);}self.state=State::Failed;self.guarded(root,guard,lease)?;
        for(i,name)in NEXT.into_iter().enumerate(){if self.next.get(i).is_some_and(|r|r.name==CURRENT[i]){self.move_record(root,true,i,name,lease)?;self.guarded(root,guard,lease)?;}}
        if self.old.is_some(){for(i,name)in CURRENT.into_iter().enumerate(){if self.old.as_ref().is_some_and(|v|v[i].name==ORIGINAL[i]){self.move_record(root,false,i,name,lease)?;self.guarded(root,guard,lease)?;}}}
        self.state=State::Restored;Ok(())
    }
    pub(in crate::proxy::policy::installation) fn close(self,root:&RootDirectory)->Result<()>{
        let checked=self.check(root);let mut closed=Ok(());for record in self.old.into_iter().flatten().chain(self.next){closed=closed.and(record.close());}checked.and(closed).and(self.started.check())
    }
}
