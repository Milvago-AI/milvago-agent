//! Retain historical startup acknowledgements at four fixed archive names.
//! Their removal from the active namespace never acknowledges a new bootstrap.
use super::*;
use super::super::{Identity,BootstrapBudget,service_start};
pub(in crate::proxy::policy::installation) const CURRENT:[&str;4]=["service-start-agent.intent.json","service-start-agent.accepted.json","service-start-maintenance.intent.json","service-start-maintenance.accepted.json"];
pub(in crate::proxy::policy::installation) const ORIGINAL:[&str;4]=[".release-start-agent-intent.original",".release-start-agent-accepted.original",".release-start-maintenance-intent.original",".release-start-maintenance-accepted.original"];
pub(in crate::proxy::policy::installation) fn original_witness(record:&Record,index:usize)->Result<[u8;32]>{
    if index>=4||!record.private||record.name!=ORIGINAL[index]{return Err(refused());}
    Ok(crate::proxy::policy::digest(b"milvago.macos.preparation-record.v2",&[CURRENT[index].as_bytes(),&record.persistent.volume,&record.persistent.inode.to_be_bytes(),record.bytes()]))
}
pub(in crate::proxy::policy::installation) fn archive_digest(operation:uuid::Uuid,publication:[[u8;32];2],preparation:[u8;32],captured:&[[u8;32]],archived:&[[u8;32]])->Result<[u8;32]>{
    if operation.is_nil()||operation==uuid::Uuid::max()||publication.contains(&[0;32])||captured.len()>4||captured.len()!=archived.len()
        ||captured.contains(&[0;32])||archived.contains(&[0;32])||!captured.is_empty()&&preparation==[0;32]{return Err(refused());}
    Ok(crate::proxy::policy::digest(b"milvago.macos.release-start-archive.v1",&[operation.as_bytes(),&publication[0],&publication[1],&preparation,&serde_json::to_vec(captured)?,&serde_json::to_vec(archived)?]))
}
#[derive(Clone,Copy,PartialEq,Eq)]enum State{Original,Applied,Restored,Failed}
pub(in crate::proxy::policy::installation) struct Archive{
    records:Vec<(usize,Record)>,captured:Vec<[u8;32]>,publication:[[u8;32];2],preparation:[u8;32],
    operation:uuid::Uuid,started:BootstrapBudget,state:State,
}
impl Archive{
    pub(in crate::proxy::policy::installation) fn capture(identity:&Identity,global:&super::service_launchd::release::Replacement,operation:uuid::Uuid,guard:&dyn Fn()->Result<()>,lease:&dyn Fn()->Result<()>)->Result<Self>{
        guard()?;identity.check()?;lease()?;
        if operation.is_nil()||operation==uuid::Uuid::max(){return Err(refused());}
        for name in ORIGINAL{if identity.installation.has_entry(name)?{return Err(refused());}}
        let publication=global.original_witnesses(&identity.public,&identity.installation)?;
        let(records,preparation)=service_start::archive::capture(identity,publication,lease)?;
        let captured=records.iter().map(|(_,r)|r.witness()).collect();
        let value=Self{records,captured,publication,preparation,operation,started:identity.operation(),state:State::Original};
        value.check(&identity.installation)?;guard()?;value.check(&identity.installation)?;lease()?;Ok(value)
    }
    pub(in crate::proxy::policy::installation) fn check(&self,root:&RootDirectory)->Result<()>{
        self.started.check()?;root.check()?;
        if !root.private||self.records.len()>4||self.records.len()!=self.captured.len(){return Err(refused());}
        for(n,(index,r))in self.records.iter().enumerate(){
            if n!=*index||![CURRENT[n],ORIGINAL[n]].contains(&r.name)||r.metadata.uid()!=0||r.metadata.gid()!=0
                ||r.metadata.mode()&0o7777!=0o600||r.metadata.nlink()!=1{return Err(refused());}
            r.check_bytes(root)?;
        }
        for i in 0..4{for name in [CURRENT[i],ORIGINAL[i]]{
            if !self.records.iter().any(|(index,r)|*index==i&&r.name==name)&&root.has_entry(name)?{return Err(refused());}
        }}self.started.check()
    }
    fn guarded(&self,root:&RootDirectory,guard:&dyn Fn()->Result<()>,lease:&dyn Fn()->Result<()>)->Result<()>{self.check(root)?;guard()?;self.check(root)?;lease()}
    fn move_record(&mut self,root:&RootDirectory,index:usize,to:&'static str,lease:&dyn Fn()->Result<()>)->Result<()>{
        let r=self.records.get_mut(index).map(|(_,r)|r).ok_or_else(refused)?;
        if ![(CURRENT[index],ORIGINAL[index]),(ORIGINAL[index],CURRENT[index])].contains(&(r.name,to))||root.has_entry(to)?{return Err(refused());}
        r.check_bytes(root)?;let before=protected_unix::acl_metadata(&r.file)?;
        let from=std::ffi::CString::new(r.name)?;let target=std::ffi::CString::new(to)?;lease()?;
        #[cfg(target_os="macos")]let moved=unsafe{libc::renameatx_np(root.file.as_raw_fd(),from.as_ptr(),root.file.as_raw_fd(),target.as_ptr(),libc::RENAME_EXCL)};
        #[cfg(all(test,target_os="linux"))]let moved=unsafe{libc::renameat2(root.file.as_raw_fd(),from.as_ptr(),root.file.as_raw_fd(),target.as_ptr(),libc::RENAME_NOREPLACE)};
        #[cfg(not(any(target_os="macos",all(test,target_os="linux"))))]let moved=-1;
        if moved!=0{return Err(std::io::Error::last_os_error().into());}
        r.name=to;let after=protected_unix::acl_metadata(&r.file)?;r.metadata=after.clone();
        if(before.dev(),before.ino(),before.uid(),before.gid(),before.mode(),before.nlink(),before.len(),before.mtime(),before.mtime_nsec())
            !=(after.dev(),after.ino(),after.uid(),after.gid(),after.mode(),after.nlink(),after.len(),after.mtime(),after.mtime_nsec()){return Err(refused());}
        r.check_bytes(root)?;r.durable(root)?;lease()
    }
    pub(in crate::proxy::policy::installation) fn apply(&mut self,root:&RootDirectory,guard:&dyn Fn()->Result<()>,lease:&dyn Fn()->Result<()>)->Result<()>{
        if self.state!=State::Original{return Err(refused());}self.state=State::Failed;self.guarded(root,guard,lease)?;
        for(index,name)in ORIGINAL.into_iter().enumerate().take(self.records.len()){
            self.move_record(root,index,name,lease)?;self.guarded(root,guard,lease)?;
        }self.state=State::Applied;Ok(())
    }
    pub(in crate::proxy::policy::installation) fn witness(&self,root:&RootDirectory,lease:&dyn Fn()->Result<()>)->Result<[u8;32]>{
        if self.state!=State::Applied{return Err(refused());}self.check(root)?;
        let archived=self.records.iter().map(|(index,r)|if r.name==ORIGINAL[*index]{Ok(r.witness())}else{Err(refused())}).collect::<Result<Vec<_>>>()?;
        lease()?;self.check(root)?;
        let value=archive_digest(self.operation,self.publication,self.preparation,&self.captured,&archived)?;
        lease()?;self.check(root)?;Ok(value)
    }
    pub(in crate::proxy::policy::installation) fn rollback(&mut self,root:&RootDirectory,guard:&dyn Fn()->Result<()>,lease:&dyn Fn()->Result<()>)->Result<()>{
        if self.state==State::Restored{return self.guarded(root,guard,lease);}self.state=State::Failed;self.guarded(root,guard,lease)?;
        for index in (0..self.records.len()).rev(){if self.records[index].1.name==ORIGINAL[index]{self.move_record(root,index,CURRENT[index],lease)?;self.guarded(root,guard,lease)?;}}
        self.state=State::Restored;Ok(())
    }
    pub(in crate::proxy::policy::installation) fn close(self,root:&RootDirectory)->Result<()>{
        let checked=self.check(root);let mut closed=Ok(());for(_,r)in self.records{closed=closed.and(r.close());}checked.and(closed).and(self.started.check())
    }
}
