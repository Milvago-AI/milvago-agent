//! Transfer sealed lifecycle history between signed runtime contexts under the
//! release fence. The original inode remains available for exact rollback.
use super::*;
use super::super::Identity;
use super::super::network_lifecycle::{Context,State as Lifecycle,LIMIT};
#[path="install_macos_release_parent_lifecycle_files.rs"]
mod parent_read;
pub(in crate::proxy::policy::installation) use parent_read::ParentLifecycle;
#[path="install_macos_release_recovery_lifecycle_files.rs"]
mod recovery;
pub(in crate::proxy::policy::installation) use recovery::RecoveredLifecycle;
const CURRENT:&str="network-lifecycle.json";
const NEXT:&str=".release-lifecycle.next";
const ORIGINAL:&str=".release-lifecycle.original";
#[derive(Clone,Copy,PartialEq,Eq)]enum State{Captured,Preparing,Prepared,Applied,Restored,Failed}
pub(in crate::proxy::policy::installation) struct Replacement{
    old:Record,next:Option<Record>,previous:Context,current:Option<Context>,history:Lifecycle,
    state:State,started:super::super::BootstrapBudget,
}
impl Replacement{
    pub(in crate::proxy::policy::installation) fn capture(i:&Identity,guard:&dyn Fn()->Result<()>,lease:&dyn Fn()->Result<()>)->Result<Option<Self>>{
        guard()?;i.check()?;lease()?;
        for name in [NEXT,ORIGINAL,".network-lifecycle.pending"]{if i.installation.has_entry(name)?{return Err(refused());}}
        if !i.installation.has_entry(CURRENT)?{return Ok(None);}
        let previous=Context::capture(i)?;let old=i.installation.record_exact(CURRENT,LIMIT,0o600)?;
        let history=Lifecycle::parse(old.bytes(),previous)?;
        if !history.sealed(){return Err(refused());}
        let value=Self{old,next:None,previous,current:None,history,state:State::Captured,started:i.operation()};
        value.guarded(&i.installation,guard,lease)?;Ok(Some(value))
    }
    pub(in crate::proxy::policy::installation) fn check(&self,root:&RootDirectory)->Result<()>{
        self.started.check()?;root.check()?;if !root.private||root.has_entry(".network-lifecycle.pending")?{return Err(refused());}
        for r in std::iter::once(&self.old).chain(self.next.iter()){r.check_bytes(root)?;}
        if Lifecycle::parse(self.old.bytes(),self.previous)?!=self.history{return Err(refused());}
        for name in [CURRENT,ORIGINAL]{
            if !std::iter::once(&self.old).chain(self.next.iter()).any(|r|r.name==name)&&root.has_entry(name)?{return Err(refused());}
        }
        if self.state==State::Captured&&root.has_entry(NEXT)?{return Err(refused());}
        self.started.check()
    }
    fn guarded(&self,root:&RootDirectory,guard:&dyn Fn()->Result<()>,lease:&dyn Fn()->Result<()>)->Result<()>{self.check(root)?;guard()?;self.check(root)?;lease()}
    pub(in crate::proxy::policy::installation) fn prepare(&mut self,i:&Identity,operation:uuid::Uuid,boot:uuid::Uuid,guard:&dyn Fn()->Result<()>,lease:&dyn Fn()->Result<()>)->Result<()>{
        if self.state!=State::Captured{return Err(refused());}self.state=State::Preparing;
        let result=(||{
            self.guarded(&i.installation,guard,lease)?;i.check()?;
            if i.installation.has_entry(NEXT)?{return Err(refused());}
            let current=Context::capture(i)?;
            let next=self.history.release_successor(self.previous,current,operation,boot)?;
            let bytes=next.encode(current)?;self.current=Some(current);
            self.next=Some(i.installation.create_leased(NEXT,&bytes,0o600,&||lease())?);
            self.next.as_ref().ok_or_else(refused)?.durable(&i.installation)?;
            self.guarded(&i.installation,guard,lease)?;i.check()?;lease()
        })();self.state=if result.is_ok(){State::Prepared}else{State::Failed};result
    }
    fn move_record(&mut self,root:&RootDirectory,next:bool,to:&'static str,lease:&dyn Fn()->Result<()>)->Result<()>{
        let r=if next{self.next.as_mut().ok_or_else(refused)?}else{&mut self.old};
        if ![(CURRENT,ORIGINAL),(ORIGINAL,CURRENT),(NEXT,CURRENT),(CURRENT,NEXT)].contains(&(r.name,to))||root.has_entry(to)?{return Err(refused());}
        root.check()?;r.check_bytes(root)?;let before=protected_unix::acl_metadata(&r.file)?;
        if !root.private||before.uid()!=0||before.gid()!=0||before.mode()&0o7777!=0o600||before.nlink()!=1{return Err(refused());}
        let from=std::ffi::CString::new(r.name)?;let target=std::ffi::CString::new(to)?;lease()?;
        #[cfg(target_os="macos")]let status=unsafe{libc::renameatx_np(root.file.as_raw_fd(),from.as_ptr(),root.file.as_raw_fd(),target.as_ptr(),libc::RENAME_EXCL)};
        #[cfg(all(test,target_os="linux"))]let status=unsafe{libc::renameat2(root.file.as_raw_fd(),from.as_ptr(),root.file.as_raw_fd(),target.as_ptr(),libc::RENAME_NOREPLACE)};
        #[cfg(not(any(target_os="macos",all(test,target_os="linux"))))]let status=-1;
        if status!=0{return Err(std::io::Error::last_os_error().into());}
        r.name=to;let after=protected_unix::acl_metadata(&r.file)?;r.metadata=after.clone();
        let stable=|m:&Metadata|(m.dev(),m.ino(),m.uid(),m.gid(),m.mode(),m.nlink(),m.len(),m.mtime(),m.mtime_nsec());
        if stable(&before)!=stable(&after){return Err(refused());}
        r.check_bytes(root)?;r.durable(root)?;lease()
    }
    pub(in crate::proxy::policy::installation) fn apply(&mut self,i:&Identity,guard:&dyn Fn()->Result<()>,lease:&dyn Fn()->Result<()>)->Result<()>{
        if self.state!=State::Prepared{return Err(refused());}self.state=State::Failed;
        self.guarded(&i.installation,guard,lease)?;
        if Some(Context::capture(i)?)!=self.current{return Err(refused());}
        self.move_record(&i.installation,false,ORIGINAL,lease)?;self.guarded(&i.installation,guard,lease)?;
        self.move_record(&i.installation,true,CURRENT,lease)?;self.guarded(&i.installation,guard,lease)?;
        self.state=State::Applied;self.witness(i,lease).map(|_|())
    }
    pub(in crate::proxy::policy::installation) fn witness(&self,i:&Identity,lease:&dyn Fn()->Result<()>)->Result<[u8;32]>{
        if self.state!=State::Applied||self.old.name!=ORIGINAL{return Err(refused());}
        self.check(&i.installation)?;let current=Context::capture(i)?;
        if Some(current)!=self.current{return Err(refused());}
        let next=self.next.as_ref().ok_or_else(refused)?;if next.name!=CURRENT{return Err(refused());}
        Lifecycle::parse(next.bytes(),current)?;lease()?;
        Ok(crate::proxy::policy::digest(b"milvago.macos.lifecycle-release-files.v1",&[&self.old.witness(),&next.witness()]))
    }
    pub(in crate::proxy::policy::installation) fn rollback(&mut self,root:&RootDirectory,guard:&dyn Fn()->Result<()>,lease:&dyn Fn()->Result<()>)->Result<()>{
        self.state=State::Failed;self.guarded(root,guard,lease)?;
        if self.next.as_ref().is_some_and(|r|r.name==CURRENT){self.move_record(root,true,NEXT,lease)?;self.guarded(root,guard,lease)?;}
        if self.old.name==ORIGINAL{self.move_record(root,false,CURRENT,lease)?;self.guarded(root,guard,lease)?;}
        if self.old.name!=CURRENT{return Err(refused());}self.state=State::Restored;self.guarded(root,guard,lease)
    }
    pub(in crate::proxy::policy::installation) fn close(self,root:&RootDirectory)->Result<()>{
        let checked=self.check(root);let a=self.old.close();let b=self.next.map(Record::close).transpose().map(|_|());checked.and(a).and(b).and(self.started.check())
    }
}
