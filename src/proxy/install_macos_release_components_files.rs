//! Rebind the coordinator's two progress records from actual current component
//! metadata. This does not certify a service preflight or start any process.
use super::*;
pub(super) const NEXT:[&str;2]=[".release-components-intent.next",".release-components-complete.next"];
pub(super) const ORIGINAL:[&str;2]=[".release-components-intent.original",".release-components-complete.original"];
const CURRENT:[&str;2]=[INTENT,COMPLETE];
#[derive(Clone,Copy,PartialEq,Eq)]enum State{Original,Preparing,Prepared,Applied,Restored,Failed}
pub(in crate::proxy::policy::installation) struct Replacement{old:Option<[Record;2]>,next:Vec<Record>,state:State,started:super::super::super::BootstrapBudget}
impl Replacement{
    pub(in crate::proxy::policy::installation) fn capture(identity:&Identity,guard:&dyn Fn()->Result<()>,lease:&dyn Fn()->Result<()>)->Result<Self>{
        guard()?;identity.check()?;lease()?;
        for name in NEXT.into_iter().chain(ORIGINAL){if identity.installation.has_entry(name)?{return Err(refused());}}
        let root=&identity.installation;let old=match (root.has_entry(INTENT)?,root.has_entry(COMPLETE)?){
            (false,false)=>None,(true,true)=>{let records=[root.record_exact(INTENT,16384,0o600)?,root.record_exact(COMPLETE,16384,0o600)?];coordinator::verify_record_data(identity,&records[0],&records[1],lease)?;Some(records)},_=>return Err(refused()),
        };
        let value=Self{old,next:Vec::new(),state:State::Original,started:identity.operation()};value.check(root)?;guard()?;value.check(root)?;lease()?;Ok(value)
    }
    pub(in crate::proxy::policy::installation) fn applied(&self)->bool{self.state==State::Applied}
    pub(in crate::proxy::policy::installation) fn check(&self,root:&RootDirectory)->Result<()>{
        self.started.check()?;root.check()?;if !root.private||self.next.len()>2{return Err(refused());}
        for r in self.old.iter().flatten().chain(&self.next){r.check_bytes(root)?;}
        for i in 0..2{
            let owned=|name|self.old.iter().flatten().chain(&self.next).any(|r|r.name==name);
            for name in [CURRENT[i],ORIGINAL[i]]{if !owned(name)&&root.has_entry(name)?{return Err(refused());}}
            // A failed exclusive create can leave inert next bytes before it
            // returns a Record. Never adopt/move those bytes during rollback.
            if self.state==State::Original&&!owned(NEXT[i])&&root.has_entry(NEXT[i])?{return Err(refused());}
        }
        self.started.check()
    }
    pub(in crate::proxy::policy::installation) fn prepare(&mut self,identity:&Identity,operation:uuid::Uuid,guard:&dyn Fn()->Result<()>,lease:&dyn Fn()->Result<()>)->Result<()>{
        if self.state!=State::Original{return Err(refused());}self.state=State::Preparing;
        let result:Result<()>=(||{
            self.guarded(&identity.installation,guard,lease)?;for name in NEXT{if identity.installation.has_entry(name)?{return Err(refused());}}
            let bytes=coordinator::prepared_record_data(identity,operation,lease)?;
            for (index,bytes) in bytes.into_iter().enumerate(){
                self.guarded(&identity.installation,guard,lease)?;
                let record=identity.installation.create_leased(NEXT[index],&bytes,0o600,&||lease())?;
                self.next.push(record);let record=self.next.last().ok_or_else(refused)?;record.durable(&identity.installation)?;
                self.guarded(&identity.installation,guard,lease)?;
            }
            coordinator::verify_record_data(identity,&self.next[0],&self.next[1],lease)?;self.guarded(&identity.installation,guard,lease)
        })();self.state=if result.is_ok(){State::Prepared}else{State::Failed};result
    }
    fn guarded(&self,root:&RootDirectory,guard:&dyn Fn()->Result<()>,lease:&dyn Fn()->Result<()>)->Result<()>{self.check(root)?;guard()?;self.check(root)?;lease()}
    fn move_record(&mut self,root:&RootDirectory,next:bool,index:usize,to:&'static str,lease:&dyn Fn()->Result<()>)->Result<()>{
        let record=if next{self.next.get_mut(index)}else{self.old.as_mut().and_then(|v|v.get_mut(index))}.ok_or_else(refused)?;
        let allowed=(0..2).any(|i|[(CURRENT[i],ORIGINAL[i]),(ORIGINAL[i],CURRENT[i]),(NEXT[i],CURRENT[i]),(CURRENT[i],NEXT[i])].contains(&(record.name,to)));
        if !allowed{return Err(refused());}record.check_bytes(root)?;let before=protected_unix::acl_metadata(&record.file)?;
        if !root.private||before.uid()!=0||before.gid()!=0||before.mode()&0o7777!=0o600||before.nlink()!=1||root.has_entry(to)?{return Err(refused());}
        let from=std::ffi::CString::new(record.name)?;let target=std::ffi::CString::new(to)?;lease()?;
        #[cfg(target_os="macos")]let moved=unsafe{libc::renameatx_np(root.file.as_raw_fd(),from.as_ptr(),root.file.as_raw_fd(),target.as_ptr(),libc::RENAME_EXCL)};
        #[cfg(all(test,target_os="linux"))]let moved=unsafe{libc::renameat2(root.file.as_raw_fd(),from.as_ptr(),root.file.as_raw_fd(),target.as_ptr(),libc::RENAME_NOREPLACE)};
        #[cfg(not(any(target_os="macos",all(test,target_os="linux"))))]let moved=-1;
        if moved!=0{return Err(std::io::Error::last_os_error().into());}record.name=to;let after=protected_unix::acl_metadata(&record.file)?;record.metadata=after.clone();
        if (before.dev(),before.ino(),before.uid(),before.gid(),before.mode(),before.nlink(),before.len(),before.mtime(),before.mtime_nsec())
            !=(after.dev(),after.ino(),after.uid(),after.gid(),after.mode(),after.nlink(),after.len(),after.mtime(),after.mtime_nsec()){return Err(refused());}
        record.check_bytes(root)?;record.durable(root)?;lease()
    }
    pub(in crate::proxy::policy::installation) fn apply(&mut self,identity:&Identity,guard:&dyn Fn()->Result<()>,lease:&dyn Fn()->Result<()>)->Result<()>{
        if self.state!=State::Prepared||self.next.len()!=2{return Err(refused());}self.state=State::Failed;let root=&identity.installation;self.guarded(root,guard,lease)?;
        if self.old.is_some(){for(i,name)in ORIGINAL.into_iter().enumerate(){self.move_record(root,false,i,name,lease)?;self.guarded(root,guard,lease)?;}}
        for(i,name)in CURRENT.into_iter().enumerate(){self.move_record(root,true,i,name,lease)?;self.guarded(root,guard,lease)?;}
        coordinator::verify_record_data(identity,&self.next[0],&self.next[1],lease)?;self.guarded(root,guard,lease)?;self.state=State::Applied;Ok(())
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
