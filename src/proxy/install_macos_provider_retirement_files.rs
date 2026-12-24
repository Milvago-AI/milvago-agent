//! Mutable Root request data, never a cleanup or job-absence receipt.
use super::*;
use super::super::retirement::Completed;
use crate::proxy::service_launchd::{PROVIDER_RETIREMENT as CURRENT, PROVIDER_RETIREMENT_STAGE as STAGE};
const REQUEST_LIMIT:usize=4096;

pub(in crate::proxy::policy::installation) struct Published {
    current:Record,
    staged:Option<Record>,
    replaced:Option<Record>,
    history:Vec<Record>,
}
impl Published {
    pub(in crate::proxy::policy::installation) fn check(&self,parent:&RootDirectory,archive:&Completed,boot:uuid::Uuid)->Result<()> {
        if parent.private||parent.has_entry(STAGE)?||self.current.name!=CURRENT||self.history.len()>2{return Err(refused());}
        self.current.check_bytes(parent)?;
        if archive.request_boot(self.current.bytes())?!=boot{return Err(refused());}
        if let Some(staged)=&self.staged {
            if staged.bytes()!=self.current.bytes()||identity(&staged.file.metadata()?)!=identity(&self.current.metadata){return Err(refused());}
        }
        Ok(())
    }
    pub(in crate::proxy::policy::installation) fn durable(&self,parent:&RootDirectory,archive:&Completed,boot:uuid::Uuid,lease:&impl Fn()->Result<()>)->Result<()> {
        lease()?;self.check(parent,archive,boot)?;
        if let Some(staged)=&self.staged{sync(&staged.file)?;lease()?;}
        sync(&self.current.file)?;lease()?;sync(&parent.file)?;lease()?;self.check(parent,archive,boot)
    }
    pub(in crate::proxy::policy::installation) fn close(self)->Result<()> {
        let mut result=self.current.close().and(self.staged.map(Record::close).transpose().map(|_|()))
            .and(self.replaced.map(Record::close).transpose().map(|_|()));
        for record in self.history{result=result.and(record.close());}result
    }
}
fn read(parent:&RootDirectory,name:&'static str)->Result<Record>{
    if parent.private||!matches!(name,CURRENT|STAGE){return Err(refused());}
    parent.record_exact(name,REQUEST_LIMIT,0o644)
}
fn original(parent:&RootDirectory,old:Option<&Record>)->Result<()> {
    match old {Some(old)=>old.check_bytes(parent),None=>if parent.has_entry(CURRENT)?{Err(refused())}else{Ok(())}}
}
// The application may consume an existing administrative request, never create
// one. Keep this reader separate from publish's new-boot replacement path.
pub(in crate::proxy::policy::installation) fn current(parent:&RootDirectory,archive:&Completed,boot:uuid::Uuid)->Result<Published>{
    if parent.private||boot.is_nil()||boot==uuid::Uuid::max()||parent.has_entry(STAGE)?{return Err(refused());}
    let value=Published{current:read(parent,CURRENT)?,staged:None,replaced:None,history:Vec::new()};
    value.check(parent,archive,boot)?;Ok(value)
}
pub(in crate::proxy::policy::installation) fn publish(parent:&RootDirectory,archive:&Completed,boot:uuid::Uuid,
    guard:impl FnMut()->Result<()>,pure:&impl Fn()->Result<()>)->Result<Published> {
    if parent.private||boot.is_nil()||boot==uuid::Uuid::max(){return Err(refused());}
    let guard=std::cell::RefCell::new(guard);
    let observe=||->Result<()>{let mut callback=guard.try_borrow_mut().map_err(|_|refused())?;callback()?;pure()};
    observe()?;
    let old=if parent.has_entry(CURRENT)?{Some(read(parent,CURRENT)?)}else{None};
    let old_boot=old.as_ref().map(|value|archive.request_boot(value.bytes())).transpose()?;
    // Capture presence/absence once. A callback cannot turn a new pathname into
    // a previously admitted administrative intention.
    let pending=if parent.has_entry(STAGE)?{Some(read(parent,STAGE)?)}else{None};
    let pending_boot=pending.as_ref().map(|value|archive.request_boot(value.bytes())).transpose()?;
    if old_boot==Some(boot) {
        if pending.is_some(){return Err(refused());}
        let published=Published{current:old.ok_or_else(refused)?,staged:None,replaced:None,history:Vec::new()};
        observe()?;published.durable(parent,archive,boot,&observe)?;observe()?;
        published.check(parent,archive,boot)?;pure()?;return Ok(published);
    }
    if let Some(previous)=pending_boot.filter(|value|*value!=boot){
        // This fresh administrative invocation authorizes only metadata
        // reconciliation. Every Host guard still observes the current boot.
        // A current view of that historical boot plus another intention is
        // ambiguous, as is any staged view beside the current kernel boot.
        if old_boot==Some(previous){return Err(refused());}
        let historical=publish_captured(parent,archive,previous,old,pending,Vec::new(),&guard,pure)?;
        observe()?;historical.check(parent,archive,previous)?;pure()?;
        let Published{current,staged,replaced,mut history}=historical;
        if let Some(record)=staged{history.push(record);}
        if let Some(record)=replaced{history.push(record);}
        // The original CURRENT FD, not a recaptured pathname, is the only
        // authority for replacement by the fresh current-boot request.
        return publish_captured(parent,archive,boot,Some(current),None,history,&guard,pure);
    }
    publish_captured(parent,archive,boot,old,pending,Vec::new(),&guard,pure)
}
fn publish_captured(parent:&RootDirectory,archive:&Completed,boot:uuid::Uuid,
    old:Option<Record>,pending:Option<Record>,history:Vec<Record>,
    guard:&std::cell::RefCell<impl FnMut()->Result<()>>,pure:&impl Fn()->Result<()>)->Result<Published>{
    if history.len()>2{return Err(refused());}
    if let Some(value)=&pending{if archive.request_boot(value.bytes())?!=boot{return Err(refused());}}
    let bytes=match &pending{Some(value)=>value.bytes().to_vec(),None=>archive.request_for_boot(boot)?};
    let lease=||->Result<()>{
        let mut callback=guard.try_borrow_mut().map_err(|_|refused())?;callback()?;
        original(parent,old.as_ref())?;pure()
    };
    lease()?;
    let staged=match pending{Some(value)=>{value.check_bytes(parent)?;value},None=>parent.create_leased(STAGE,&bytes,0o644,&lease)?};
    lease()?;staged.check_bytes(parent)?;sync(&staged.file)?;lease()?;sync(&parent.file)?;lease()?;staged.check_bytes(parent)?;
    #[cfg(test)]fault(Fault::ProviderRequestStaged)?;
    lease()?;staged.check_bytes(parent)?;
    #[cfg(test)]fault(Fault::ProviderRequestBeforeRename)?;
    #[cfg(test)]provider_expiry_delay()?;
    pure()?;
    #[cfg(target_os="macos")]
    let status=unsafe{if old.is_some(){libc::renameat(parent.file.as_raw_fd(),c".provider-retirement.pending".as_ptr(),parent.file.as_raw_fd(),c"provider-retirement.json".as_ptr())}
        else{libc::renameatx_np(parent.file.as_raw_fd(),c".provider-retirement.pending".as_ptr(),parent.file.as_raw_fd(),c"provider-retirement.json".as_ptr(),libc::RENAME_EXCL)}};
    #[cfg(all(test,target_os="linux"))]
    let status=unsafe{if old.is_some(){libc::renameat(parent.file.as_raw_fd(),c".provider-retirement.pending".as_ptr(),parent.file.as_raw_fd(),c"provider-retirement.json".as_ptr())}
        else{libc::renameat2(parent.file.as_raw_fd(),c".provider-retirement.pending".as_ptr(),parent.file.as_raw_fd(),c"provider-retirement.json".as_ptr(),libc::RENAME_NOREPLACE)}};
    #[cfg(not(any(target_os="macos",all(test,target_os="linux"))))]
    let status=-1;
    if status!=0{return Err(std::io::Error::last_os_error().into());}
    let published=Published{current:read(parent,CURRENT)?,staged:Some(staged),replaced:old,history};
    let lease=||->Result<()>{let mut callback=guard.try_borrow_mut().map_err(|_|refused())?;callback()?;pure()};
    published.check(parent,archive,boot)?;lease()?;
    published.durable(parent,archive,boot,&lease)?;
    #[cfg(test)]fault(Fault::ProviderRequestPublished)?;
    lease()?;published.check(parent,archive,boot)?;pure()?;Ok(published)
}
