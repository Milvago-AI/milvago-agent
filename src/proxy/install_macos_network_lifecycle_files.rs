//! Root-owned journal; every replacement is an exact legal state transition.
use super::*;
use super::super::network_lifecycle::{Context, State, LIMIT};
const CURRENT: &str = "network-lifecycle.json";
const STAGE: &str = ".network-lifecycle.pending";

pub(in crate::proxy::policy::installation) struct Snapshot { current: Option<Record>, state: State }
impl Snapshot {
    pub(in crate::proxy::policy::installation) fn state(&self)->&State { &self.state }
    pub(in crate::proxy::policy::installation) fn check(&self,parent:&RootDirectory,held:&File,context:Context)->Result<()> {
        guard(parent,held)?;original(parent,self.current.as_ref())?;
        if parent.has_entry(STAGE)? { return Err(refused()); }
        let current=match &self.current { Some(record)=>State::parse(record.bytes(),context)?, None=>State::initial(context)? };
        if current!=self.state { return Err(refused()); } Ok(())
    }
    pub(in crate::proxy::policy::installation) fn close(self)->Result<()> { self.current.map(Record::close).transpose().map(|_|()) }
}
pub(in crate::proxy::policy::installation) struct Journal {
    current: Record, staged: Option<Record>, replaced: Option<Record>, expected: State,
}
impl Journal {
    pub(in crate::proxy::policy::installation) fn check(&self,parent:&RootDirectory,held:&File,context:Context)->Result<()> {
        guard(parent,held)?;
        if parent.has_entry(STAGE)?||self.current.name!=CURRENT { return Err(refused()); }
        self.current.check_bytes(parent)?;
        if State::parse(self.current.bytes(),context)?!=self.expected { return Err(refused()); }
        if let Some(staged)=&self.staged {
            if staged.bytes()!=self.current.bytes()||identity(&staged.file.metadata()?)!=identity(&self.current.metadata) { return Err(refused()); }
        } Ok(())
    }
    pub(in crate::proxy::policy::installation) fn durable(&self,parent:&RootDirectory,held:&File,context:Context,lease:&impl Fn()->Result<()>)->Result<()> {
        lease()?;self.check(parent,held,context)?;
        if let Some(staged)=&self.staged { sync(&staged.file)?;lease()?; }
        sync(&self.current.file)?;lease()?;sync(&parent.file)?;lease()?;
        self.check(parent,held,context)?;lease()
    }
    pub(in crate::proxy::policy::installation) fn close(self)->Result<()> {
        self.current.close().and(self.staged.map(Record::close).transpose().map(|_|()))
            .and(self.replaced.map(Record::close).transpose().map(|_|()))
    }
}
pub(in crate::proxy::policy::installation) struct Fence(Journal);
impl Fence {
    pub(in crate::proxy::policy::installation) fn check(&self,parent:&RootDirectory,held:&File,context:Context)->Result<()> {
        if !self.0.expected.retiring(){return Err(refused());}self.0.check(parent,held,context)
    }
    pub(in crate::proxy::policy::installation) fn durable(&self,parent:&RootDirectory,held:&File,context:Context,lease:&impl Fn()->Result<()>)->Result<()> {
        self.check(parent,held,context)?;self.0.durable(parent,held,context,lease)
    }
    pub(in crate::proxy::policy::installation) fn close(self)->Result<()> { self.0.close() }
    fn recover_after_boot(self,parent:&RootDirectory,held:&File,context:Context,boot:uuid::Uuid,lease:&impl Fn()->Result<()>)->Result<Self>{
        self.durable(parent,held,context,lease)?;
        let next=self.0.expected.recover_after_boot(context,boot)?;
        if next==self.0.expected{return Ok(self);}
        let Journal{current,staged,replaced,expected}=self.0;
        staged.map(Record::close).transpose().map(|_|())
            .and(replaced.map(Record::close).transpose().map(|_|()))?;
        // Keep the original current FD across the second commit. A callback
        // must never turn a replaced pathname into a fresh authority source.
        let before=Snapshot{current:Some(current),state:expected};
        Ok(Self(commit(parent,held,context,before,next,lease)?))
    }
}
fn guard(parent:&RootDirectory,held:&File)->Result<()> {
    if !parent.private { return Err(refused()); } parent.check_lock("enrollment.lock",held)
}
fn read(parent:&RootDirectory,name:&'static str)->Result<Record> {
    if !parent.private||!matches!(name,CURRENT|STAGE) { return Err(refused()); } parent.record_exact(name,LIMIT,0o600)
}
fn original(parent:&RootDirectory,old:Option<&Record>)->Result<()> {
    match old { Some(record)=>record.check_bytes(parent),None=>if parent.has_entry(CURRENT)? {Err(refused())}else{Ok(())} }
}
pub(in crate::proxy::policy::installation) fn capture(parent:&RootDirectory,held:&File,context:Context,lease:&impl Fn()->Result<()>)->Result<Snapshot> {
    lease()?;guard(parent,held)?;
    let current=if parent.has_entry(CURRENT)? {Some(read(parent,CURRENT)?)}else{None};
    let state=match &current {Some(record)=>State::parse(record.bytes(),context)?,None=>State::initial(context)?};
    original(parent,current.as_ref())?;lease()?;Ok(Snapshot{current,state})
}
pub(in crate::proxy::policy::installation) fn commit(parent:&RootDirectory,held:&File,context:Context,
    before:Snapshot,next:State,lease:&impl Fn()->Result<()>)->Result<Journal> {
    commit_with_final_check(parent,held,context,before,next,lease,&||Ok(()))
}
// final_check must be a pure original clock/budget check, with no host observer.
pub(in crate::proxy::policy::installation) fn commit_with_final_check(parent:&RootDirectory,held:&File,context:Context,
    before:Snapshot,next:State,lease:&impl Fn()->Result<()>,final_check:&impl Fn()->Result<()>)->Result<Journal>{
    commit_staged(parent,held,context,before,next,Staging::Capture,lease,final_check)
}
enum Staging{Capture,Absent,Present(Record)}
fn commit_staged(parent:&RootDirectory,held:&File,context:Context,
    before:Snapshot,next:State,staging:Staging,lease:&impl Fn()->Result<()>,final_check:&impl Fn()->Result<()>)->Result<Journal>{
    before.state.succeeds(&next,context)?;
    let old=before.current;let bytes=next.encode(context)?;
    lease()?;guard(parent,held)?;original(parent,old.as_ref())?;
    if old.as_ref().is_some_and(|record|record.bytes()==bytes) {
        if matches!(&staging,Staging::Present(_))||parent.has_entry(STAGE)? { return Err(refused()); }
        let value=Journal{current:old.ok_or_else(refused)?,staged:None,replaced:None,expected:next};
        value.durable(parent,held,context,lease)?;final_check()?;return Ok(value);
    }
    let check=||->Result<()>{lease()?;guard(parent,held)?;original(parent,old.as_ref())?;lease()};
    check()?;
    let selected=match staging{
        Staging::Present(value)=>Some(value),Staging::Absent=>None,
        Staging::Capture=>if parent.has_entry(STAGE)?{Some(read(parent,STAGE)?)}else{None},
    };
    let staged=if let Some(value)=selected {
        value.check_bytes(parent)?;State::parse(value.bytes(),context)?;
        if value.bytes()!=bytes {return Err(refused());} value
    } else {parent.create_leased(STAGE,&bytes,0o600,&check)?};
    check()?;staged.check_bytes(parent)?;sync(&staged.file)?;check()?;sync(&parent.file)?;check()?;staged.check_bytes(parent)?;
    #[cfg(test)] fault(Fault::LifecycleFenceStaged)?;
    check()?;staged.check_bytes(parent)?;
    #[cfg(test)] fault(Fault::LifecycleFenceBeforeRename)?;
    lease()?;
    // No observer may follow these original-name checks before publication.
    guard(parent,held)?;original(parent,old.as_ref())?;staged.check_bytes(parent)?;final_check()?;
    #[cfg(target_os="macos")]
    let status=unsafe{if old.is_some(){libc::renameat(parent.file.as_raw_fd(),c".network-lifecycle.pending".as_ptr(),parent.file.as_raw_fd(),c"network-lifecycle.json".as_ptr())}
        else{libc::renameatx_np(parent.file.as_raw_fd(),c".network-lifecycle.pending".as_ptr(),parent.file.as_raw_fd(),c"network-lifecycle.json".as_ptr(),libc::RENAME_EXCL)}};
    #[cfg(all(test,target_os="linux"))]
    let status=unsafe{if old.is_some(){libc::renameat(parent.file.as_raw_fd(),c".network-lifecycle.pending".as_ptr(),parent.file.as_raw_fd(),c"network-lifecycle.json".as_ptr())}
        else{libc::renameat2(parent.file.as_raw_fd(),c".network-lifecycle.pending".as_ptr(),parent.file.as_raw_fd(),c"network-lifecycle.json".as_ptr(),libc::RENAME_NOREPLACE)}};
    #[cfg(not(any(target_os="macos",all(test,target_os="linux"))))]
    let status=-1;
    if status!=0{return Err(std::io::Error::last_os_error().into());}
    let value=Journal{current:read(parent,CURRENT)?,staged:Some(staged),replaced:old,expected:next};
    value.durable(parent,held,context,lease)?;
    #[cfg(test)] fault(Fault::LifecycleFencePublished)?;
    value.check(parent,held,context)?;lease()?;Ok(value)
}
pub(in crate::proxy::policy::installation) fn fence(parent:&RootDirectory,held:&File,context:Context,lease:&impl Fn()->Result<()>)->Result<Fence> {
    let before=capture(parent,held,context,lease)?;let next=before.state.fence(context)?;
    Ok(Fence(commit(parent,held,context,before,next,lease)?))
}
pub(in crate::proxy::policy::installation) fn fence_for_boot(parent:&RootDirectory,held:&File,context:Context,boot:uuid::Uuid,lease:&impl Fn()->Result<()>)->Result<Fence>{
    let before=capture(parent,held,context,lease)?;
    if before.state.retiring(){
        // A staged interruption must resume directly, rather than collide with
        // an unchanged base fence. Foreign staged bytes remain refused.
        let next=before.state.recover_after_boot(context,boot)?;
        let pending=if parent.has_entry(STAGE)?{Some(read(parent,STAGE)?)}else{None};
        let (next,staging)=match pending{
            Some(record)=>{
                let staged=State::parse(record.bytes(),context)?;
                let next=if staged==next{next}else{before.state.recover_staged_interruption(context,&staged,boot)?};
                (next,Staging::Present(record))
            },
            None=>(next,Staging::Absent),
        };
        return Ok(Fence(commit_staged(parent,held,context,before,next,staging,lease,&||Ok(()))?));
    }
    // First finish any exact older base-fence publication, then interrupt work
    // from the prior boot. Neither step can discard a staged transition.
    let next=before.state.fence(context)?;
    Fence(commit(parent,held,context,before,next,lease)?).recover_after_boot(parent,held,context,boot,lease)
}
