//! Independent Root-job publication. Never adopt an unjournaled discovery file.
use super::*;
use crate::proxy::{service_jobs::CoordinatorJob,service_launchd::Node};
use serde::{Deserialize,Serialize};
const INTENT:&str="network-job.intent.json";
const PREPARED:&str="network-job.prepared.json";
const PUBLISHED:&str="network-job.published.json";
const LOCK:&str="network-coordinator-start.lock";

#[derive(Clone,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub(in crate::proxy::policy::installation) struct Context {
    pub installation:[u8;32],pub release:[u8;32],pub preparation:[u8;32],
    pub publication:[[u8;32];2],pub job:[u8;32],pub directory:Node,
}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Intent{schema:u32,operation:uuid::Uuid,context:Context,quota:super::discovery_quota::Initialization}
#[derive(Clone,Copy,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
struct Witness{node:Node,modified:[i64;2]}
impl Witness{fn of(r:&Record)->Self{Self{node:r.persistent,modified:[r.metadata.mtime(),r.metadata.mtime_nsec()]}}}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Prepared{schema:u32,intent:[u8;32],file:Witness,quota:[u8;32]}
#[derive(Serialize)]
struct Receipt{schema:u32,prepared:[u8;32],job:[u8;32]}

// Metadata transactions take the same lock as startup. Readiness does not,
// so a new daemon cannot change quota while its startup proof is still held.
pub(in crate::proxy::policy::installation) struct Lock(File,&'static str);
impl Lock{
    pub(in crate::proxy::policy::installation) fn acquire(root:&RootDirectory,lease:&impl Fn()->Result<()>)->Result<Self>{
        Self::acquire_named(root,LOCK,lease,true)
    }
    pub(in crate::proxy::policy::installation) fn acquire_release_supervisor(root: &RootDirectory, lease: &impl Fn() -> Result<()>) -> Result<Self> {
        Self::acquire_named(root, "release-supervisor.lock", lease, true)
    }
    pub(in crate::proxy::policy::installation) fn acquire_entry(root:&RootDirectory,lease:&impl Fn()->Result<()>)->Result<Self>{
        Self::acquire_named(root,"network-coordinator-entry.lock",lease,true)
    }
    pub(in crate::proxy::policy::installation) fn acquire_metadata(root:&RootDirectory,lease:&impl Fn()->Result<()>)->Result<Self>{
        Self::acquire_named(root,LOCK,lease,false)
    }
    pub(in crate::proxy::policy::installation) fn acquire_existing_entry(root:&RootDirectory,lease:&impl Fn()->Result<()>)->Result<Self>{
        Self::acquire_named(root,"network-coordinator-entry.lock",lease,false)
    }
    fn acquire_named(root:&RootDirectory,label:&'static str,lease:&impl Fn()->Result<()>,create:bool)->Result<Self>{
        root.check()?;if !root.private{return Err(refused());}
        let name=std::ffi::CString::new(label)?;
        lease()?;let mut created=create;
        let flags=libc::O_RDWR|libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC|if create{libc::O_CREAT|libc::O_EXCL}else{0};
        let mut fd=unsafe{libc::openat(root.file.as_raw_fd(),name.as_ptr(),flags,0o600)};
        if fd<0&&create&&std::io::Error::last_os_error().raw_os_error()==Some(libc::EEXIST){
            created=false;lease()?;
            fd=unsafe{libc::openat(root.file.as_raw_fd(),name.as_ptr(),libc::O_RDWR|libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC)};
        }
        if fd<0{return Err(std::io::Error::last_os_error().into());}
        let lock=Self(unsafe{File::from_raw_fd(fd)},label);
        if created{directories::fresh_group_leased(&lock.0,lease)?;}
        fs2::FileExt::try_lock_exclusive(&lock.0)?;lock.check(root)?;
        lease()?;lock.check(root)?;Ok(lock)
    }
    pub(in crate::proxy::policy::installation) fn check(&self,root:&RootDirectory)->Result<()>{
        root.check()?;if !root.private{return Err(refused());}
        let m=protected_unix::acl_metadata(&self.0)?;
        if !m.is_file()||m.uid()!=0||m.gid()!=0||m.mode()&0o7777!=0o600||m.nlink()!=1||m.len()!=0{return Err(refused());}
        let named=root.directory.open_regular(self.1,1,false)?;
        let same=identity(&m)==identity(&protected_unix::acl_metadata(&named)?);close(named)?;
        if !same{return Err(refused());}Ok(())
    }
    pub(in crate::proxy::policy::installation) fn check_startup(&self,root:&RootDirectory)->Result<()>{
        if self.1!=LOCK{return Err(refused());}self.check(root)
    }
    pub(in crate::proxy::policy::installation) fn close(self)->Result<()>{close(self.0)}
}

pub(in crate::proxy::policy::installation) fn entry(global:&RootDirectory,job:&CoordinatorJob,lease:&impl Fn()->Result<()>)->Result<Record>{
    global.check()?;if global.private{return Err(refused());}
    let name=CoordinatorJob::names().0;let c=std::ffi::CString::new(name)?;lease()?;
    let fd=unsafe{libc::openat(global.file.as_raw_fd(),c.as_ptr(),libc::O_WRONLY|libc::O_CREAT|libc::O_EXCL|libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC,0o600)};
    if fd<0{return Err(std::io::Error::last_os_error().into());}
    let mut file=unsafe{File::from_raw_fd(fd)};let before=protected_unix::acl_metadata(&file)?;
    if !before.is_file()||before.uid()!=0||before.nlink()!=1||before.mode()&0o7777!=0o600{return Err(refused());}
    directories::fresh_group_leased(&file,lease)?;
    lease()?;file.write_all(job.bytes())?;lease()?;
    if unsafe{libc::fchmod(file.as_raw_fd(),0o644)}!=0{return Err(std::io::Error::last_os_error().into());}
    sync(&file)?;sync(&global.file)?;
    let record=global.record_exact(name,crate::proxy::service_jobs::LIMIT,0o644)?;
    if (before.dev(),before.ino())!=(record.metadata.dev(),record.metadata.ino())||record.bytes()!=job.bytes(){return Err(refused());}
    close(file)?;record.durable(global)?;lease()?;Ok(record)
}
pub(in crate::proxy::policy::installation) fn promote(global:&RootDirectory,mut record:Record,lease:&impl Fn()->Result<()>,pure:&impl Fn()->Result<()>)->Result<Record>{
    let(stage,final_name)=CoordinatorJob::names();
    if record.name!=stage||global.private{return Err(refused());}
    record.check_bytes(global)?;let before=Witness::of(&record);
    let old=std::ffi::CString::new(stage)?;let new=std::ffi::CString::new(final_name)?;lease()?;
    record.check_bytes(global)?;pure()?;
    #[cfg(target_os="macos")]
    let status=unsafe{libc::renameatx_np(global.file.as_raw_fd(),old.as_ptr(),global.file.as_raw_fd(),new.as_ptr(),libc::RENAME_EXCL)};
    #[cfg(all(test,target_os="linux"))]
    let status=unsafe{libc::renameat2(global.file.as_raw_fd(),old.as_ptr(),global.file.as_raw_fd(),new.as_ptr(),libc::RENAME_NOREPLACE)};
    #[cfg(not(any(target_os="macos",all(test,target_os="linux"))))]
    let status=-1;
    if status!=0{return Err(std::io::Error::last_os_error().into());}
    sync(&global.file)?;
    record.name=final_name;record.metadata=protected_unix::acl_metadata(&record.file)?;
    let m=&record.metadata;
    if Witness::of(&record)!=before||!m.is_file()||m.uid()!=0||m.gid()!=0||m.nlink()!=1||m.mode()&0o7777!=0o644{return Err(refused());}
    record.check_bytes(global)?;record.durable(global)?;lease()?;Ok(record)
}
struct LegacyPublication{intent:Record,prepared:Record,receipt:Record,quota:super::network_quota::QuotaOrigin}
enum Publication{Legacy(LegacyPublication),Generation(super::network_generation::VerifiedSelection)}
pub(in crate::proxy::policy::installation) struct Published{origin:Publication,file:Record,directory:Node}
// Observation-only reopen: no recovery, creation, promotion or normalization.
pub(in crate::proxy::policy::installation) fn reopen(root:&RootDirectory,global:&RootDirectory,context:Context,job:&CoordinatorJob)->Result<Published>{
    if !root.private||global.private||context.directory!=Node::of_file(&global.file)?||context.job!=job.commitment()||global.has_entry(CoordinatorJob::names().0)?{return Err(refused());}
    if super::network_generation::namespace_present(root)?{
        let selected=super::network_generation::VerifiedSelection::open(root)?;
        if selected.plan().context!=context{return Err(refused());}
        let file=global.record_exact(CoordinatorJob::names().1,crate::proxy::service_jobs::LIMIT,0o644)?;
        selected.check_file(root,global,&file)?;
        let value=Published{origin:Publication::Generation(selected),file,directory:context.directory};value.check(root,global)?;return Ok(value);
    }
    let intent=root.record_exact(INTENT,4096,0o600)?;let parsed:Intent=serde_json::from_slice(intent.bytes())?;
    if parsed.schema!=2||parsed.context!=context||parsed.operation.is_nil()||parsed.operation==uuid::Uuid::max()||parsed.quota.id()!=parsed.operation||serde_json::to_vec(&parsed)?!=intent.bytes(){return Err(refused());}
    let quota=super::discovery_quota::marker(root,&parsed.quota,&intent)?;
    let prepared=root.record_exact(PREPARED,4096,0o600)?;let value:Prepared=serde_json::from_slice(prepared.bytes())?;
    let file=global.record_exact(CoordinatorJob::names().1,crate::proxy::service_jobs::LIMIT,0o644)?;
    if value.schema!=2||value.intent!=intent.witness()||value.file!=Witness::of(&file)||value.quota!=quota.witness()||serde_json::to_vec(&value)?!=prepared.bytes()||file.bytes()!=job.bytes(){return Err(refused());}
    let receipt=root.record_exact(PUBLISHED,4096,0o600)?;
    if receipt.bytes()!=serde_json::to_vec(&Receipt{schema:1,prepared:prepared.witness(),job:context.job})?{return Err(refused());}
    let quota=super::network_quota::QuotaOrigin::legacy(root,&intent,parsed.quota,quota)?;
    let value=Published{origin:Publication::Legacy(LegacyPublication{intent,prepared,receipt,quota}),file,directory:context.directory};value.check(root,global)?;Ok(value)
}
impl Published{
    pub(in crate::proxy::policy::installation) fn from_generation(root:&RootDirectory,global:&RootDirectory,selected:super::network_generation::VerifiedSelection,file:Record)->Result<Self>{
        selected.check_file(root,global,&file)?;let directory=selected.plan().context.directory;
        let value=Self{origin:Publication::Generation(selected),file,directory};value.check(root,global)?;Ok(value)
    }
    fn context(&self)->Result<Context>{match &self.origin{
        Publication::Generation(value)=>Ok(value.plan().context.clone()),
        Publication::Legacy(value)=>{let parsed:Intent=serde_json::from_slice(value.intent.bytes())?;
            if parsed.schema!=2||parsed.quota.id()!=parsed.operation||serde_json::to_vec(&parsed)?!=value.intent.bytes(){return Err(refused());}Ok(parsed.context)},
    }}
    fn quota(&self)->&super::network_quota::QuotaOrigin{match &self.origin{Publication::Legacy(value)=>&value.quota,Publication::Generation(value)=>value.quota()}}
    pub(in crate::proxy::policy::installation) fn release_quota(&self,identity:&super::super::Identity,global:&RootDirectory)->Result<&super::network_quota::QuotaOrigin>{
        identity.check()?;self.check(&identity.installation,global)?;
        let context=self.context()?;
        if context.installation!=super::super::network_lifecycle::Context::capture(identity)?.digest()
            ||context.release!=identity.runtime_binding.release_commitment(){return Err(refused());}
        let seed=super::discovery_quota::Seed::capture(identity)?;
        self.quota().check_seed(&seed)?;self.check(&identity.installation,global)?;Ok(self.quota())
    }
    pub(in crate::proxy::policy::installation) fn startup_directory<'a>(&'a self,root:&'a RootDirectory)->&'a RootDirectory{
        match &self.origin{Publication::Legacy(_)=>root,Publication::Generation(value)=>value.directory()}
    }
    // Internal Root operation only. The ingress must authenticate its original
    // kernel ServicePeer before entering; no IPC payload constructs Identity.
    pub(in crate::proxy::policy::installation) fn with_host_quota<'a,T>(&self,identity:&super::super::Identity,global:&RootDirectory,
        envelope:&crate::Envelope,clock:&'a impl super::discovery_quota::Clock,acquire:bool,
        lease:&impl Fn()->Result<()>,pure:&'a impl Fn()->Result<()>,scan:impl FnOnce(&crate::discovery::Policy,&dyn Fn()->Result<()>)->Result<T>)->Result<super::discovery_quota::PendingOutcome<'a,T>>{
        lease()?;pure()?;identity.check()?;let root=&identity.installation;
        super::coordinator_freeze::require_unfrozen(root)?;
        super::super::retirement::require_active(&identity.public,root)?;
        self.check(root,global)?;let bound=self.context()?;
        let context=super::super::network_lifecycle::Context::capture(identity)?;
        if bound.installation!=context.digest(){return Err(refused());}
        let startup=Lock::acquire_metadata(root,&||{lease()?;pure()})?;
        let journal=super::network_lifecycle::capture(root,&identity._enrollment_lock,context,lease)?;
        let result=(||{
            if journal.state().retiring(){return Err(refused());}
            // This closure contains no caller/host observer. Recheck these
            // originals after every quota clock/peer callback and before IO.
            let witness=||->Result<()>{startup.check_startup(root)?;identity.check()?;super::super::retirement::require_active(&identity.public,root)?;
                journal.check(root,&identity._enrollment_lock,context)?;super::coordinator_freeze::require_unfrozen(root)?;self.check(root,global)?;startup.check_startup(root)?;pure()};
            self.quota().consume(identity,envelope,clock,acquire,lease,&witness,pure,scan)
        })();let closed=journal.close().and(startup.close());let value=result?;closed?;pure()?;value.check()?;Ok(value)
    }
    pub(in crate::proxy::policy::installation) fn check(&self,root:&RootDirectory,global:&RootDirectory)->Result<()>{
        root.check()?;global.check()?;
        if !root.private||global.private||Node::of_file(&global.file)?!=self.directory||global.has_entry(CoordinatorJob::names().0)?{return Err(refused());}
        match &self.origin{
            Publication::Legacy(value)=>{
                if super::network_generation::namespace_present(root)?{return Err(refused());}
                for r in [&value.intent,&value.prepared,&value.receipt]{r.check_bytes(root)?;}value.quota.check(root)?;
            },
            Publication::Generation(value)=>value.check_file(root,global,&self.file)?,
        }
        self.file.check_bytes(global)
    }
    pub(in crate::proxy::policy::installation) fn witness(&self)->[u8;32]{match &self.origin{Publication::Legacy(value)=>value.receipt.witness(),Publication::Generation(value)=>value.witness()}}
    pub(in crate::proxy::policy::installation) fn durable(&self,root:&RootDirectory,global:&RootDirectory,lease:&impl Fn()->Result<()>)->Result<()>{
        lease()?;self.check(root,global)?;
        match &self.origin{
            Publication::Legacy(value)=>{
                for record in [&value.intent,&value.prepared,&value.receipt]{lease()?;self.check(root,global)?;record.durable(root)?;self.check(root,global)?;lease()?;}
            },
            Publication::Generation(value)=>value.make_durable(root,lease,&||Ok(()))?,
        }
        self.quota().durable(root,lease)?;
        lease()?;self.check(root,global)?;self.file.durable(global)?;self.check(root,global)?;lease()
    }
    pub(in crate::proxy::policy::installation) fn check_context(&self,root:&RootDirectory,global:&RootDirectory,context:&Context,job:&CoordinatorJob)->Result<()>{
        self.check(root,global)?;
        let actual=match &self.origin{
            Publication::Legacy(value)=>serde_json::from_slice::<Intent>(value.intent.bytes())?.context,
            Publication::Generation(value)=>value.plan().context.clone(),
        };
        if actual!=*context||context.job!=job.commitment()||self.file.bytes()!=job.bytes(){return Err(refused());}
        self.check(root,global)
    }
    pub(in crate::proxy::policy::installation) fn close(self)->Result<()>{
        let closed=match self.origin{Publication::Legacy(value)=>value.intent.close().and(value.prepared.close()).and(value.receipt.close()).and(value.quota.close()),Publication::Generation(value)=>value.close()};closed.and(self.file.close())
    }
}
pub(in crate::proxy::policy::installation) fn publish(root:&RootDirectory,global:&RootDirectory,context:Context,job:&CoordinatorJob,seed:&super::discovery_quota::Seed<'_>,lease:&impl Fn()->Result<()>,pure:&impl Fn()->Result<()>)->Result<Published>{
    root.check()?;global.check()?;lease()?;super::coordinator_freeze::require_unfrozen(root)?;
    if !root.private||global.private||context.directory!=Node::of_file(&global.file)?||context.job!=job.commitment(){return Err(refused());}
    if super::network_generation::namespace_present(root)?{
        let value=reopen(root,global,context,job)?;lease()?;value.check(root,global)?;pure()?;return Ok(value);
    }
    let(stage,final_name)=CoordinatorJob::names();
    let intent=if root.has_entry(INTENT)?{root.record_exact(INTENT,4096,0o600)?}else{
        if root.has_entry(PREPARED)?||root.has_entry(PUBLISHED)?||global.has_entry(stage)?||global.has_entry(final_name)?{return Err(refused());}
        super::discovery_quota::absent(root)?;
        let operation=uuid::Uuid::new_v4();let quota=super::discovery_quota::Initialization::new(seed,operation)?;
        root.create_leased(INTENT,&serde_json::to_vec(&Intent{schema:2,operation,context:context.clone(),quota})?,0o600,&||{lease()?;pure()})?
    };
    let parsed:Intent=serde_json::from_slice(intent.bytes())?;
    if parsed.schema!=2||parsed.operation.is_nil()||parsed.operation==uuid::Uuid::max()||parsed.context!=context||parsed.quota.id()!=parsed.operation||serde_json::to_vec(&parsed)?!=intent.bytes(){return Err(refused());}
    parsed.quota.check(seed,parsed.operation)?;
    intent.durable(root)?;lease()?;
    #[cfg(test)]fault(Fault::NetworkJobIntent)?;
    let may_initialize=||->Result<bool>{Ok(!root.has_entry(PREPARED)?&&!root.has_entry(PUBLISHED)?&&!global.has_entry(stage)?&&!global.has_entry(final_name)?)};
    let quota=super::discovery_quota::initialize(root,seed,&parsed.quota,&intent,&may_initialize,&||{lease()?;intent.check_bytes(root)?;pure()})?;
    let checked_lease=||->Result<()>{lease()?;super::discovery_quota::clear_stage(root)?;intent.check_bytes(root)?;quota.check_bytes(root)?;pure()};
    let(prepared,file)=if root.has_entry(PREPARED)?{
        let prepared=root.record_exact(PREPARED,4096,0o600)?;
        let value:Prepared=serde_json::from_slice(prepared.bytes())?;
        if value.schema!=2||value.intent!=intent.witness()||value.quota!=quota.witness()||serde_json::to_vec(&value)?!=prepared.bytes()
            ||global.has_entry(stage)?==global.has_entry(final_name)?{return Err(refused());}
        let name=if global.has_entry(stage)?{stage}else{final_name};
        let file=global.record_exact(name,crate::proxy::service_jobs::LIMIT,0o644)?;
        if file.bytes()!=job.bytes()||Witness::of(&file)!=value.file{return Err(refused());}
        prepared.durable(root)?;file.durable(global)?;(prepared,file)
    }else{
        // A stage without its durable inode witness is ambiguous, even if its
        // bytes match. No deletion or adoption on this path.
        if root.has_entry(PUBLISHED)?||global.has_entry(stage)?||global.has_entry(final_name)?{return Err(refused());}
        let file=entry(global,job,&checked_lease)?;
        #[cfg(test)]fault(Fault::NetworkJobStaged)?;
        quota.check_bytes(root)?;
        let prepared=root.create_leased(PREPARED,&serde_json::to_vec(&Prepared{schema:2,intent:intent.witness(),file:Witness::of(&file),quota:quota.witness()})?,0o600,&checked_lease)?;
        (prepared,file)
    };
    #[cfg(test)]fault(Fault::NetworkJobPrepared)?;
    intent.check_bytes(root)?;prepared.check_bytes(root)?;checked_lease()?;
    if file.name==stage&&root.has_entry(PUBLISHED)?{return Err(refused());}
    let file=if file.name==stage{promote(global,file,&checked_lease,pure)?}else{file};
    #[cfg(test)]fault(Fault::NetworkJobPromoted)?;
    intent.check_bytes(root)?;prepared.check_bytes(root)?;file.check_bytes(global)?;checked_lease()?;
    let expected=serde_json::to_vec(&Receipt{schema:1,prepared:prepared.witness(),job:context.job})?;
    let receipt=if root.has_entry(PUBLISHED)?{root.record_exact(PUBLISHED,4096,0o600)?}else{root.create_leased(PUBLISHED,&expected,0o600,&checked_lease)?};
    if receipt.bytes()!=expected{return Err(refused());}
    receipt.durable(root)?;
    #[cfg(test)]fault(Fault::NetworkJobPublished)?;
    checked_lease()?;
    let quota=super::network_quota::QuotaOrigin::legacy(root,&intent,parsed.quota,quota)?;
    let value=Published{origin:Publication::Legacy(LegacyPublication{intent,prepared,receipt,quota}),file,directory:context.directory};value.check(root,global)?;lease()?;super::discovery_quota::clear_stage(root)?;value.check(root,global)?;pure()?;Ok(value)
}
