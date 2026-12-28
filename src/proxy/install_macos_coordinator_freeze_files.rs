//! Administrative coordinator withdrawal retains the original publication.
//! A freeze is not a terminal lifecycle seal or permission to delete data.
use super::*;
use crate::proxy::{service_jobs::CoordinatorJob,service_launchd::Node,lifecycle_service::Pins};
use serde::{Deserialize,Serialize};
#[path="install_macos_coordinator_history.rs"]
mod history;
#[path="install_macos_coordinator_recovery_files.rs"]
mod recovery;
#[path="install_macos_coordinator_release.rs"]
pub(in crate::proxy::policy::installation) mod release;
// A parsed Plan cannot select release admission. The release variant owns
// references to the retained signed pair and actual current observations.
#[derive(Clone,Copy)]
pub(in crate::proxy::policy::installation) enum Target<'a>{
    Same(&'a super::super::Identity),Release(release::Current<'a>),
}
impl Target<'_>{
    pub(in crate::proxy::policy::installation) fn identity(&self)->&super::super::Identity{match self{Self::Same(i)=>i,Self::Release(v)=>v.identity()}}
    pub(in crate::proxy::policy::installation) fn validate(&self,journal:&Journal,plan:&super::network_generation::Plan)->Result<()>{
        match self{Self::Same(i)=>journal.validate_successor(i,plan),Self::Release(v)=>v.validate(journal,plan)}
    }
    // The publisher checks Identity immediately after these extra release facts.
    pub(in crate::proxy::policy::installation) fn check_release(&self)->Result<()>{match self{Self::Same(_)=>Ok(()),Self::Release(v)=>v.check()}}
}
pub(in crate::proxy::policy::installation) use history::{LegacyHistory,GenerationHistory,generation_commitment};
#[cfg(test)]
#[cfg_attr(target_os = "macos", allow(unused_imports))]
pub(in crate::proxy::policy::installation) use history::{generation_freeze_fixture,history_capture_hook};
pub(in crate::proxy::policy::installation) const FENCE:&str="network-freeze.intent.json";
const STOP:&str="network-freeze.stop.json";
const ACCEPTED:&str="network-freeze.accepted.json";
const DONE:&str="network-freeze.observed.json";
pub(in crate::proxy::policy::installation) const ARCHIVE:&str="retired-network-coordinator.plist";
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(in crate::proxy::policy::installation) enum QuotaRecovery{NotInitialized,Clear,Recovered}
pub(in crate::proxy::policy::installation) struct PendingQuota<'a>{state:QuotaRecovery,current:Option<discovery_quota::Recovery<'a>>}
impl PendingQuota<'_>{
    pub(in crate::proxy::policy::installation) fn check(&self,root:&RootDirectory)->Result<()>{
        match &self.current{Some(value)=>value.check(root),None=>discovery_quota::absent(root)}
    }
    pub(in crate::proxy::policy::installation) fn finish(self,root:&RootDirectory)->Result<QuotaRecovery>{
        self.check(root)?;if let Some(value)=self.current{value.finish(root)?;}Ok(self.state)
    }
}

pub(in crate::proxy::policy::installation) fn require_recovery_candidate(root:&RootDirectory)->Result<()>{
    root.check()?;if !root.private{return Err(refused());}
    if super::network_generation::namespace_present(root)?{
        let selected=super::network_generation::RetiringSelection::open(root)?;
        let result=(||{for name in [FENCE,DONE,ARCHIVE]{if !selected.directory().has_entry(name)?{return Err(refused());}}selected.check(root)})();
        return result.and(selected.close());
    }
    for name in [FENCE,DONE,ARCHIVE]{if !root.has_entry(name)?{return Err(refused());}}Ok(())
}

pub(in crate::proxy::policy::installation) fn require_unfrozen(root:&RootDirectory)->Result<()>{
    let gate=Unfrozen::capture(root)?;let checked=gate.check();checked.and(gate.close())
}
// Capture once per operation. A fresh successful lookup must never replace the
// publication admitted before an untrusted observer callback.
pub(in crate::proxy::policy::installation) struct Unfrozen{root:RootDirectory,selected:Option<super::network_generation::VerifiedSelection>}
impl Unfrozen{
    pub(in crate::proxy::policy::installation) fn capture(root:&RootDirectory)->Result<Self>{
        root.check()?;let original=root.reopen()?;
        let selected=if super::network_generation::namespace_present(&original)?{Some(super::network_generation::VerifiedSelection::open(&original)?)}else{None};
        let value=Self{root:original,selected};value.check()?;root.check()?;Ok(value)
    }
    pub(in crate::proxy::policy::installation) fn check(&self)->Result<()>{
        self.root.check()?;match &self.selected{
            Some(value)=>value.check(&self.root),
            None=>{if super::network_generation::namespace_present(&self.root)?{return Err(refused());}require_scope_unfrozen(&self.root)},
        }
    }
    pub(in crate::proxy::policy::installation) fn close(self)->Result<()>{
        self.selected.map(super::network_generation::VerifiedSelection::close).transpose().map(|_|()).and(self.root.close())
    }
}
pub(in crate::proxy::policy::installation) fn require_scope_unfrozen(root:&RootDirectory)->Result<()>{
    root.check()?;if !root.private{return Err(refused());}
    for name in [FENCE,STOP,ACCEPTED,DONE,ARCHIVE]{if root.has_entry(name)?{return Err(refused());}}
    Ok(())
}
#[derive(Serialize,Deserialize)]#[serde(deny_unknown_fields)]
struct LegacyIntent{schema:u32,operation:uuid::Uuid,context:network_job::Context}
#[derive(Serialize,Deserialize)]#[serde(deny_unknown_fields)]
struct Intent{schema:u32,operation:uuid::Uuid,context:network_job::Context,quota:discovery_quota::Initialization}
#[derive(Clone,Copy,Serialize,Deserialize,PartialEq,Eq)]#[serde(deny_unknown_fields)]
struct Witness{node:Node,modified:[i64;2]}
impl Witness{fn of(r:&Record)->Self{Self{node:r.persistent,modified:[r.metadata.mtime(),r.metadata.mtime_nsec()]}}}
#[derive(Serialize,Deserialize)]#[serde(deny_unknown_fields)]
struct LegacyPrepared{schema:u32,intent:[u8;32],file:Witness}
#[derive(Serialize,Deserialize)]#[serde(deny_unknown_fields)]
struct Prepared{schema:u32,intent:[u8;32],file:Witness,quota:[u8;32]}
#[derive(Serialize)]
struct Receipt{schema:u32,prepared:[u8;32],job:[u8;32]}
#[derive(Clone,Copy,Serialize,Deserialize,PartialEq,Eq)]#[serde(deny_unknown_fields)]
struct Stamp{file:Witness,changed:[i64;2],size:u64,mode:u32,uid:u32,gid:u32,links:u64}
impl Stamp{
    fn of(r:&Record)->Self{let m=&r.metadata;Self{file:Witness::of(r),changed:[m.ctime(),m.ctime_nsec()],size:m.len(),mode:m.mode(),uid:m.uid(),gid:m.gid(),links:m.nlink()}}
    fn stable(self,mut other:Self)->bool{other.changed=self.changed;self==other}
}
fn uuid(value:uuid::Uuid)->bool{!value.is_nil()&&value!=uuid::Uuid::max()}
fn digest(value:[u8;32])->bool{value!=[0;32]&&value!=[u8::MAX;32]}

// This reader is reachable only from the administrative freeze. Normal
// publication/startup remains strict schema2 with the current Mach service set.
struct LegacyEvidence{intent:Record,prepared:Record,receipt:Record,quota:Option<Record>}
enum Evidence{Legacy(LegacyEvidence),Generation(super::network_generation::RetiringSelection)}
pub(in crate::proxy::policy::installation) struct Origin{
    evidence:Evidence,file:Record,context:network_job::Context,
    directory:Node,private:bool,job:CoordinatorJob,key:[u8;32],
}
impl Origin{
    pub(in crate::proxy::policy::installation) fn open(root:&RootDirectory,global:&RootDirectory,expected:network_job::Context,pins:&Pins,seed:&discovery_quota::Seed<'_>)->Result<Self>{
        root.check()?;global.check()?;
        if super::network_generation::namespace_present(root)?{return Self::generation(root,global,expected,pins,seed);}
        let private=root.has_entry(ARCHIVE)?;
        if !root.private||global.private||global.has_entry(CoordinatorJob::names().0)?
            ||expected.directory!=Node::of_file(&global.file)?||private==global.has_entry(CoordinatorJob::names().1)?
            ||private&&!root.has_entry(FENCE)?{return Err(refused());}
        let file=if private{root.record_exact(ARCHIVE,crate::proxy::service_jobs::LIMIT,0o644)?}
            else{global.record_exact(CoordinatorJob::names().1,crate::proxy::service_jobs::LIMIT,0o644)?};
        let value=Self::read_legacy(root,expected,pins,seed,file,private)?;value.check(root,global)?;Ok(value)
    }
    // Both callers impose their own full-state check. Ordinary freeze still
    // requires an absent v1 quota; retired-plan recovery validates its fixed
    // initialization through Journal::validate_successor instead.
    fn read_legacy(root:&RootDirectory,expected:network_job::Context,pins:&Pins,seed:&discovery_quota::Seed<'_>,file:Record,private:bool)->Result<Self>{
        let intent=root.record_exact("network-job.intent.json",4096,0o600)?;
        let prepared=root.record_exact("network-job.prepared.json",4096,0o600)?;
        let receipt=root.record_exact("network-job.published.json",4096,0o600)?;
        let (context,schema,quota)=if let Ok(value)=serde_json::from_slice::<LegacyIntent>(intent.bytes()){
            if value.schema!=1||!uuid(value.operation)||serde_json::to_vec(&value)?!=intent.bytes(){return Err(refused());}
            (value.context,1,None)
        }else{
            let value:Intent=serde_json::from_slice(intent.bytes())?;
            if value.schema!=2||!uuid(value.operation)||value.quota.id()!=value.operation||serde_json::to_vec(&value)?!=intent.bytes(){return Err(refused());}
            value.quota.check(seed,value.operation)?;
            let marker=discovery_quota::marker(root,&value.quota,&intent)?;
            (value.context,2,Some(marker))
        };
        let legacy=CoordinatorJob::legacy(pins)?;let current=CoordinatorJob::new(pins)?;
        let job=if context.job==legacy.commitment(){legacy}else if schema==2&&context.job==current.commitment(){current}else{return Err(refused());};
        let mut exact=expected;exact.job=job.commitment();
        if context!=exact||file.bytes()!=job.bytes(){return Err(refused());}
        let witness=if schema==1{
            let value:LegacyPrepared=serde_json::from_slice(prepared.bytes())?;
            if value.schema!=1||value.intent!=intent.witness()||serde_json::to_vec(&value)?!=prepared.bytes(){return Err(refused());}value.file
        }else{
            let value:Prepared=serde_json::from_slice(prepared.bytes())?;
            if value.schema!=2||value.intent!=intent.witness()||value.quota!=quota.as_ref().ok_or_else(refused)?.witness()||serde_json::to_vec(&value)?!=prepared.bytes(){return Err(refused());}value.file
        };
        if witness!=Witness::of(&file)||receipt.bytes()!=serde_json::to_vec(&Receipt{schema:1,prepared:prepared.witness(),job:context.job})?{return Err(refused());}
        let key=crate::proxy::policy::digest(b"milvago.macos.coordinator-freeze-origin.v1",&[&intent.witness(),&prepared.witness(),&receipt.witness(),
            &quota.as_ref().map_or([0;32],Record::witness),&serde_json::to_vec(&witness)?,job.bytes()]);
        Ok(Self{evidence:Evidence::Legacy(LegacyEvidence{intent,prepared,receipt,quota}),file,directory:context.directory,context,private,job,key})
    }
    fn generation(root:&RootDirectory,global:&RootDirectory,expected:network_job::Context,pins:&Pins,seed:&discovery_quota::Seed<'_>)->Result<Self>{
        let selected=super::network_generation::RetiringSelection::open(root)?;
        if selected.plan().context!=expected||serde_json::to_vec(&selected.plan().pins)?!=serde_json::to_vec(pins)?{return Err(refused());}
        selected.quota().check_seed(seed)?;
        let scope=selected.directory();let private=scope.has_entry(ARCHIVE)?;
        if !root.private||global.private||global.has_entry(CoordinatorJob::names().0)?
            ||expected.directory!=Node::of_file(&global.file)?||private==global.has_entry(CoordinatorJob::names().1)?
            ||private&&!scope.has_entry(FENCE)?{return Err(refused());}
        let file=if private{scope.record_exact(ARCHIVE,crate::proxy::service_jobs::LIMIT,0o644)?}
            else{global.record_exact(CoordinatorJob::names().1,crate::proxy::service_jobs::LIMIT,0o644)?};
        if private{selected.check_archive(root,&file)?;}else{selected.check_file(root,global,&file)?;}
        let job=CoordinatorJob::new(pins)?;
        let key=generation_commitment(selected.witness(),selected.head_witness(),&file)?;
        let value=Self{evidence:Evidence::Generation(selected),file,directory:expected.directory,context:expected,private,job,key};value.check(root,global)?;Ok(value)
    }
    fn scope<'a>(&'a self,root:&'a RootDirectory)->&'a RootDirectory{match &self.evidence{Evidence::Legacy(_)=>root,Evidence::Generation(value)=>value.directory()}}
    fn check(&self,root:&RootDirectory,global:&RootDirectory)->Result<()>{
        root.check()?;global.check()?;
        let scope=self.scope(root);
        if !root.private||global.private||self.directory!=Node::of_file(&global.file)?||global.has_entry(CoordinatorJob::names().0)?
            ||global.has_entry(CoordinatorJob::names().1)?==self.private||scope.has_entry(ARCHIVE)?!=self.private{return Err(refused());}
        match &self.evidence{
            Evidence::Legacy(value)=>{
                if super::network_generation::namespace_present(root)?{return Err(refused());}
                for record in [&value.intent,&value.prepared,&value.receipt]{record.check_bytes(root)?;}
                match &value.quota{Some(record)=>record.check_bytes(root)?,None=>discovery_quota::absent(root)?}
            },
            Evidence::Generation(value)=>{value.check(root)?;if self.private{value.check_archive(root,&self.file)?;}else{value.check_file(root,global,&self.file)?;}}
        }
        self.file.check_bytes(if self.private{scope}else{global})?;
        if self.file.bytes()!=self.job.bytes(){return Err(refused());}Ok(())
    }
    fn check_archived(&self,root:&RootDirectory)->Result<()>{
        root.check()?;let scope=self.scope(root);scope.check()?;
        if !self.private||!root.private||!scope.has_entry(ARCHIVE)?{return Err(refused());}
        match &self.evidence{
            Evidence::Legacy(value)=>{
                for record in [&value.intent,&value.prepared,&value.receipt]{record.check_bytes(root)?;}
                if let Some(marker)=&value.quota{marker.check_bytes(root)?;}
            },
            Evidence::Generation(value)=>value.check_retired_archive(root,&self.file)?,
        }
        self.file.check_bytes(scope)?;if self.file.bytes()!=self.job.bytes(){return Err(refused());}Ok(())
    }
    fn withdraw(&mut self,root:&RootDirectory,global:&RootDirectory,lease:&impl Fn()->Result<()>,pure:&impl Fn()->Result<()>)->Result<()>{
        self.check(root,global)?;lease()?;self.check(root,global)?;
        if !self.private{
            let scope=self.scope(root);
            if scope.file.metadata()?.dev()!=global.file.metadata()?.dev(){return Err(refused());}
            let old=std::ffi::CString::new(CoordinatorJob::names().1)?;let new=std::ffi::CString::new(ARCHIVE)?;
            let before=Stamp::of(&self.file);self.check(root,global)?;lease()?;self.check(root,global)?;pure()?;
            #[cfg(target_os="macos")]
            let status=unsafe{libc::renameatx_np(global.file.as_raw_fd(),old.as_ptr(),scope.file.as_raw_fd(),new.as_ptr(),libc::RENAME_EXCL)};
            #[cfg(all(test,target_os="linux"))]
            let status=unsafe{libc::renameat2(global.file.as_raw_fd(),old.as_ptr(),scope.file.as_raw_fd(),new.as_ptr(),libc::RENAME_NOREPLACE)};
            #[cfg(not(any(target_os="macos",all(test,target_os="linux"))))]
            let status=-1;
            if status!=0{return Err(std::io::Error::last_os_error().into());}
            let after=scope.record_exact(ARCHIVE,crate::proxy::service_jobs::LIMIT,0o644)?;
            if !before.stable(Stamp::of(&after))||self.file.bytes()!=after.bytes()||identity(&self.file.file.metadata()?)!=identity(&after.metadata)
                ||global.has_entry(CoordinatorJob::names().1)?{return Err(refused());}
            self.file.name=ARCHIVE;self.file.metadata=after.metadata.clone();self.private=true;after.close()?;
            #[cfg(test)]fault(Fault::CoordinatorWithdrawn)?;
        }
        self.check(root,global)?;lease()?;sync(&self.file.file)?;sync(&global.file)?;sync(&self.scope(root).file)?;self.check(root,global)?;lease()
    }
    fn close(self)->Result<()>{
        let closed=match self.evidence{Evidence::Legacy(value)=>value.intent.close().and(value.prepared.close()).and(value.receipt.close()).and(value.quota.map(Record::close).transpose().map(|_|())),Evidence::Generation(value)=>value.close()};closed.and(self.file.close())
    }
}
#[derive(Serialize,Deserialize)]#[serde(deny_unknown_fields)]
struct Fence{schema:u32,operation:uuid::Uuid,origin:[u8;32],before:Stamp,global:Node,installation:Node}
#[derive(Serialize,Deserialize)]#[serde(deny_unknown_fields)]
struct Stop{schema:u32,fence:[u8;32],boot:uuid::Uuid}
#[derive(Serialize)]struct Accepted{schema:u32,stop:[u8;32]}
#[derive(Serialize,Deserialize)]#[serde(deny_unknown_fields)]
struct Observed{schema:u32,fence:[u8;32],boot:uuid::Uuid,processes:[u8;32]}
pub(in crate::proxy::policy::installation) struct Journal{origin:Origin,scope:RootDirectory,fence:Record,stop:Option<Record>,accepted:Option<Record>,observed:Option<Record>}
impl Journal{
    // This is a plan tied to original records, not a transferable publication
    // permit. The administrative coordinator must still retain its stopped
    // scope and all mutation guards while applying it.
    pub(in crate::proxy::policy::installation) fn generation_plan(&self,identity:&super::super::Identity,global:&RootDirectory)->Result<super::network_generation::Plan>{
        let root=&identity.installation;self.require_observed(root,global)?;identity.check()?;
        let lifecycle=super::super::network_lifecycle::Context::capture(identity)?;
        let pins=super::super::network_coordinator::pins(&identity.runtime_binding.lifecycle_peers()?,lifecycle)?;
        let mut context=self.origin.context.clone();
        if context.installation!=lifecycle.digest()||context.release!=identity.runtime_binding.release_commitment()
            ||context.directory!=Node::of_file(&global.file)?{return Err(refused());}
        context.job=CoordinatorJob::new(&pins)?.commitment();
        self.plan_for(identity,global,context,pins,None)
    }
    fn plan_for(&self,identity:&super::super::Identity,global:&RootDirectory,context:network_job::Context,pins:Pins,release:Option<super::network_generation::ReleaseEdge>)->Result<super::network_generation::Plan>{
        let root=&identity.installation;self.require_observed(root,global)?;identity.check()?;
        let id=uuid::Uuid::new_v4();
        let quota=match &self.origin.evidence{
            Evidence::Generation(selected)=>super::network_generation::QuotaPlan::Existing{source:selected.quota().descriptor()},
            Evidence::Legacy(legacy)=>if let Some(marker)=&legacy.quota{
                let value:Intent=serde_json::from_slice(legacy.intent.bytes())?;
                let retained=root.record_exact(discovery_quota::MARKER,4096,0o600)?;
                if retained.witness()!=marker.witness(){return Err(refused());}
                let origin=super::network_quota::QuotaOrigin::legacy(root,&legacy.intent,value.quota,retained)?;
                let source=origin.descriptor();origin.close()?;super::network_generation::QuotaPlan::Existing{source}
            }else{
                discovery_quota::absent(root)?;let seed=discovery_quota::Seed::capture(identity)?;
                super::network_generation::QuotaPlan::Initialize{initialization:discovery_quota::Initialization::new(&seed,id)?,legacy:self.origin.key,freeze:self.fence.witness()}
            },
        };
        let observed=self.observed.as_ref().ok_or_else(refused)?.witness();
        let(sequence,predecessor)=match &self.origin.evidence{
            Evidence::Legacy(_)=>(1,super::network_generation::Predecessor::Legacy{origin:self.origin.key,freeze:self.fence.witness(),observed}),
            Evidence::Generation(selected)=>(selected.plan().sequence.checked_add(1).ok_or_else(refused)?,super::network_generation::Predecessor::Generation{
                reference:selected.reference(),head:selected.head_witness(),freeze:self.fence.witness(),observed}),
        };
        let plan=super::network_generation::Plan{id,sequence,context,pins,predecessor,quota,release};
        plan.validate()?;self.require_observed(root,global)?;identity.check()?;Ok(plan)
    }
    pub(in crate::proxy::policy::installation) fn require_observed(&self,root:&RootDirectory,global:&RootDirectory)->Result<()>{
        self.check(root,global)?;if !self.origin.private||self.observed.is_none(){return Err(refused());}Ok(())
    }
    pub(in crate::proxy::policy::installation) fn reconcile_quota<'a>(&self,identity:&super::super::Identity,global:&RootDirectory,
        clock:&'a impl discovery_quota::Clock,guard:&impl Fn()->Result<()>,pure:&impl Fn()->Result<()>)->Result<PendingQuota<'a>>{
        let root=&identity.installation;self.require_observed(root,global)?;guard()?;
        self.make_durable(root,guard,pure)?;
        let witness=||{identity.check()?;self.require_observed(root,global)};
        let current=match &self.origin.evidence{
            Evidence::Generation(selected)=>Some(selected.quota().recover(identity,clock,guard,&witness,pure)?),
            Evidence::Legacy(legacy)=>if let Some(marker)=&legacy.quota{
                let parsed:Intent=serde_json::from_slice(legacy.intent.bytes())?;let seed=discovery_quota::Seed::capture(identity)?;
                Some(discovery_quota::recover_only(root,&seed,&parsed.quota,&legacy.intent,marker,&identity.state.0,clock,guard,&witness,pure)?)
            }else{discovery_quota::absent(root)?;None},
        };
        let state=current.as_ref().map_or(QuotaRecovery::NotInitialized,|value|if value.recovered(){QuotaRecovery::Recovered}else{QuotaRecovery::Clear});
        let result=PendingQuota{state,current};
        guard()?;witness()?;result.check(root)?;pure()?;Ok(result)
    }
    pub(in crate::proxy::policy::installation) fn begin(root:&RootDirectory,global:&RootDirectory,origin:Origin,lease:&impl Fn()->Result<()>)->Result<Self>{
        lease()?;origin.check(root,global)?;
        let scope=origin.scope(root).reopen()?;
        let fence=if scope.has_entry(FENCE)?{scope.record_exact(FENCE,4096,0o600)?}else{
            if origin.private||[STOP,ACCEPTED,DONE].iter().any(|n|scope.has_entry(n).unwrap_or(true)){return Err(refused());}
            scope.create_leased(FENCE,&serde_json::to_vec(&Fence{schema:1,operation:uuid::Uuid::new_v4(),origin:origin.key,before:Stamp::of(&origin.file),
                global:origin.directory,installation:Node::of_file(&scope.file)?})?,0o600,&||{lease()?;origin.check(root,global)})?
        };
        let optional=|name|->Result<Option<Record>>{if scope.has_entry(name)?{Ok(Some(scope.record_exact(name,4096,0o600)?))}else{Ok(None)}};
        let(stop,accepted,observed)=(optional(STOP)?,optional(ACCEPTED)?,optional(DONE)?);
        let value=Self{origin,scope,fence,stop,accepted,observed};
        value.check(root,global)?;value.fence.durable(&value.scope)?;lease()?;value.check(root,global)?;Ok(value)
    }
    pub(in crate::proxy::policy::installation) fn check(&self,root:&RootDirectory,global:&RootDirectory)->Result<()>{
        self.check_creating(root,global,None)
    }
    fn check_creating(&self,root:&RootDirectory,global:&RootDirectory,creating:Option<&str>)->Result<()>{
        self.origin.check(root,global)?;self.check_record_set(root,creating)
    }
    fn check_record_set(&self,root:&RootDirectory,creating:Option<&str>)->Result<()>{
        self.scope.check()?;
        if self.scope.directory().object_identity()?!=self.origin.scope(root).directory().object_identity()?{return Err(refused());}
        self.fence.check_bytes(&self.scope)?;
        let fence:Fence=serde_json::from_slice(self.fence.bytes())?;
        if fence.schema!=1||!uuid(fence.operation)||fence.origin!=self.origin.key||fence.global!=self.origin.directory
            ||fence.installation!=Node::of_file(&self.scope.file)?||serde_json::to_vec(&fence)?!=self.fence.bytes()
            ||!(if self.origin.private{fence.before.stable(Stamp::of(&self.origin.file))}else{fence.before==Stamp::of(&self.origin.file)}){return Err(refused());}
        for (name,record) in [(STOP,&self.stop),(ACCEPTED,&self.accepted),(DONE,&self.observed)]{
            if creating!=Some(name)&&self.scope.has_entry(name)?!=record.is_some(){return Err(refused());}if let Some(record)=record{record.check_bytes(&self.scope)?;}
        }
        if let Some(record)=&self.stop{let stop:Stop=serde_json::from_slice(record.bytes())?;
            if !self.origin.private||stop.schema!=1||stop.fence!=self.fence.witness()||!uuid(stop.boot)||serde_json::to_vec(&stop)?!=record.bytes(){return Err(refused());}}
        if let Some(record)=&self.accepted{if record.bytes()!=serde_json::to_vec(&Accepted{schema:1,stop:self.stop.as_ref().ok_or_else(refused)?.witness()})?{return Err(refused());}}
        if let Some(record)=&self.observed{let value:Observed=serde_json::from_slice(record.bytes())?;
            if !self.origin.private||value.schema!=1||value.fence!=self.fence.witness()||!uuid(value.boot)||!digest(value.processes)||serde_json::to_vec(&value)?!=record.bytes(){return Err(refused());}}
        Ok(())
    }
    // This only preserves the retired evidence. The publisher additionally
    // owns and validates every new namespace and global-file transition.
    pub(in crate::proxy::policy::installation) fn check_frozen_data(&self,root:&RootDirectory)->Result<()>{
        self.origin.check_archived(root)?;self.check_record_set(root,None)?;
        if self.observed.is_none(){return Err(refused());}Ok(())
    }
    pub(in crate::proxy::policy::installation) fn make_durable(&self,root:&RootDirectory,lease:&impl Fn()->Result<()>,pure:&impl Fn()->Result<()>)->Result<()>{
        let guard=||{lease()?;self.check_frozen_data(root)?;pure()};guard()?;
        match &self.origin.evidence{
            Evidence::Generation(value)=>value.make_durable(root,&guard,pure)?,
            Evidence::Legacy(value)=>{
                for record in [&value.intent,&value.prepared,&value.receipt].into_iter().chain(value.quota.iter()){
                    guard()?;record.durable(root)?;guard()?;
                }
            },
        }
        for record in [&self.origin.file,&self.fence].into_iter().chain(self.stop.iter()).chain(self.accepted.iter()).chain(self.observed.iter()){
            guard()?;record.durable(&self.scope)?;guard()?;
        }Ok(())
    }
    pub(in crate::proxy::policy::installation) fn validate_successor(&self,identity:&super::super::Identity,plan:&super::network_generation::Plan)->Result<()>{
        if plan.release.is_some(){return Err(refused());}
        let root=&identity.installation;self.check_frozen_data(root)?;identity.check()?;plan.validate()?;
        let lifecycle=super::super::network_lifecycle::Context::capture(identity)?;
        let pins=super::super::network_coordinator::pins(&identity.runtime_binding.lifecycle_peers()?,lifecycle)?;
        let mut context=self.origin.context.clone();context.job=CoordinatorJob::new(&pins)?.commitment();
        if context.installation!=lifecycle.digest()||context.release!=identity.runtime_binding.release_commitment(){return Err(refused());}
        self.validate_target(identity,plan,&context,&pins,None)
    }
    fn validate_target(&self,identity:&super::super::Identity,plan:&super::network_generation::Plan,context:&network_job::Context,pins:&Pins,release:Option<&super::network_generation::ReleaseEdge>)->Result<()>{
        identity.check()?;
        self.validate_target_data(&identity.installation,plan,context,pins,release,&|initial,id|initial.check(&discovery_quota::Seed::capture(identity)?,id),&||identity.check())
    }
    fn validate_target_data(&self,root:&RootDirectory,plan:&super::network_generation::Plan,context:&network_job::Context,pins:&Pins,release:Option<&super::network_generation::ReleaseEdge>,check_initial:&dyn Fn(&discovery_quota::Initialization,uuid::Uuid)->Result<()>,guard:&dyn Fn()->Result<()>)->Result<()>{
        use super::network_generation::{Predecessor,QuotaPlan};
        self.check_frozen_data(root)?;guard()?;plan.validate()?;
        if plan.context!=*context||serde_json::to_vec(&plan.pins)?!=serde_json::to_vec(pins)?
            ||serde_json::to_vec(&plan.release.as_ref())?!=serde_json::to_vec(&release)?{return Err(refused());}
        let observed=self.observed.as_ref().ok_or_else(refused)?.witness();
        match (&self.origin.evidence,&plan.predecessor,&plan.quota){
            (Evidence::Generation(previous),Predecessor::Generation{reference,head,freeze,observed:seen},QuotaPlan::Existing{source})=>{
                if *reference!=previous.reference()||*head!=previous.head_witness()||*freeze!=self.fence.witness()||*seen!=observed
                    ||plan.sequence!=previous.plan().sequence.checked_add(1).ok_or_else(refused)?
                    ||serde_json::to_vec(source)?!=serde_json::to_vec(&previous.quota().descriptor())?{return Err(refused());}
            },
            (Evidence::Legacy(previous),Predecessor::Legacy{origin,freeze,observed:seen},quota)=>{
                if *origin!=self.origin.key||*freeze!=self.fence.witness()||*seen!=observed||plan.sequence!=1{return Err(refused());}
                match (&previous.quota,quota){
                    (Some(marker),QuotaPlan::Existing{source})=>{
                        let parsed:Intent=serde_json::from_slice(previous.intent.bytes())?;
                        let held=super::network_quota::QuotaOrigin::open(root,source.clone())?;
                        let valid=held.matches_legacy(&previous.intent,&parsed.quota)?&&held.marker_witness()==marker.witness();held.close()?;
                        if !valid{return Err(refused());}
                    },
                    (None,QuotaPlan::Initialize{initialization,legacy,freeze:bound})=>{
                        if *legacy!=self.origin.key||*bound!=self.fence.witness(){return Err(refused());}
                        check_initial(initialization,plan.id)?;
                    },_=>return Err(refused()),
                }
            },_=>return Err(refused()),
        }
        self.check_frozen_data(root)?;guard()
    }
    pub(in crate::proxy::policy::installation) fn archive_selected_head(&mut self,root:&RootDirectory,transition:&super::network_generation::HeadTransition<'_>,lease:&impl Fn()->Result<()>,pure:&impl Fn()->Result<()>)->Result<()>{
        self.check_frozen_data(root)?;transition.check(root)?;
        let scope=&self.scope;let fence=&self.fence;let stop=&self.stop;let accepted=&self.accepted;let observed=&self.observed;let file=&self.origin.file;
        let guard=||->Result<()>{
            lease()?;transition.check(root)?;scope.check()?;file.check_bytes(scope)?;fence.check_bytes(scope)?;
            for record in [stop,accepted,observed].into_iter().flatten(){record.check_bytes(scope)?;}pure()
        };
        match &mut self.origin.evidence{
            Evidence::Generation(selected)=>selected.archive_head(root,&guard,pure)?,
            Evidence::Legacy(_)=>{guard()?;if root.has_entry(super::network_generation::CURRENT)?{return Err(refused());}},
        }
        self.check_frozen_data(root)?;pure()
    }
    pub(in crate::proxy::policy::installation) fn withdraw(&mut self,root:&RootDirectory,global:&RootDirectory,lease:&impl Fn()->Result<()>,pure:&impl Fn()->Result<()>)->Result<()>{
        self.check(root,global)?;self.origin.withdraw(root,global,&||{lease()?;self.fence.check_bytes(&self.scope)},pure)?;self.check(root,global)
    }
    pub(in crate::proxy::policy::installation) fn intend_stop(&mut self,root:&RootDirectory,global:&RootDirectory,boot:uuid::Uuid,lease:&impl Fn()->Result<()>)->Result<bool>{
        self.check(root,global)?;lease()?;if !self.origin.private||!uuid(boot){return Err(refused());}
        if self.stop.is_some(){return Ok(false);}
        if self.observed.is_some(){return Err(refused());}
        let record=self.scope.create_leased(STOP,&serde_json::to_vec(&Stop{schema:1,fence:self.fence.witness(),boot})?,0o600,&||{lease()?;self.check_creating(root,global,Some(STOP))})?;
        // The name exists now: install its original handle before rechecking.
        self.stop=Some(record);self.stop.as_ref().ok_or_else(refused)?.durable(&self.scope)?;self.check(root,global)?;lease()?;
        #[cfg(test)]fault(Fault::CoordinatorStopIntended)?;
        Ok(true)
    }
    pub(in crate::proxy::policy::installation) fn accepted(&mut self,root:&RootDirectory,global:&RootDirectory,lease:&impl Fn()->Result<()>)->Result<()>{
        self.check(root,global)?;lease()?;if self.accepted.is_some(){return Err(refused());}
        let bytes=serde_json::to_vec(&Accepted{schema:1,stop:self.stop.as_ref().ok_or_else(refused)?.witness()})?;
        let record=self.scope.create_leased(ACCEPTED,&bytes,0o600,&||{lease()?;self.check_creating(root,global,Some(ACCEPTED))})?;
        self.accepted=Some(record);self.check(root,global)?;lease()
    }
    pub(in crate::proxy::policy::installation) fn observed(&mut self,root:&RootDirectory,global:&RootDirectory,boot:uuid::Uuid,processes:[u8;32],lease:&impl Fn()->Result<()>)->Result<()>{
        self.check(root,global)?;lease()?;if !self.origin.private||!uuid(boot)||!digest(processes){return Err(refused());}
        if self.observed.is_none(){
            let bytes=serde_json::to_vec(&Observed{schema:1,fence:self.fence.witness(),boot,processes})?;
            let record=self.scope.create_leased(DONE,&bytes,0o600,&||{lease()?;self.check_creating(root,global,Some(DONE))})?;self.observed=Some(record);
        }
        self.observed.as_ref().ok_or_else(refused)?.durable(&self.scope)?;self.check(root,global)?;lease()
    }
    pub(in crate::proxy::policy::installation) fn close(self)->Result<()>{self.origin.close().and(self.fence.close()).and(self.stop.map(Record::close).transpose().map(|_|()))
        .and(self.accepted.map(Record::close).transpose().map(|_|())).and(self.observed.map(Record::close).transpose().map(|_|())).and(self.scope.close())}
}
