//! Old-parent prospective expectations and real prepared-job observation.
//! Signed data does not become an active binding, process permit or launchd job.
use super::*;
use std::cell::Cell;
#[path="install_macos_release_parent_components.rs"]
mod global;
pub(in crate::proxy::policy::installation) use global::{Components,capture_components};
#[path="install_macos_release_parent_read_context.rs"]
mod read_context;
#[cfg_attr(target_os = "macos", allow(unused_imports))]
pub(in crate::proxy::policy::installation) use read_context::{ReadContext,capture_read_context,ParentService,ParentLauncher};
#[path="install_macos_release_parent_preparation.rs"]
mod prepared;
pub(in crate::proxy::policy::installation) use prepared::{Preparation,capture_preparation};
#[path="install_macos_release_parent_launchd.rs"]
mod discovery;
pub(in crate::proxy::policy::installation) use discovery::{Launchd,capture_launchd};
#[path="install_macos_release_parent_final_metadata.rs"]
mod final_metadata;
pub(in crate::proxy::policy::installation) use final_metadata::{FinalMetadata,capture_final_metadata,Committed};

pub(in crate::proxy::policy::installation) fn expected_jobs(view:&View,i:&Identity)->Result<(crate::proxy::service_jobs::Bundle,[u8;32])>{
    view.check(i)?;view.expected.check_binding(&i.runtime_binding)?;
    let expected=view.expected.prospective()?;
    let bundle=crate::proxy::service_jobs::Bundle::prospective(&expected,i.account.uid,i.account.gid)?;
    let source=super::super::super::digest(b"milvago.macos.service-jobs-source.v2",&[&view.expected.commitment(),expected.bytes(),i.provision_record.bytes(),i.state_record.bytes(),i.account.user_record.as_bytes(),i.account.group_record.as_bytes(),i.machine.as_bytes()]);
    view.check(i)?;view.expected.check_binding(&i.runtime_binding)?;Ok((bundle,source))
}
pub(in crate::proxy::policy::installation) struct Jobs<'a>{
    identity:&'a Identity,operation:uuid::Uuid,anchors:[[u8;32];4],budget:BootstrapBudget,
    observation:ObservationBudget,publication:runtime::PublicationBudget,observed:files::service_jobs::Observed,failed:Cell<bool>,
}
impl Jobs<'_>{
    fn anchors(view:&View)->Result<[[u8;32];4]>{Ok([view.expected.previous(),view.expected.commitment(),view.next_runtime.as_ref().ok_or_else(refused)?.witness(),view.next_bootstrap.as_ref().ok_or_else(refused)?.witness()])}
    fn time(&self)->Result<()>{self.budget.check()?;self.observation.check()?;self.publication.check()}
    fn base(&self,view:&View,guard:&impl Fn()->Result<()>)->Result<()>{
        self.time()?;
        if self.failed.get()||view.phase!=Phase::Applied||!view.jobs_started.get()||view.operation!=self.operation||Self::anchors(view)?!=self.anchors
            ||view.budget.started!=self.budget.started||view.budget.deadline!=self.budget.deadline
            ||view.observation.started.started!=self.observation.started.started||view.observation.started.deadline!=self.observation.started.deadline{return Err(refused());}
        guard()?;view.check_applied(self.identity)?;self.time()?;guard()
    }
    fn latch<T>(&self,value:Result<T>)->Result<T>{if value.is_err(){self.failed.set(true);}value}
    pub(in crate::proxy::policy::installation) fn check(&self,view:&View,guard:&impl Fn()->Result<()>)->Result<()>{
        self.latch(self.base(view,guard).and_then(|_|{self.observed.check(&self.identity.public,&self.identity.installation)?;self.base(view,guard)}))
    }
    pub(in crate::proxy::policy::installation) fn witness(&self,view:&View,guard:&impl Fn()->Result<()>)->Result<[u8;32]>{
        let result=(||{self.check(view,guard)?;let value=self.observed.witness(&self.identity.public,&self.identity.installation)?;self.check(view,guard)?;Ok(value)})();self.latch(result)
    }
    pub(in crate::proxy::policy::installation) fn close(self,view:&View,guard:&impl Fn()->Result<()>)->Result<()>{
        let checked=self.check(view,guard);let closed=self.observed.close(&self.identity.public,&self.identity.installation);
        checked.and(closed).and(view.check_applied(self.identity)).and(self.budget.check()).and(self.observation.check()).and(self.publication.check()).and(guard())
    }
}
pub(in crate::proxy::policy::installation) fn observe_jobs<'a,O:code::Observation>(view:&View,i:&'a Identity,code:&mut code::Retained<'a,O>,guard:&impl Fn()->Result<()>)->Result<Jobs<'a>>{
    if view.jobs_started.replace(true){return Err(refused());}
    guard()?;view.check_applied(i)?;code.revalidate(view,guard)?;
    let anchors=Jobs::anchors(view)?;let(bundle,source)=expected_jobs(view,i)?;
    let lease=||{view.budget.check()?;view.observation.check()?;view.publication.check()};
    let pulse=||{guard()?;lease()?;view.check_applied(i)?;code.check(view,guard)?;lease()};
    let observed=files::service_jobs::Observed::open(&i.public,&i.installation,source,bundle,view.budget,&pulse,&lease)?;
    let value=Jobs{identity:i,operation:view.operation,anchors,budget:view.budget,observation:view.observation,publication:view.publication,observed,failed:Cell::new(false)};
    let checked=code.revalidate(view,guard).and_then(|_|value.check(view,guard).map(|_|()));
    match checked{Ok(())=>Ok(value),Err(error)=>Err::<(),_>(error).and(value.close(view,guard)).and_then(|_|Err(refused()))}
}

#[derive(Clone)]
struct LayoutScope{
    operation:uuid::Uuid,previous:[u8;32],current:[u8;32],budget:BootstrapBudget,observation:ObservationBudget,publication:runtime::PublicationBudget,
    roots:[crate::macos_file_identity::PersistentIdentity;3],records:[[u8;32];4],account:Account,machine:String,
}
impl LayoutScope{
    fn capture_view(i:&Identity,view:&View,guard:&impl Fn()->Result<()>)->Result<Self>{
        // Retirement has closed the active policy. The original View still
        // owns the same enrollment, lock descriptions and clocks before Go.
        guard()?;i.check()?;view.check(i)?;
        if view.phase!=Phase::Captured{return Err(refused());}view.expected.check_binding(&i.runtime_binding)?;
        let value=Self{operation:view.operation,previous:view.expected.previous(),current:view.expected.commitment(),budget:view.budget,observation:view.observation,publication:view.publication,
            roots:view.directories,records:view.records,account:view.account,machine:view.machine.clone()};
        value.check(i,view,guard)?;i.check()?;Ok(value)
    }
    fn capture(source:&Source,operation:uuid::Uuid,expected:&runtime::SuccessorRequirements,observation:ObservationBudget,publication:runtime::PublicationBudget)->Result<Self>{
        source.check()?;expected.check_binding(&source.runtime_binding)?;observation.check()?;publication.check()?;
        if operation.is_nil()||operation==uuid::Uuid::max(){return Err(refused());}
        let i=&source.identity;
        let value=Self{operation,previous:expected.previous(),current:expected.commitment(),budget:i.operation(),observation,publication,
            roots:[i.public.directory().persistent_identity()?,i.installation.directory().persistent_identity()?,i.registration.directory().persistent_identity()?],
            records:[i.provision_record.witness(),i.key_record.witness(),i.state_record.witness(),i.origin.as_ref().ok_or_else(refused)?.witness()],account:i.account,machine:i.machine.clone()};
        source.check()?;value.time()?;Ok(value)
    }
    fn time(&self)->Result<()>{self.budget.check()?;self.observation.check()?;self.publication.check()}
    fn check(&self,i:&Identity,view:&View,guard:&dyn Fn()->Result<()>)->Result<()>{
        self.time()?;guard()?;view.check(i)?;
        if view.operation!=self.operation||view.expected.previous()!=self.previous||view.expected.commitment()!=self.current
            ||i.operation().started!=self.budget.started||i.operation().deadline!=self.budget.deadline
            ||view.observation.started.started!=self.observation.started.started||view.observation.started.deadline!=self.observation.started.deadline
            ||i.account!=self.account||i.machine!=self.machine
            ||[i.public.directory().persistent_identity()?,i.installation.directory().persistent_identity()?,i.registration.directory().persistent_identity()?]!=self.roots
            ||[i.provision_record.witness(),i.key_record.witness(),i.state_record.witness(),i.origin.as_ref().ok_or_else(refused)?.witness()]!=self.records{return Err(refused());}
        self.time()?;guard()
    }
}
pub(in crate::proxy::policy::installation) struct Layouts{
    scope:LayoutScope,profiles:files::review_profiles::Inventory,
    rows:Vec<(files::service_layout::ParentLayout,Option<crate::proxy::review_user::Identity>)>,observed:bool,failed:Cell<bool>,
}
fn layout_source(i:&Identity,release:[u8;32],runtime:&[u8],target:Option<&crate::proxy::review_user::Identity>)->[u8;32]{
    match target{
        None=>super::super::super::digest(b"milvago.macos.service-layout-source.v1",&[runtime,i.provision_record.bytes(),i.state_record.bytes(),i.account.user_record.as_bytes(),i.account.group_record.as_bytes(),i.machine.as_bytes()]),
        Some(target)=>super::super::super::digest(b"milvago.macos.review-layout-source.v2",&[&release,runtime,i.provision_record.bytes(),i.state_record.bytes(),i.account.user_record.as_bytes(),i.account.group_record.as_bytes(),i.machine.as_bytes(),&target.digest()]),
    }
}
pub(in crate::proxy::policy::installation) fn capture_layouts(source:&Source,operation:uuid::Uuid,expected:&runtime::SuccessorRequirements,observation:ObservationBudget,publication:runtime::PublicationBudget,
    observe:&impl Fn(u32)->Result<crate::proxy::review_user::Identity>,guard:&impl Fn()->Result<()>)->Result<Layouts>{
    source.check()?;guard()?;expected.check_binding(&source.runtime_binding)?;
    if operation.is_nil()||operation==uuid::Uuid::max(){return Err(refused());}
    let i=&source.identity;let budget=i.operation();let lease=||{budget.check()?;observation.check()?;publication.check()};
    let active=||{lease()?;guard()?;source.check()?;expected.check_binding(&i.runtime_binding)?;lease()};
    active()?;let profiles=files::review_profiles::Inventory::capture(&i.public,&i.installation,i.account.uid,&lease)?;
    let uids=profiles.uids().collect::<Vec<_>>();let mut targets=Vec::with_capacity(uids.len()+1);targets.push(None);
    for uid in uids{active()?;let target=observe(uid)?;if target.uid()!=uid{return Err(refused());}targets.push(Some(target));}
    let future=expected.prospective()?;let mut rows=Vec::with_capacity(targets.len());
    for target in targets{
        active()?;profiles.check(&i.public,&i.installation,&lease)?;
        if let Some(target)=&target{if observe(target.uid())?!=*target{return Err(refused());}}
        let(kind,uid,gid,identity)=target.as_ref().map_or((crate::proxy::service_layout::Kind::Service,i.account.uid,i.account.gid,None),|t|(crate::proxy::service_layout::Kind::Review,t.uid(),t.gid(),Some(t.digest())));
        let sources=[layout_source(i,expected.previous(),i.runtime_record.bytes(),target.as_ref()),layout_source(i,expected.commitment(),expected.runtime(),target.as_ref())];
        let row=files::service_layout::ParentLayout::capture(&i.public,&i.installation,kind,uid,gid,identity,sources,i.runtime_record.bytes(),&i.runtime_binding.retained(),&future,budget,&active,&lease)?;
        if let Some(target)=&target{if observe(target.uid())?!=*target{return Err(refused());}}
        rows.push((row,target));active()?;
    }
    profiles.check(&i.public,&i.installation,&lease)?;active()?;
    let scope=LayoutScope::capture(source,operation,expected,observation,publication)?;
    Ok(Layouts{scope,profiles,rows,observed:false,failed:Cell::new(false)})
}
impl Layouts{
    fn target(target:&Option<crate::proxy::review_user::Identity>,observe:&impl Fn(u32)->Result<crate::proxy::review_user::Identity>)->Result<()>{
        if let Some(target)=target{if observe(target.uid())?!=*target{return Err(refused());}}Ok(())
    }
    pub(in crate::proxy::policy::installation) fn observe<O:code::Observation>(&mut self,i:&Identity,view:&View,code:&mut code::Retained<'_,O>,users:&impl Fn(u32)->Result<crate::proxy::review_user::Identity>,guard:&impl Fn()->Result<()>)->Result<()>{
        if self.failed.replace(true)||self.observed{return Err(refused());}
        self.scope.check(i,view,guard)?;view.check_applied(i)?;code.revalidate(view,guard)?;
        let scope=&self.scope;let profiles=&self.profiles;let lease=||scope.time();
        let pulse=||{scope.check(i,view,guard)?;view.check_applied(i)?;profiles.check(&i.public,&i.installation,&lease)?;code.check(view,guard)?;lease()};
        for(row,target)in &mut self.rows{pulse()?;Self::target(target,users)?;row.observe(&i.public,&i.installation,&pulse,&lease)?;Self::target(target,users)?;pulse()?;}
        code.revalidate(view,guard)?;self.scope.check(i,view,guard)?;view.check_applied(i)?;
        self.observed=true;self.failed.set(false);self.check(i,view,users,guard)
    }
    pub(in crate::proxy::policy::installation) fn check(&self,i:&Identity,view:&View,users:&impl Fn(u32)->Result<crate::proxy::review_user::Identity>,guard:&impl Fn()->Result<()>)->Result<()>{
        if self.failed.get()||!self.observed{return Err(refused());}
        let result=(||{
            let lease=||self.scope.time();let pulse=||{self.scope.check(i,view,guard)?;view.check_applied(i)?;self.profiles.check(&i.public,&i.installation,&lease)?;lease()};
            pulse()?;for(row,target)in &self.rows{Self::target(target,users)?;row.check(&i.public,&i.installation,&pulse,&lease)?;Self::target(target,users)?;pulse()?;}pulse()
        })();if result.is_err(){self.failed.set(true);}result
    }
    pub(in crate::proxy::policy::installation) fn witness(&self,i:&Identity,view:&View,users:&impl Fn(u32)->Result<crate::proxy::review_user::Identity>,guard:&impl Fn()->Result<()>)->Result<[u8;32]>{
        let result=(||{
            self.check(i,view,users,guard)?;let lease=||self.scope.time();let pulse=||{self.scope.check(i,view,guard)?;view.check_applied(i)?;lease()};let mut values=Vec::with_capacity(self.rows.len()*32);
            for(row,target)in &self.rows{Self::target(target,users)?;values.extend_from_slice(&row.witness(&i.public,&i.installation,&pulse,&lease)?);Self::target(target,users)?;}
            self.check(i,view,users,guard)?;Ok(super::super::super::digest(b"milvago.macos.release-parent-layouts.v1",&[self.scope.operation.as_bytes(),&self.scope.previous,&self.scope.current,&values]))
        })();if result.is_err(){self.failed.set(true);}result
    }
    pub(in crate::proxy::policy::installation) fn close(self,i:&Identity,view:&View,users:&impl Fn(u32)->Result<crate::proxy::review_user::Identity>,guard:&impl Fn()->Result<()>)->Result<()>{
        let checked=self.check(i,view,users,guard);checked.and(self.scope.time()).and(view.check_applied(i)).and(guard())
    }
}
