//! Owned replacement publication. Startup must keep Current until its last
//! observer and close state/entry locks before bootstrapping the new service.
use super::*;
use super::super::{coordinator_freeze,network_job};
#[path="install_macos_pending_generation.rs"]
mod pending;
pub(in crate::proxy::policy::installation) use pending::{PendingPublication,PendingHead};

pub(in crate::proxy::policy::installation) struct PreparedGeneration<'a>{
    published:network_job::Published,current:discovery_quota::Recovery<'a>,
    pure:Box<dyn Fn()->Result<()>+'a>,
}
impl<'a> PreparedGeneration<'a>{
    pub(in crate::proxy::policy::installation) fn check(&self,root:&RootDirectory,global:&RootDirectory)->Result<()>{
        (self.pure)()?;self.current.check(root)?;self.published.check(root,global)?;self.current.check(root)?;(self.pure)()
    }
    pub(in crate::proxy::policy::installation) fn into_parts(self)->(network_job::Published,discovery_quota::Recovery<'a>,Box<dyn Fn()->Result<()>+'a>){(self.published,self.current,self.pure)}
    pub(in crate::proxy::policy::installation) fn finish(self,root:&RootDirectory,global:&RootDirectory)->Result<network_job::Published>{
        self.check(root,global)?;self.current.finish(root)?;self.published.check(root,global)?;(self.pure)()?;Ok(self.published)
    }
}

// The already selected publication is retained from admission to handoff. No
// new Plan, freeze, UUID or global-file publication is performed on this path.
pub(in crate::proxy::policy::installation) fn resume_selected<'a>(identity:&super::super::super::Identity,global:&RootDirectory,
    selected:VerifiedSelection,journal:&coordinator_freeze::Journal,clock:&'a impl discovery_quota::Clock,
    lease:&impl Fn()->Result<()>,pure:impl Fn()->Result<()>+'a)->Result<PreparedGeneration<'a>>{
    let root=&identity.installation;lease()?;selected.check(root)?;
    if selected.selection_witness().is_none(){return Err(refused());}
    journal.validate_successor(identity,selected.plan())?;
    let file=global.record_exact(crate::proxy::service_jobs::CoordinatorJob::names().1,crate::proxy::service_jobs::LIMIT,0o644)?;
    selected.check_file(root,global,&file)?;
    let source=||{lease()?;identity.check()?;journal.check_frozen_data(root)?;selected.check_file(root,global,&file)?;pure()};
    journal.make_durable(root,&source,&pure)?;
    source()?;file.durable(global)?;source()?;pure()?;
    selected.make_durable(root,&source,&pure)?;
    let current=selected.quota().recover(identity,clock,&source,&||selected.check_file(root,global,&file),&pure)?;
    source()?;current.check(root)?;
    let published=network_job::Published::from_generation(root,global,selected,file)?;
    lease()?;journal.check_frozen_data(root)?;published.check(root,global)?;current.check(root)?;pure()?;
    Ok(PreparedGeneration{published,current,pure:Box::new(pure)})
}

pub(in crate::proxy::policy::installation) fn publish_successor<'a>(identity:&super::super::super::Identity,global:&RootDirectory,
    journal:&mut coordinator_freeze::Journal,plan:Plan,clock:&'a impl discovery_quota::Clock,
    lease:&impl Fn()->Result<()>,pure:impl Fn()->Result<()>+'a)->Result<PreparedGeneration<'a>>{
    publish_for(coordinator_freeze::Target::Same(identity),global,journal,plan,clock,lease,pure)
}

pub(in crate::proxy::policy::installation) fn publish_release_successor<'a>(current:coordinator_freeze::release::Current<'_>,global:&RootDirectory,
    journal:&mut coordinator_freeze::Journal,plan:Plan,clock:&'a impl discovery_quota::Clock,
    lease:&impl Fn()->Result<()>,pure:impl Fn()->Result<()>+'a)->Result<PreparedGeneration<'a>>{
    publish_for(coordinator_freeze::Target::Release(current),global,journal,plan,clock,lease,pure)
}
fn publish_for<'a>(target:coordinator_freeze::Target<'_>,global:&RootDirectory,
    journal:&mut coordinator_freeze::Journal,plan:Plan,clock:&'a impl discovery_quota::Clock,
    lease:&impl Fn()->Result<()>,pure:impl Fn()->Result<()>+'a)->Result<PreparedGeneration<'a>>{
    let identity=target.identity();let root=&identity.installation;target.validate(journal,&plan)?;lease()?;
    if root.has_entry(REQUEST)?||root.has_entry(CURRENT_STAGE)?{return Err(refused());}
    let(stage_name,final_name)=crate::proxy::service_jobs::CoordinatorJob::names();
    if global.has_entry(stage_name)?||global.has_entry(final_name)?{return Err(refused());}
    let source=||{lease()?;target.check_release()?;identity.check()?;journal.check_frozen_data(root)?;pure()};
    let store=if root.has_entry(STORE)?{Store::open(root)?}else{Store::create(root,&source,&pure)?};
    let stage=Staging::begin(root,store,plan.clone(),&source,&pure)?;
    #[cfg(test)]fault(Fault::GenerationPlanned)?;
    let quota=match &plan.quota{
        QuotaPlan::Existing{..}=>plan.open_quota(root)?,
        QuotaPlan::Initialize{initialization,legacy,freeze}=>{
            let seed=discovery_quota::Seed::capture(identity)?;
            let may_initialize=||->Result<bool>{stage.check(root)?;source()?;let absent=!global.has_entry(stage_name)?&&!global.has_entry(final_name)?;pure()?;Ok(absent)};
            network_quota::QuotaOrigin::initialize(root,&seed,initialization,*legacy,*freeze,plan.context.installation,&may_initialize,&||{source()?;stage.check(root)?;pure()})?
        },
    };
    let current=quota.recover(identity,clock,&source,&||stage.check(root),&pure)?;
    let guard=||{source()?;current.check(root)?;quota.check(root)?;pure()};
    #[cfg(test)]fault(Fault::GenerationQuotaReady)?;
    let job=crate::proxy::service_jobs::CoordinatorJob::new(&plan.pins)?;
    let file=network_job::entry(global,&job,&||{guard()?;stage.check(root)?;pure()})?;
    #[cfg(test)]fault(Fault::GenerationJobCreated)?;
    let mut candidate=stage.prepare(root,global,&file,&quota,&guard,&pure)?;
    #[cfg(test)]fault(Fault::GenerationPrepared)?;
    let file=network_job::promote(global,file,&||{guard()?;candidate.check_records(root,&quota)?;pure()},&pure)?;
    #[cfg(test)]fault(Fault::GenerationPromoted)?;
    candidate.published(root,global,&file,&quota,&guard,&pure)?;
    #[cfg(test)]fault(Fault::GenerationPublished)?;
    // The mutable journal owns the old Head. The external guard intentionally
    // excludes it; select_retired combines both after every observer callback.
    let selected=candidate.select_retired_target(target,global,&file,&quota,journal,None,&||{lease()?;target.check_release()?;identity.check()?;current.check(root)?;quota.check(root)?;pure()},&pure)?;
    let published=network_job::Published::from_generation(root,global,selected,file)?;
    lease()?;identity.check()?;journal.check_frozen_data(root)?;current.check(root)?;published.check(root,global)?;
    quota.close()?;current.check(root)?;pure()?;
    Ok(PreparedGeneration{published,current,pure:Box::new(pure)})
}
