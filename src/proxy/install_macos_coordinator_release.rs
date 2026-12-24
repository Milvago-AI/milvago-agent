//! Retained, signed cross-release coordinator admission. Parsed history edges
//! cannot construct these objects or authorize publication/startup.
use super::*;
use super::super::super::{Identity,BootstrapBudget,runtime,preparation,preflight::release::bound::Observation};
use super::super::{release_preparation,release_start,service_launchd as global_files};
use crate::proxy::policy::installation::{network_lifecycle,network_coordinator,service_launchd as launchd_source};
#[path="install_macos_coordinator_release_plan.rs"]
mod plan_record;
pub(in crate::proxy::policy::installation) use plan_record::{NAME as PLAN,ObservedPlan};
#[path="install_macos_release_parent_coordinator_files.rs"]
mod parent_read;
pub(in crate::proxy::policy::installation) use parent_read::ParentCoordinator;
#[path="install_macos_release_recovery_coordinator_files.rs"]
mod recovered;
pub(in crate::proxy::policy::installation) use recovered::RecoveredCoordinator;

fn basis(i:&Identity)->Result<[u8;32]>{
    i.check()?;
    Ok(crate::proxy::policy::digest(b"milvago.macos.coordinator-release-basis.v1",&[
        &serde_json::to_vec(&(Node::of_file(&i.public.file)?,Node::of_file(&i.installation.file)?,Node::of_file(&i.registration.file)?))?,
        &i.provision_record.witness(),&i.key_record.witness(),&i.state_record.witness(),
        &i.origin.as_ref().ok_or_else(refused)?.witness(),i.account.user_record.as_bytes(),i.account.group_record.as_bytes(),i.machine.as_bytes(),
    ]))
}
fn capture_edge(i:&Identity,previous_release:[u8;32],current:[u8;32],journal:&Journal,global:&RootDirectory,operation:uuid::Uuid)->Result<(super::super::network_generation::ReleaseEdge,[u8;32])>{
    i.check()?;journal.require_observed(&i.installation,global)?;
    if !uuid(operation)||previous_release!=i.runtime_binding.release_commitment()||!digest(current)||current==previous_release{return Err(refused());}
    let context=network_lifecycle::Context::capture(i)?;let pins=network_coordinator::pins(&i.runtime_binding.lifecycle_peers()?,context)?;
    let prepared=preparation::RetirementEvidence::capture(i)?.ok_or_else(refused)?;let bundle=i.runtime_binding.service_jobs_data()?;
    let publication=global_files::reopen_origin(&i.public,&i.installation,global,launchd_source::stamp(i),prepared.witness(),&bundle)?;
    let previous=journal.origin.context.clone();
    let expected=network_job::Context{installation:context.digest(),release:previous_release,preparation:prepared.witness(),publication:publication.witnesses(),job:journal.origin.job.commitment(),directory:Node::of_file(&global.file)?};
    let checked=if previous==expected{prepared.check(i).and(publication.check(&i.public,&i.installation,global,&bundle))}else{Err(refused())};
    let closed=prepared.close().and(publication.close());checked.and(closed)?;let basis=basis(i)?;
    let lineage=crate::proxy::policy::digest(b"milvago.macos.coordinator-release-edge.v1",&[operation.as_bytes(),&basis,&previous_release,&current,&serde_json::to_vec(&previous)?,&serde_json::to_vec(&pins)?]);
    i.check()?;Ok((super::super::network_generation::ReleaseEdge{operation,previous,pins,lineage},basis))
}
fn capture_frozen(i:&Identity,global:&RootDirectory,guard:&dyn Fn()->Result<()>)->Result<Journal>{
    guard()?;i.check()?;let context=network_lifecycle::Context::capture(i)?;let pins=network_coordinator::pins(&i.runtime_binding.lifecycle_peers()?,context)?;
    let prepared=preparation::RetirementEvidence::capture(i)?.ok_or_else(refused)?;let bundle=i.runtime_binding.service_jobs_data()?;
    let publication=global_files::reopen_origin(&i.public,&i.installation,global,launchd_source::stamp(i),prepared.witness(),&bundle)?;
    let expected=network_job::Context{installation:context.digest(),release:i.runtime_binding.release_commitment(),preparation:prepared.witness(),publication:publication.witnesses(),job:CoordinatorJob::new(&pins)?.commitment(),directory:Node::of_file(&global.file)?};
    let seed=discovery_quota::Seed::capture(i)?;let origin=Origin::open(&i.installation,global,expected,&pins,&seed)?;
    if !origin.private||!origin.scope(&i.installation).has_entry(FENCE)?||!origin.scope(&i.installation).has_entry(DONE)?{return Err(refused());}
    let journal=Journal::begin(&i.installation,global,origin,&||guard())?;journal.require_observed(&i.installation,global)?;
    prepared.check(i)?;publication.check(&i.public,&i.installation,global,&bundle)?;prepared.close().and(publication.close())?;i.check()?;guard()?;Ok(journal)
}
struct Permit{
    edge:super::super::network_generation::ReleaseEdge,current:[u8;32],basis:[u8;32],started:BootstrapBudget,publication:runtime::PublicationBudget,
}
impl Permit{
    fn capture(i:&Identity,replacement:&runtime::Replacement,publication_budget:runtime::PublicationBudget,journal:&Journal,global:&RootDirectory,operation:uuid::Uuid)->Result<Self>{
        i.check()?;replacement.check()?;publication_budget.check()?;
        let(edge,basis)=capture_edge(i,replacement.previous(),replacement.commitment(),journal,global,operation)?;
        let value=Self{edge,current:replacement.commitment(),basis,started:i.operation(),publication:publication_budget};
        i.check()?;replacement.check()?;value.started.check()?;Ok(value)
    }
    fn check_current(&self,i:&Identity)->Result<()>{
        self.started.check()?;self.publication.check()?;i.check()?;
        if i.runtime_binding.release_commitment()!=self.current||basis(i)?!=self.basis{return Err(refused());}
        self.started.check()
    }
}

#[derive(Clone,Copy)]
pub(in crate::proxy::policy::installation) struct Current<'a>{
    identity:&'a Identity,permit:&'a Permit,observation:&'a Observation,
    preparation:&'a release_preparation::Replacement,publication:&'a global_files::release::Replacement,starts:&'a release_start::Archive,
}
impl Current<'_>{
    pub(super) fn identity(&self)->&Identity{self.identity}
    fn expected(&self)->Result<(network_job::Context,Pins,super::super::network_generation::ReleaseEdge)>{
        let i=self.identity;self.permit.check_current(i)?;
        let lease=||i.operation().check();self.observation.check(i,&lease)?;
        let preparation=self.preparation.witness(i,self.observation,&lease)?;
        let publication=self.publication.witnesses(i,self.observation,self.preparation,&lease)?;
        self.starts.witness(&i.installation,&lease)?;
        let lifecycle=network_lifecycle::Context::capture(i)?;
        let pins=network_coordinator::pins(&i.runtime_binding.lifecycle_peers()?,lifecycle)?;
        let context=network_job::Context{installation:lifecycle.digest(),release:self.permit.current,preparation,publication,
            job:CoordinatorJob::new(&pins)?.commitment(),directory:self.permit.edge.previous.directory};
        self.permit.check_current(i)?;self.observation.check(i,&lease)?;lease()?;
        Ok((context,pins,self.permit.edge.clone()))
    }
    pub(super) fn validate(&self,journal:&Journal,plan:&super::super::network_generation::Plan)->Result<()>{
        journal.check_frozen_data(&self.identity.installation)?;
        if journal.origin.context!=self.permit.edge.previous{return Err(refused());}
        let(context,pins,edge)=self.expected()?;
        journal.validate_target(self.identity,plan,&context,&pins,Some(&edge))
    }
    pub(super) fn check(&self)->Result<()>{self.expected().map(|_|())}
}

pub(in crate::proxy::policy::installation) struct Retained{
    global:RootDirectory,lock:network_job::Lock,entry:network_job::Lock,journal:Journal,permit:Permit,
    plan:Option<ObservedPlan>,plan_started:bool,publication_started:bool,
}
pub(in crate::proxy::policy::installation) fn present(root:&RootDirectory,global:&RootDirectory)->Result<bool>{
    root.check()?;global.check()?;
    if super::super::network_generation::namespace_present(root)?{return Ok(true);}
    for name in [PLAN,"network-job.intent.json","network-job.prepared.json","network-job.published.json","network-start.intent.json","network-start.accepted.json","network-start.ready.json","network-start.epoch.json",FENCE,STOP,ACCEPTED,DONE,ARCHIVE]{
        if root.has_entry(name)?{return Ok(true);}
    }
    for name in [CoordinatorJob::names().0,CoordinatorJob::names().1]{if global.has_entry(name)?{return Ok(true);}}
    Ok(false)
}
impl Retained{
    pub(in crate::proxy::policy::installation) fn capture(i:&Identity,replacement:&runtime::Replacement,publication_budget:runtime::PublicationBudget,global:RootDirectory,operation:uuid::Uuid,guard:&dyn Fn()->Result<()>,lease:&dyn Fn()->Result<()>)->Result<Self>{
        guard()?;i.check()?;replacement.check()?;publication_budget.check()?;lease()?;
        if i.installation.has_entry(PLAN)?{return Err(refused());}
        let checked=||{guard()?;i.check()?;replacement.check()?;publication_budget.check()?;lease()};
        let lock=network_job::Lock::acquire_metadata(&i.installation,&checked)?;
        let entry=network_job::Lock::acquire_existing_entry(&i.installation,&checked)?;
        // Capture never creates a freeze journal or withdraws a live file.
        // Actual native retirement and process absence belong to the caller.
        let journal=capture_frozen(i,&global,&checked)?;
        let permit=Permit::capture(i,replacement,publication_budget,&journal,&global,operation)?;
        let value=Self{global,lock,entry,journal,permit,plan:None,plan_started:false,publication_started:false};value.check(&i.installation)?;checked()?;Ok(value)
    }
    pub(in crate::proxy::policy::installation) fn check(&self,root:&RootDirectory)->Result<()>{
        self.permit.started.check()?;self.permit.publication.check()?;self.global.check()?;self.lock.check(root)?;self.entry.check(root)?;
        self.journal.check_frozen_data(root)?;
        if let Some(plan)=&self.plan{plan.check(root)?;}else if !self.plan_started&&root.has_entry(PLAN)?{return Err(refused());}
        self.permit.started.check()
    }
    pub(in crate::proxy::policy::installation) fn rollback_allowed(&self)->bool{!self.publication_started}
    pub(in crate::proxy::policy::installation) fn check_publication(&self,i:&Identity,value:&network_job::Published)->Result<()>{
        self.check(&i.installation)?;value.check(&i.installation,&self.global)?;value.release_quota(i,&self.global)?;
        self.check(&i.installation)
    }
    fn current<'a>(&'a self,i:&'a Identity,observation:&'a Observation,preparation:&'a release_preparation::Replacement,publication:&'a global_files::release::Replacement,starts:&'a release_start::Archive)->Current<'a>{
        Current{identity:i,permit:&self.permit,observation,preparation,publication,starts}
    }
    pub(in crate::proxy::policy::installation) fn prepare(&mut self,i:&Identity,observation:&Observation,preparation:&release_preparation::Replacement,publication:&global_files::release::Replacement,starts:&release_start::Archive,guard:&dyn Fn()->Result<()>,lease:&dyn Fn()->Result<()>)->Result<()>{
        if self.plan_started||self.publication_started{return Err(refused());}self.plan_started=true;
        self.check(&i.installation)?;guard()?;lease()?;
        let current=self.current(i,observation,preparation,publication,starts);
        let(context,pins,edge)=current.expected()?;
        let plan=self.journal.plan_for(i,&self.global,context,pins,Some(edge))?;
        current.validate(&self.journal,&plan)?;guard()?;lease()?;self.check(&i.installation)?;
        self.plan=Some(ObservedPlan::create(&i.installation,self.permit.edge.operation,self.permit.edge.previous.release,self.permit.current,plan,guard,lease)?);
        self.plan.as_ref().ok_or_else(refused)?.durable(&i.installation)?;
        self.check(&i.installation)?;guard()?;lease()?;self.check(&i.installation)
    }
    pub(in crate::proxy::policy::installation) fn witness(&self,i:&Identity,observation:&Observation,preparation:&release_preparation::Replacement,publication:&global_files::release::Replacement,starts:&release_start::Archive,lease:&dyn Fn()->Result<()>)->Result<[u8;32]>{
        self.check(&i.installation)?;let plan=self.plan.as_ref().ok_or_else(refused)?;
        self.current(i,observation,preparation,publication,starts).validate(&self.journal,plan.plan())?;
        let result=plan.witness(&i.installation)?;
        lease()?;self.check(&i.installation)?;Ok(result)
    }
    // Publication selects an immutable successor and is a forward-only phase.
    // The native caller must durably decide commit before entering this path.
    pub(in crate::proxy::policy::installation) fn publish_decided(&mut self,i:&Identity,observation:&Observation,preparation:&release_preparation::Replacement,publication:&global_files::release::Replacement,starts:&release_start::Archive,
        decision:&super::super::release_commit::Decision,facts:&super::super::release_commit::Facts,
        clock:&impl discovery_quota::Clock,guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>)->Result<network_job::Published>{
        guard()?;lease()?;decision.check(&i.installation)?;
        if !decision.matches(facts)||facts.operation!=self.permit.edge.operation||facts.previous!=self.permit.edge.previous.release
            ||facts.current!=self.permit.current||facts.roots!=super::super::release_commit::roots(i)?
            ||facts.coordinator!=self.witness(i,observation,preparation,publication,starts,lease)?{return Err(refused());}
        let checked=||{guard()?;decision.check(&i.installation)?;if !decision.matches(facts){return Err(refused());}i.check()?;lease()};
        let value=self.publish_inner(i,observation,preparation,publication,starts,clock,&checked,lease)?;
        let result=self.check_publication(i,&value).and_then(|_|checked());
        match result{Ok(())=>Ok(value),Err(error)=>Err::<(),_>(error).and(value.close()).and_then(|_|Err(refused()))}
    }
    #[cfg(test)]
    pub(in crate::proxy::policy::installation) fn publish(&mut self,i:&Identity,observation:&Observation,preparation:&release_preparation::Replacement,publication:&global_files::release::Replacement,starts:&release_start::Archive,
        clock:&impl discovery_quota::Clock,guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>)->Result<network_job::Published>{
        self.publish_inner(i,observation,preparation,publication,starts,clock,guard,lease)
    }
    fn publish_inner(&mut self,i:&Identity,observation:&Observation,preparation:&release_preparation::Replacement,publication:&global_files::release::Replacement,starts:&release_start::Archive,
        clock:&impl discovery_quota::Clock,guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>)->Result<network_job::Published>{
        if self.publication_started{return Err(refused());}
        let retained_plan=self.plan.as_ref().ok_or_else(refused)?;
        let plan=retained_plan.plan().clone();self.check(&i.installation)?;guard()?;lease()?;
        let current=Current{identity:i,permit:&self.permit,observation,preparation,publication,starts};current.validate(&self.journal,&plan)?;
        self.publication_started=true;
        let lock=&self.lock;let entry=&self.entry;
        let checked=||{guard()?;lease()?;retained_plan.check(&i.installation)?;lock.check(&i.installation)?;entry.check(&i.installation)?;i.operation().check()?;retained_plan.check(&i.installation)};
        let prepared=super::super::network_generation::publish_release_successor(current,&self.global,&mut self.journal,plan,clock,&checked,||lease())?;
        let value=prepared.finish(&i.installation,&self.global)?;
        self.check(&i.installation)?;checked()?;value.check(&i.installation,&self.global)?;lease()?;Ok(value)
    }
    pub(in crate::proxy::policy::installation) fn close(self,root:&RootDirectory)->Result<()>{
        let checked=self.check(root);let plan=self.plan.map(|p|p.close(root)).transpose().map(|_|());
        checked.and(plan).and(self.journal.close()).and(self.entry.close()).and(self.lock.close()).and(self.global.close()).and(self.permit.started.check())
    }
    #[cfg(test)]
    pub(in crate::proxy::policy::installation) fn fixture_plan(&self)->Result<super::super::network_generation::Plan>{self.plan.as_ref().map(|p|p.plan().clone()).ok_or_else(refused)}
    #[cfg(test)]
    pub(in crate::proxy::policy::installation) fn fixture_validate(&self,i:&Identity,observation:&Observation,preparation:&release_preparation::Replacement,publication:&global_files::release::Replacement,starts:&release_start::Archive,plan:&super::super::network_generation::Plan,ordinary:bool)->Result<()>{
        if ordinary{self.journal.validate_successor(i,plan)}else{self.current(i,observation,preparation,publication,starts).validate(&self.journal,plan)}
    }
}
