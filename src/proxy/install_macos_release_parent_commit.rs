//! Independently reconstruct the durable choice, then observe its publication.
//! Neither a commit record nor a selected generation permits activation here.
use super::*;
type Choice=files::release_commit::Facts;
fn facts(i:&Identity,v:&View,service:[u8;32],inputs:Inputs,pair:[[u8;32];2])->Result<Choice>{
    v.check_applied(i)?;
    Ok(Choice{operation:v.operation,roots:[i.public.directory().persistent_identity()?,i.installation.directory().persistent_identity()?,i.registration.directory().persistent_identity()?],
        previous:v.expected.previous(),current:v.expected.commitment(),intent:v.intent.as_ref().ok_or_else(refused)?.witness(),fence:v.fence.as_ref().ok_or_else(refused)?.witness(),
        origin:i.origin.as_ref().ok_or_else(refused)?.witness(),original_runtime:v.old_runtime.named_witness(&i.public,files::release_runtime::RUNTIME_OLD)?,original_bootstrap:v.old_bootstrap.named_witness(&i.installation,files::release_runtime::BOOTSTRAP_OLD)?,
        runtime:v.next_runtime.as_ref().ok_or_else(refused)?.named_witness(&i.public,"runtime.json")?,bootstrap:v.next_bootstrap.as_ref().ok_or_else(refused)?.named_witness(&i.installation,"runtime-bootstrap.json")?,
        service,preparation:inputs.0,publication:inputs.1,starts:inputs.2,coordinator:pair[0],lifecycle:pair[1]})
}
pub(in crate::proxy::policy::installation) struct Committed{
    scope:LayoutScope,global:RootDirectory,plan:files::coordinator_freeze::release::ObservedPlan,
    lifecycle:files::release_lifecycle::ParentLifecycle,decision:files::release_commit::Decision,facts:Choice,inputs:Inputs,
    selected:Option<files::network_generation::VerifiedSelection>,job:Option<Record>,publication_started:bool,failed:Cell<bool>,
}
impl FinalMetadata{
    pub(in crate::proxy::policy::installation) fn commit<O:code::Observation>(self,i:&Identity,v:&View,code:&mut code::Retained<'_,O>,jobs:&Jobs<'_>,layouts:&Layouts,components:&Components,service:&ParentService<'_>,prepared:&Preparation,launchd:&Launchd,users:&impl Fn(u32)->Result<crate::proxy::review_user::Identity>,guard:&impl Fn()->Result<()>)->Result<(Committed,[u8;32])>{
        let mut decision=None;
        let checked=(||{
            if self.failed.get()||!self.observed{return Err(refused());}self.base(i,v,guard)?;code.revalidate(v,guard)?;
            let inputs=self.inputs.ok_or_else(refused)?;
            if input_witnesses(i,v,code,jobs,layouts,components,service,prepared,launchd,users,guard)?!=inputs{return Err(refused());}
            let pair=self.file_witnesses(i,v,inputs.0,inputs.1,guard)?;let facts=facts(i,v,service.witness(i,v,code,guard)?,inputs,pair)?;
            decision=Some(files::release_commit::Decision::open(&i.installation,facts.clone(),&||self.base(i,v,guard),&||self.scope.time())?);
            code.revalidate(v,guard)?;
            if input_witnesses(i,v,code,jobs,layouts,components,service,prepared,launchd,users,guard)?!=inputs{return Err(refused());}
            self.base(i,v,guard)?;Ok((inputs,facts))
        })();
        let(inputs,facts)=match checked{Ok(value)=>value,Err(error)=>return Err::<(),_>(error).and(decision.map(|d|d.close(&i.installation)).transpose().map(|_|())).and(self.close_data(i)).and_then(|_|Err(refused()))};
        let Self{scope,coordinator,lifecycle,..}=self;
        let transferred=coordinator.into_plan(i,&v.expected.prospective()?,inputs.0,inputs.1,&||{scope.check(i,v,guard)?;v.check_applied(i) });
        let(global,plan)=match transferred{Ok(value)=>value,Err(error)=>return Err::<(),_>(error).and(lifecycle.close()).and(decision.map(|d|d.close(&i.installation)).transpose().map(|_|())).and_then(|_|Err(refused()))};
        let value=Committed{scope,global,plan,lifecycle,decision:decision.ok_or_else(refused)?,facts,inputs,selected:None,job:None,publication_started:false,failed:Cell::new(false)};
        let checked=value.dependencies(i,v,code,jobs,layouts,components,service,prepared,launchd,users,guard).and_then(|_|value.files(i,v,guard));
        match checked{Ok(witness)=>Ok((value,witness)),Err(error)=>Err::<(),_>(error).and(value.close_data(i)).and_then(|_|Err(refused()))}
    }
}
impl Committed{
    fn base(&self,i:&Identity,v:&View,guard:&impl Fn()->Result<()>)->Result<()>{
        if self.failed.get(){return Err(refused());}self.scope.check(i,v,guard)?;v.check_applied(i)?;self.global.check()?;
        if self.global.is_private()||self.global.directory().persistent_identity()?!=self.plan.plan().context.directory{return Err(refused());}guard()
    }
    fn files(&self,i:&Identity,v:&View,guard:&impl Fn()->Result<()>)->Result<[u8;32]>{
        self.base(i,v,guard)?;let pair=[self.plan.witness(&i.installation)?,self.lifecycle.witness(i,&v.expected.prospective()?,&||self.base(i,v,guard))?];
        if facts(i,v,self.facts.service,self.inputs,pair)?!=self.facts||!self.decision.matches(&self.facts){return Err(refused());}
        let witness=self.decision.witness(&i.installation)?;self.base(i,v,guard)?;Ok(witness)
    }
    fn dependencies<O:code::Observation>(&self,i:&Identity,v:&View,code:&code::Retained<'_,O>,jobs:&Jobs<'_>,layouts:&Layouts,components:&Components,service:&ParentService<'_>,prepared:&Preparation,launchd:&Launchd,users:&impl Fn(u32)->Result<crate::proxy::review_user::Identity>,guard:&impl Fn()->Result<()>)->Result<()>{
        self.base(i,v,guard)?;
        if input_witnesses(i,v,code,jobs,layouts,components,service,prepared,launchd,users,guard)?!=self.inputs||service.witness(i,v,code,guard)?!=self.facts.service{return Err(refused());}self.base(i,v,guard)
    }
    pub(in crate::proxy::policy::installation) fn decision<O:code::Observation>(&self,i:&Identity,v:&View,code:&code::Retained<'_,O>,jobs:&Jobs<'_>,layouts:&Layouts,components:&Components,service:&ParentService<'_>,prepared:&Preparation,launchd:&Launchd,users:&impl Fn(u32)->Result<crate::proxy::review_user::Identity>,guard:&impl Fn()->Result<()>)->Result<[u8;32]>{
        let result=(||{self.dependencies(i,v,code,jobs,layouts,components,service,prepared,launchd,users,guard)?;let value=self.files(i,v,guard)?;self.dependencies(i,v,code,jobs,layouts,components,service,prepared,launchd,users,guard)?;Ok(value)})();if result.is_err(){self.failed.set(true);}result
    }
    fn published_files(&self,i:&Identity,v:&View,guard:&impl Fn()->Result<()>)->Result<[u8;32]>{
        let decision=self.files(i,v,guard)?;let selected=self.selected.as_ref().ok_or_else(refused)?;let job=self.job.as_ref().ok_or_else(refused)?;
        if !self.publication_started||self.global.has_entry(crate::proxy::service_jobs::CoordinatorJob::names().0)?
            ||serde_json::to_vec(selected.plan())?!=serde_json::to_vec(self.plan.plan())?{return Err(refused());}
        selected.check_file(&i.installation,&self.global,job)?;self.base(i,v,guard)?;
        Ok(crate::proxy::policy::digest(b"milvago.macos.decided-coordinator-publication.v1",&[&decision,&selected.witness()]))
    }
    pub(in crate::proxy::policy::installation) fn observe_publication<O:code::Observation>(&mut self,i:&Identity,v:&View,code:&mut code::Retained<'_,O>,jobs:&Jobs<'_>,layouts:&Layouts,components:&Components,service:&ParentService<'_>,prepared:&Preparation,launchd:&Launchd,users:&impl Fn(u32)->Result<crate::proxy::review_user::Identity>,guard:&impl Fn()->Result<()>)->Result<[u8;32]>{
        if self.failed.get()||self.publication_started{self.failed.set(true);return Err(refused());}self.publication_started=true;
        let result=(||{
            code.revalidate(v,guard)?;self.dependencies(i,v,code,jobs,layouts,components,service,prepared,launchd,users,guard)?;self.files(i,v,guard)?;
            self.selected=Some(files::network_generation::VerifiedSelection::open(&i.installation)?);
            self.job=Some(self.global.record_exact(crate::proxy::service_jobs::CoordinatorJob::names().1,crate::proxy::service_jobs::LIMIT,0o644)?);
            let value=self.published_files(i,v,guard)?;code.revalidate(v,guard)?;self.dependencies(i,v,code,jobs,layouts,components,service,prepared,launchd,users,guard)?;
            if self.published_files(i,v,guard)?!=value{return Err(refused());}Ok(value)
        })();if result.is_err(){self.failed.set(true);}result
    }
    pub(in crate::proxy::policy::installation) fn published<O:code::Observation>(&self,i:&Identity,v:&View,code:&code::Retained<'_,O>,jobs:&Jobs<'_>,layouts:&Layouts,components:&Components,service:&ParentService<'_>,prepared:&Preparation,launchd:&Launchd,users:&impl Fn(u32)->Result<crate::proxy::review_user::Identity>,guard:&impl Fn()->Result<()>)->Result<[u8;32]>{
        let result=(||{self.dependencies(i,v,code,jobs,layouts,components,service,prepared,launchd,users,guard)?;let value=self.published_files(i,v,guard)?;self.dependencies(i,v,code,jobs,layouts,components,service,prepared,launchd,users,guard)?;if self.published_files(i,v,guard)?!=value{return Err(refused());}Ok(value)})();if result.is_err(){self.failed.set(true);}result
    }
    fn close_data(self,i:&Identity)->Result<()>{
        let selected=self.selected.map(files::network_generation::VerifiedSelection::close).transpose().map(|_|());let job=self.job.map(Record::close).transpose().map(|_|());
        selected.and(job).and(self.decision.close(&i.installation)).and(self.plan.close(&i.installation)).and(self.lifecycle.close()).and(self.global.close()).and(self.scope.time())
    }
    pub(in crate::proxy::policy::installation) fn close<O:code::Observation>(self,i:&Identity,v:&View,code:&code::Retained<'_,O>,jobs:&Jobs<'_>,layouts:&Layouts,components:&Components,service:&ParentService<'_>,prepared:&Preparation,launchd:&Launchd,users:&impl Fn(u32)->Result<crate::proxy::review_user::Identity>,guard:&impl Fn()->Result<()>)->Result<()>{
        let checked=if self.publication_started{self.published(i,v,code,jobs,layouts,components,service,prepared,launchd,users,guard)}else{self.decision(i,v,code,jobs,layouts,components,service,prepared,launchd,users,guard)}.map(|_|());
        let scope=self.scope.clone();let closed=self.close_data(i);checked.and(closed).and(scope.check(i,v,guard)).and(guard())
    }
}
