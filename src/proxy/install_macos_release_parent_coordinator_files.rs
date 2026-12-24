//! Original frozen coordinator retained for independent prepublication checks.
//! Neither this data reader nor the stored plan can select a generation.
use super::*;
pub(in crate::proxy::policy::installation) struct ParentCoordinator{
    global:RootDirectory,journal:Journal,edge:super::super::super::network_generation::ReleaseEdge,
    seed:discovery_quota::RetainedSeed,current:[u8;32],started:BootstrapBudget,publication:runtime::PublicationBudget,
    plan:Option<ObservedPlan>,attempted:bool,
}
impl ParentCoordinator{
    pub(in crate::proxy::policy::installation) fn capture(i:&Identity,global:RootDirectory,operation:uuid::Uuid,future:&runtime::ProspectiveRuntime<'_>,publication:runtime::PublicationBudget,guard:&dyn Fn()->Result<()>)->Result<Self>{
        guard()?;i.check()?;publication.check()?;let(previous,current)=future.release_pair()?;
        if i.installation.has_entry(PLAN)?||previous!=i.runtime_binding.release_commitment(){return Err(refused());}
        let journal=capture_frozen(i,&global,guard)?;let(edge,_)=capture_edge(i,previous,current,&journal,&global,operation)?;
        let seed=discovery_quota::RetainedSeed::capture(i)?;
        let value=Self{global,journal,edge,seed,current,started:i.operation(),publication,plan:None,attempted:false};value.original(i,guard)?;i.check()?;guard()?;Ok(value)
    }
    fn original(&self,i:&Identity,guard:&dyn Fn()->Result<()>)->Result<()>{
        guard()?;self.started.check()?;self.publication.check()?;self.global.check()?;
        if self.global.private||Node::of_file(&self.global.file)?!=self.edge.previous.directory{return Err(refused());}
        for name in [CoordinatorJob::names().0,CoordinatorJob::names().1]{if self.global.has_entry(name)?{return Err(refused());}}
        self.journal.check_frozen_data(&i.installation)?;self.started.check()?;self.publication.check()?;guard()
    }
    fn expected(&self,i:&Identity,future:&runtime::ProspectiveRuntime<'_>,preparation:[u8;32],publication:[[u8;32];2])->Result<(network_job::Context,Pins)>{
        let(previous,current)=future.release_pair()?;
        if previous!=self.edge.previous.release||current!=self.current||previous!=i.runtime_binding.release_commitment(){return Err(refused());}
        let lifecycle=network_lifecycle::Context::prospective(i,future)?;let pins=future.lifecycle_pins(lifecycle.digest())?;
        let context=network_job::Context{installation:lifecycle.digest(),release:current,preparation,publication,job:CoordinatorJob::new(&pins)?.commitment(),directory:self.edge.previous.directory};Ok((context,pins))
    }
    pub(in crate::proxy::policy::installation) fn observe(&mut self,i:&Identity,future:&runtime::ProspectiveRuntime<'_>,preparation:[u8;32],publication:[[u8;32];2],guard:&dyn Fn()->Result<()>)->Result<()>{
        if self.attempted{return Err(refused());}self.attempted=true;self.original(i,guard)?;
        self.plan=Some(ObservedPlan::open(&i.installation,self.edge.operation,self.edge.previous.release,self.current,guard,&||{self.started.check()?;self.publication.check()})?);
        self.witness(i,future,preparation,publication,guard).map(|_|())
    }
    pub(in crate::proxy::policy::installation) fn witness(&self,i:&Identity,future:&runtime::ProspectiveRuntime<'_>,preparation:[u8;32],publication:[[u8;32];2],guard:&dyn Fn()->Result<()>)->Result<[u8;32]>{
        self.original(i,guard)?;let plan=self.plan.as_ref().ok_or_else(refused)?;plan.check(&i.installation)?;
        let(context,pins)=self.expected(i,future,preparation,publication)?;
        self.journal.validate_target_data(&i.installation,plan.plan(),&context,&pins,Some(&self.edge),&|initial,id|self.seed.check_initialization(initial,id),guard)?;
        let witness=plan.witness(&i.installation)?;self.original(i,guard)?;Ok(witness)
    }
    pub(in crate::proxy::policy::installation) fn into_plan(self,i:&Identity,future:&runtime::ProspectiveRuntime<'_>,preparation:[u8;32],publication:[[u8;32];2],guard:&dyn Fn()->Result<()>)->Result<(RootDirectory,ObservedPlan)>{
        let checked=self.witness(i,future,preparation,publication,guard).map(|_|());
        let Self{global,journal,plan,started,publication,..}=self;
        let closed=journal.close();let result=checked.and(closed).and(started.check()).and(publication.check()).and(guard());
        match result{
            Ok(())=>Ok((global,plan.ok_or_else(refused)?)),
            Err(error)=>Err::<(),_>(error).and(plan.map(|p|p.close(&i.installation)).transpose().map(|_|())).and(global.close()).and_then(|_|Err(refused())),
        }
    }
    pub(in crate::proxy::policy::installation) fn close(self,i:&Identity)->Result<()>{
        let plan=self.plan.map(|p|p.close(&i.installation)).transpose().map(|_|());
        plan.and(self.journal.close()).and(self.global.close()).and(self.started.check()).and(self.publication.check())
    }
}
