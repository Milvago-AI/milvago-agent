//! Independent fixed discovery publication and old-start archive observation.
//! Completion remains data under the fence, never permission to bootstrap jobs.
use super::*;
pub(in crate::proxy::policy::installation) struct Launchd{
    scope:LayoutScope,plan:files::service_launchd::release::ParentPublication,preparation:Option<[u8;32]>,failed:Cell<bool>,
}
pub(in crate::proxy::policy::installation) fn capture_launchd(source:&Source,global:RootDirectory,operation:uuid::Uuid,expected:&runtime::SuccessorRequirements,observation:ObservationBudget,publication:runtime::PublicationBudget,guard:&impl Fn()->Result<()>)->Result<Launchd>{
    let scope=LayoutScope::capture(source,operation,expected,observation,publication)?;
    let plan=files::service_launchd::release::ParentPublication::capture(source,global,operation,&||{scope.time()?;source.check()?;guard()})?;
    source.check()?;scope.time()?;guard()?;Ok(Launchd{scope,plan,preparation:None,failed:Cell::new(false)})
}
impl Launchd{
    // Return actual held-file witnesses, not a substitute for current code,
    // service or preparation proofs. Composite readers retain those checks.
    pub(in crate::proxy::policy::installation) fn file_witnesses(&self,i:&Identity,view:&View,guard:&impl Fn()->Result<()>)->Result<([u8;32],[[u8;32];2],[u8;32])>{
        if self.failed.get(){return Err(refused());}
        let result=(||{self.base(i,view,guard)?;let preparation=self.preparation.ok_or_else(refused)?;
            let(publication,archive)=self.plan.witnesses(i,&view.expected.prospective()?,preparation,&||self.base(i,view,guard))?;self.base(i,view,guard)?;Ok((preparation,publication,archive))
        })();if result.is_err(){self.failed.set(true);}result
    }
    fn base(&self,i:&Identity,view:&View,guard:&impl Fn()->Result<()>)->Result<()>{self.scope.check(i,view,guard)?;view.check_applied(i)?;self.scope.time()?;guard()}
    pub(in crate::proxy::policy::installation) fn observe<O:code::Observation>(&mut self,i:&Identity,view:&View,code:&mut code::Retained<'_,O>,jobs:&Jobs<'_>,layouts:&Layouts,global:&Components,service:&ParentService<'_>,prepared:&Preparation,users:&impl Fn(u32)->Result<crate::proxy::review_user::Identity>,guard:&impl Fn()->Result<()>)->Result<()>{
        if self.failed.replace(true)||self.preparation.is_some()||view.launchd_started.replace(true){return Err(refused());}
        self.base(i,view,guard)?;code.revalidate(view,guard)?;
        let witness=prepared.witness(i,view,code,jobs,layouts,global,service,users,guard)?;
        let scope=&self.scope;
        self.plan.observe(i,&view.expected.prospective()?,witness,&||{scope.check(i,view,guard)?;view.check_applied(i)?;scope.time()?;guard()})?;
        code.revalidate(view,guard)?;self.preparation=Some(witness);self.failed.set(false);
        self.check(i,view,code,jobs,layouts,global,service,prepared,users,guard)
    }
    pub(in crate::proxy::policy::installation) fn check<O:code::Observation>(&self,i:&Identity,view:&View,code:&code::Retained<'_,O>,jobs:&Jobs<'_>,layouts:&Layouts,global:&Components,service:&ParentService<'_>,prepared:&Preparation,users:&impl Fn(u32)->Result<crate::proxy::review_user::Identity>,guard:&impl Fn()->Result<()>)->Result<()>{
        if self.failed.get(){return Err(refused());}
        let result=(||{
            self.base(i,view,guard)?;let preparation=self.preparation.ok_or_else(refused)?;
            prepared.check(i,view,code,jobs,layouts,global,service,users,guard)?;
            self.plan.check(i,&view.expected.prospective()?,preparation,&||self.base(i,view,guard))?;
            prepared.check(i,view,code,jobs,layouts,global,service,users,guard)?;self.base(i,view,guard)
        })();if result.is_err(){self.failed.set(true);}result
    }
    pub(in crate::proxy::policy::installation) fn witnesses<O:code::Observation>(&self,i:&Identity,view:&View,code:&code::Retained<'_,O>,jobs:&Jobs<'_>,layouts:&Layouts,global:&Components,service:&ParentService<'_>,prepared:&Preparation,users:&impl Fn(u32)->Result<crate::proxy::review_user::Identity>,guard:&impl Fn()->Result<()>)->Result<([[u8;32];2],[u8;32])>{
        self.check(i,view,code,jobs,layouts,global,service,prepared,users,guard)?;
        let result=(||{
            let value=self.plan.witnesses(i,&view.expected.prospective()?,self.preparation.ok_or_else(refused)?,&||self.base(i,view,guard))?;
            prepared.check(i,view,code,jobs,layouts,global,service,users,guard)?;self.base(i,view,guard)?;Ok(value)
        })();if result.is_err(){self.failed.set(true);}result
    }
    pub(in crate::proxy::policy::installation) fn close<O:code::Observation>(self,i:&Identity,view:&View,code:&code::Retained<'_,O>,jobs:&Jobs<'_>,layouts:&Layouts,global:&Components,service:&ParentService<'_>,prepared:&Preparation,users:&impl Fn(u32)->Result<crate::proxy::review_user::Identity>,guard:&impl Fn()->Result<()>)->Result<()>{
        let checked=self.check(i,view,code,jobs,layouts,global,service,prepared,users,guard);let closed=self.plan.close();
        checked.and(closed).and(prepared.check(i,view,code,jobs,layouts,global,service,users,guard)).and(self.scope.check(i,view,guard)).and(guard())
    }
}
