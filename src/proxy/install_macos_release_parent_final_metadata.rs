//! Prepublication coordinator/lifecycle facts under independently retained
//! parent code, service and launchd observations. No commit or activation here.
use super::*;
#[path="install_macos_release_parent_commit.rs"]
mod commit;
pub(in crate::proxy::policy::installation) use commit::Committed;
type Inputs=([u8;32],[[u8;32];2],[u8;32]);
fn input_witnesses<O:code::Observation>(i:&Identity,view:&View,code:&code::Retained<'_,O>,jobs:&Jobs<'_>,layouts:&Layouts,global:&Components,service:&ParentService<'_>,prepared:&Preparation,launchd:&Launchd,users:&impl Fn(u32)->Result<crate::proxy::review_user::Identity>,guard:&impl Fn()->Result<()>)->Result<Inputs>{
    view.check_applied(i)?;prepared.check(i,view,code,jobs,layouts,global,service,users,guard)?;
    let value=launchd.file_witnesses(i,view,guard)?;
    if prepared.file_witness(i,view,guard)?!=value.0{return Err(refused());}view.check_applied(i)?;guard()?;Ok(value)
}
pub(in crate::proxy::policy::installation) struct FinalMetadata{
    scope:LayoutScope,coordinator:files::coordinator_freeze::release::ParentCoordinator,
    lifecycle:files::release_lifecycle::ParentLifecycle,inputs:Option<Inputs>,observed:bool,failed:Cell<bool>,
}
pub(in crate::proxy::policy::installation) fn capture_final_metadata(i:&Identity,view:&View,global:RootDirectory,boot:uuid::Uuid,guard:&impl Fn()->Result<()>)->Result<FinalMetadata>{
    let scope=LayoutScope::capture_view(i,view,guard)?;let future=view.expected.prospective()?;
    let pulse=||{scope.check(i,view,guard)?;i.check()};
    let coordinator=files::coordinator_freeze::release::ParentCoordinator::capture(i,global,view.operation,&future,view.publication,&pulse)?;
    let lifecycle=match files::release_lifecycle::ParentLifecycle::capture(i,view.operation,boot,&pulse){Ok(value)=>value,Err(error)=>return Err::<(),_>(error).and(coordinator.close(i)).and_then(|_|Err(refused()))};
    let checked=pulse();let value=FinalMetadata{scope,coordinator,lifecycle,inputs:None,observed:false,failed:Cell::new(false)};
    match checked{Ok(())=>Ok(value),Err(error)=>Err::<(),_>(error).and(value.close_data(i)).and_then(|_|Err(refused()))}
}
impl FinalMetadata{
    fn base(&self,i:&Identity,view:&View,guard:&impl Fn()->Result<()>)->Result<()>{self.scope.check(i,view,guard)?;view.check_applied(i)?;self.scope.time()?;guard()}
    fn file_witnesses(&self,i:&Identity,view:&View,preparation:[u8;32],publication:[[u8;32];2],guard:&impl Fn()->Result<()>)->Result<[[u8;32];2]>{
        self.base(i,view,guard)?;let future=view.expected.prospective()?;
        let coordinator=self.coordinator.witness(i,&future,preparation,publication,&||self.base(i,view,guard))?;
        let lifecycle=self.lifecycle.witness(i,&future,&||self.base(i,view,guard))?;self.base(i,view,guard)?;Ok([coordinator,lifecycle])
    }
    pub(in crate::proxy::policy::installation) fn observe<O:code::Observation>(&mut self,i:&Identity,view:&View,code:&mut code::Retained<'_,O>,jobs:&Jobs<'_>,layouts:&Layouts,global:&Components,service:&ParentService<'_>,prepared:&Preparation,launchd:&Launchd,users:&impl Fn(u32)->Result<crate::proxy::review_user::Identity>,guard:&impl Fn()->Result<()>)->Result<[[u8;32];2]>{
        if self.failed.replace(true)||self.observed||view.final_metadata_started.replace(true){return Err(refused());}
        self.base(i,view,guard)?;code.revalidate(view,guard)?;
        let inputs=input_witnesses(i,view,code,jobs,layouts,global,service,prepared,launchd,users,guard)?;
        let(preparation,publication,_)=inputs;
        let scope=&self.scope;let pulse=||{scope.check(i,view,guard)?;view.check_applied(i)?;scope.time()?;guard()};let future=view.expected.prospective()?;
        self.coordinator.observe(i,&future,preparation,publication,&pulse)?;self.lifecycle.observe(i,&future,&pulse)?;
        code.revalidate(view,guard)?;
        if input_witnesses(i,view,code,jobs,layouts,global,service,prepared,launchd,users,guard)?!=inputs{return Err(refused());}
        let witnesses=self.file_witnesses(i,view,preparation,publication,guard)?;self.inputs=Some(inputs);self.observed=true;self.failed.set(false);Ok(witnesses)
    }
    pub(in crate::proxy::policy::installation) fn witnesses<O:code::Observation>(&self,i:&Identity,view:&View,code:&code::Retained<'_,O>,jobs:&Jobs<'_>,layouts:&Layouts,global:&Components,service:&ParentService<'_>,prepared:&Preparation,launchd:&Launchd,users:&impl Fn(u32)->Result<crate::proxy::review_user::Identity>,guard:&impl Fn()->Result<()>)->Result<[[u8;32];2]>{
        if self.failed.get()||!self.observed{return Err(refused());}
        let result=(||{
            self.base(i,view,guard)?;let inputs=self.inputs.ok_or_else(refused)?;let(preparation,publication,_)=inputs;
            if input_witnesses(i,view,code,jobs,layouts,global,service,prepared,launchd,users,guard)?!=inputs{return Err(refused());}
            self.file_witnesses(i,view,preparation,publication,guard)?;
            if input_witnesses(i,view,code,jobs,layouts,global,service,prepared,launchd,users,guard)?!=inputs{return Err(refused());}
            self.file_witnesses(i,view,preparation,publication,guard)
        })();if result.is_err(){self.failed.set(true);}result
    }
    fn close_data(self,i:&Identity)->Result<()>{self.coordinator.close(i).and(self.lifecycle.close()).and(self.scope.time())}
    pub(in crate::proxy::policy::installation) fn close_capture(self,i:&Identity)->Result<()>{self.close_data(i)}
    pub(in crate::proxy::policy::installation) fn close<O:code::Observation>(self,i:&Identity,view:&View,code:&code::Retained<'_,O>,jobs:&Jobs<'_>,layouts:&Layouts,global:&Components,service:&ParentService<'_>,prepared:&Preparation,launchd:&Launchd,users:&impl Fn(u32)->Result<crate::proxy::review_user::Identity>,guard:&impl Fn()->Result<()>)->Result<()>{
        let checked=self.witnesses(i,view,code,jobs,layouts,global,service,prepared,launchd,users,guard).map(|_|());let scope=self.scope.clone();let inputs=self.inputs;let closed=self.close_data(i);
        let after=input_witnesses(i,view,code,jobs,layouts,global,service,prepared,launchd,users,guard).and_then(|value|if Some(value)==inputs{Ok(())}else{Err(refused())});
        checked.and(closed).and(after).and(scope.check(i,view,guard)).and(guard())
    }
}
