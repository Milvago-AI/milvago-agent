//! Actual preparation records observed by the old parent, under retained code,
//! component and service proofs. This data never activates the successor.
use super::*;
pub(in crate::proxy::policy::installation) struct Preparation{
    scope:LayoutScope,old:files::release_preparation::ParentOriginals,next:Option<[Record;2]>,failed:Cell<bool>,
}
pub(in crate::proxy::policy::installation) fn capture_preparation(source:&Source,operation:uuid::Uuid,expected:&runtime::SuccessorRequirements,observation:ObservationBudget,publication:runtime::PublicationBudget,guard:&impl Fn()->Result<()>)->Result<Preparation>{
    guard()?;let scope=LayoutScope::capture(source,operation,expected,observation,publication)?;
    let old=files::release_preparation::ParentOriginals::capture(source,&||{scope.time()?;source.check()?;guard()})?;
    source.check()?;scope.time()?;guard()?;Ok(Preparation{scope,old,next:None,failed:Cell::new(false)})
}
impl Preparation{
    // Physical data only, for a caller that checks the complete dependencies
    // before and after its bounded composite observation.
    pub(in crate::proxy::policy::installation) fn file_witness(&self,i:&Identity,view:&View,guard:&impl Fn()->Result<()>)->Result<[u8;32]>{
        if self.failed.get(){return Err(refused());}
        let result=(||{self.base(i,view,guard)?;let records=self.next.as_ref().ok_or_else(refused)?;
            for record in records{record.check_bytes(&i.installation)?;}let value=records[1].witness();self.base(i,view,guard)?;Ok(value)
        })();if result.is_err(){self.failed.set(true);}result
    }
    fn base(&self,i:&Identity,view:&View,guard:&impl Fn()->Result<()>)->Result<()>{
        self.scope.check(i,view,guard)?;view.check_applied(i)?;self.old.check_applied(&i.installation)?;self.scope.time()?;guard()
    }
    fn dependencies<O:code::Observation>(&self,i:&Identity,view:&View,code:&code::Retained<'_,O>,jobs:&Jobs<'_>,layouts:&Layouts,global:&Components,service:&ParentService<'_>,users:&impl Fn(u32)->Result<crate::proxy::review_user::Identity>,guard:&impl Fn()->Result<()>)->Result<()>{
        self.base(i,view,guard)?;global.check(i,view,code,jobs,layouts,users,guard)?;service.check(i,view,code,guard)?;self.base(i,view,guard)
    }
    pub(in crate::proxy::policy::installation) fn observe<O:code::Observation>(&mut self,i:&Identity,view:&View,code:&mut code::Retained<'_,O>,jobs:&Jobs<'_>,layouts:&Layouts,global:&Components,service:&ParentService<'_>,users:&impl Fn(u32)->Result<crate::proxy::review_user::Identity>,guard:&impl Fn()->Result<()>)->Result<()>{
        if self.failed.replace(true)||self.next.is_some()||view.preparation_started.replace(true){return Err(refused());}
        self.dependencies(i,view,code,jobs,layouts,global,service,users,guard)?;code.revalidate(view,guard)?;
        let mut records=Vec::new();
        let result=(||{
            let pulse=||self.base(i,view,guard);
            let future=view.expected.prospective()?;pulse()?;
            for name in files::release_preparation::CURRENT{pulse()?;records.push(i.installation.record_exact(name,16384,0o600)?);}
            let intent=preparation::release::prospective_intent_data(i,&future,service,view,code,&pulse)?;
            if records[0].bytes()!=intent{return Err(refused());}
            let complete=preparation::release::prospective_complete_data(i,&future,service,view,code,&records[0],&pulse)?;
            if records[1].bytes()!=complete{return Err(refused());}pulse()
        })();
        if let Err(error)=result{let mut closed=Ok(());for record in records{closed=closed.and(record.close());}return Err::<(),_>(error).and(closed);}
        self.next=Some(records.try_into().map_err(|_|refused())?);code.revalidate(view,guard)?;
        self.dependencies(i,view,code,jobs,layouts,global,service,users,guard)?;self.failed.set(false);
        self.check(i,view,code,jobs,layouts,global,service,users,guard)
    }
    pub(in crate::proxy::policy::installation) fn check<O:code::Observation>(&self,i:&Identity,view:&View,code:&code::Retained<'_,O>,jobs:&Jobs<'_>,layouts:&Layouts,global:&Components,service:&ParentService<'_>,users:&impl Fn(u32)->Result<crate::proxy::review_user::Identity>,guard:&impl Fn()->Result<()>)->Result<()>{
        if self.failed.get(){return Err(refused());}
        let result=(||{
            let records=self.next.as_ref().ok_or_else(refused)?;
            self.dependencies(i,view,code,jobs,layouts,global,service,users,guard)?;
            let pulse=||self.base(i,view,guard);pulse()?;
            for record in records{record.check_bytes(&i.installation)?;}
            let future=view.expected.prospective()?;
            if records[0].bytes()!=preparation::release::prospective_intent_data(i,&future,service,view,code,&pulse)?
                ||records[1].bytes()!=preparation::release::prospective_complete_data(i,&future,service,view,code,&records[0],&pulse)?{return Err(refused());}
            pulse()?;self.dependencies(i,view,code,jobs,layouts,global,service,users,guard)
        })();if result.is_err(){self.failed.set(true);}result
    }
    pub(in crate::proxy::policy::installation) fn witness<O:code::Observation>(&self,i:&Identity,view:&View,code:&code::Retained<'_,O>,jobs:&Jobs<'_>,layouts:&Layouts,global:&Components,service:&ParentService<'_>,users:&impl Fn(u32)->Result<crate::proxy::review_user::Identity>,guard:&impl Fn()->Result<()>)->Result<[u8;32]>{
        self.check(i,view,code,jobs,layouts,global,service,users,guard)?;let value=self.next.as_ref().ok_or_else(refused)?[1].witness();
        self.check(i,view,code,jobs,layouts,global,service,users,guard)?;Ok(value)
    }
    pub(in crate::proxy::policy::installation) fn close<O:code::Observation>(mut self,i:&Identity,view:&View,code:&code::Retained<'_,O>,jobs:&Jobs<'_>,layouts:&Layouts,global:&Components,service:&ParentService<'_>,users:&impl Fn(u32)->Result<crate::proxy::review_user::Identity>,guard:&impl Fn()->Result<()>)->Result<()>{
        let checked=self.check(i,view,code,jobs,layouts,global,service,users,guard);let mut closed=Ok(());
        for record in self.next.take().into_iter().flatten(){closed=closed.and(record.close());}
        checked.and(closed).and(self.dependencies(i,view,code,jobs,layouts,global,service,users,guard)).and(self.scope.time()).and(guard())
    }
}
