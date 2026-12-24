//! Frozen predecessor and lifecycle facts before/after complete publication.
//! Parsed plans never select a generation or create an admission/clock budget.
use super::*;
use crate::proxy::{lifecycle_service::Pins,service_jobs::CoordinatorJob};
use files::{network_job,coordinator_freeze::release::RecoveredCoordinator,release_lifecycle::RecoveredLifecycle};
#[path="install_macos_release_recovery_decision.rs"]
mod decision;
pub(in crate::proxy::policy::installation) use decision::Decided;
enum PublicationState { Absent, Pending, Selected }
pub(in crate::proxy::policy::installation) struct FinalMetadata<'s,'r,'c,'p,'a>{
    publications:&'s Publications<'r,'c,'p,'a>,coordinator:Option<RecoveredCoordinator>,lifecycle:Option<RecoveredLifecycle>,failed:Cell<bool>,decision_started:Cell<bool>,
}
impl<'s,'r,'c,'p,'a> FinalMetadata<'s,'r,'c,'p,'a>{
    fn latch<T>(&self,result:Result<T>)->Result<T>{if result.is_err(){self.failed.set(true);}result}
    fn lease<O:code::Observation>(&self,code:&code::Recovered<'_,O>,guard:&impl Fn()->Result<()>)->Result<()>{
        if self.failed.get(){return Err(refused());}self.publications.lease(code,guard)
    }
    fn inputs<O:code::Observation>(publications:&Publications<'r,'c,'p,'a>,code:&code::Recovered<'_,O>,guard:&impl Fn()->Result<()>)->Result<([network_job::Context;2],[Pins;2])>{
        let ready=publications.ready;let i=ready.catalog.prepared.context.identity();let data=&ready.catalog.data;let current_preparation=ready.preparation.as_ref().ok_or_else(refused)?[1].witness();
        let(previous,current,old_preparation,directory)=publications.files.as_ref().ok_or_else(refused)?.network_data(i,data,current_preparation,&||publications.lease(code,guard))?;
        if old_preparation==[0;32]{return Err(refused());}
        let pins:[Pins;2]=[serde_json::from_slice(&data.lifecycle_pins[0])?,serde_json::from_slice(&data.lifecycle_pins[1])?];
        let mut contexts=Vec::new();for n in 0..2{
            pins[n].validate()?;if pins[n].context!=data.lifecycle_contexts[n]||serde_json::to_vec(&pins[n])?!=data.lifecycle_pins[n]{return Err(refused());}
            contexts.push(network_job::Context{installation:data.lifecycle_contexts[n],release:if n==0{data.pair.0}else{data.pair.1},preparation:if n==0{old_preparation}else{current_preparation},publication:if n==0{previous}else{current},job:CoordinatorJob::new(&pins[n])?.commitment(),directory});
        }Ok((contexts.try_into().map_err(|_|refused())?,pins))
    }
    pub(in crate::proxy::policy::installation) fn open<O:code::Observation>(publications:&'s Publications<'r,'c,'p,'a>,code:&mut code::Recovered<'_,O>,global:RootDirectory,users:&impl Fn(u32)->Result<User>,guard:&impl Fn()->Result<()>)->Result<Self>{
        Self::open_mode(publications,code,global,users,guard,PublicationState::Absent)
    }
    pub(in crate::proxy::policy::installation) fn open_published<O:code::Observation>(publications:&'s Publications<'r,'c,'p,'a>,code:&mut code::Recovered<'_,O>,global:RootDirectory,users:&impl Fn(u32)->Result<User>,guard:&impl Fn()->Result<()>)->Result<Self>{
        Self::open_mode(publications,code,global,users,guard,PublicationState::Selected)
    }
    pub(in crate::proxy::policy::installation) fn open_pending<O:code::Observation>(publications:&'s Publications<'r,'c,'p,'a>,code:&mut code::Recovered<'_,O>,global:RootDirectory,users:&impl Fn(u32)->Result<User>,guard:&impl Fn()->Result<()>)->Result<Self>{
        Self::open_mode(publications,code,global,users,guard,PublicationState::Pending)
    }
    fn open_mode<O:code::Observation>(publications:&'s Publications<'r,'c,'p,'a>,code:&mut code::Recovered<'_,O>,global:RootDirectory,users:&impl Fn(u32)->Result<User>,guard:&impl Fn()->Result<()>,state:PublicationState)->Result<Self>{
        if publications.metadata_started.replace(true){publications.failed.set(true);return Err::<(),_>(refused()).and(global.close()).and_then(|_|Err(refused()));}
        let ready=publications.ready;
        let result=(||{
            publications.check(code,users,guard)?;ready.catalog.prepared.context.revalidate(code,&||ready.budget(guard))?;
            let(contexts,pins)=Self::inputs(publications,code,guard)?;
            let i=ready.catalog.prepared.context.identity();
            let lease=||publications.lease(code,guard);
            match state {
                PublicationState::Absent => RecoveredCoordinator::open(i,global,&ready.catalog.data,contexts,pins,&lease),
                PublicationState::Pending => RecoveredCoordinator::open_pending(i,global,&ready.catalog.data,contexts,pins,&lease),
                PublicationState::Selected => RecoveredCoordinator::open_published(i,global,&ready.catalog.data,contexts,pins,&lease),
            }
        })();let coordinator=match result{Ok(value)=>value,Err(error)=>{publications.failed.set(true);return Err(error);}};
        let mut value=Self{publications,coordinator:Some(coordinator),lifecycle:None,failed:Cell::new(false),decision_started:Cell::new(false)};
        let result=(||{
            value.lifecycle=Some(RecoveredLifecycle::open(ready.catalog.prepared.context.identity(),&ready.catalog.data,&||publications.lease(code,guard))?);
            ready.catalog.prepared.context.revalidate(code,&||ready.budget(guard))?;value.check(code,users,guard)
        })();match result{Ok(())=>Ok(value),Err(error)=>Err::<(),_>(error).and(value.close(code,users,guard)).and_then(|_|Err(refused()))}
    }
    fn files<O:code::Observation>(&self,code:&code::Recovered<'_,O>,guard:&impl Fn()->Result<()>)->Result<()>{
        let ready=self.publications.ready;let i=ready.catalog.prepared.context.identity();let pulse=||self.publications.lease(code,guard);
        self.coordinator.as_ref().ok_or_else(refused)?.check(i,&ready.catalog.data,&pulse)?;self.lifecycle.as_ref().ok_or_else(refused)?.check(i,&ready.catalog.data,&pulse)
    }
    pub(in crate::proxy::policy::installation) fn check<O:code::Observation>(&self,code:&code::Recovered<'_,O>,users:&impl Fn(u32)->Result<User>,guard:&impl Fn()->Result<()>)->Result<()>{
        if self.failed.get(){return Err(refused());}let result=(||{
            self.publications.check(code,users,guard)?;self.files(code,guard)?;self.publications.check(code,users,guard)?;
            self.files(code,&||Ok(()))?;let ready=self.publications.ready;ready.original.remaining()?;ready.read.as_ref().ok_or_else(refused)?.check_deadlines()
        })();self.latch(result)
    }
    pub(in crate::proxy::policy::installation) fn witnesses<O:code::Observation>(&self,code:&mut code::Recovered<'_,O>,users:&impl Fn(u32)->Result<User>,guard:&impl Fn()->Result<()>)->Result<[[u8;32];2]>{
        let result=(||{
            let ready=self.publications.ready;self.check(code,users,guard)?;ready.catalog.prepared.context.revalidate(code,&||ready.budget(guard))?;
            let i=ready.catalog.prepared.context.identity();let pulse=||self.publications.lease(code,guard);
            let value=[self.coordinator.as_ref().ok_or_else(refused)?.witness(i,&ready.catalog.data,&pulse)?,self.lifecycle.as_ref().ok_or_else(refused)?.witness(i,&ready.catalog.data,&pulse)?];
            ready.catalog.prepared.context.revalidate(code,&||ready.budget(guard))?;self.check(code,users,guard)?;Ok(value)
        })();self.latch(result)
    }
    pub(in crate::proxy::policy::installation) fn close<O:code::Observation>(mut self,code:&mut code::Recovered<'_,O>,users:&impl Fn(u32)->Result<User>,guard:&impl Fn()->Result<()>)->Result<()>{
        let checked=self.check(code,users,guard);let ready=self.publications.ready;
        let coordinator=self.coordinator.take().map(|c|c.close(ready.catalog.prepared.context.identity())).transpose().map(|_|());let lifecycle=self.lifecycle.take().map(RecoveredLifecycle::close).transpose().map(|_|());
        let final_check=(||{ready.catalog.prepared.context.revalidate(code,&||ready.budget(guard))?;self.publications.check(code,users,guard)?;ready.original.remaining()?;ready.read.as_ref().ok_or_else(refused)?.check_deadlines()})();checked.and(coordinator).and(lifecycle).and(final_check)
    }
    #[cfg(target_os="macos")]
    pub(in crate::proxy::policy::installation) fn open_native(publications:&'s Publications<'r,'c,'p,'a>,code:&mut code::Recovered<'_,code::Native>,users:&impl Fn(u32)->Result<User>,guard:&impl Fn()->Result<()>)->Result<Self>{
        Self::open(publications,code,RootDirectory::open(std::path::Path::new("/Library/LaunchDaemons"),false)?,users,guard)
    }
    #[cfg(target_os="macos")]
    pub(in crate::proxy::policy::installation) fn open_published_native(publications:&'s Publications<'r,'c,'p,'a>,code:&mut code::Recovered<'_,code::Native>,users:&impl Fn(u32)->Result<User>,guard:&impl Fn()->Result<()>)->Result<Self>{
        Self::open_published(publications,code,RootDirectory::open(std::path::Path::new("/Library/LaunchDaemons"),false)?,users,guard)
    }
}
