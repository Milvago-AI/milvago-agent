//! Old-parent phase checks for the owned mutator, while the activation fence stays.
//! A successful exchange observes committed files; startup/recovery are separate.
use super::*;
use metadata::{Layouts,Components,ReadContext,Preparation,Launchd,ParentService,Jobs,FinalMetadata,Committed};
pub(in crate::proxy::policy::installation) type Captured=(Layouts,Components,ReadContext,Preparation,Launchd);
pub(in crate::proxy::policy::installation) trait Observer{
    type Code:code::Observation;
    fn code<'a>(&mut self,i:&'a Identity,v:&View,guard:&impl Fn()->Result<()>)->Result<code::Retained<'a,Self::Code>>;
    fn user(&self,uid:u32)->Result<crate::proxy::review_user::Identity>;
    fn service<'c>(&mut self,context:ReadContext,i:&Identity,v:&View,code:&mut code::Retained<'_,Self::Code>,original:&'c crate::proxy::clock::Cap,guard:&impl Fn()->Result<()>)->Result<ParentService<'c>>;
}
pub(in crate::proxy::policy::installation) struct Driver<'i,'c,O:code::Observation>{
    identity:&'i Identity,view:View,original:&'c crate::proxy::clock::Cap,phase:u8,failed:bool,completed:bool,
    layouts:Layouts,components:Components,read:Option<ReadContext>,prepared:Preparation,launchd:Launchd,
    final_data:Option<FinalMetadata>,committed:Option<Committed>,code:Option<code::Retained<'i,O>>,jobs:Option<Jobs<'i>>,service:Option<ParentService<'c>>,
}
impl<'i,'c,O:code::Observation> Driver<'i,'c,O>{
    pub(in crate::proxy::policy::installation) fn new(i:&'i Identity,view:View,captured:Captured,final_data:FinalMetadata,original:&'c crate::proxy::clock::Cap)->Result<Self>{
        original.remaining()?;view.check(i)?;if view.phase!=Phase::Captured{return Err(refused());}
        let(layouts,components,read,prepared,launchd)=captured;
        Ok(Self{identity:i,view,original,phase:0,failed:false,completed:false,layouts,components,read:Some(read),prepared,launchd,final_data:Some(final_data),committed:None,code:None,jobs:None,service:None})
    }
    #[cfg(test)]
    pub(in crate::proxy::policy::installation) fn after_runtime(i:&'i Identity,view:View,captured:Captured,final_data:FinalMetadata,original:&'c crate::proxy::clock::Cap)->Result<Self>{
        original.remaining()?;view.check_applied(i)?;let(layouts,components,read,prepared,launchd)=captured;
        Ok(Self{identity:i,view,original,phase:2,failed:false,completed:false,layouts,components,read:Some(read),prepared,launchd,final_data:Some(final_data),committed:None,code:None,jobs:None,service:None})
    }
    fn guard(&self,guard:&impl Fn()->Result<()>)->Result<()>{self.original.remaining()?;self.view.check(self.identity)?;guard()}
    #[cfg(test)]
    pub(in crate::proxy::policy::installation) fn check_applied(&self)->Result<()>{self.view.check_applied(self.identity)}
    pub(in crate::proxy::policy::installation) fn observe(&mut self,step:release_mutation::Step,observer:&mut impl Observer<Code=O>,guard:&impl Fn()->Result<()>)->Result<[u8;32]>{
        let result=(||{
            if self.failed||self.completed{return Err(refused());}self.guard(guard)?;let i=self.identity;let v=&mut self.view;
            let value=match(step,self.phase){
                (release_mutation::Step::Runtime,0)=>{v.observe_prepared(i)?;v.intent.as_ref().ok_or_else(refused)?.witness()},
                (release_mutation::Step::Runtime,1)=>{v.observe_applied(i)?;v.next_runtime.as_ref().ok_or_else(refused)?.witness()},
                (release_mutation::Step::Code,2)=>{self.code=Some(observer.code(i,v,guard)?);self.code.as_mut().ok_or_else(refused)?.revalidate(v,guard)?},
                (release_mutation::Step::Metadata,3)=>{
                    let code=self.code.as_mut().ok_or_else(refused)?;
                    self.layouts.observe(i,v,code,&|uid|observer.user(uid),guard)?;
                    self.jobs=Some(metadata::observe_jobs(v,i,code,guard)?);let jobs=self.jobs.as_ref().ok_or_else(refused)?;
                    self.components.observe(i,v,code,jobs,&self.layouts,&|uid|observer.user(uid),guard)?;
                    self.service=Some(observer.service(self.read.take().ok_or_else(refused)?,i,v,code,self.original,guard)?);let service=self.service.as_ref().ok_or_else(refused)?;
                    self.prepared.observe(i,v,code,jobs,&self.layouts,&self.components,service,&|uid|observer.user(uid),guard)?;
                    self.launchd.observe(i,v,code,jobs,&self.layouts,&self.components,service,&self.prepared,&|uid|observer.user(uid),guard)?;
                    let pair=self.final_data.as_mut().ok_or_else(refused)?.observe(i,v,code,jobs,&self.layouts,&self.components,service,&self.prepared,&self.launchd,&|uid|observer.user(uid),guard)?;
                    crate::proxy::policy::digest(b"milvago.macos.release-parent-metadata.v1",&[&pair[0],&pair[1]])
                },
                (release_mutation::Step::Commit,4)=>{
                    let(value,witness)=self.final_data.take().ok_or_else(refused)?.commit(i,v,self.code.as_mut().ok_or_else(refused)?,self.jobs.as_ref().ok_or_else(refused)?,&self.layouts,&self.components,self.service.as_ref().ok_or_else(refused)?,&self.prepared,&self.launchd,&|uid|observer.user(uid),guard)?;
                    self.committed=Some(value);witness
                },
                (release_mutation::Step::Commit,5)=>self.committed.as_mut().ok_or_else(refused)?.observe_publication(i,v,self.code.as_mut().ok_or_else(refused)?,self.jobs.as_ref().ok_or_else(refused)?,&self.layouts,&self.components,self.service.as_ref().ok_or_else(refused)?,&self.prepared,&self.launchd,&|uid|observer.user(uid),guard)?,
                _=>return Err(refused()),
            };
            if value==[0;32]||value==[u8::MAX;32]{return Err(refused());}self.guard(guard)?;self.phase+=1;Ok(value)
        })();if result.is_err(){self.failed=true;}result
    }
    pub(in crate::proxy::policy::installation) fn completed(&mut self,outcome:release_mutation::Outcome,evidence:[u8;32],observer:&impl Observer<Code=O>,guard:&impl Fn()->Result<()>)->Result<()>{
        let result=(||{
            if self.failed||self.completed||self.phase!=6||outcome!=release_mutation::Outcome::Applied{return Err(refused());}self.guard(guard)?;
            let code=self.code.as_mut().ok_or_else(refused)?;code.revalidate(&self.view,guard)?;
            let actual=self.committed.as_ref().ok_or_else(refused)?.published(self.identity,&self.view,code,self.jobs.as_ref().ok_or_else(refused)?,&self.layouts,&self.components,self.service.as_ref().ok_or_else(refused)?,&self.prepared,&self.launchd,&|uid|observer.user(uid),guard)?;
            if evidence!=actual{return Err(refused());}self.guard(guard)?;self.completed=true;Ok(())
        })();if result.is_err(){self.failed=true;}result
    }
    pub(in crate::proxy::policy::installation) fn close(mut self,observer:&impl Observer<Code=O>,guard:&impl Fn()->Result<()>)->Result<()>{
        let checked=if self.failed||!self.completed{Err(refused())}else{self.guard(guard)};let i=self.identity;let v=&self.view;
        let metadata=match(&self.code,&self.jobs,&self.service){
            (Some(code),Some(jobs),Some(service))=>{
                let committed=self.committed.take().map(|p|p.close(i,v,code,jobs,&self.layouts,&self.components,service,&self.prepared,&self.launchd,&|uid|observer.user(uid),guard)).transpose().map(|_|());
                let final_data=self.final_data.take().map(|p|p.close(i,v,code,jobs,&self.layouts,&self.components,service,&self.prepared,&self.launchd,&|uid|observer.user(uid),guard)).transpose().map(|_|());
                let launchd=self.launchd.close(i,v,code,jobs,&self.layouts,&self.components,service,&self.prepared,&|uid|observer.user(uid),guard);
                let prepared=self.prepared.close(i,v,code,jobs,&self.layouts,&self.components,service,&|uid|observer.user(uid),guard);
                committed.and(final_data).and(launchd).and(prepared)
            },
            _=>self.final_data.take().map(|p|p.close_capture(i)).transpose().map(|_|()).and(Err(refused())),
        };
        let service=match(&self.code,self.service.take()){(Some(code),Some(service))=>service.close(i,v,code,guard),_=>Ok(())};
        let components=match(&self.code,&self.jobs){(Some(code),Some(jobs))=>self.components.close(i,v,code,jobs,&self.layouts,&|uid|observer.user(uid),guard),_=>Ok(())};
        let jobs=self.jobs.take().map(|p|p.close(v,guard)).transpose().map(|_|());let layouts=self.layouts.close(i,v,&|uid|observer.user(uid),guard);
        let code=self.code.take().map(|p|p.close(v,guard)).transpose().map(|_|());let view=self.view.close();
        checked.and(metadata).and(service).and(components).and(jobs).and(layouts).and(code).and(view).and((||{self.original.remaining()?;guard()})())
    }
}
#[cfg(target_os="macos")]
struct Native;
#[cfg(target_os="macos")]
impl Observer for Native{
    type Code=code::Native;
    fn code<'a>(&mut self,i:&'a Identity,v:&View,guard:&impl Fn()->Result<()>)->Result<code::Retained<'a,Self::Code>>{code::observe(v,i,guard)}
    fn user(&self,uid:u32)->Result<crate::proxy::review_user::Identity>{crate::proxy::review_user::observe(uid).map_err(|_|refused())}
    fn service<'c>(&mut self,context:ReadContext,i:&Identity,v:&View,code:&mut code::Retained<'_,Self::Code>,original:&'c crate::proxy::clock::Cap,guard:&impl Fn()->Result<()>)->Result<ParentService<'c>>{context.observe_native(i,v,code,original,guard)}
}
#[cfg(target_os="macos")]
pub(in crate::proxy::policy::installation) fn native(mut child:crate::proxy::install_operation::mutation::Live<crate::proxy::macos::processes::RootPeer>,retired:release_staging::Retired,captured:Captured,original:&crate::proxy::clock::Cap,guard:&impl Fn()->Result<()>)->Result<()>{
    let ready=(||{let end=original.end()?;child.require_original_end(end,guard)?;retired.capture_parent_final_metadata(&||child.require_original_end(end,guard))})();
    let final_data=match ready{Ok(value)=>value,Err(error)=>return Err::<(),_>(error).and(child.cancel(guard)).and(retired.finish())};
    retired.phase(guard,|identity,view,stopped,lease|{
        let pulse=||{original.remaining()?;lease()?;guard()};
        let driver=match Driver::<code::Native>::new(&identity,view,captured,final_data,original){Ok(value)=>value,Err(error)=>return Err::<(),_>(error).and(child.cancel(&pulse)).and(identity.finish())};
        let state=std::cell::RefCell::new((driver,Native));
        let result=match child.go(stopped,&pulse){
            Ok(())=>child.serve(&pulse,|step,peer|{let live=||{pulse()?;peer.check()?;pulse()};let mut state=state.try_borrow_mut().map_err(|_|refused())?;let(driver,observer)=&mut*state;driver.observe(step,observer,&live)},
                |outcome,evidence,peer|{let live=||{pulse()?;peer.check()?;pulse()};let mut state=state.try_borrow_mut().map_err(|_|refused())?;let(driver,observer)=&mut*state;driver.completed(outcome,evidence,observer,&live)}),
            Err(error)=>Err::<(),_>(error).and(child.cancel(&pulse)),
        };
        let(driver,observer)=state.into_inner();let closed=driver.close(&observer,&pulse);result.and(closed).and(identity.finish()).and(pulse())
    })
}
