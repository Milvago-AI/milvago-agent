//! Hold actual global discovery and archived starts under retained readiness.
use super::*;
#[path="install_macos_release_recovery_final_metadata.rs"]
mod final_metadata;
pub(in crate::proxy::policy::installation) use final_metadata::{FinalMetadata,Decided};
pub(in crate::proxy::policy::installation) struct Publications<'r,'c,'p,'a>{
    ready:&'r Ready<'c,'p,'a>,files:Option<files::service_launchd::release::Recovered>,failed:Cell<bool>,metadata_started:Cell<bool>,
}
impl<'r,'c,'p,'a> Publications<'r,'c,'p,'a>{
    fn latch<T>(&self,result:Result<T>)->Result<T>{if result.is_err(){self.failed.set(true);}result}
    fn lease<O:code::Observation>(&self,code:&code::Recovered<'_,O>,guard:&impl Fn()->Result<()>)->Result<()>{
        if self.failed.get(){return Err(refused());}self.ready.lease(code,guard)
    }
    pub(in crate::proxy::policy::installation) fn open<O:code::Observation>(ready:&'r Ready<'c,'p,'a>,code:&mut code::Recovered<'_,O>,global:RootDirectory,users:&impl Fn(u32)->Result<User>,guard:&impl Fn()->Result<()>)->Result<Self>{
        if ready.publication_started.replace(true){ready.failed.set(true);return Err::<(),_>(refused()).and(global.close()).and_then(|_|Err(refused()));}
        let result=(||{
            ready.check(code,users,guard)?;ready.catalog.prepared.context.revalidate(code,&||ready.budget(guard))?;
            let preparation=ready.preparation.as_ref().ok_or_else(refused)?[1].witness();
            files::service_launchd::release::Recovered::open(ready.catalog.prepared.context.identity(),global,&ready.catalog.data,preparation,&||ready.lease(code,guard))
        })();
        let files=match result{Ok(value)=>value,Err(error)=>{ready.failed.set(true);return Err(error);}};
        let value=Self{ready,files:Some(files),failed:Cell::new(false),metadata_started:Cell::new(false)};
        let checked=ready.catalog.prepared.context.revalidate(code,&||ready.budget(guard)).and_then(|_|value.check(code,users,guard));
        match checked{Ok(())=>Ok(value),Err(error)=>Err::<(),_>(error).and(value.close(code,users,guard)).and_then(|_|Err(refused()))}
    }
    pub(in crate::proxy::policy::installation) fn check<O:code::Observation>(&self,code:&code::Recovered<'_,O>,users:&impl Fn(u32)->Result<User>,guard:&impl Fn()->Result<()>)->Result<()>{
        if self.failed.get(){return Err(refused());}
        let result=(||{
            self.ready.check(code,users,guard)?;let preparation=self.ready.preparation.as_ref().ok_or_else(refused)?[1].witness();
            self.files.as_ref().ok_or_else(refused)?.check(self.ready.catalog.prepared.context.identity(),&self.ready.catalog.data,preparation,&||self.ready.lease(code,guard))?;
            self.ready.check(code,users,guard)?;
            // No caller callback follows this last check of the owned files.
            self.files.as_ref().ok_or_else(refused)?.check(self.ready.catalog.prepared.context.identity(),&self.ready.catalog.data,preparation,&||self.ready.lease(code,&||Ok(())))?;
            self.ready.original.remaining()?;self.ready.read.as_ref().ok_or_else(refused)?.check_deadlines()
        })();self.latch(result)
    }
    pub(in crate::proxy::policy::installation) fn witnesses<O:code::Observation>(&self,code:&mut code::Recovered<'_,O>,users:&impl Fn(u32)->Result<User>,guard:&impl Fn()->Result<()>)->Result<([[u8;32];2],[u8;32])>{
        let result=(||{
            self.ready.check(code,users,guard)?;self.ready.catalog.prepared.context.revalidate(code,&||self.ready.budget(guard))?;
            if self.failed.get(){return Err(refused());}let preparation=self.ready.preparation.as_ref().ok_or_else(refused)?[1].witness();
            let value=self.files.as_ref().ok_or_else(refused)?.witnesses(self.ready.catalog.prepared.context.identity(),&self.ready.catalog.data,preparation,&||self.ready.lease(code,guard))?;
            self.ready.catalog.prepared.context.revalidate(code,&||self.ready.budget(guard))?;self.check(code,users,guard)?;Ok(value)
        })();self.latch(result)
    }
    pub(in crate::proxy::policy::installation) fn close<O:code::Observation>(mut self,code:&mut code::Recovered<'_,O>,users:&impl Fn(u32)->Result<User>,guard:&impl Fn()->Result<()>)->Result<()>{
        let checked=self.check(code,users,guard);let closed=self.files.take().map(|files|files.close()).transpose().map(|_|());
        let final_check=(||{
            self.ready.catalog.prepared.context.revalidate(code,&||self.ready.budget(guard))?;self.ready.check(code,users,guard)?;
            self.ready.original.remaining()?;self.ready.read.as_ref().ok_or_else(refused)?.check_deadlines()
        })();checked.and(closed).and(final_check)
    }
    #[cfg(target_os="macos")]
    pub(in crate::proxy::policy::installation) fn open_native(ready:&'r Ready<'c,'p,'a>,code:&mut code::Recovered<'_,code::Native>,users:&impl Fn(u32)->Result<User>,guard:&impl Fn()->Result<()>)->Result<Self>{
        Self::open(ready,code,RootDirectory::open(std::path::Path::new("/Library/LaunchDaemons"),false)?,users,guard)
    }
}
