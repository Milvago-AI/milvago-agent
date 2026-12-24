//! Current prepared jobs and App context under retained recovery/code checks.
//! No global launchd publication, service readiness, decision or activation.
use super::*;
use std::cell::Cell;
use milvago_macos_artifact_identity::ApplicationOperationalInput;
#[path="install_macos_release_recovery_catalog.rs"]
mod catalog;
pub(in crate::proxy::policy::installation) use catalog::{Catalog,Ready,Publications,FinalMetadata,Decided};

fn source(i:&Identity,domain:&[u8])->[u8;32]{
    super::super::super::digest(domain,&[&i.runtime_binding.release_commitment(),i.runtime_record.bytes(),i.provision_record.bytes(),i.state_record.bytes(),i.account.user_record.as_bytes(),i.account.group_record.as_bytes(),i.machine.as_bytes()])
}
pub(in crate::proxy::policy::installation) struct Prepared<'a>{
    context:code::MetadataContext<'a>,jobs:files::service_jobs::Observed,
    application:files::application_bundle::ObservedExpected,input:ApplicationOperationalInput,failed:Cell<bool>,catalog_started:Cell<bool>,
}
impl<'a> Prepared<'a>{
    pub(in crate::proxy::policy::installation) fn open<O:code::Observation>(code:&mut code::Recovered<'a,O>,guard:&impl Fn()->Result<()>)->Result<Self>{
        let context=code.begin_metadata(guard)?;let i=context.identity();
        let bundle=i.runtime_binding.service_jobs_data()?;let jobs_source=source(i,b"milvago.macos.service-jobs-source.v2");
        let input=i.runtime_binding.application_expected_input(source(i,b"milvago.macos.application-bundle-source.v1"))?;
        context.check(code,guard)?;files::service_jobs::Observed::current_namespace(&i.public,&i.installation)?;
        let jobs=files::service_jobs::Observed::open(&i.public,&i.installation,jobs_source,bundle,i.operation(),&||context.check(code,guard),&||context.check(code,guard))?;
        let application=files::application_bundle::ObservedExpected::open(&i.public,&input,i.operation(),&||context.check(code,guard));
        let application=match application{Ok(value)=>value,Err(error)=>return Err::<(),_>(error).and(jobs.close(&i.public,&i.installation)).and(context.check(code,guard)).and_then(|_|Err(refused()))};
        let value=Self{context,jobs,application,input,failed:Cell::new(false),catalog_started:Cell::new(false)};
        let checked=value.context.revalidate(code,guard).and_then(|_|value.check(code,guard));
        match checked{Ok(())=>Ok(value),Err(error)=>Err::<(),_>(error).and(value.close(code,guard)).and_then(|_|Err(refused()))}
    }
    fn latch<T>(&self,result:Result<T>)->Result<T>{if result.is_err(){self.failed.set(true);}result}
    fn lease<O:code::Observation>(&self,code:&code::Recovered<'_,O>,guard:&impl Fn()->Result<()>)->Result<()>{
        if self.failed.get(){return Err(refused());}self.context.lease(code,guard)
    }
    fn begin_catalog<O:code::Observation>(&self,code:&mut code::Recovered<'_,O>,guard:&impl Fn()->Result<()>)->Result<runtime::RecoveryLayoutData>{
        if self.catalog_started.replace(true){self.failed.set(true);return Err(refused());}
        let result=(||{self.check(code,guard)?;self.context.revalidate(code,guard)?;let value=self.context.layout_data(code,guard)?;self.check(code,guard)?;Ok(value)})();self.latch(result)
    }
    fn base<O:code::Observation>(&self,code:&code::Recovered<'_,O>,guard:&impl Fn()->Result<()>)->Result<()>{
        if self.failed.get(){return Err(refused());}self.context.check(code,guard)?;
        let i=self.context.identity();files::service_jobs::Observed::current_namespace(&i.public,&i.installation)?;self.context.check(code,guard)
    }
    pub(in crate::proxy::policy::installation) fn check<O:code::Observation>(&self,code:&code::Recovered<'_,O>,guard:&impl Fn()->Result<()>)->Result<()>{
        let result=(||{self.base(code,guard)?;let i=self.context.identity();self.jobs.check(&i.public,&i.installation)?;self.application.check(&i.public,&self.input)?;self.base(code,guard)})();self.latch(result)
    }
    pub(in crate::proxy::policy::installation) fn witnesses<O:code::Observation>(&self,code:&mut code::Recovered<'_,O>,guard:&impl Fn()->Result<()>)->Result<[[u8;32];2]>{
        let result=(||{self.check(code,guard)?;self.context.revalidate(code,guard)?;let i=self.context.identity();
            let value=[self.jobs.witness(&i.public,&i.installation)?,self.application.witness(&i.public,&self.input)?];
            self.context.revalidate(code,guard)?;self.check(code,guard)?;Ok(value)})();self.latch(result)
    }
    pub(in crate::proxy::policy::installation) fn close<O:code::Observation>(self,code:&mut code::Recovered<'_,O>,guard:&impl Fn()->Result<()>)->Result<()>{
        let checked=self.check(code,guard).and_then(|_|self.context.revalidate(code,guard));let i=self.context.identity();
        let jobs=self.jobs.close(&i.public,&i.installation);let application=self.application.close();
        checked.and(jobs).and(application).and(self.context.revalidate(code,guard))
    }
}
