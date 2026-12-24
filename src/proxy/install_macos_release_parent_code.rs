//! Independent installed-code observation by the retained old parent.
//! Future signed requirements are data, never an active binding or process permit.
use super::*;
use milvago_macos_artifact_identity as native;
use std::cell::Cell;

pub(in crate::proxy::policy::installation) struct Expected{
    binaries:[native::ExpectedInstalledBinary;2],review:native::ExpectedInstalledReview,application:native::ExpectedInstalledApplication,
    commitment:[u8;32],
}
pub(in crate::proxy::policy::installation) trait Observation{
    fn binary(&self,expected:&native::ExpectedInstalledBinary)->Result<()>;
    fn check(&self)->Result<()>;
    fn revalidate(&mut self)->Result<()>;
    fn witness(&self)->Result<[u8;32]>;
    fn close(self)->Result<()>;
}
pub(in crate::proxy::policy::installation) struct Retained<'a,O:Observation>{
    identity:&'a Identity,operation:uuid::Uuid,anchors:[[u8;32];4],budget:BootstrapBudget,
    observation:ObservationBudget,publication:runtime::PublicationBudget,
    held:service_artifacts::Held<'a>,observed:O,failed:Cell<bool>,
}
impl<'a,O:Observation> Retained<'a,O>{
    pub(in crate::proxy::policy::installation) fn open(view:&View,i:&'a Identity,factory:impl FnOnce(&Expected)->Result<O>,guard:&impl Fn()->Result<()>)->Result<Self>{
        // A later successful reopen must not erase a failed capture or replace
        // the exact code objects already observed during this parent session.
        if view.code_started.replace(true){return Err(refused());}
        guard()?;view.check(i)?;if view.phase!=Phase::Applied{return Err(refused());}
        let anchors=Self::anchors(view)?;
        let(binaries,review,application)=view.expected.installed_code()?;
        let expected=Expected{binaries,review,application,commitment:view.expected.commitment()};
        let observed=factory(&expected)?;
        let pulse=||{guard()?;view.check(i)};
        let held=service_artifacts::Held::open(i.public.directory(),expected.binaries,view.budget,&mut|e|observed.binary(e),&mut||pulse());
        let held=match held{Ok(value)=>value,Err(error)=>return Err::<(),_>(error).and(observed.close()).and_then(|_|Err(refused()))};
        let mut value=Self{identity:i,operation:view.operation,anchors,budget:view.budget,observation:view.observation,publication:view.publication,held,observed,failed:Cell::new(false)};
        match value.revalidate(view,guard){Ok(_)=>Ok(value),Err(error)=>Err::<(),_>(error).and(value.close(view,guard)).and_then(|_|Err(refused()))}
    }
    fn anchors(view:&View)->Result<[[u8;32];4]>{
        Ok([view.expected.previous(),view.expected.commitment(),view.next_runtime.as_ref().ok_or_else(refused)?.witness(),view.next_bootstrap.as_ref().ok_or_else(refused)?.witness()])
    }
    fn time(&self)->Result<()>{self.budget.check()?;self.observation.check()?;self.publication.check()}
    fn base(&self,view:&View,guard:&impl Fn()->Result<()>)->Result<()>{
        self.time()?;
        if self.failed.get()||!view.code_started.get()||view.phase!=Phase::Applied||view.operation!=self.operation||Self::anchors(view)?!=self.anchors
            ||view.budget.started!=self.budget.started||view.budget.deadline!=self.budget.deadline
            ||view.observation.started.started!=self.observation.started.started||view.observation.started.deadline!=self.observation.started.deadline{return Err(refused());}
        guard()?;view.check(self.identity)?;self.held.check_pair(&self.identity.public)?;view.time()?;self.time()?;guard()
    }
    fn latch<T>(&self,result:Result<T>)->Result<T>{if result.is_err(){self.failed.set(true);}result}
    pub(in crate::proxy::policy::installation) fn check(&self,view:&View,guard:&impl Fn()->Result<()>)->Result<()>{
        self.latch(self.base(view,guard).and_then(|_|{self.observed.check()?;self.base(view,guard)}))
    }
    pub(in crate::proxy::policy::installation) fn revalidate(&mut self,view:&View,guard:&impl Fn()->Result<()>)->Result<[u8;32]>{
        let result=(||{
            self.check(view,guard)?;
            view.check_applied(self.identity)?;
            self.held.revalidate(&mut|e|self.observed.binary(e),&mut||self.base(view,guard))?;
            self.observed.revalidate()?;self.check(view,guard)?;
            let observed=self.observed.witness()?;
            if observed==[0;32]||observed==[u8::MAX;32]{return Err(refused());}
            let value=super::super::super::digest(b"milvago.macos.release-parent-code.v1",&[self.operation.as_bytes(),&self.anchors[0],&self.anchors[1],&self.anchors[2],&self.anchors[3],&observed]);
            view.check_applied(self.identity)?;self.check(view,guard)?;Ok(value)
        })();self.latch(result)
    }
    pub(in crate::proxy::policy::installation) fn close(self,view:&View,guard:&impl Fn()->Result<()>)->Result<()>{
        let checked=self.check(view,guard).and_then(|_|view.check_applied(self.identity));let observed=self.observed.close();let held=self.held.close();
        checked.and(observed).and(held).and(view.check_applied(self.identity)).and(self.budget.check()).and(self.observation.check()).and(self.publication.check()).and(guard())
    }
}

pub(in crate::proxy::policy::installation) struct Native{review:native::InstalledReviewObservation,application:native::InstalledApplicationObservation,commitment:[u8;32]}
impl Native{
    fn open(expected:&Expected)->Result<Self>{
        let review=native::inspect_installed_review(&expected.review).map_err(|_|refused())?;
        if !review.matches(&expected.review){return Err::<(),_>(refused()).and(review.close().map_err(|_|refused())).and_then(|_|Err(refused()));}
        let application=match native::inspect_installed_application(&expected.application){Ok(value)=>value,Err(_)=>return Err::<(),_>(refused()).and(review.close().map_err(|_|refused())).and_then(|_|Err(refused()))};
        if !application.matches(&expected.application){let a=review.close().map_err(|_|refused());let b=application.close().map_err(|_|refused());return Err::<(),_>(refused()).and(a).and(b).and_then(|_|Err(refused()));}
        let value=Self{review,application,commitment:expected.commitment};match value.check(){Ok(())=>Ok(value),Err(error)=>Err::<(),_>(error).and(value.close()).and_then(|_|Err(refused()))}
    }
}
impl Observation for Native{
    fn binary(&self,expected:&native::ExpectedInstalledBinary)->Result<()>{service_artifacts::native(expected)}
    fn check(&self)->Result<()>{self.review.check().map_err(|_|refused())?;self.application.check().map_err(|_|refused())}
    fn revalidate(&mut self)->Result<()>{self.check()?;self.review.revalidate().map_err(|_|refused())?;self.application.revalidate().map_err(|_|refused())?;self.check()}
    fn witness(&self)->Result<[u8;32]>{
        // Correlation only: the real retained observations must stay live and
        // revalidate independently; this digest never replaces those objects.
        self.check()?;let value=super::super::super::digest(b"milvago.macos.release-parent-bundles.v1",&[&self.commitment]);self.check()?;Ok(value)
    }
    fn close(self)->Result<()>{let a=self.review.close().map_err(|_|refused());let b=self.application.close().map_err(|_|refused());a.and(b)}
}
#[cfg(target_os="macos")]
pub(in crate::proxy::policy::installation) fn observe<'a>(view:&View,i:&'a Identity,guard:&impl Fn()->Result<()>)->Result<Retained<'a,Native>>{
    Retained::open(view,i,Native::open,guard)
}

/// Fresh administrative recovery of installed code, not the old live parent.
/// Runtime facts alone cannot satisfy this observation or activate services.
pub(in crate::proxy::policy::installation) struct Recovered<'a,O:Observation>{
    identity:&'a Identity,runtime:&'a runtime::RecoveryRuntime,facts:runtime::RecoveryRuntimeFacts,
    held:service_artifacts::Held<'a>,observed:O,failed:Cell<bool>,metadata_started:Cell<bool>,
}
impl<'a,O:Observation> Recovered<'a,O>{
    pub(in crate::proxy::policy::installation) fn open(runtime:&'a runtime::RecoveryRuntime,i:&'a Identity,factory:impl FnOnce(&Expected)->Result<O>,guard:&impl Fn()->Result<()>)->Result<Self>{
        let facts=runtime.begin_code(i,guard)?;
        let expected=Expected{binaries:i.runtime_binding.installed_binaries()?,review:i.runtime_binding.installed_review()?,application:i.runtime_binding.installed_application()?,commitment:i.runtime_binding.release_commitment()};
        if expected.commitment!=facts.current{return Err(refused());}runtime.check_code(i,&facts,guard)?;
        let observed=factory(&expected)?;
        let held=service_artifacts::Held::open(i.public.directory(),expected.binaries,i.operation(),&mut|e|observed.binary(e),&mut||runtime.check_code(i,&facts,guard));
        let held=match held{Ok(value)=>value,Err(error)=>return Err::<(),_>(error).and(observed.close()).and_then(|_|Err(refused()))};
        let mut value=Self{identity:i,runtime,facts,held,observed,failed:Cell::new(false),metadata_started:Cell::new(false)};
        match value.revalidate(guard){Ok(_)=>Ok(value),Err(error)=>Err::<(),_>(error).and(value.close(guard)).and_then(|_|Err(refused()))}
    }
    fn base(&self,guard:&impl Fn()->Result<()>)->Result<()>{
        if self.failed.get(){return Err(refused());}self.runtime.check_code(self.identity,&self.facts,guard)?;
        self.held.check_pair(&self.identity.public)?;self.runtime.check_code(self.identity,&self.facts,guard)
    }
    fn latch<T>(&self,result:Result<T>)->Result<T>{if result.is_err(){self.failed.set(true);}result}
    pub(in crate::proxy::policy::installation) fn check(&self,guard:&impl Fn()->Result<()>)->Result<()>{
        self.latch(self.base(guard).and_then(|_|{self.observed.check()?;self.base(guard)}))
    }
    pub(in crate::proxy::policy::installation) fn revalidate(&mut self,guard:&impl Fn()->Result<()>)->Result<[u8;32]>{
        let result=(||{
            self.check(guard)?;
            self.held.revalidate(&mut|e|self.observed.binary(e),&mut||self.base(guard))?;
            self.observed.revalidate()?;self.check(guard)?;
            let observed=self.observed.witness()?;if observed==[0;32]||observed==[u8::MAX;32]{return Err(refused());}
            let f=&self.facts;
            let value=super::super::super::digest(b"milvago.macos.recovery-installed-code.v1",&[f.operation.as_bytes(),&f.previous,&f.current,&f.intent,&f.fence,&f.origin,&f.runtime,&f.bootstrap,&observed]);
            self.check(guard)?;Ok(value)
        })();self.latch(result)
    }
    pub(in crate::proxy::policy::installation) fn close(self,guard:&impl Fn()->Result<()>)->Result<()>{
        let checked=self.check(guard);let observed=self.observed.close();let held=self.held.close();
        // Keep the runtime object alive until all code observations close. Its
        // final check includes the original signed expiry AFTER the last guard.
        checked.and(observed).and(held).and(self.runtime.check_code(self.identity,&self.facts,guard))
    }
    pub(in crate::proxy::policy::installation) fn begin_metadata(&mut self,guard:&impl Fn()->Result<()>)->Result<MetadataContext<'a>>{
        if self.metadata_started.replace(true){self.failed.set(true);return Err(refused());}
        let witness=self.revalidate(guard)?;
        let value=MetadataContext{identity:self.identity,runtime:self.runtime,facts:self.facts.clone(),code:witness};value.check(self,guard)?;Ok(value)
    }
}
// Retained identities and code correlation for metadata reads only. Every use
// still requires the same live code object; there is no Source or permit here.
pub(in crate::proxy::policy::installation) struct MetadataContext<'a>{
    identity:&'a Identity,runtime:&'a runtime::RecoveryRuntime,facts:runtime::RecoveryRuntimeFacts,code:[u8;32],
}
impl<'a> MetadataContext<'a>{
    pub(in crate::proxy::policy::installation) fn lease<O:Observation>(&self,code:&Recovered<'_,O>,guard:&impl Fn()->Result<()>)->Result<()>{
        let result=(||{
            if code.failed.get()||!code.metadata_started.get()||!std::ptr::eq(self.identity,code.identity)||!std::ptr::eq(self.runtime,code.runtime)||self.facts!=code.facts{return Err(refused());}
            self.runtime.lease(guard)
        })();code.latch(result)
    }
    pub(in crate::proxy::policy::installation) fn identity(&self)->&'a Identity{self.identity}
    pub(in crate::proxy::policy::installation) fn recovery_facts<O:Observation>(&self,code:&Recovered<'_,O>,guard:&impl Fn()->Result<()>)->Result<runtime::RecoveryRuntimeFacts>{
        self.check(code,guard)?;let value=self.facts.clone();self.check(code,guard)?;Ok(value)
    }
    pub(in crate::proxy::policy::installation) fn check<O:Observation>(&self,code:&Recovered<'_,O>,guard:&impl Fn()->Result<()>)->Result<()>{
        let result=(||{
            code.check(guard)?;
            if !std::ptr::eq(self.identity,code.identity)||!std::ptr::eq(self.runtime,code.runtime)||self.facts!=code.facts{return Err(refused());}
            self.runtime.check_code(self.identity,&self.facts,guard)
        })();code.latch(result)
    }
    pub(in crate::proxy::policy::installation) fn revalidate<O:Observation>(&self,code:&mut Recovered<'_,O>,guard:&impl Fn()->Result<()>)->Result<()>{
        let result=(||{self.check(code,guard)?;if code.revalidate(guard)?!=self.code{return Err(refused());}self.check(code,guard)})();code.latch(result)
    }
    pub(in crate::proxy::policy::installation) fn layout_data<O:Observation>(&self,code:&Recovered<'_,O>,guard:&impl Fn()->Result<()>)->Result<runtime::RecoveryLayoutData>{
        self.check(code,guard)?;let value=self.runtime.layout_data(self.identity,&self.facts,guard)?;self.check(code,guard)?;Ok(value)
    }
}
#[cfg(target_os="macos")]
pub(in crate::proxy::policy::installation) fn observe_recovery<'a>(runtime:&'a runtime::RecoveryRuntime,i:&'a Identity,guard:&impl Fn()->Result<()>)->Result<Recovered<'a,Native>>{
    Recovered::open(runtime,i,Native::open,guard)
}
