//! Actual current service read and preparation during cold recovery. The owned
//! worker protocol is reused; none of these observations starts installed jobs.
use super::*;
use crate::proxy::policy::VerifiedInputs;
use super::super::super::super::{preflight,preparation};
use preflight::release::bound::{self,Observation};
const NEXT:[&str;2]=[".release-preparation-intent.next",".release-preparation-complete.next"];
const OLD:[&str;2]=[".release-preparation-intent.original",".release-preparation-complete.original"];
#[path="install_macos_release_recovery_publication.rs"]
mod publication;
pub(in crate::proxy::policy::installation) use publication::{Publications,FinalMetadata,Decided};

pub(in crate::proxy::policy::installation) struct Ready<'c,'p,'a>{
    catalog:&'c Catalog<'p,'a>,original:&'c crate::proxy::clock::Cap,read:Option<Observation>,
    preparation:Option<[Record;2]>,old:Vec<Record>,preparation_started:bool,failed:Cell<bool>,publication_started:Cell<bool>,
}
impl<'c,'p,'a> Ready<'c,'p,'a>{
    pub(in crate::proxy::policy::installation) fn identity(&self) -> &'a Identity {
        self.catalog.prepared.context.identity()
    }
    pub(in crate::proxy::policy::installation) fn open<O:code::Observation>(catalog:&'c Catalog<'p,'a>,code:&mut code::Recovered<'_,O>,original:&'c crate::proxy::clock::Cap,
        select:impl FnOnce(&VerifiedInputs)->Result<Vec<String>>,observe:impl FnMut()->Result<(Account,String)>,launcher:&mut impl bound::Launcher,
        users:&impl Fn(u32)->Result<User>,guard:&impl Fn()->Result<()>)->Result<Self>{
        if catalog.service_started.replace(true){catalog.failed.set(true);return Err(refused());}
        let basic=||{original.remaining()?;guard()?;original.remaining()?;Ok(())};
        basic()?;catalog.check(code,users,&basic)?;catalog.prepared.context.revalidate(code,&basic)?;
        let i=catalog.prepared.context.identity();
        let lease=||{basic()?;catalog.prepared.lease(code,&basic)?;basic()};
        let read=bound::verify(i,select,observe,launcher,&||catalog.check(code,users,&basic),&lease)?;
        let value=Self{catalog,original,read:Some(read),preparation:None,old:Vec::new(),preparation_started:false,failed:Cell::new(false),publication_started:Cell::new(false)};
        let checked=catalog.prepared.context.revalidate(code,&basic).and_then(|_|value.check(code,users,guard));
        match checked{Ok(())=>Ok(value),Err(error)=>Err::<(),_>(error).and(value.close(code,users,guard)).and_then(|_|Err(refused()))}
    }
    fn latch<T>(&self,result:Result<T>)->Result<T>{if result.is_err(){self.failed.set(true);}result}
    fn budget(&self,guard:&impl Fn()->Result<()>)->Result<()>{
        let result=(||{if self.failed.get(){return Err(refused());}self.original.remaining()?;guard()?;self.original.remaining()?;self.read.as_ref().ok_or_else(refused)?.check_deadlines()})();self.latch(result)
    }
    fn lease<O:code::Observation>(&self,code:&code::Recovered<'_,O>,guard:&impl Fn()->Result<()>)->Result<()>{
        let result=(||{if self.failed.get(){return Err(refused());}self.original.remaining()?;self.catalog.prepared.lease(code,guard)?;self.original.remaining()?;self.read.as_ref().ok_or_else(refused)?.check_deadlines()})();self.latch(result)
    }
    fn namespace(&self)->Result<()>{
        let i=self.catalog.prepared.context.identity();i.installation.check()?;
        for name in NEXT{if i.installation.has_entry(name)?{return Err(refused());}}
        let a=i.installation.has_entry(OLD[0])?;let b=i.installation.has_entry(OLD[1])?;
        if a!=b{return Err(refused());}
        if self.preparation.is_some()&&(a!=!self.old.is_empty()||!matches!(self.old.len(),0|2)){return Err(refused());}Ok(())
    }
    pub(in crate::proxy::policy::installation) fn check<O:code::Observation>(&self,code:&code::Recovered<'_,O>,users:&impl Fn(u32)->Result<User>,guard:&impl Fn()->Result<()>)->Result<()>{
        if self.failed.get(){return Err(refused());}
        let basic=||{self.original.remaining()?;guard()?;self.original.remaining()?;Ok(())};
        let result=(||{
            basic()?;self.catalog.check(code,users,&basic)?;let i=self.catalog.prepared.context.identity();let read=self.read.as_ref().ok_or_else(refused)?;
            let lease=||{basic()?;self.catalog.prepared.lease(code,&basic)?;basic()};read.check(i,&lease)?;
            if let Some(records)=&self.preparation{
                self.namespace()?;for r in self.old.iter().chain(records){r.check_bytes(&i.installation)?;}
                preparation::release::verify_data(i,read,&records[0],&records[1],&lease)?;
                for r in self.old.iter().chain(records){r.check_bytes(&i.installation)?;}self.namespace()?;
            }
            self.catalog.check(code,users,&basic)?;self.original.remaining()?;read.check_deadlines()
        })();self.latch(result)
    }
    pub(in crate::proxy::policy::installation) fn observe_preparation<O:code::Observation>(&mut self,code:&mut code::Recovered<'_,O>,users:&impl Fn(u32)->Result<User>,guard:&impl Fn()->Result<()>)->Result<()>{
        if self.preparation_started||self.failed.get(){self.failed.set(true);return Err(refused());}self.preparation_started=true;
        let mut current=Vec::new();let mut old=Vec::new();
        let result=(||{
            self.check(code,users,guard)?;self.namespace()?;let i=self.catalog.prepared.context.identity();
            let lease=||{self.original.remaining()?;self.catalog.prepared.lease(code,guard)?;self.original.remaining()?;Ok(())};
            if i.installation.has_entry(OLD[0])?{for name in OLD{lease()?;old.push(i.installation.record_exact(name,16384,0o600)?);}}
            for name in files::release_preparation::CURRENT{lease()?;current.push(i.installation.record_exact(name,16384,0o600)?);}
            preparation::release::verify_data(i,self.read.as_ref().ok_or_else(refused)?,&current[0],&current[1],&lease)?;
            self.check(code,users,guard)
        })();
        if let Err(error)=result{self.failed.set(true);let mut closed=Ok(());for r in current.into_iter().chain(old){closed=closed.and(r.close());}return Err::<(),_>(error).and(closed);}
        self.preparation=Some(current.try_into().map_err(|_|refused())?);self.old=old;
        let checked=self.catalog.prepared.context.revalidate(code,&||{self.original.remaining()?;guard()}).and_then(|_|self.check(code,users,guard));self.latch(checked)
    }
    pub(in crate::proxy::policy::installation) fn facts<'s,O:code::Observation>(&'s self,code:&code::Recovered<'_,O>,users:&impl Fn(u32)->Result<User>,guard:&impl Fn()->Result<()>)->Result<&'s crate::proxy::service_check::Facts>{
        let result=(||{self.check(code,users,guard)?;let value=self.read.as_ref().ok_or_else(refused)?.facts(self.catalog.prepared.context.identity(),&||{self.original.remaining()?;self.catalog.prepared.lease(code,guard)})?;self.check(code,users,guard)?;Ok(value)})();self.latch(result)
    }
    pub(in crate::proxy::policy::installation) fn witnesses<O:code::Observation>(&self,code:&mut code::Recovered<'_,O>,users:&impl Fn(u32)->Result<User>,guard:&impl Fn()->Result<()>)->Result<[[u8;32];2]>{
        let result=(||{
            self.check(code,users,guard)?;self.catalog.prepared.context.revalidate(code,&||{self.original.remaining()?;guard()})?;
            let value=[self.facts(code,users,guard)?.commitment()?,self.preparation.as_ref().ok_or_else(refused)?[1].witness()];
            self.check(code,users,guard)?;Ok(value)
        })();self.latch(result)
    }
    pub(in crate::proxy::policy::installation) fn finish_reconciliation<O: code::Observation>(
        self, code: &mut code::Recovered<'_, O>, users: &impl Fn(u32) -> Result<User>,
        report: Result<crate::proxy::install_operation::Inspection>, movement: Option<retirement::MarkerRelease>,
        terminal: &mut Option<retirement::ActivationFence>,
        retired: &impl Fn() -> Result<()>, phase: &impl Fn() -> Result<()>, guard: &impl Fn() -> Result<()>,
    ) -> Result<crate::proxy::install_operation::Inspection> {
        let catalog = self.catalog;
        let original = self.original;
        let budget = movement.as_ref().map(|_| self.read.as_ref().ok_or_else(refused)?.retained_budget()).transpose();
        let closed = self.close(code, users, guard).and(phase());
        let result = report.and_then(|report| { closed?; Ok((report, budget?)) });
        let (report, budget) = match result {
            Ok(value) => value,
            Err(error) => { if let Some(movement) = movement { movement.close()?; } return Err(error); }
        };
        if let Some(movement) = movement {
            if !matches!(report, crate::proxy::install_operation::Inspection::Published) { movement.close()?; return Err(refused()); }
            let budget = budget.ok_or_else(refused)?;
            catalog.prepared.context.revalidate(code, guard)?;
            let pure = || { budget.check()?; original.remaining()?; catalog.prepared.lease(code, &|| Ok(())) };
            let authority = || { phase()?; catalog.check(code, users, guard)?; pure() };
            if terminal.is_some() { return Err(refused()); }
            if let Some(markers) = movement.apply(catalog.prepared.context.identity(), &authority, retired, &pure)? {
                *terminal = Some(retirement::ActivationFence { markers, budget });
            }
        }
        Ok(report)
    }
    pub(in crate::proxy::policy::installation) fn close<O:code::Observation>(mut self,code:&mut code::Recovered<'_,O>,users:&impl Fn(u32)->Result<User>,guard:&impl Fn()->Result<()>)->Result<()>{
        let checked=self.check(code,users,guard);let mut records=Ok(());
        for record in self.preparation.take().into_iter().flatten().chain(self.old.drain(..)){records=records.and(record.close());}
        let mut final_guard=||{
            let basic=||{self.original.remaining()?;guard()?;self.original.remaining()?;Ok(())};
            self.catalog.prepared.context.revalidate(code,&basic)?;self.catalog.check(code,users,&basic)?;self.original.remaining()?;Ok(())
        };
        // The consumed read performs every original policy/TLS/deadline check
        // AFTER this last callback and after all its own descriptions close.
        let read=self.read.take().map(|read|read.close_guarded(&mut final_guard)).transpose().map(|_|());checked.and(records).and(read)
    }
    #[cfg(target_os="macos")]
    pub(in crate::proxy::policy::installation) fn open_native(catalog:&'c Catalog<'p,'a>,code:&mut code::Recovered<'_,code::Native>,original:&'c crate::proxy::clock::Cap,users:&impl Fn(u32)->Result<User>,guard:&impl Fn()->Result<()>)->Result<Self>{
        let i=catalog.prepared.context.identity();
        Self::open(catalog,code,original,|inputs|crate::proxy::routing_scope::RoutingScope::installed(inputs).map(|scope|scope.native_tls_hosts()).map_err(|_|refused()),
            ||Ok((Account::installed(i.account.uid)?,format!("macos|{}",crate::macos::platform_uuid().ok_or_else(refused)?))),&mut bound::Native(crate::proxy::install_operation::ReleaseReader::Recovery),users,guard)
    }
}
