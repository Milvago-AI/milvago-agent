//! Current Root expectations under the retained administrative identity. Nothing
//! here reconstructs an active Source or renews the original operation lease.
use super::super::{Expected,Facts,service_check};
#[cfg_attr(not(target_os = "macos"), allow(unused_imports))]
use super::super::super::{Identity,Anchor,Account,BootstrapBudget,Result,refused,tls_policy,tls_renewal,service_artifacts};
use crate::proxy::{policy::{BindingRef,VerifiedInputs},service_check::ReleaseRequest,service_release_read::Snapshot};
use std::time::Instant;

struct Context{
    anchor:Anchor,expected:Expected,policy:tls_policy::Current,inputs:VerifiedInputs,
    tls:Option<tls_renewal::ReadCurrent>,snapshot:Snapshot,request:ReleaseRequest,
    operation:BootstrapBudget,documents:tls_policy::Budget,hosts:Vec<String>,
}
impl Context{
    fn capture(identity:&Identity,select:impl FnOnce(&VerifiedInputs)->Result<Vec<String>>,lease:&impl Fn()->Result<()>)->Result<Self>{
        lease()?;identity.check()?;
        if identity.runtime_binding.version()!=env!("CARGO_PKG_VERSION"){return Err(refused());}
        let operation=identity.operation();let anchor=Anchor::capture_identity(identity)?;
        let expected=Expected::capture(identity.public.directory())?;
        if expected.anchor!=anchor.private.bytes()||expected.runtime!=identity.runtime_record.bytes(){return Err(refused());}
        let policy=tls_policy::Current::load(identity)?;policy.check(identity)?;
        let state=policy.state(identity);let documents=tls_policy::current_budget_at(state,operation)?;
        let(inputs,historical)=VerifiedInputs::observe_binding(state,BindingRef::Mac(&expected.binding),None)?;
        if historical{return Err(refused());}
        let hosts=select(&inputs)?;let mut facts=expected.facts(identity.account,&identity.machine);facts.bind_inputs(&inputs);
        facts.scope=service_check::scope(&hosts)?;
        let tls=if hosts.is_empty(){tls_renewal::require_absent_data(identity)?;None}else{
            let installation=inputs.installation_digest().iter().map(|b|format!("{b:02x}")).collect::<String>();
            let current=tls_renewal::ReadCurrent::capture(identity,anchor.private.bytes(),&installation,&||{lease()?;operation.check()?;documents.check()})?;
            if hosts.iter().any(|host|!current.hosts().contains(host)){return Err(refused());}
            facts.tls=Some(service_check::public_digest(&serde_json::to_vec(current.receipt())?));Some(current)
        };
        let snapshot=Snapshot::capture(identity.public.directory())?;let request=ReleaseRequest::new(facts,&snapshot)?;
        let value=Self{anchor,expected,policy,inputs,tls,snapshot,request,operation,documents,hosts};value.check(identity,lease)?;Ok(value)
    }
    fn time(&self)->Result<()>{
        self.operation.check()?;self.documents.check()?;self.inputs.remaining_at(Instant::now(),milvago_browser_agent::Timestamp::now())?;
        self.tls.as_ref().map_or(Ok(()),|tls|tls.budget().check())
    }
    fn check(&self,identity:&Identity,lease:&impl Fn()->Result<()>)->Result<()>{
        lease()?;self.time()?;identity.check()?;self.anchor.check(identity)?;
        self.expected.check(identity.public.directory())?;self.policy.check(identity)?;
        self.snapshot.check(identity.public.directory())?;self.request.check_snapshot(&self.snapshot)?;
        if self.expected.runtime!=identity.runtime_record.bytes()||!self.inputs.matches_binding_authority(self.policy.state(identity),BindingRef::Mac(&self.expected.binding)){return Err(refused());}
        if let Some(tls)=&self.tls{tls.check(identity,&||{lease()?;self.time()})?;}else{tls_renewal::require_absent_data(identity)?;}
        self.time()?;lease()?;self.time()
    }
    fn close(self)->Result<()>{
        self.close_guarded(&mut||Ok(()))
    }
    fn close_guarded(self,guard:&mut impl FnMut()->Result<()>)->Result<()>{
        let checked=self.time();let tls_budget=self.tls.as_ref().map(tls_renewal::ReadCurrent::budget);
        let a=self.tls.map(tls_renewal::ReadCurrent::close).transpose().map(|_|());
        let b=self.policy.close();let c=self.anchor.close();
        // No callback follows these original signed/document/TLS clock checks.
        checked.and(a).and(b).and(c).and(guard()).and(self.operation.check()).and(self.documents.check())
            .and(self.inputs.remaining_at(Instant::now(),milvago_browser_agent::Timestamp::now()).map(|_|()).map_err(|_|refused()))
            .and(tls_budget.map_or(Ok(()),|budget|budget.check()))
    }
}
pub(in crate::proxy::policy::installation) trait Launcher{
    fn check(&mut self,identity:&Identity,request:&ReleaseRequest,guard:&mut dyn FnMut()->Result<()>)->Result<()>;
}
pub(in crate::proxy::policy::installation) struct Observation{context:Context}
pub(in crate::proxy::policy::installation) struct ReadBudget {
    operation: BootstrapBudget,
    documents: tls_policy::Budget,
    inputs: std::sync::Arc<crate::proxy::policy::Observation>,
    tls: Option<tls_renewal::Budget>,
}
impl ReadBudget {
    pub(in crate::proxy::policy::installation) fn check(&self) -> Result<()> {
        self.operation.check()?;
        self.documents.check()?;
        self.inputs.remaining(Instant::now(), milvago_browser_agent::Timestamp::now())?;
        self.tls.map_or(Ok(()), |budget| budget.check())
    }
}
impl Observation{
    pub(in crate::proxy::policy::installation) fn retained_budget(&self) -> Result<ReadBudget> {
        self.check_deadlines()?;
        let value = ReadBudget { operation: self.context.operation, documents: self.context.documents,
            inputs: self.context.inputs.observation()?, tls: self.tls_budget() };
        value.check()?;
        Ok(value)
    }
    pub(in crate::proxy::policy::installation) fn check_deadlines(&self)->Result<()>{self.context.time()}
    pub(in crate::proxy::policy::installation) fn close_guarded(self,guard:&mut impl FnMut()->Result<()>)->Result<()>{self.context.close_guarded(guard)}
    pub(in crate::proxy::policy::installation) fn check(&self,identity:&Identity,lease:&impl Fn()->Result<()>)->Result<()>{self.context.check(identity,lease)}
    pub(in crate::proxy::policy::installation) fn facts<'a>(&'a self,identity:&Identity,lease:&impl Fn()->Result<()>)->Result<&'a Facts>{self.check(identity,lease)?;Ok(&self.context.request.expected)}
    pub(in crate::proxy::policy::installation) fn native_hosts(&self)->&[String]{&self.context.hosts}
    pub(in crate::proxy::policy::installation) fn tls_budget(&self)->Option<tls_renewal::Budget>{self.context.tls.as_ref().map(tls_renewal::ReadCurrent::budget)}
    pub(in crate::proxy::policy::installation) fn close(self)->Result<()>{self.context.close()}
}
pub(in crate::proxy::policy::installation) fn verify(
    identity:&Identity,select:impl FnOnce(&VerifiedInputs)->Result<Vec<String>>,mut observe:impl FnMut()->Result<(Account,String)>,
    launcher:&mut impl Launcher,guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>,
)->Result<Observation>{
    guard()?;lease()?;let context=Context::capture(identity,select,lease)?;
    let check=||->Result<()>{guard()?;context.check(identity,lease)?;Ok(())};
    let result=(||{
        check()?;if observe()? !=(identity.account,identity.machine.clone()){return Err(refused());}check()?;
        launcher.check(identity,&context.request,&mut ||{lease()?;context.time()})?;
        // Only after reply, EOF, exit0, reap and closes from the owned launcher.
        check()?;if observe()? !=(identity.account,identity.machine.clone()){return Err(refused());}check()
    })();
    if let Err(error)=result{let closed=context.close();closed?;return Err(error);}
    Ok(Observation{context})
}
#[cfg(target_os="macos")]
pub(in crate::proxy::policy::installation) struct Native(pub(in crate::proxy::policy::installation) crate::proxy::install_operation::ReleaseReader);
#[cfg(target_os="macos")]
impl Launcher for Native{
    fn check(&mut self,identity:&Identity,request:&ReleaseRequest,guard:&mut dyn FnMut()->Result<()>)->Result<()>{
        let binaries=identity.runtime_binding.installed_binaries()?;let expected=&binaries[0];
        crate::proxy::install_operation::check_release_service(self.0,request,|file|service_artifacts::hash(file,expected,identity.operation()),guard)
    }
}
