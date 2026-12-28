//! Root keeps its original private Source. Only public requirements and the
//! existing service-authority digests cross into a freshly execed process.
use super::{Expected,Request,Facts,service_check};
use crate::proxy::service_check::JobState;
use super::super::{Source,Account,Result,Record,candidate,refused,tls_policy,tls_renewal};
use crate::proxy::policy::{BindingRef,VerifiedInputs};
use std::time::Instant;

#[derive(Clone,Copy)]
struct Budget{started:super::super::BootstrapBudget,policy:tls_policy::Budget}
impl Budget{
    fn capture(source:&Source)->Result<Self>{
        let value=Self{started:source.operation(),policy:tls_policy::current_budget_at(source.current_state(),source.operation())?};value.check()?;Ok(value)
    }
    fn check(&self)->Result<()>{
        self.started.check()?;self.policy.check()
    }
}
struct Context{private:Record,public:Record,expected:Expected,inputs:VerifiedInputs,tls:Option<tls_renewal::Current>,tls_budget:Option<tls_renewal::Budget>,request:Request}
impl Context{
    fn capture(source:&Source,jobs:JobState,select:impl FnOnce(&VerifiedInputs)->Result<Vec<String>>)->Result<Self>{
        source.check()?;
        let private=source.installation.private_binding()?.ok_or_else(refused)?;
        let public=source.public.public_binding()?.ok_or_else(refused)?;
        if private.bytes()!=public.bytes()||source.public.pending_binding()?.is_some(){return Err(refused());}
        let expected=Expected::capture_with(source.public.directory(),|dir|source.runtime_binding.client(dir))?;
        if expected.anchor!=private.bytes()||expected.runtime!=source.runtime_record.bytes()
            ||candidate(source,expected.binding.enrollment.installation_id.clone())?!=expected.binding
            ||serde_json::to_vec(&expected.binding)?.as_slice()!=private.bytes(){return Err(refused());}
        let(inputs,historical)=VerifiedInputs::observe_binding(source.current_state(),BindingRef::Mac(&expected.binding),None)?;
        if historical{return Err(refused());}
        let hosts=select(&inputs)?;let mut facts=expected.facts(source.account,&source.machine);facts.bind_inputs(&inputs);facts.scope=service_check::scope(&hosts)?;
        let tls=if hosts.is_empty(){None}else{
            let installation=inputs.installation_digest().iter().map(|b|format!("{b:02x}")).collect::<String>();
            let current=tls_renewal::current(source,private.bytes(),&installation)?;
            let covered=current.material().hosts();
            if hosts.iter().any(|host|!covered.contains(host)){return Err(refused());}
            facts.tls=Some(service_check::public_digest(&serde_json::to_vec(current.receipt())?));Some(current)
        };
        let tls_budget=tls.as_ref().map(|value|tls_renewal::Budget::capture_at(value.material(),source.operation())).transpose()?;
        let value=Self{private,public,expected,inputs,tls,tls_budget,request:Request::new(facts,jobs)?};value.check(source)?;Ok(value)
    }
    fn time(&self)->Result<()>{self.inputs.remaining_at(Instant::now(),milvago_browser_agent::Timestamp::now())?;self.tls_budget.map_or(Ok(()),tls_renewal::Budget::check)}
    fn check(&self,source:&Source)->Result<()>{
        source.check()?;self.private.check_bytes(&source.installation)?;self.public.check_bytes(&source.public)?;
        self.expected.check(source.public.directory())?;
        if source.public.pending_binding()?.is_some()||!self.inputs.matches_binding_authority(source.current_state(),BindingRef::Mac(&self.expected.binding)){return Err(refused());}
        if let Some(tls)=&self.tls{tls.check(source)?;}
        self.time()
    }
    fn close(self)->Result<()>{
        let a=self.tls.map(tls_renewal::Current::close).transpose().map(|_|());let b=self.public.close();let c=self.private.close();a.and(b).and(c)
    }
}
#[cfg(test)]
pub(in crate::proxy::policy::installation) fn fixture_request(source:&Source,tls:bool)->Result<Request>{
    let context=Context::capture(source,JobState::Prepared,|_|Ok(if tls{vec!["a.example.com".into(),"b.example.com".into()]}else{vec![]}))?;
    let request=context.request.clone();context.close()?;source.check()?;Ok(request)
}
pub(in crate::proxy::policy::installation) trait Inspector{
    fn observe(&mut self,source:&Source,jobs:JobState,guard:&mut dyn FnMut()->Result<()>,action:&mut dyn FnMut()->Result<()>)->Result<()>;
}
pub(in crate::proxy::policy::installation) trait Launcher{
    fn check(&mut self,source:&Source,request:&Request,guard:&mut dyn FnMut()->Result<()>)->Result<()>;
}
pub(in crate::proxy::policy::installation) struct Observation {
    context: Context,
    budget: Budget,
}
impl Observation {
    pub(in crate::proxy::policy::installation) fn check(&self, source: &Source) -> Result<()> {
        self.budget.check()?;
        self.context.check(source)
    }
    pub(in crate::proxy::policy::installation) fn published_facts(&self, source: &Source) -> Result<&Facts> {
        self.check(source)?;
        if self.context.request.jobs != JobState::Published { return Err(refused()); }
        Ok(&self.context.request.expected)
    }
    pub(in crate::proxy::policy::installation) fn tls_budget(&self) -> Option<tls_renewal::Budget> {
        self.context.tls_budget
    }
    pub(in crate::proxy::policy::installation) fn close(self) -> Result<()> {
        let tls = self.context.tls_budget;
        self.context.close()?;
        self.budget.check()?;
        tls.map_or(Ok(()), tls_renewal::Budget::check)
    }
}

pub(in crate::proxy::policy::installation) fn verify_retained(
    source: &Source,
    jobs: JobState,
    select: impl FnMut(&VerifiedInputs) -> Result<Vec<String>>,
    mut observe: impl FnMut() -> Result<(Account, String)>,
    inspector: &mut impl Inspector,
    launcher: &mut impl Launcher,
    lease: &impl Fn() -> Result<()>,
    mut checked: impl FnMut(&Facts) -> Result<()>,
) -> Result<Observation> {
    lease()?;
    let budget = Budget::capture(source)?;
    let context = Context::capture(source, jobs, select)?;
    let mut guard = || -> Result<()> {
        lease()?;
        budget.check()?;
        context.check(source)?;
        if observe()? != (source.account, source.machine.clone()) { return Err(refused()); }
        context.check(source)?;
        budget.check()?;
        lease()
    };
    let mut completed = false;
    guard()?;
    inspector.observe(source, jobs, &mut guard, &mut || {
        if completed { return Err(refused()); }
        lease()?;
        budget.check()?;
        context.check(source)?;
        launcher.check(source, &context.request, &mut || {
            lease()?;
            budget.check()?;
            context.time()
        })?;
        // The launcher has already checked the reply, process exit and closes.
        context.check(source)?;
        budget.check()?;
        lease()?;
        checked(&context.request.expected)?;
        completed = true;
        Ok(())
    })?;
    if !completed { return Err(refused()); }
    context.check(source)?;
    budget.check()?;
    lease()?;
    Ok(Observation { context, budget })
}

pub(in crate::proxy::policy::installation) fn perform(
    source: Source,
    select: impl FnMut(&VerifiedInputs) -> Result<Vec<String>>,
    observe: impl FnMut() -> Result<(Account, String)>,
    mut inspector: impl Inspector,
    mut launcher: impl Launcher,
) -> Result<()> {
    let observation = verify_retained(&source, JobState::Published, select, observe, &mut inspector, &mut launcher, &|| Ok(()), |_| Ok(()));
    let limits = observation.as_ref().ok().map(|result| (result.budget, result.context.tls_budget));
    let result = observation.and_then(Observation::close);
    let closed = source.finish();
    result.and(closed)?;
    let (budget, tls) = limits.ok_or_else(refused)?;
    budget.check()?;
    tls.map_or(Ok(()), tls_renewal::Budget::check)
}
#[cfg(target_os="macos")]
pub(in crate::proxy::policy::installation) struct Native;
#[cfg(target_os="macos")]
impl Inspector for Native{
    fn observe(&mut self,source:&Source,jobs:JobState,guard:&mut dyn FnMut()->Result<()>,action:&mut dyn FnMut()->Result<()>)->Result<()>{super::super::components::verify_existing(source,jobs,guard,action)}
}
#[cfg(target_os="macos")]
impl Launcher for Native{
    fn check(&mut self,source:&Source,request:&Request,guard:&mut dyn FnMut()->Result<()>)->Result<()>{
        use super::super::service_artifacts;
        let binaries=source.runtime_binding.installed_binaries()?;let expected=&binaries[0];
        let historical = source.runtime_binding.version() != env!("CARGO_PKG_VERSION");
        crate::proxy::install_operation::check_service(request,historical.then_some(expected),|file|{
            if historical { service_artifacts::native(expected)?; }
            service_artifacts::hash(file,expected,source.operation())
        },guard)
    }
}
#[cfg(target_os="macos")]
pub(super) fn installed(source:Source,observe:impl FnMut()->Result<(Account,String)>)->Result<()>{
    perform(source,|inputs|crate::proxy::routing_scope::RoutingScope::installed(inputs).map(|scope|scope.native_tls_hosts()).map_err(|_|refused()),observe,Native,Native)
}
