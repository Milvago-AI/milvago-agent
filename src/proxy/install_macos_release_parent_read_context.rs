//! Original policy, enrollment and TLS readers survive the runtime rename.
//! Prospective expectations remain data, never a service observation or permit.
use super::*;
use crate::proxy::{policy::{BindingRef,VerifiedInputs},service_check::{self,Facts,ParentReleaseRequest},service_release_read::ProspectiveSnapshot};

struct Read{snapshot:ProspectiveSnapshot,request:ParentReleaseRequest}
pub(in crate::proxy::policy::installation) struct ReadContext{
    scope:LayoutScope,anchor:Anchor,binding:Binding,policy:tls_policy::Current,inputs:VerifiedInputs,
    documents:tls_policy::Budget,tls:Option<tls_renewal::ReadCurrent>,hosts:Vec<String>,read:Option<Read>,failed:Cell<bool>,
}
pub(in crate::proxy::policy::installation) fn capture_read_context(source:&Source,operation:uuid::Uuid,expected:&runtime::SuccessorRequirements,
    observation:ObservationBudget,publication:runtime::PublicationBudget,select:impl FnOnce(&VerifiedInputs)->Result<Vec<String>>,guard:&impl Fn()->Result<()>)->Result<ReadContext>{
    guard()?;let scope=LayoutScope::capture(source,operation,expected,observation,publication)?;
    let anchor=Anchor::capture(source)?;
    let policy=match tls_policy::Current::load(source){Ok(value)=>value,Err(error)=>return Err::<ReadContext,_>(error).and(anchor.close().and_then(|_|Err(refused())))};
    let mut tls=None;
    let result=(||{
        let lease=||{scope.time()?;source.check()?;guard()};lease()?;anchor.check(source)?;policy.check(source)?;
        if source.installation.has_entry(".tls-policy.pending")?{return Err(refused());}
        let binding=Binding::parse(anchor.private.bytes(),crate::extension_update::EDITION)?;
        let documents=tls_policy::current_budget_at(policy.state(source),scope.budget)?;
        let(inputs,historical)=VerifiedInputs::observe_binding(policy.state(source),BindingRef::Mac(&binding),None)?;
        if historical{return Err(refused());}
        let hosts=select(&inputs)?;service_check::scope(&hosts)?;
        if hosts.is_empty(){tls_renewal::require_absent_data(source)?;}else{
            let installation=inputs.installation_digest().iter().map(|b|format!("{b:02x}")).collect::<String>();
            tls=Some(tls_renewal::ReadCurrent::capture(source,anchor.private.bytes(),&installation,&||{lease()?;documents.check()})?);
            if hosts.iter().any(|host|!tls.as_ref().is_some_and(|current|current.hosts().contains(host))){return Err(refused());}
        }
        lease()?;documents.check()?;inputs.remaining_at(Instant::now(),milvago_browser_agent::Timestamp::now())?;
        anchor.check(source)?;policy.check(source)?;lease()?;Ok((binding,documents,inputs,hosts))
    })();
    let(binding,documents,inputs,hosts)=match result{
        Ok(value)=>value,
        Err(error)=>{let a=tls.take().map(tls_renewal::ReadCurrent::close).transpose().map(|_|());let b=policy.close();let c=anchor.close();return Err::<ReadContext,_>(error).and(a.and(b).and(c).and_then(|_|Err(refused())));}
    };
    let value=ReadContext{scope,anchor,binding,policy,inputs,documents,tls,hosts,read:None,failed:Cell::new(false)};
    let checked=value.time().and(source.check()).and(guard());
    if let Err(error)=checked{return Err::<ReadContext,_>(error).and(value.release().and_then(|_|Err(refused())));}
    Ok(value)
}
impl ReadContext{
    fn time(&self)->Result<()>{
        self.scope.time()?;self.documents.check()?;self.inputs.remaining_at(Instant::now(),milvago_browser_agent::Timestamp::now())?;
        self.tls.as_ref().map_or(Ok(()),|tls|tls.budget().check())
    }
    fn base(&self,i:&Identity,view:&View,guard:&impl Fn()->Result<()>)->Result<()>{
        self.time()?;self.scope.check(i,view,guard)?;view.check_applied(i)?;self.anchor.check(i)?;self.policy.check(i)?;
        match &self.policy{
            tls_policy::Current::Original=>if i.installation.has_entry("tls-policy.json")?{return Err(refused());},
            tls_policy::Current::Snapshot{record,..}=>record.check_bytes(&i.installation)?,
        }
        if i.installation.has_entry(".tls-policy.pending")?||!self.inputs.matches_binding_authority(self.policy.state(i),BindingRef::Mac(&self.binding)){return Err(refused());}
        let pulse=||{self.scope.check(i,view,guard)?;view.check_applied(i)?;self.time()};
        if let Some(tls)=&self.tls{tls.check_parent(i,&pulse)?;}else{tls_renewal::require_absent_data(i)?;}
        pulse()
    }
    pub(in crate::proxy::policy::installation) fn check(&self,i:&Identity,view:&View,guard:&impl Fn()->Result<()>)->Result<()>{
        if self.failed.get(){return Err(refused());}
        let result=(||{
            self.base(i,view,guard)?;
            if let Some(read)=&self.read{
                read.snapshot.check(i.public.directory(),&view.expected.prospective()?,view.operation)?;
                read.request.check_prospective_snapshot(&read.snapshot)?;
                #[cfg(target_os="macos")]
                read.request.check_time(crate::proxy::clock::now()?)?;
            }
            self.base(i,view,guard)
        })();if result.is_err(){self.failed.set(true);}result
    }
    // The numeric end is correlation data. Original typed budgets remain checked
    // throughout; this method creates no cap or execution authority from it.
    pub(in crate::proxy::policy::installation) fn prepare(&mut self,i:&Identity,view:&View,original_end:u64,guard:&impl Fn()->Result<()>)->Result<()>{
        if self.failed.replace(true)||self.read.is_some(){return Err(refused());}
        self.base(i,view,guard)?;if view.read_started.replace(true){return Err(refused());}
        let mut facts=Facts{uid:i.account.uid,gid:i.account.gid,user:i.account.user_record,group:i.account.group_record,directory:self.scope.roots[0],
            anchor:service_check::public_digest(self.anchor.private.bytes()),runtime:service_check::public_digest(view.expected.runtime()),machine:service_check::public_digest(i.machine.as_bytes()),
            installation:[0;32],authority:[0;32],policy:[0;32],catalogue:[0;32],generation:0,scope:service_check::scope(&self.hosts)?,tls:None};
        facts.bind_inputs(&self.inputs);
        if let Some(tls)=&self.tls{facts.tls=Some(service_check::public_digest(&serde_json::to_vec(tls.receipt())?));}
        let snapshot=ProspectiveSnapshot::capture(i.public.directory(),&view.expected.prospective()?,view.operation)?;
        let request=ParentReleaseRequest::new(facts,&snapshot,original_end)?;
        self.base(i,view,guard)?;self.read=Some(Read{snapshot,request});self.failed.set(false);self.check(i,view,guard)
    }
    pub(in crate::proxy::policy::installation) fn request<'a>(&'a self,i:&Identity,view:&View,guard:&impl Fn()->Result<()>)->Result<&'a ParentReleaseRequest>{
        self.check(i,view,guard)?;self.read.as_ref().map(|read|&read.request).ok_or_else(refused)
    }
    fn release(self)->Result<()>{
        let checked=self.time();let a=self.tls.map(tls_renewal::ReadCurrent::close).transpose().map(|_|());let b=self.policy.close();let c=self.anchor.close();
        checked.and(a).and(b).and(c).and(self.scope.time()).and(self.documents.check())
            .and_then(|_|self.inputs.remaining_at(Instant::now(),milvago_browser_agent::Timestamp::now()).map(|_|()).map_err(|_|refused()))
    }
    pub(in crate::proxy::policy::installation) fn close(self,i:&Identity,view:&View,guard:&impl Fn()->Result<()>)->Result<()>{
        let checked=self.check(i,view,guard);let released=self.release();checked.and(released).and(view.check_applied(i)).and(guard())
    }
}

pub(in crate::proxy::policy::installation) trait ParentLauncher{
    // Success includes the exact reply, EOF, exit0, reap and checked closes.
    fn check(&mut self,expected:&milvago_macos_artifact_identity::ExpectedInstalledBinary,request:&ParentReleaseRequest,guard:&mut dyn FnMut()->Result<()>)->Result<()>;
}
pub(in crate::proxy::policy::installation) struct ParentService<'c>{context:ReadContext,original:&'c crate::proxy::clock::Cap}
impl ReadContext{
    pub(in crate::proxy::policy::installation) fn observe<'c,O:code::Observation>(mut self,i:&Identity,view:&View,code:&mut code::Retained<'_,O>,original:&'c crate::proxy::clock::Cap,
        mut observe:impl FnMut()->Result<(Account,String)>,launcher:&mut impl ParentLauncher,guard:&impl Fn()->Result<()>)->Result<ParentService<'c>>{
        let lease=||{original.remaining()?;guard()};let guard=&lease;
        let result=(||{
            let original_end=original.end()?;code.revalidate(view,guard)?;self.prepare(i,view,original_end,guard)?;
            let(expected,_,_)=view.expected.installed_code()?;
            {
                let pulse=||{self.check(i,view,guard)?;code.check(view,guard)?;self.check(i,view,guard)};
                pulse()?;if observe()? !=(i.account,i.machine.clone()){return Err(refused());}pulse()?;
                let request=self.request(i,view,guard)?;
                launcher.check(&expected[0],request,&mut||pulse())?;
                pulse()?;if observe()? !=(i.account,i.machine.clone()){return Err(refused());}pulse()?;
            }
            code.revalidate(view,guard)?;self.check(i,view,guard)?;guard()
        })();
        if let Err(error)=result{self.failed.set(true);let closed=self.close(i,view,guard);return Err::<ParentService,_>(error).and(closed.and_then(|_|Err(refused())));}
        Ok(ParentService{context:self,original})
    }
    #[cfg(target_os="macos")]
    pub(in crate::proxy::policy::installation) fn observe_native<'c>(self,i:&Identity,view:&View,code:&mut code::Retained<'_,code::Native>,original:&'c crate::proxy::clock::Cap,guard:&impl Fn()->Result<()>)->Result<ParentService<'c>>{
        let mut launcher=NativeParentLauncher{operation:i.operation(),original};
        self.observe(i,view,code,original,||{
            let account=Account::installed(i.account.uid)?;
            let machine=format!("macos|{}",crate::macos::platform_uuid().ok_or_else(refused)?);Ok((account,machine))
        },&mut launcher,guard)
    }
}
impl ParentService<'_>{
    pub(in crate::proxy::policy::installation) fn native_hosts<'a,O:code::Observation>(&'a self,i:&Identity,view:&View,code:&code::Retained<'_,O>,guard:&impl Fn()->Result<()>)->Result<&'a [String]>{
        self.check(i,view,code,guard)?;Ok(&self.context.hosts)
    }
    pub(in crate::proxy::policy::installation) fn check<O:code::Observation>(&self,i:&Identity,view:&View,code:&code::Retained<'_,O>,guard:&impl Fn()->Result<()>)->Result<()>{
        let result=(||{self.original.remaining()?;self.context.check(i,view,guard)?;code.check(view,guard)?;self.context.check(i,view,guard)?;self.original.remaining()?;Ok(())})();
        if result.is_err(){self.context.failed.set(true);}result
    }
    pub(in crate::proxy::policy::installation) fn facts<'a,O:code::Observation>(&'a self,i:&Identity,view:&View,code:&code::Retained<'_,O>,guard:&impl Fn()->Result<()>)->Result<&'a Facts>{
        self.check(i,view,code,guard)?;Ok(self.context.request(i,view,guard)?.expected())
    }
    pub(in crate::proxy::policy::installation) fn witness<O:code::Observation>(&self,i:&Identity,view:&View,code:&code::Retained<'_,O>,guard:&impl Fn()->Result<()>)->Result<[u8;32]>{
        let value=self.facts(i,view,code,guard)?.commitment()?;self.check(i,view,code,guard)?;Ok(value)
    }
    pub(in crate::proxy::policy::installation) fn close<O:code::Observation>(self,i:&Identity,view:&View,code:&code::Retained<'_,O>,guard:&impl Fn()->Result<()>)->Result<()>{
        let lease=||{self.original.remaining()?;guard()};let checked=self.check(i,view,code,&lease);let closed=self.context.close(i,view,&lease);checked.and(closed).and(code.check(view,&lease)).and(lease())
    }
}
#[cfg(target_os="macos")]
struct NativeParentLauncher<'c>{operation:BootstrapBudget,original:&'c crate::proxy::clock::Cap}
#[cfg(target_os="macos")]
impl ParentLauncher for NativeParentLauncher<'_>{
    fn check(&mut self,expected:&milvago_macos_artifact_identity::ExpectedInstalledBinary,request:&ParentReleaseRequest,guard:&mut dyn FnMut()->Result<()>)->Result<()>{
        crate::proxy::install_operation::check_parent_service(request,expected,self.original,|file|{
            self.operation.check()?;service_artifacts::hash(file,expected,self.operation)?;service_artifacts::native(expected)?;self.operation.check()
        },guard)
    }
}
