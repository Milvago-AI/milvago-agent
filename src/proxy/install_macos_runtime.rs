//! Fresh Root publication of authenticated requirements; no service activation.
use super::{Account,InstallerProvision,Result,RootDirectory,Record,account_create};
use std::{fs::File,time::{Duration,Instant}};
use base64::{Engine as _,engine::general_purpose::STANDARD};
use serde::{Deserialize,Serialize};
#[path="install_macos_runtime_release.rs"]
mod release;
#[cfg(target_os="macos")]
pub(crate) use release::check_staged_runtime;
use release::VerifiedRuntimeRelease;
pub(super) use release::{VerifiedSuccessor,PublicationBudget};
pub(super) use release::LifecyclePeers;
pub(super) use release::VerifiedOriginRelease;
#[path="install_macos_runtime_parent.rs"]
mod parent_read;
pub(super) use parent_read::AppliedReadParent;
pub(super) use parent_read::{RecoveryRuntime,RecoveryRuntimeFacts,RecoveryLayoutData};

fn refused()->Box<dyn std::error::Error+Send+Sync>{"macOS runtime preparation requires reconciliation".into()}
fn machine(value:&str)->bool{value.strip_prefix("macos|").and_then(crate::bootstrap::canonical_hardware_uuid).is_some_and(|id|value==format!("macos|{id}"))}
#[derive(Deserialize,Serialize)]
#[serde(deny_unknown_fields)]
struct AccountIdentity{gid:u32,group_record:uuid::Uuid,uid:u32,user_record:uuid::Uuid}
impl AccountIdentity{
    fn from_account(value:Account)->Self{Self{gid:value.gid,group_record:value.group_record,uid:value.uid,user_record:value.user_record}}
    fn account(&self)->Account{Account{uid:self.uid,gid:self.gid,user_record:self.user_record,group_record:self.group_record}}
}
#[derive(Deserialize,Serialize)]
#[serde(deny_unknown_fields)]
struct Intent{account:AccountIdentity,edition:String,kind:String,machine:String,release_request:String,runtime_sha256:String,schema:u32,
    #[serde(default,skip_serializing_if="Option::is_none")]
    account_creation:Option<[[u8;32];2]>}
#[cfg(test)]
fn intent(release:&VerifiedRuntimeRelease,account:Account,machine:&str)->Result<Vec<u8>>{
    bound_intent(release,account,machine,None)
}
fn bound_intent(release:&VerifiedRuntimeRelease,account:Account,machine:&str,account_creation:Option<[[u8;32];2]>)->Result<Vec<u8>>{
    account.validate()?;if !self::machine(machine){return Err(refused());}
    let value=Intent{account:AccountIdentity::from_account(account),edition:crate::extension_update::EDITION.into(),kind:"macos-runtime-bootstrap".into(),machine:machine.into(),release_request:String::from_utf8(release.encoded()?)?,runtime_sha256:crate::sha256_hex(&release.runtime(account.uid)?),schema:if account_creation.is_some(){2}else{1},account_creation};
    let bytes=serde_json::to_vec(&value)?;if bytes.len()>16384{return Err(refused());}Ok(bytes)
}

/// A durable point-in-time binding. It does not claim to have created or own
/// either OS record, or to have verified installed artifact placement.
pub(super) struct Binding{record:Record,account_creation:account_create::Evidence,account:Account,machine:String,key:[u8;32],runtime:Vec<u8>,release:VerifiedRuntimeRelease,successor:Option<VerifiedRuntimeRelease>}
// Metadata for the exactly compiled side of a verified predecessor pair.
// This type neither starts code nor authorizes a filesystem transition.
pub(super) struct Replacement{release:VerifiedRuntimeRelease,runtime:Vec<u8>,intent:Vec<u8>,previous:[u8;32],previous_request:Vec<u8>}
// Expected future bytes for an old parent, never an ordinary runtime binding.
// The compiled-current checks in Binding::load and replacement stay unchanged.
pub(super) struct SuccessorRequirements{release:VerifiedSuccessor,runtime:Vec<u8>,intent:Vec<u8>,previous_request:Vec<u8>}
impl SuccessorRequirements{
    pub(super) fn prospective(&self)->Result<ProspectiveRuntime<'_>>{self.check()?;Ok(ProspectiveRuntime(self))}
    pub(super) fn installed_code(&self)->Result<([milvago_macos_artifact_identity::ExpectedInstalledBinary;2],milvago_macos_artifact_identity::ExpectedInstalledReview,milvago_macos_artifact_identity::ExpectedInstalledApplication)>{
        self.check()?;let value=(self.release.binary_artifacts()?,self.release.review_artifact()?,self.release.application_artifact()?);self.check()?;Ok(value)
    }
    pub(super) fn check_binding(&self,binding:&Binding)->Result<()>{
        self.check()?;
        if self.previous()!=binding.release.commitment()||self.previous_request!=binding.release.encoded()?{return Err(refused());}
        let(runtime,intent)=self.release.runtime_intent(binding.account,&binding.machine,binding.account_creation.witnesses())?;
        if runtime!=self.runtime||intent!=self.intent{return Err(refused());}self.check()
    }
    pub(super) fn check(&self)->Result<()>{self.release.fresh()}
    pub(super) fn runtime(&self)->&[u8]{&self.runtime}
    pub(super) fn intent(&self)->&[u8]{&self.intent}
    pub(super) fn previous(&self)->[u8;32]{self.release.previous()}
    pub(super) fn commitment(&self)->[u8;32]{self.release.commitment()}
    pub(super) fn requests(&self)->Result<(&[u8],Vec<u8>)>{self.check()?;Ok((&self.previous_request,self.release.encoded()?))}
}
impl Replacement{
    pub(super) fn check(&self)->Result<()>{self.release.fresh()}
    pub(super) fn runtime(&self)->&[u8]{&self.runtime}
    pub(super) fn intent(&self)->&[u8]{&self.intent}
    pub(super) fn previous(&self)->[u8;32]{self.previous}
    pub(super) fn commitment(&self)->[u8;32]{self.release.commitment()}
    pub(super) fn requests(&self)->Result<(&[u8],Vec<u8>)>{Ok((&self.previous_request,self.release.encoded()?))}
    pub(super) fn budget(&self,operation:super::BootstrapBudget)->Result<PublicationBudget>{
        self.release.publication_budget_at(milvago_browser_agent::Timestamp::now(),Instant::now(),operation)
    }
}
/// Public requirements from an already verified Root binding, not a version
/// override for ordinary clients or a live process observation.
pub(in crate::proxy) struct RetainedRuntime<'a>(&'a Binding);
/// Future signed document data for read-only parent expectations. This has no
/// conversion to an ordinary Binding, Source, startup or process authority.
pub(in crate::proxy) struct ProspectiveRuntime<'a>(&'a SuccessorRequirements);
impl ProspectiveRuntime<'_>{
    pub(in crate::proxy) fn bytes(&self)->&[u8]{self.0.runtime()}
    pub(in crate::proxy) fn release_pair(&self)->Result<([u8;32],[u8;32])>{self.0.check()?;Ok((self.0.previous(),self.0.commitment()))}
    pub(in crate::proxy) fn lifecycle_pins(&self,context:[u8;32])->Result<crate::proxy::lifecycle_service::Pins>{
        self.0.check()?;let peers=self.0.release.peers()?;let value=lifecycle_pins(&peers,context)?;self.0.check()?;Ok(value)
    }
    pub(in crate::proxy) fn version_for(&self,bytes:&[u8])->Result<&str>{
        self.0.check()?;if bytes!=self.0.runtime(){return Err(refused());}self.0.release.version()
    }
}
// Both callers derive public pin data from already verified peers. Returning
// these bytes does not expose the prospective peer policies or a live Caller.
pub(super) fn lifecycle_pins(peers:&LifecyclePeers,context:[u8;32])->Result<crate::proxy::lifecycle_service::Pins>{
    let(team,agent_id,agent)=peers.agent().worker_parts();let(app_team,app_id,app)=peers.app().worker_parts();
    let edition=crate::extension_update::EDITION;
    if team!=app_team||agent_id!=format!("ai.milvago.{edition}.agent")||app_id!=format!("ai.milvago.{edition}")
        ||agent.len()!=1||app.len()!=1{return Err(refused());}
    let value=crate::proxy::lifecycle_service::Pins{team:team.into(),edition:edition.into(),agent:agent[0],app:app[0],context};value.validate()?;Ok(value)
}
impl RetainedRuntime<'_>{
    pub(in crate::proxy) fn service_job_release(&self)->Result<&str>{self.version_for(&self.0.runtime)}
    pub(in crate::proxy) fn version_for(&self,bytes:&[u8])->Result<&str>{
        if bytes!=self.0.runtime{return Err(refused());}
        if let Some(next)=&self.0.successor{next.fresh()?;}
        Ok(self.0.release.version())
    }
}
pub(super) struct Predecessor{record:Record,previous:VerifiedRuntimeRelease,current:VerifiedRuntimeRelease}
impl Predecessor{
    pub(super) fn current_binary(&self)->Result<milvago_macos_artifact_identity::ExpectedInstalledBinary>{let[agent,_]=self.current.installed_binaries()?;Ok(agent)}
    pub(super) fn open(installation:&RootDirectory,current:&[u8])->Result<Self>{
        let record=installation.runtime_intent()?.ok_or_else(refused)?;
        let intent:Intent=serde_json::from_slice(record.bytes())?;
        let(previous,current)=VerifiedRuntimeRelease::predecessor(intent.release_request.as_bytes(),current)?.parts();
        record.check_bytes(installation)?;Ok(Self{record,previous,current})
    }
    pub(super) fn peers(&self)->Result<(LifecyclePeers,LifecyclePeers)>{Ok((self.previous.lifecycle_peers()?,self.current.lifecycle_peers()?))}
    pub(super) fn check(&self,installation:&RootDirectory)->Result<()>{self.record.check_bytes(installation)?;self.current.fresh()}
    pub(super) fn bind(self,installation:&RootDirectory,runtime:&[u8],account:Account,machine:&str)->Result<Binding>{
        self.check(installation)?;
        Binding::from_release(installation,runtime,account,machine,self.record,self.previous,Some(self.current))
    }
}
#[derive(Clone,Copy)]
pub(super) struct BinaryPublicationBudget{release:release::PublicationBudget,started:super::BootstrapBudget}
impl BinaryPublicationBudget{pub(super) fn check(&self)->Result<()>{
    self.started.check()?;self.release.check()
}}
impl Binding{
    pub(super) fn successor_requirements(&self,bytes:&[u8])->Result<SuccessorRequirements>{
        let release=self.successor(bytes)?;
        if release.previous()!=self.release.commitment(){return Err(refused());}
        let(runtime,intent)=release.runtime_intent(self.account,&self.machine,self.account_creation.witnesses())?;
        let value=SuccessorRequirements{release,runtime,intent,previous_request:self.release.encoded()?};value.check()?;Ok(value)
    }
    pub(super) fn check_account_records(&self,installation:&RootDirectory)->Result<()>{self.account_creation.check(installation)}
    pub(super) fn retained(&self)->RetainedRuntime<'_>{RetainedRuntime(self)}
    pub(super) fn client_data(&self)->Result<crate::proxy::runtime::ClientPins>{
        crate::proxy::runtime::bound_client_bytes(&self.runtime,&RetainedRuntime(self)).map_err(Into::into)
    }
    pub(super) fn service_jobs_data(&self)->Result<crate::proxy::service_jobs::Bundle>{
        let pins=self.client_data()?;let(team,_,_)=pins.agent().worker_parts();
        crate::proxy::service_jobs::Bundle::bound(pins.digest(),team,self.account.uid,self.account.gid,&RetainedRuntime(self)).map_err(Into::into)
    }
    pub(super) fn replacement(&self)->Result<Replacement>{
        let paired=self.successor.as_ref().ok_or_else(refused)?;paired.fresh()?;
        let release=VerifiedRuntimeRelease::verify(&paired.encoded()?)?;release.fresh()?;
        if release.commitment()!=paired.commitment(){return Err(refused());}
        let runtime=release.runtime(self.account.uid)?;
        let intent=bound_intent(&release,self.account,&self.machine,self.account_creation.witnesses())?;
        Ok(Replacement{release,runtime,intent,previous:self.release.commitment(),previous_request:self.release.encoded()?})
    }
    pub(super) fn refresh_restored_intent(&mut self,installation:&RootDirectory)->Result<()>{
        let current=installation.runtime_intent()?.ok_or_else(refused)?;
        if current.witness()!=self.record.witness()||current.bytes()!=self.record.bytes(){return Err(refused());}
        let old=std::mem::replace(&mut self.record,current);old.close()?;
        self.check(installation,&self.runtime,self.account,&self.machine)
    }
    pub(super) fn origin_request(&self)->Result<Vec<u8>>{self.release.encoded()}
    pub(super) fn origin(&self,bytes:&[u8])->Result<VerifiedOriginRelease>{self.release.origin(bytes)}
    pub(super) fn check_origin(&self,value:&VerifiedOriginRelease)->Result<()>{self.release.check_origin(value)}
    pub(super) fn load(installation:&RootDirectory,runtime:&[u8],account:Account,machine:&str)->Result<Self>{
        let record=installation.runtime_intent()?.ok_or_else(refused)?;
        let value:Intent=serde_json::from_slice(record.bytes())?;
        let release=VerifiedRuntimeRelease::verify(value.release_request.as_bytes())?;
        Self::from_release(installation,runtime,account,machine,record,release,None)
    }
    fn from_release(installation:&RootDirectory,runtime:&[u8],account:Account,machine:&str,record:Record,release:VerifiedRuntimeRelease,successor:Option<VerifiedRuntimeRelease>)->Result<Self>{
        let value:Intent=serde_json::from_slice(record.bytes())?;account.validate()?;
        let account_creation=account_create::Evidence::capture(installation,account,machine)?;
        let witnesses=account_creation.witnesses();
        if value.schema!=(if witnesses.is_some(){2}else{1})||value.account_creation!=witnesses||value.kind!="macos-runtime-bootstrap"||value.edition!=crate::extension_update::EDITION||value.account.account()!=account||value.machine!=machine||!self::machine(machine){return Err(refused());}
        let expected=release.runtime(account.uid)?;
        if expected!=runtime||value.runtime_sha256!=crate::sha256_hex(&expected)||bound_intent(&release,account,machine,witnesses)?!=record.bytes(){return Err(refused());}
        let binding=Self{record,account_creation,account,machine:machine.into(),key:release.key(),runtime:expected,release,successor};binding.check(installation,runtime,account,machine)?;Ok(binding)
    }
    pub(super) fn check(&self,installation:&RootDirectory,runtime:&[u8],account:Account,machine:&str)->Result<()>{
        if self.account!=account||self.machine!=machine||self.runtime!=runtime{return Err(refused());}
        if let Some(next)=&self.successor{next.fresh()?;}self.record.check(installation)?;self.account_creation.check(installation)
    }
    pub(super) fn provision(&self,value:&InstallerProvision)->Result<()>{
        let key=STANDARD.encode(self.key);
        if value.update_public_key!=key||value.policy_public_key==key{return Err(refused());}Ok(())
    }
    pub(super) fn close(self)->Result<()>{let record=self.record.close();let account=self.account_creation.close();record.and(account)}
    pub(super) fn check_collector(&self, source: &str, digest: &str) -> Result<()> {
        self.release.check_collector(source, digest)
    }
    pub(super) fn signing_team(&self)->&str{self.release.signing_team()}
    pub(super) fn version(&self)->&str{self.release.version()}
    pub(super) fn client(&self,root:&crate::protected_unix::Directory)->Result<crate::proxy::runtime::ClientPins>{
        crate::proxy::runtime::read_bound_client(root,&RetainedRuntime(self)).map_err(Into::into)
    }
    pub(super) fn reopen(&self,installation:&RootDirectory,runtime:&[u8])->Result<Self>{
        self.check(installation,runtime,self.account,&self.machine)?;
        let reopened=match &self.successor {
            Some(current)=>Predecessor::open(installation,&current.encoded()?)?.bind(installation,runtime,self.account,&self.machine)?,
            None=>Self::load(installation,runtime,self.account,&self.machine)?,
        };
        if reopened.release_commitment()!=self.release_commitment() || reopened.intent_witness()!=self.intent_witness() {
            return Err(refused());
        }
        self.check(installation,runtime,self.account,&self.machine)?;
        Ok(reopened)
    }
    pub(super) fn service_jobs(&self,root:&crate::protected_unix::Directory)->Result<crate::proxy::service_jobs::Bundle>{
        let pins=self.client(root)?;let(team,_,_)=pins.agent().worker_parts();
        crate::proxy::service_jobs::Bundle::bound(pins.digest(),team,self.account.uid,self.account.gid,&RetainedRuntime(self)).map_err(Into::into)
    }
    pub(super) fn installed_binaries(&self)->Result<[milvago_macos_artifact_identity::ExpectedInstalledBinary;2]>{self.release.installed_binaries()}
    pub(super) fn installed_review(&self)->Result<milvago_macos_artifact_identity::ExpectedInstalledReview>{self.release.installed_review()}
    pub(super) fn installed_application(&self)->Result<milvago_macos_artifact_identity::ExpectedInstalledApplication>{self.release.installed_application()}
    pub(super) fn application_expected_input(&self,source:[u8;32])->Result<milvago_macos_artifact_identity::ApplicationOperationalInput>{
        use sha2::Digest;self.account.validate()?;
        self.release.installed_application()?.operational_input(self.account.uid,self.account.gid,sha2::Sha256::digest(&self.runtime).into(),self.release.commitment(),source).map_err(|_|refused())
    }
    pub(super) fn release_commitment(&self)->[u8;32]{self.release.commitment()}
    pub(super) fn successor(&self,bytes:&[u8])->Result<VerifiedSuccessor>{self.release.successor(bytes)}
    pub(super) fn intent_witness(&self)->[u8;32]{self.record.witness()}
    pub(super) fn lifecycle_peers(&self)->Result<LifecyclePeers>{self.release.lifecycle_peers()}
    #[cfg(test)]pub(super) fn release_expiry_for_test(&self)->milvago_browser_agent::Timestamp{self.release.expiry_for_test()}
    pub(super) fn binary_publication_budget(&self,started:impl Into<super::BootstrapBudget>)->Result<BinaryPublicationBudget>{
        let started=started.into();started.check()?;
        self.release.fresh()?;
        // Preserve the operation's original ceiling separately from the
        // current UTC-to-monotonic release-expiry mapping; never subtract the
        // pre-observation elapsed time twice from a short remaining release.
        let budget=BinaryPublicationBudget{release:self.release.publication_budget_at(milvago_browser_agent::Timestamp::now(),Instant::now(),started)?,started};budget.check()?;Ok(budget)
    }
}

pub(super) struct Context{public:RootDirectory,installation:RootDirectory,registration:RootDirectory,lock:File,release:VerifiedRuntimeRelease,account_creation:account_create::Evidence,account:Account,machine:String,runtime:Vec<u8>,intent:Vec<u8>,reconcile_final:bool,publication:Option<release::PublicationBudget>,budget:super::BootstrapBudget}
impl Context{
    #[cfg(test)]
    pub(super) fn load(public:RootDirectory,installation:RootDirectory,registration:RootDirectory,bytes:&[u8],account:Account,machine:String)->Result<Self>{
        Self::load_at(public,installation,registration,bytes,account,machine,Instant::now())
    }
    pub(super) fn load_at(public:RootDirectory,installation:RootDirectory,registration:RootDirectory,bytes:&[u8],account:Account,machine:String,started:Instant)->Result<Self>{
        Self::load_held(public,installation,registration,bytes,account,machine,super::BootstrapBudget::from_started(started,Duration::from_secs(30))?,None)
    }
    pub(super) fn load_held(public:RootDirectory,installation:RootDirectory,registration:RootDirectory,bytes:&[u8],account:Account,machine:String,budget:super::BootstrapBudget,held:Option<&super::files::EnrollmentLock>)->Result<Self>{
        budget.check()?;
        let admitted_at=Instant::now();let utc=milvago_browser_agent::Timestamp::now();let release=VerifiedRuntimeRelease::verify(bytes)?;account.validate()?;
        let runtime=release.runtime(account.uid)?;
        budget.check()?;
        let lock=match held{Some(lock)=>lock.duplicate(&installation)?,None=>installation.enrollment_lock_leased(&||budget.check())?};
        let account_creation=account_create::Evidence::capture(&installation,account,&machine)?;
        let intent=bound_intent(&release,account,&machine,account_creation.witnesses())?;
        let old=public.runtime_public()?;let private=installation.runtime_intent()?;
        let admission=(||->Result<bool>{
            if let Some(record)=&old{
                if record.bytes()!=runtime||private.as_ref().is_none_or(|p|p.bytes()!=intent)||public.has_entry(".runtime.pending")?{return Err(refused());}Ok(true)
            }else{Ok(false)}
        })();
        let a=old.map(Record::close).transpose();let b=private.map(Record::close).transpose();let reconcile_final=admission?;a?;b?;
        let publication=if reconcile_final{None}else{Some(release.publication_budget_at(utc,admitted_at,budget)?)};
        let context=Self{public,installation,registration,lock,release,account_creation,account,machine,runtime,intent,reconcile_final,publication,budget};context.check()?;Ok(context)
    }
    fn time(&self)->Result<()>{self.budget.check()?;if let Some(budget)=&self.publication{budget.check()?;}Ok(())}
    fn check(&self)->Result<()>{
        self.time()?;
        self.public.check()?;self.installation.check()?;self.registration.empty_registration()?;self.installation.check_lock("enrollment.lock",&self.lock)?;
        self.account_creation.check(&self.installation)?;
        super::enrollment::markers(&self.public,&self.installation)?;
        for name in ["provision.json",".provision.pending","root-enrollment.intent.json"]{if self.installation.has_entry(name)?{return Err(refused());}}
        let private=self.installation.runtime_intent()?;let public=self.public.runtime_public()?;
        let result=(||->Result<()>{
            // A first publication stays fresh through its final guard, even
            // after rename. Only an exact final admitted before work began
            // may reconcile without renewing the original authorization.
            if !self.reconcile_final{self.release.fresh()?;}
            if let Some(record)=&private{if record.bytes()!=self.intent{return Err(refused());}record.check(&self.installation)?;}
            if let Some(record)=&public{
                if private.is_none()||record.bytes()!=self.runtime||self.public.has_entry(".runtime.pending")?{return Err(refused());}record.check(&self.public)?;
            }else{
                if self.reconcile_final||private.is_none()&&self.public.has_entry(".runtime.pending")?{return Err(refused());}
            }
            Ok(())
        })();
        let a=private.map(Record::close).transpose();let b=public.map(Record::close).transpose();result?;a?;b?;
        self.time()
    }
    fn finish(self)->Result<()>{
        let account=self.account_creation.close();let a=self.registration.close();let b=self.public.close();let c=self.installation.close();let d=super::files::close(self.lock);account.and(a).and(b).and(c).and(d)
    }
}
pub(super) fn perform_retained(context:Context,mut observe:impl FnMut()->Result<(Account,String)>)->Result<Prepared>{
    let result=(||->Result<Prepared>{
        let mut guard=||->Result<()>{context.check()?;if observe()?!=(context.account,context.machine.clone()){return Err(refused());}context.check()};
        guard()?;
        context.account_creation.durable(&context.installation,&mut guard)?;
        let original=context.installation.runtime_intent()?;
        #[cfg(test)]
        super::files::wait_expiry_for_test(super::files::Fault::RuntimeIntentLookupExpiryDelay,context.release.expiry_for_test())?;
        let record=match original{
            Some(record)=>record,
            None=>context.installation.save_runtime_intent(&context.intent,&||context.time())?,
        };
        let public_lease=||->Result<()>{
            #[cfg(test)]
            super::files::wait_expiry_for_test(super::files::Fault::RuntimeStageLookupExpiryDelay,context.release.expiry_for_test())?;
            context.time()
        };
        let result=(||->Result<Prepared>{
            record.durable(&context.installation)?;guard()?;
            let runtime=context.public.publish_runtime_retained(&context.runtime,||{record.check(&context.installation)?;guard()},&public_lease)?;
            guard()?;
            let binding=Binding::load(&context.installation,runtime.bytes(),context.account,&context.machine)?;
            if binding.record.witness()!=record.witness()||binding.account_creation.witnesses()!=context.account_creation.witnesses(){return Err(refused());}
            let prepared=Prepared{runtime,binding,publication:context.publication};prepared.check(&context.public,&context.installation,context.account,&context.machine)?;guard()?;Ok(prepared)
        })();
        let closed=record.close();let prepared=result?;closed?;Ok(prepared)
    })();
    let publication=context.publication;let budget=context.budget;
    let finished=context.finish();
    #[cfg(test)]
    AFTER_CLOSE.with(|delay|{if let Some(delay)=delay.take(){std::thread::sleep(delay);}});
    let timed=(||->Result<()>{budget.check()?;if let Some(budget)=publication{budget.check()?;}Ok(())})();
    (||->Result<Prepared>{let prepared=result?;finished?;timed?;Ok(prepared)})().map_err(|_|refused())
}
pub(super) struct Prepared{runtime:Record,binding:Binding,publication:Option<release::PublicationBudget>}
impl Prepared{
    pub(super) fn capture(public:&RootDirectory,installation:&RootDirectory,account:Account,machine:&str)->Result<Self>{
        let runtime=public.runtime_public()?.ok_or_else(refused)?;
        let binding=Binding::load(installation,runtime.bytes(),account,machine)?;
        let value=Self{runtime,binding,publication:None};value.check(public,installation,account,machine)?;Ok(value)
    }
    pub(super) fn admit(&self,public:&RootDirectory,installation:&RootDirectory,request:&[u8],account:Account,machine:&str,creator:&account_create::Evidence)->Result<()>{
        self.check(public,installation,account,machine)?;creator.check(installation)?;
        if creator.witnesses().is_none()||creator.witnesses()!=self.binding.account_creation.witnesses()
            ||self.binding.release.encoded()?!=VerifiedRuntimeRelease::verify(request)?.encoded()?{return Err(refused());}
        self.check(public,installation,account,machine)
    }
    pub(super) fn check(&self,public:&RootDirectory,installation:&RootDirectory,account:Account,machine:&str)->Result<()>{
        self.publication.map_or(Ok(()),|value|value.check())?;
        self.runtime.check_bytes(public)?;self.binding.record.check_bytes(installation)?;
        self.binding.check(installation,self.runtime.bytes(),account,machine)
    }
    pub(super) fn provision(&self,value:&InstallerProvision)->Result<()>{self.binding.provision(value)}
    pub(super) fn publication_budget(&self)->Option<release::PublicationBudget>{self.publication}
    pub(super) fn close(self)->Result<()>{let a=self.runtime.close();let b=self.binding.close();a.and(b).and_then(|_|self.publication.map_or(Ok(()),|value|value.check()))}
}
pub(super) fn perform(context:Context,observe:impl FnMut()->Result<(Account,String)>)->Result<()>{
    let result=(||->Result<()>{
        let budget=context.budget;let publication=context.publication;
        let prepared=perform_retained(context,observe)?;prepared.close()?;
        #[cfg(test)]
        super::files::fault(super::files::Fault::RuntimeClose)?;
        budget.check()?;
        if let Some(budget)=publication{budget.check()?;}Ok(())
    })();result.map_err(|_|refused())
}

#[cfg(test)]
std::thread_local!{static AFTER_CLOSE:std::cell::Cell<Option<Duration>>=const{std::cell::Cell::new(None)};}

#[cfg(target_os="macos")]
pub(super) fn installed()->Result<()>{
    let started=Instant::now();
    let result=(||->Result<()>{
        if unsafe{libc::getuid()}!=0||unsafe{libc::geteuid()}!=0{return Err(refused());}
        let bytes=super::provision::read_input(libc::STDIN_FILENO,started+Duration::from_secs(30))?;
        let path=std::path::Path::new("/Library/Application Support/Milvago").join(crate::extension_update::EDITION);
        let observe=||->Result<(Account,String)>{Ok((Account::fixed()?,format!("macos|{}",crate::macos::platform_uuid().ok_or_else(refused)?)))};
        let(account,machine)=observe()?;
        let context=Context::load_at(RootDirectory::open(&path,false)?,RootDirectory::open(&path.join("installation"),true)?,RootDirectory::open(&path.join("installation/registration"),true)?,&bytes,account,machine,started)?;
        perform(context,observe)
    })();result.map_err(|_|refused())
}

#[cfg(test)]
pub(super) fn fixture_intent(runtime:&[u8],account:Account,machine:&str)->Result<Vec<u8>>{
    let release=VerifiedRuntimeRelease::verify(&release::fixture_request(runtime)?)?;
    if release.runtime(account.uid)?!=runtime{return Err(refused());}intent(&release,account,machine)
}

#[cfg(test)]
pub(super) fn fixture_binary_intent(runtime:&[u8],account:Account,machine:&str,agent:&[u8],verifier:&[u8])->Result<Vec<u8>>{
    let release=VerifiedRuntimeRelease::verify(&release::fixture_binary_request(runtime,agent,verifier)?)?;intent(&release,account,machine)
}

#[cfg(test)]
#[path="install_macos_runtime_tests.rs"]
mod tests;

pub(super) fn preflight_request(bytes:&[u8],uid:u32,provision:&InstallerProvision)->Result<()>{
    let release=VerifiedRuntimeRelease::verify(bytes)?;release.runtime(uid)?;
    let key=STANDARD.encode(release.key());
    if provision.update_public_key!=key||provision.policy_public_key==key{return Err(refused());}Ok(())
}
