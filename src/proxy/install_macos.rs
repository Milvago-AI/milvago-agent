//! Root installation transactions and retained identity for lifecycle operations.
use crate::{Result,State,bootstrap::InstallerProvision,macos_proxy_binding::Binding,installation_binding::Binding as Enrollment};
use aes_gcm::{Aes256Gcm,aead::{Aead,KeyInit,Payload}};
use base64::{Engine as _,engine::general_purpose::{STANDARD,URL_SAFE_NO_PAD}};
use std::{fs::File,time::Instant};
use zeroize::{Zeroize,Zeroizing};
#[path="install_macos_files.rs"]
mod files;
#[path="install_macos_seed.rs"]
mod seed;
#[path="install_macos_enroll.rs"]
mod enrollment;
#[path="install_macos_provision.rs"]
mod provision;
#[path="install_macos_account.rs"]
mod local_account;
#[path="install_macos_account_create.rs"]
mod account_create;
#[path="install_macos_account_binding.rs"]
mod account_binding;
#[cfg(target_os="macos")]
pub use account_binding::{InstalledServiceAccount,InstalledEnrollment};
#[path="install_macos_runtime.rs"]
mod runtime;
#[cfg(target_os="macos")]
pub(crate) use runtime::check_staged_runtime;
pub(in crate::proxy) use runtime::{RetainedRuntime,ProspectiveRuntime};
#[path="install_macos_release_transition.rs"]
mod release_transition;
#[path="install_macos_release_staging.rs"]
mod release_staging;
#[path="install_macos_release_handoff.rs"]
mod release_handoff;
#[path="install_macos_release_origin.rs"]
mod release_origin;
#[path="install_macos_release_runtime.rs"]
mod release_runtime;
#[path="install_macos_release_parent.rs"]
mod release_parent;
#[path="install_macos_release_executable.rs"]
mod release_executable;
#[path="install_macos_release_exchange.rs"]
pub(in crate::proxy) mod release_exchange;
#[path="install_macos_release_mutation.rs"]
pub(in crate::proxy) mod release_mutation;
#[path="install_macos_release_successor.rs"]
mod release_successor;
#[path="install_macos_mutation_worker.rs"]
#[cfg(target_os="macos")]
mod mutation_worker;
#[cfg(target_os="macos")]
pub(in crate::proxy) fn mutation_worker()->Result<()>{mutation_worker::worker()}
#[path="install_macos_retirement_recovery.rs"]
mod retirement_recovery;
#[cfg(target_os="macos")]
pub(in crate::proxy) fn retirement_recovery_worker()->Result<()>{retirement_recovery::worker()}
#[cfg(target_os="macos")]
pub(in crate::proxy) fn release_successor_worker()->Result<()>{release_successor::worker()}
#[path="install_macos_release_packet.rs"]
mod release_packet;
#[path="install_macos_release_import.rs"]
mod release_import;
use files::package;
#[path="install_macos_tls_issue.rs"]
mod tls_issue;
#[path="install_macos_tls_renewal.rs"]
mod tls_renewal;
#[path="install_macos_tls_maintenance.rs"]
mod tls_maintenance;
#[path="install_macos_service_layout.rs"]
mod service_layout;
#[path="install_macos_service_jobs.rs"]
mod service_jobs;
#[path="install_macos_service_launchd.rs"]
mod service_launchd;
#[path="install_macos_service_start.rs"]
mod service_start;
#[path="install_macos_service_retirement.rs"]
mod retirement;
#[path="install_macos_service_unpublish.rs"]
mod unpublish;
#[path="install_macos_provider_retirement.rs"]
mod provider_retirement;
#[path="install_macos_network_lifecycle.rs"]
mod network_lifecycle;
#[path="install_macos_network_coordinator.rs"]
mod network_coordinator;
#[path="install_macos_retirement_relay.rs"]
mod retirement_relay;
#[path="install_macos_release_retirement.rs"]
mod release_retirement;
#[cfg(target_os="macos")]
pub(in crate::proxy) fn retained_lifecycle_exchange(request:&crate::proxy::lifecycle_service::Request,pins:&crate::proxy::lifecycle_service::Pins)
    ->Result<Option<crate::proxy::lifecycle_service::Delivery>>{retirement_relay::installed_exchange(request,pins)}
#[path="install_macos_network_job.rs"]
mod network_job;
#[path="install_macos_coordinator_freeze.rs"]
mod coordinator_freeze;
#[cfg(target_os="macos")]
pub(in crate::proxy) fn admit_coordinator_startup<T>(run:impl FnOnce(&dyn Fn()->Result<()>)->Result<T>)->Result<T>{coordinator_freeze::admit_startup(run)}
#[cfg(target_os="macos")]
pub(in crate::proxy) fn freeze_network_coordinator()->Result<()>{coordinator_freeze::installed()}
#[cfg(target_os="macos")]
pub(in crate::proxy) fn reconcile_frozen_quota()->Result<()>{coordinator_freeze::installed_reconcile()}
#[cfg(target_os="macos")]
pub(in crate::proxy) fn migrate_network_coordinator()->Result<()>{coordinator_freeze::installed_migrate()}
#[cfg(target_os="macos")]
pub(in crate::proxy) fn repair_network_selection()->Result<()>{coordinator_freeze::installed_repair()}
#[path="install_macos_discovery.rs"]
mod discovery;
#[cfg(target_os="macos")]
pub(in crate::proxy) fn discovery_worker()->Result<()>{discovery::worker()}
#[path="install_macos_retired_processes.rs"]
mod retired_processes;
#[cfg(target_os="macos")]
pub(in crate::proxy) fn network_lifecycle_worker()->Result<()>{network_coordinator::worker()}
#[path="install_macos_service_artifacts.rs"]
mod service_artifacts;
#[path="install_macos_binary_source.rs"]
mod binary_source;
#[path="install_macos_components.rs"]
mod components;
#[path="install_macos_preparation.rs"]
mod preparation;
#[path="install_macos_complete.rs"]
mod complete;
#[path="install_macos_bootstrap.rs"]
mod bootstrap;
#[path="install_macos_flow.rs"]
mod flow;
#[cfg(target_os="macos")]
#[path="install_macos_browser_hosts.rs"]
mod browser_hosts;
#[path="install_macos_preflight.rs"]
mod preflight;
#[cfg(target_os="macos")]
pub(in crate::proxy) use preflight::verify_running_facts;
#[cfg(target_os="macos")]
pub(in crate::proxy) use preflight::{begin_service,verify_service_credentials};
#[path="install_macos_binaries.rs"]
mod binaries;
#[path="install_macos_review_bundle.rs"]
mod review_bundle;
#[path="install_macos_application_bundle.rs"]
mod application_bundle;
#[path="install_macos_review_layout.rs"]
mod review_layout;
#[path="install_macos_tls_profile.rs"]
mod tls_profile;
#[path="install_macos_upstreams.rs"]
mod upstreams;
#[path="install_macos_tls_policy.rs"]
pub(in crate::proxy) mod tls_policy;
use files::{RootDirectory,Record};

fn refused()->Box<dyn std::error::Error+Send+Sync>{"macOS enrollment anchor requires reconciliation".into()}
#[derive(Clone,Copy,PartialEq,Eq)]
struct Account{uid:u32,gid:u32,user_record:uuid::Uuid,group_record:uuid::Uuid}
impl Account{
    #[cfg(target_os="macos")]
    fn fixed()->Result<Self>{
        let name=std::ffi::CString::new(format!("_milvago_{}",crate::extension_update::EDITION))?;
        let mut user=unsafe{std::mem::zeroed::<libc::passwd>()};let mut result=std::ptr::null_mut();let mut buffer=[0u8;16384];
        if unsafe{libc::getpwnam_r(name.as_ptr(),&mut user,buffer.as_mut_ptr().cast(),buffer.len(),&mut result)}!=0||result.is_null(){return Err(refused());}
        Self::installed(user.pw_uid)
    }
    fn validate(self)->Result<()>{
        if self.uid==0||self.gid==0||self.uid>i32::MAX as u32||self.gid>i32::MAX as u32
            ||self.user_record.is_nil()||self.user_record==uuid::Uuid::max()||self.group_record.is_nil()||self.group_record==uuid::Uuid::max()
            ||self.user_record==self.group_record{return Err(refused());}Ok(())
    }
    #[cfg(target_os="macos")]
    fn installed(expected:u32)->Result<Self>{
        let mut user=unsafe{std::mem::zeroed::<libc::passwd>()};let mut result=std::ptr::null_mut();let mut buffer=[0u8;16384];
        if unsafe{libc::getpwuid_r(expected,&mut user,buffer.as_mut_ptr().cast(),buffer.len(),&mut result)}!=0||result.is_null(){return Err(refused());}
        let matches=|p:*const libc::c_char,expected:&str|!p.is_null()&&unsafe{std::ffi::CStr::from_ptr(p)}.to_bytes()==expected.as_bytes();
        let name=format!("_milvago_{}",crate::extension_update::EDITION);
        if user.pw_uid!=expected||!matches(user.pw_name,&name)||!matches(user.pw_dir,"/var/empty")||!matches(user.pw_shell,"/usr/bin/false"){return Err(refused());}
        let mut group=unsafe{std::mem::zeroed::<libc::group>()};let mut found=std::ptr::null_mut();let mut group_buffer=[0u8;16384];
        if unsafe{libc::getgrgid_r(user.pw_gid,&mut group,group_buffer.as_mut_ptr().cast(),group_buffer.len(),&mut found)}!=0
            ||found.is_null()||group.gr_gid!=user.pw_gid||!matches(group.gr_name,&name){return Err(refused());}
        let observed=local_account::observe(user.pw_uid,user.pw_gid)?;
        let(user_record,group_record)=observed.record_ids();
        // Keep both record identities so a changed GUID cannot be hidden from
        // later guards by unchanged NSS numeric IDs.
        let account=Self{uid:observed.uid(),gid:observed.gid(),user_record,group_record};account.validate()?;
        if account.uid!=user.pw_uid||account.gid!=user.pw_gid{return Err(refused());}Ok(account)
    }
}

struct PrivateProvision(InstallerProvision);
impl Drop for PrivateProvision{fn drop(&mut self){self.0.bootstrap_token.zeroize();}}
struct PrivateState(State);
impl Drop for PrivateState{
    fn drop(&mut self){
        self.0.credential.zeroize();
        #[cfg(feature="hybrid-channel")]
        if let Some(binding)=self.0.hybrid.as_mut(){crate::hybrid::retained::clear_upgrade(binding);}
        if let Some(machine)=&mut self.0.machine{if let Some(provision)=&mut machine.provision{provision.bootstrap_token.zeroize();}}
        for pending in [&mut self.0.pending_installation,&mut self.0.pending_reinstallation].into_iter().flatten(){
            pending.provision.bootstrap_token.zeroize();pending.installation_secret.zeroize();
        }
    }
}
struct Identity{
    recovery:bool,withdrawn:bool,
    public:RootDirectory,installation:RootDirectory,registration:RootDirectory,
    _enrollment_lock:File,_state_lock:File,runtime_record:Record,provision_record:Record,key_record:Record,state_record:Record,
    provision:PrivateProvision,state:PrivateState,account:Account,machine:String,
    runtime_binding:runtime::Binding,origin:Option<release_origin::Origin>,
    started:Instant,operation_limit:std::time::Duration,initial:Option<enrollment::InitialEvidence>,
}
impl Identity{
    fn load(public:RootDirectory,installation:RootDirectory,registration:RootDirectory,account:Account,machine:String)->Result<Self>{
        Self::load_inner(public,installation,registration,account,machine,None,None)
    }
    fn load_inner(public:RootDirectory,installation:RootDirectory,registration:RootDirectory,account:Account,machine:String,held:Option<&files::EnrollmentLock>,budget:Option<BootstrapBudget>)->Result<Self>{
        Self::load_context(public,installation,registration,account,machine,held,budget,None,None,false)
    }
    fn load_successor(public:RootDirectory,installation:RootDirectory,registration:RootDirectory,account:Account,machine:String,locks:files::InheritedLocks,predecessor:runtime::Predecessor,budget:BootstrapBudget)->Result<Self>{
        Self::load_context(public,installation,registration,account,machine,None,Some(budget),Some(locks),Some(predecessor),false)
    }
    fn load_recovery(public:RootDirectory,installation:RootDirectory,registration:RootDirectory,account:Account,machine:String,predecessor:Option<runtime::Predecessor>,budget:BootstrapBudget)->Result<Self>{
        Self::load_context(public,installation,registration,account,machine,None,Some(budget),None,predecessor,true)
    }
    fn load_context(public:RootDirectory,installation:RootDirectory,registration:RootDirectory,account:Account,machine:String,held:Option<&files::EnrollmentLock>,budget:Option<BootstrapBudget>,inherited:Option<files::InheritedLocks>,predecessor:Option<runtime::Predecessor>,recovery:bool)->Result<Self>{
        if let Some(budget)=budget{budget.check()?;}
        let operation=match budget{Some(value)=>value,None=>BootstrapBudget::capture(std::time::Duration::from_secs(30))?};
        let started=operation.started;let operation_limit=operation.limit();
        account.validate()?;
        if !recovery&&inherited.is_some()!=predecessor.is_some()||inherited.is_some()&&held.is_some()||recovery&&(held.is_some()||inherited.is_some()){return Err(refused());}
        if let Some(locks)=&inherited{locks.check(&installation,&registration)?;}
        let(enrollment,state)=if recovery{
            let(a,b)=files::recovery_locks(&installation,&registration,&||operation.check())?;(Some(a),Some(b))
        }else{match inherited{Some(locks)=>{let(a,b)=locks.parts();(Some(a),Some(b))},None=>(None,None)}};
        let _enrollment_lock=match enrollment{Some(file)=>file,None=>match held{Some(held)=>held.duplicate(&installation)?,None=>installation.enrollment_lock()?}};
        if let Some(budget)=budget{budget.check()?;}
        let _state_lock=match state{Some(file)=>file,None=>registration.state_lock()?};
        let runtime_record=public.record("runtime.json",16384,false)?;
        if predecessor.is_none()&&super::super::runtime::read_client(public.directory())?.service_uid()!=account.uid{return Err(refused());}
        let runtime_binding=match predecessor{Some(value)=>value.bind(&installation,runtime_record.bytes(),account,&machine)?,None=>runtime::Binding::load(&installation,runtime_record.bytes(),account,&machine)?};
        let provision_record=installation.record("provision.json",16384,true)?;
        let provision=PrivateProvision(serde_json::from_slice(provision_record.bytes())?);
        runtime_binding.provision(&provision.0)?;
        let key_record=registration.record("state.key",32,true)?;
        if key_record.bytes().len()!=32{return Err(refused());}
        let state_record=registration.record("state.bin",crate::STATE_LIMIT,true)?;
        let raw=state_record.bytes();if raw.len()<29||raw[0]!=1{return Err(refused());}
        let cipher=Aes256Gcm::new_from_slice(key_record.bytes()).map_err(|_|refused())?;
        let plaintext=Zeroizing::new(cipher.decrypt((&raw[1..13]).try_into().map_err(|_|refused())?,Payload{msg:&raw[13..],aad:crate::AAD}).map_err(|_|refused())?);
        let state=PrivateState(serde_json::from_slice(&plaintext)?);
        let mut source=Self{recovery,withdrawn:false,public,installation,registration,_enrollment_lock,_state_lock,runtime_record,provision_record,key_record,state_record,
            provision,state,account,machine,runtime_binding,origin:None,started,operation_limit,initial:None};source.check()?;
        source.origin=release_origin::Origin::load(&source)?;source.check()?;Ok(source)
    }
    fn finish(self)->Result<()>{
        let operation=self.operation();
        let admission=self.initial.as_ref().map(|e|e.budget);
        let initial=self.initial.map(enrollment::InitialEvidence::close).transpose();
        let origin=self.origin.map(release_origin::Origin::close).transpose();
        let binding=self.runtime_binding.close();let runtime=self.runtime_record.close();let provision=self.provision_record.close();let key=self.key_record.close();let state=self.state_record.close();
        let public=self.public.close();let installation=self.installation.close();let registration=self.registration.close();let enrollment=files::close(self._enrollment_lock);let lock=files::close(self._state_lock);
        initial?;origin?;binding?;runtime?;provision?;key?;state?;public?;installation?;registration?;enrollment?;lock?;admission.map_or(Ok(()),AdmissionBudget::check).and_then(|_|operation.check())
    }
    fn operation(&self)->BootstrapBudget{
        BootstrapBudget{started:self.started,deadline:self.started.checked_add(self.operation_limit).unwrap_or(self.started)}
    }
    fn check(&self)->Result<()>{
        if let Some(initial)=&self.initial{initial.check(&self.installation)?;}
        self.public.check()?;self.installation.check()?;self.registration.check()?;
        self.operation().check()?;
        self.installation.check_lock("enrollment.lock",&self._enrollment_lock)?;
        self.registration.check_lock("state.lock",&self._state_lock)?;
        self.runtime_record.check(&self.public)?;
        self.runtime_binding.check(&self.installation,self.runtime_record.bytes(),self.account,&self.machine)?;
        self.runtime_binding.provision(&self.provision.0)?;
        self.provision_record.check(&self.installation)?;self.key_record.check(&self.registration)?;self.state_record.check(&self.registration)?;
        if let Some(initial)=&self.initial{initial.check(&self.installation)?;self.key_record.check_bytes(&self.registration)?;self.state_record.check_bytes(&self.registration)?;initial.check(&self.installation)?;}
        validate_identity(&self.state.0,&self.provision.0,self.account,&self.machine)?;
        if let Some(origin)=&self.origin{origin.check(self)?;}Ok(())
    }
    fn origin_runtime(&self)->&[u8]{self.origin.as_ref().map_or_else(||self.runtime_record.bytes(),release_origin::Origin::runtime)}
    fn origin_release(&self)->[u8;32]{self.origin.as_ref().map_or_else(||self.runtime_binding.release_commitment(),release_origin::Origin::commitment)}
    fn origin_version(&self)->&str{self.origin.as_ref().map_or_else(||self.runtime_binding.version(),release_origin::Origin::version)}
}

struct Source{identity:Identity,policy:tls_policy::Current}
impl std::ops::Deref for Source{type Target=Identity;fn deref(&self)->&Identity{&self.identity}}
impl Source{
    fn load(public:RootDirectory,installation:RootDirectory,registration:RootDirectory,account:Account,machine:String)->Result<Self>{
        let identity=Identity::load(public,installation,registration,account,machine)?;
        Self::from_identity(identity)
    }
    fn load_initial(public:RootDirectory,installation:RootDirectory,registration:RootDirectory,account:Account,machine:String,held:&files::EnrollmentLock,budget:BootstrapBudget)->Result<Self>{
        budget.check()?;
        let identity=Identity::load_inner(public,installation,registration,account,machine,Some(held),Some(budget))?;
        let intent=identity.installation.enrollment_intent()?.ok_or_else(refused)?;
        enrollment::existing_intent(&intent,&identity)?;intent.check_bytes(&identity.installation)?;budget.check()?;
        let mut source=Self::from_identity(identity)?;
        let documents=tls_policy::current_budget_at(source.current_state(),source.operation())?;
        source.identity.initial=Some(enrollment::InitialEvidence{intent,budget:AdmissionBudget{bootstrap:budget,documents,release:None}});
        source.check()?;Ok(source)
    }
    fn from_identity(identity:Identity)->Result<Self>{
        if identity.recovery||identity.withdrawn{return Err::<(),_>(refused()).and(identity.finish()).and_then(|_|Err(refused()));}
        let policy=tls_policy::Current::load(&identity)?;let source=Self{identity,policy};source.check()?;Ok(source)
    }
    fn current_state(&self)->&State{self.policy.state(&self.identity)}
    fn check(&self)->Result<()>{
        if self.identity.recovery||self.identity.withdrawn{return Err(refused());}
        retirement::require_active(&self.identity.public,&self.identity.installation)?;
        self.identity.check()?;self.policy.check(&self.identity)?;
        super::documents(self.current_state(),&self.provision.0.policy_public_key,milvago_browser_agent::Timestamp::now())?;self.identity.check()
    }
    fn finish(self)->Result<()>{let a=self.policy.close();let b=self.identity.finish();a.and(b)}
}


// All retained phases inherit one origin. Complete installation and owned
// mutation select the larger ceiling only at entry, never between phases.
// The ceiling grants no enrollment, publication or activation authority.
#[derive(Clone,Copy)]
struct BootstrapBudget { started: Instant, deadline: Instant }
impl BootstrapBudget {
    fn first_setup()->Result<Self>{
        let started=Instant::now();
        let deadline=started.checked_add(crate::proxy::install_operation::FIRST_SETUP_WINDOW).ok_or_else(refused)?;
        let budget=Self{started,deadline};
        budget.check()?;
        Ok(budget)
    }
    fn complete()->Result<Self>{
        let started=Instant::now();
        let value=Self{started,deadline:started.checked_add(crate::proxy::install_operation::COMPLETE_BUDGET).ok_or_else(refused)?};
        value.check()?;Ok(value)
    }
    fn capture(limit: std::time::Duration) -> Result<Self> { Self::from_started(Instant::now(), limit) }
    fn from_started(started: Instant, limit: std::time::Duration) -> Result<Self> {
        if limit.is_zero() || limit > std::time::Duration::from_secs(45) || started > Instant::now() { return Err(refused()); }
        let budget = Self { started, deadline: started.checked_add(limit).ok_or_else(refused)? };
        budget.check()?;
        Ok(budget)
    }
    fn limit(self)->std::time::Duration{self.deadline.saturating_duration_since(self.started)}
    fn check(&self) -> Result<()> {
        let now=Instant::now();
        let limit=self.limit();
        let allowed=limit<=crate::proxy::install_operation::COMPLETE_BUDGET
            || limit==crate::proxy::install_operation::FIRST_SETUP_WINDOW;
        if self.started>now||self.deadline<=self.started||!allowed||now>=self.deadline{Err(refused())}else{Ok(())}
    }
    fn remaining(&self) -> Result<std::time::Duration> {
        self.check()?;
        self.deadline.checked_duration_since(Instant::now()).filter(|left| !left.is_zero()).ok_or_else(refused)
    }
}
impl From<Instant> for BootstrapBudget{
    fn from(started:Instant)->Self{Self{started,deadline:started.checked_add(std::time::Duration::from_secs(30)).unwrap_or(started)}}
}

#[derive(Clone,Copy)]
struct AdmissionBudget{bootstrap:BootstrapBudget,documents:tls_policy::Budget,release:Option<runtime::PublicationBudget>}
impl AdmissionBudget{fn check(self)->Result<()>{self.bootstrap.check()?;self.documents.check()?;self.release.map_or(Ok(()),|value|value.check())}}
#[derive(Clone,Copy)]
struct ObservationBudget {
    started: BootstrapBudget,
    initial:Option<AdmissionBudget>,
    policy: tls_policy::Budget,
    tls: Option<tls_renewal::Budget>,
}
fn constrain_tls(previous: Option<tls_renewal::Budget>, current: Option<tls_renewal::Budget>) -> Option<tls_renewal::Budget> {
    match (previous, current) {
        (Some(previous), Some(current)) => Some(previous.constrain(current)),
        (Some(previous), None) => Some(previous),
        (None, current) => current,
    }
}
impl ObservationBudget {
    fn capture(source: &Source) -> Result<Self> {
        source.check()?;
        let budget = Self { started: source.operation(), initial:source.initial.as_ref().map(|e|e.budget), policy: tls_policy::current_budget_at(source.current_state(),source.operation())?, tls: None };
        budget.check()?;
        Ok(budget)
    }
    fn with_tls(self, tls: Option<tls_renewal::Budget>) -> Self { Self { tls: constrain_tls(self.tls, tls), ..self } }
    fn check(&self) -> Result<()> {
        self.started.check()?;
        if let Some(initial)=self.initial{initial.check()?;}
        self.policy.check()?;
        self.tls.map_or(Ok(()), tls_renewal::Budget::check)
    }
}

#[derive(Clone,Copy)]
struct ComponentBudget {
    initial:Option<AdmissionBudget>,
    release: runtime::BinaryPublicationBudget,
    policy: tls_policy::Budget,
    tls: Option<tls_renewal::Budget>,
}
impl ComponentBudget{
    fn capture(source:&Source)->Result<Self>{let value=Self{initial:source.initial.as_ref().map(|e|e.budget),release:source.runtime_binding.binary_publication_budget(source.operation())?,policy:tls_policy::current_budget_at(source.current_state(),source.operation())?,tls:None};value.check()?;Ok(value)}
    fn with_tls(self, tls: Option<tls_renewal::Budget>) -> Self { Self { tls: constrain_tls(self.tls, tls), ..self } }
    fn check(&self)->Result<()>{if let Some(initial)=self.initial{initial.check()?;}self.release.check()?;self.policy.check()?;self.tls.map_or(Ok(()), tls_renewal::Budget::check)}
}
// A phase can consume its own Source or borrow the coordinator's original
// locked Source. A borrowed phase success never closes or re-arms that Source.
enum SourceLease<'a>{Owned(Source),Retained(&'a Source,&'a ComponentBudget)}
impl std::ops::Deref for SourceLease<'_>{type Target=Source;fn deref(&self)->&Source{match self{Self::Owned(source)=>source,Self::Retained(source,_)=>source}}}
impl SourceLease<'_>{
    fn lease(&self)->Result<()>{match self{Self::Owned(_)=>Ok(()),Self::Retained(_,budget)=>budget.check()}}
    fn check(&self)->Result<()>{self.lease()?;(**self).check()?;self.lease()}
    fn finish(self)->Result<()>{match self{Self::Owned(source)=>source.finish(),Self::Retained(source,budget)=>{budget.check()?;source.check()?;budget.check()}}}
}

fn validate_identity(state:&State,provision:&InstallerProvision,account:Account,machine:&str)->Result<()>{
    account.validate()?;
    let id=machine.strip_prefix("macos|").and_then(crate::bootstrap::canonical_hardware_uuid).ok_or_else(refused)?;
    if machine!=format!("macos|{id}")||state.machine.as_ref().is_none_or(|binding|binding.fingerprint!=machine)
        ||state.pending_installation.is_some()||state.pending_reinstallation.is_some()||state.unsettled_update.is_some()||state.proxy_authority_floor.is_some()
        ||provision.edition!=crate::extension_update::EDITION||provision.platform!="macos"
        ||crate::installation_binding::origin(&provision.server_url)?!=crate::installation_binding::origin(&state.server_url)?
        ||provision.policy_public_key!=state.public_key||state.update_public_key.as_deref()!=Some(provision.update_public_key.as_str()){
        return Err(refused());
    }
    // A past provision expiry cannot erase an already enrolled identity. This
    // phase never uses the deployment token or calls the installation endpoint.
    #[cfg(feature="hybrid-channel")]
    let legacy=if state.hybrid.is_some() {
        if crate::hybrid::PIN.is_none(){return Err(refused());}
        crate::hybrid::retained::check(state,false)?;
        None
    }else{
        if crate::hybrid::PIN.is_some(){return Err(refused());}
        Some(&state.credential)
    };
    #[cfg(not(feature="hybrid-channel"))]
    let legacy=Some(&state.credential);
    for token in legacy.into_iter().chain([&provision.bootstrap_token]){
        let bytes=Zeroizing::new(URL_SAFE_NO_PAD.decode(token)?);
        if bytes.len()!=32||URL_SAFE_NO_PAD.encode(&bytes)!=*token{return Err(refused());}
    }
    if provision.profile_id.is_nil()||provision.profile_id==uuid::Uuid::max(){return Err(refused());}
    let key:[u8;32]=STANDARD.decode(&provision.update_public_key)?.try_into().map_err(|_|refused())?;
    if STANDARD.encode(key)!=provision.update_public_key{return Err(refused());}
    ed25519_dalek::VerifyingKey::from_bytes(&key)?;
    Ok(())
}
#[cfg(test)]
fn validate(state:&State,provision:&InstallerProvision,account:Account,machine:&str)->Result<()>{
    validate_identity(state,provision,account,machine)?;super::documents(state,&provision.policy_public_key,milvago_browser_agent::Timestamp::now())?;Ok(())
}
fn candidate(source:&Identity,id:String)->Result<Binding>{
    let state=&source.state.0;
    let value=Binding{schema:1,platform:"macos".into(),enrollment:Enrollment{version:1,edition:crate::extension_update::EDITION.into(),
        installation_id:id,agent_uid:source.account.uid,agent_gid:source.account.gid,device_id:state.device_id.clone(),
        origin:crate::installation_binding::origin(&state.server_url)?,organization_anchor:state.public_key.clone()}};
    value.validate(crate::extension_update::EDITION)?;Ok(value)
}
struct Anchor{private:Record,public:Record}
impl Anchor{
    fn capture(source:&Source)->Result<Self>{
        Self::capture_identity(source)
    }
    fn capture_identity(source:&Identity)->Result<Self>{
        let private=source.installation.private_binding()?.ok_or_else(refused)?;
        let public=source.public.public_binding()?.ok_or_else(refused)?;
        let binding=Binding::parse(private.bytes(),crate::extension_update::EDITION)?;
        if candidate(source,binding.enrollment.installation_id.clone())?!=binding||serde_json::to_vec(&binding)?.as_slice()!=private.bytes(){return Err(refused());}
        let anchor=Self{private,public};anchor.check(source)?;Ok(anchor)
    }
    fn check(&self,source:&Identity)->Result<()>{
        self.private.check_bytes(&source.installation)?;self.public.check_bytes(&source.public)?;
        if self.private.bytes()!=self.public.bytes()||source.public.has_entry(".anchor.pending")?{return Err(refused());}Ok(())
    }
    fn close(self)->Result<()>{let a=self.private.close();let b=self.public.close();a.and(b)}
}
fn phase_lease(source:&Source,budget:Option<&ComponentBudget>)->Result<()>{
    source.operation().check()?;
    budget.map_or(Ok(()),ComponentBudget::check)
}
fn publish_source(source:Source,observe:impl FnMut()->Result<(Account,String)>)->Result<()>{
    let result=publish_phase(&source,None,None,observe).and_then(Anchor::close);
    let started=source.operation();let finished=source.finish();
    let timed=started.check();result.and(finished).and(timed)
}
fn publish_retained(source:&Source,budget:&ComponentBudget,binding:&Binding,observe:impl FnMut()->Result<(Account,String)>)->Result<Anchor>{
    publish_phase(source,Some(binding),Some(budget),observe)
}
// Only a fresh coordinator supplies a planned identity. Standalone retries
// retain their existing identity and cannot mint a replacement.
fn publish_phase(source:&Source,planned:Option<&Binding>,budget:Option<&ComponentBudget>,mut observe:impl FnMut()->Result<(Account,String)>)->Result<Anchor>{
    let lease=||phase_lease(source,budget);lease()?;source.check()?;
    if observe()? !=(source.account,source.machine.clone()){return Err(refused());}
    let existing=source.installation.private_binding()?;
    let public=source.public.public_binding()?;
    let pending=source.public.pending_binding()?;
    if existing.is_none()&&(public.is_some()||pending.is_some())||public.is_some()&&pending.is_some(){return Err(refused());}
    if let Some(planned)=planned{
        if existing.is_some()||public.is_some()||pending.is_some()||candidate(source,planned.enrollment.installation_id.clone())?!=*planned{return Err(refused());}
    }
    let binding=match &existing{
        Some(record)=>{
            let old=Binding::parse(record.bytes(),crate::extension_update::EDITION)?;
            if candidate(&source,old.enrollment.installation_id.clone())?!=old{return Err(refused());}
            if serde_json::to_vec(&old)?.as_slice()!=record.bytes(){return Err(refused());}old
        },
        None=>match planned{Some(binding)=>binding.clone(),None=>candidate(source,uuid::Uuid::new_v4().to_string())?},
    };
    let bytes=serde_json::to_vec(&binding)?;
    if public.as_ref().is_some_and(|record|record.bytes()!=bytes.as_slice()){return Err(refused());}
    source.check()?;lease()?;
    if observe()? !=(source.account,source.machine.clone()){return Err(refused());}
    source.check()?;lease()?;
    for record in [&public,&pending].into_iter().flatten(){record.check_bytes(&source.public)?;}
    let record=match existing{Some(record)=>record,None=>source.installation.save_private_leased(&bytes,&lease)?};
    record.durable(&source.installation)?;
    let deadline=source.operation().deadline;
    let mut guard=||->Result<()>{
        if Instant::now()>=deadline{return Err(refused());}lease()?;
        source.check()?;record.check_bytes(&source.installation)?;
        let(account,machine)=observe()?;
        if account!=source.account||machine!=source.machine{return Err(refused());}
        source.check()?;record.check_bytes(&source.installation)?;lease()
    };
    guard()?;let public=source.public.publish(&bytes,public,pending,planned.is_some(),&mut guard,&lease)?;
    let anchor=Anchor{private:record,public};source.check()?;anchor.check(source)?;lease()?;Ok(anchor)
}

fn handoff_source(source:Source,observe:impl FnMut()->Result<(Account,String)>)->Result<()>{
    let result=(||{
        source.check()?;let anchor=Anchor::capture(&source)?;
        let state=handoff_phase(&source,&anchor,None,false,observe).and_then(files::Handoff::close);
        state.and(anchor.close())
    })();
    let started=source.operation();let finished=source.finish();
    let timed=started.check();result.and(finished).and(timed)
}
fn handoff_retained(source:&Source,budget:&ComponentBudget,anchor:&Anchor,observe:impl FnMut()->Result<(Account,String)>)->Result<files::Handoff>{
    handoff_phase(source,anchor,Some(budget),true,observe)
}
fn handoff_stamp(source:&Identity,anchor:&Anchor)->[u8;32]{
    super::digest(b"milvago.macos.service-seed.v1",&[source.origin_runtime(),source.provision_record.bytes(),
        source.key_record.bytes(),source.state_record.bytes(),anchor.private.bytes()])
}
fn handoff_phase(source:&Source,anchor:&Anchor,budget:Option<&ComponentBudget>,fresh:bool,mut observe:impl FnMut()->Result<(Account,String)>)->Result<files::Handoff>{
    let lease=||phase_lease(source,budget);lease()?;source.check()?;anchor.check(source)?;
    let stamp=handoff_stamp(source,anchor);
    let guard=||->Result<()>{
        lease()?;source.check()?;anchor.check(source)?;
        if observe()? !=(source.account,source.machine.clone()){return Err(refused());}
        source.check()?;anchor.check(source)?;lease()
    };
    let state=files::handoff(&source.public,&source.installation,stamp,source.account.uid,source.account.gid,fresh,||seed::prepare(source),guard,lease)?;
    source.check()?;anchor.check(source)?;state.check(&source.public,&source.installation)?;phase_lease(source,budget)?;Ok(state)
}

fn import_tls_source(source:Source,mut observe:impl FnMut()->Result<(Account,String)>)->Result<()>{
    let result=(||->Result<()>{
        source.check()?;
        let private=source.installation.private_binding()?.ok_or_else(refused)?;
        let public=source.public.public_binding()?.ok_or_else(refused)?;
        if private.bytes()!=public.bytes()||source.public.pending_binding()?.is_some(){return Err(refused());}
        let binding=Binding::parse(private.bytes(),crate::extension_update::EDITION)?;
        if candidate(&source,binding.enrollment.installation_id.clone())?!=binding||serde_json::to_vec(&binding)?.as_slice()!=private.bytes(){return Err(refused());}
        let installation=super::BindingRef::Mac(&binding).installation(&source.state.0)?;
        let installation=installation.iter().map(|byte|format!("{byte:02x}")).collect::<String>();
        let input=source.installation.directory().directory("tls-source",0,true)?;
        let material=crate::proxy::tls_material::VerifiedImport::read(&input,&installation,source.account.uid)
            .map_err(|_|refused())?;
        let generated=files::generated_tls(&source.installation,&input,&material,tls_issue::source_stamp(&source,private.bytes()),source.account.uid,source.account.gid)?;
        let stamp=tls_import_stamp(&source,private.bytes());
        let guard=||->Result<()>{
            source.check()?;private.check(&source.installation)?;public.check(&source.public)?;
            if let Some(generated)=&generated{generated.check(&source.installation,&input)?;}
            if source.public.pending_binding()?.is_some()||observe()? !=(source.account,source.machine.clone()){return Err(refused());}
            source.check()?;if let Some(generated)=&generated{generated.check(&source.installation,&input)?;}Ok(())
        };
        let result=files::publish_tls(&source.public,&source.installation,stamp,&material,source.account.uid,source.account.gid,guard);
        let closed=generated.map(files::GeneratedSource::close).transpose().map(|_|());let input_closed=input.close().map_err(Into::into);
        result.and(closed).and(input_closed)
    })();
    let started=source.operation();let finished=source.finish();
    let timed=started.check();result.and(finished).and(timed)
}
fn tls_import_stamp(source:&Identity,anchor:&[u8])->[u8;32]{
    super::digest(b"milvago.macos.tls-installation.v1",&[source.origin_runtime(),source.provision_record.bytes(),source.key_record.bytes(),source.state_record.bytes(),anchor])
}

#[cfg(target_os="macos")]
pub(in crate::proxy) fn publish()->Result<()>{
    installed(Phase::Anchor)
}
#[cfg(target_os="macos")]
pub(in crate::proxy) fn handoff()->Result<()>{
    installed(Phase::Service)
}
#[cfg(target_os="macos")]
pub(in crate::proxy) fn import_tls()->Result<()>{installed(Phase::Tls)}
#[cfg(target_os="macos")]
pub(in crate::proxy) fn issue_tls()->Result<()>{installed(Phase::IssueTls)}
#[cfg(target_os="macos")]
pub(in crate::proxy) fn renew_tls()->Result<()>{installed(Phase::RenewTls)}
#[cfg(target_os="macos")]
pub(in crate::proxy) fn prepare_tls_maintenance()->Result<()>{installed(Phase::PrepareTlsMaintenance)}
#[cfg(target_os="macos")]
pub(in crate::proxy) fn maintain_tls()->Result<()>{installed(Phase::MaintainTls)}
#[cfg(target_os="macos")]
pub(in crate::proxy) fn export_tls_profile()->Result<()>{installed(Phase::TlsProfile)}
#[cfg(target_os="macos")]
pub(in crate::proxy) fn import_upstreams()->Result<()>{
    if unsafe{libc::getuid()}!=0||unsafe{libc::geteuid()}!=0{return Err(refused());}
    let bytes=provision::read_input_bounded(libc::STDIN_FILENO,Instant::now()+std::time::Duration::from_secs(30),crate::proxy::tls_material::issuer::UPSTREAM_INPUT_LIMIT)?;
    installed(Phase::Upstreams(bytes))
}
#[cfg(target_os="macos")]
pub(in crate::proxy) fn enroll()->Result<()>{enrollment::installed()}
#[cfg(target_os="macos")]
pub(in crate::proxy) fn refresh_tls_policy()->Result<()>{
    let bytes=provision::read_input_bounded(libc::STDIN_FILENO,Instant::now()+std::time::Duration::from_secs(30),tls_policy::INPUT_LIMIT)?;
    installed(Phase::TlsPolicy(bytes))
}
#[cfg(target_os="macos")]
pub(in crate::proxy) fn import_provision()->Result<()>{provision::installed()}
#[cfg(target_os="macos")]
pub(in crate::proxy) fn prepare_runtime()->Result<()>{runtime::installed()}
#[cfg(target_os="macos")]
pub(in crate::proxy) struct ReleaseSupervisorLease {
    root: RootDirectory,
    lock: files::network_job::Lock,
}
#[cfg(target_os="macos")]
impl ReleaseSupervisorLease {
    pub(in crate::proxy) fn acquire(deadline: Instant) -> Result<Self> {
        let path = std::path::Path::new("/Library/Application Support/Milvago").join(crate::extension_update::EDITION).join("installation");
        let root = RootDirectory::open(&path, true)?;
        let lock = files::network_job::Lock::acquire_release_supervisor(&root, &|| {
            if Instant::now() < deadline { Ok(()) } else { Err(refused()) }
        })?;
        let lease = Self { root, lock }; lease.check()?; Ok(lease)
    }
    pub(in crate::proxy) fn check(&self) -> Result<()> { self.lock.check(&self.root) }
    pub(in crate::proxy) fn close(self) -> Result<()> { self.check().and(self.lock.close()).and(self.root.close()) }
}
#[cfg(target_os="macos")]
pub(in crate::proxy) enum ReleaseSchedule { Idle, Update, Finalize }
#[cfg(target_os="macos")]
pub(in crate::proxy) fn scheduled_release() -> Result<ReleaseSchedule> {
    let path = std::path::Path::new("/Library/Application Support/Milvago").join(crate::extension_update::EDITION);
    let public = RootDirectory::open(&path, false)?;
    let installation = RootDirectory::open(&path.join("installation"), true)?;
    let result: Result<ReleaseSchedule> = (|| {
        if installation.has_entry(files::release_origin::FINALIZING)? || installation.has_entry(files::release_origin::FINALIZING_STAGE)? {
            return Ok(ReleaseSchedule::Finalize);
        }
        if public.has_entry(crate::proxy::service_launchd::RELEASE_MUTATION)? { return Ok(ReleaseSchedule::Update); }
        if retirement::ActivatedRelease::recorded(&installation)? {
            return Ok(if retirement::ActivatedRelease::supervisor_archive_due(&installation)? {
                ReleaseSchedule::Finalize
            } else { ReleaseSchedule::Idle });
        }
        Ok(if installation.has_entry(release_executable::RECEIPT)? || installation.has_entry(files::release_origin::ACTIVATION)? {
            ReleaseSchedule::Update
        } else { ReleaseSchedule::Idle })
    })();
    let closed = installation.close().and(public.close());
    let pending = result?; closed?; Ok(pending)
}
#[cfg(target_os="macos")]
pub(in crate::proxy) fn campaign_step()->Result<release_transition::CampaignStep>{
    let path=std::path::Path::new("/Library/Application Support/Milvago").join(crate::extension_update::EDITION);
    let public=RootDirectory::open(&path,false)?;
    let uid=crate::proxy::runtime::read_client(public.directory())?.service_uid();
    let state=public.directory().directory("state",uid,true)?;
    let installation=RootDirectory::open(&path.join("installation"),true)?;
    let deadline = Instant::now() + std::time::Duration::from_secs(30);
    let due = release_transition::campaign_step(&installation, &state, || {
        crate::proxy::macos::processes::release_controller_loaded(deadline)
    });
    state.close()?;installation.close()?;public.close()?;
    due
}
#[cfg(target_os="macos")]
#[path="install_macos_service_repair.rs"]
mod service_repair;
#[cfg(target_os="macos")]
pub(in crate::proxy) fn repair_service_start()->Result<()>{service_repair::installed(service_repair::Task::RepairStart)}
#[cfg(target_os="macos")]
pub(in crate::proxy) fn running_from_installer_package()->Result<bool>{package::Package::running_from_package()}
#[cfg(target_os="macos")]
pub(in crate::proxy) fn prepare_enrolled_package()->Result<()>{service_repair::installed(service_repair::Task::PrepareExecutable)}
#[cfg(target_os="macos")]
pub(in crate::proxy) fn prepare_release_transition(campaign:bool)->Result<()>{release_transition::installed(campaign)}
#[cfg(target_os="macos")]
pub(in crate::proxy) fn stage_release_transition()->Result<()>{release_staging::installed()}
#[cfg(target_os="macos")]
pub(in crate::proxy) fn prepare_release_handoff()->Result<()>{release_staging::installed_handoff()}
#[cfg(target_os="macos")]
pub(in crate::proxy) fn prepare_release_executable()->Result<()>{release_staging::installed_executable()}
#[cfg(target_os="macos")]
pub(in crate::proxy) fn exchange_release_successor()->Result<()>{release_staging::installed_exchange()}
#[cfg(target_os="macos")]
pub(in crate::proxy) fn update_release()->Result<()>{release_staging::installed_update(release_staging::UpdateMode::Ordinary).map(|_| ())}
#[cfg(target_os="macos")]
pub(in crate::proxy) fn finalize_updated_release() -> Result<()> {
    release_staging::installed_update(release_staging::UpdateMode::Finalize).map(|_| ())
}
#[cfg(target_os="macos")]
pub(in crate::proxy) fn inspect_updated_release(reconcile: bool)->Result<crate::proxy::install_operation::Inspection>{
    let mode = if reconcile { release_staging::UpdateMode::Reconcile } else { release_staging::UpdateMode::Inspect };
    release_staging::installed_update(mode)?.ok_or_else(refused)
}
#[cfg(target_os="macos")]
pub(in crate::proxy) fn import_release_artifacts()->Result<()>{release_import::installed()}

#[cfg(target_os="macos")]
pub(in crate::proxy) fn prepare_directories()->Result<()>{files::prepare_directories()}
#[cfg(target_os="macos")]
pub(in crate::proxy) fn prepare_service_layout()->Result<()>{installed(Phase::ServiceLayout)}
#[cfg(target_os="macos")]
pub(in crate::proxy) fn prepare_service_jobs()->Result<()>{installed(Phase::ServiceJobs)}
#[cfg(target_os="macos")]
pub(in crate::proxy) fn install_binaries()->Result<()>{installed(Phase::Binaries)}
#[cfg(target_os="macos")]
pub(in crate::proxy) fn prepare_service_account()->Result<()>{account_create::installed()}
#[cfg(target_os="macos")]
pub(in crate::proxy) fn install_review_bundle()->Result<()>{installed(Phase::ReviewBundle)}
#[cfg(target_os="macos")]
pub(in crate::proxy) fn install_application_bundle()->Result<()>{installed(Phase::ApplicationBundle)}
#[cfg(target_os="macos")]
pub(in crate::proxy) fn install_components()->Result<()>{installed(Phase::Components)}
#[cfg(target_os="macos")]
pub(in crate::proxy) fn verify_service_installation()->Result<()>{installed(Phase::ServicePreflight)}
#[cfg(target_os="macos")]
pub(in crate::proxy) fn service_preflight_worker()->Result<()>{preflight::worker()}
#[cfg(target_os="macos")]
pub(in crate::proxy) fn release_service_preflight_worker(reader:crate::proxy::install_operation::ReleaseReader)->Result<()>{preflight::release_worker(reader)}
#[cfg(target_os="macos")]
pub(in crate::proxy) fn parent_release_service_preflight_worker()->Result<()>{preflight::parent_release_worker()}
#[cfg(target_os="macos")]
pub(in crate::proxy) fn publish_service_jobs()->Result<()>{installed(Phase::PublishServiceJobs)}
#[cfg(target_os="macos")]
pub(in crate::proxy) fn start_services()->Result<()>{installed(Phase::StartServiceJobs)}
#[cfg(target_os="macos")]
pub(in crate::proxy) fn retire_service_jobs()->Result<()>{retirement::installed()}
#[cfg(target_os="macos")]
pub(in crate::proxy) fn unpublish_service_jobs()->Result<()>{unpublish::installed()}
#[cfg(target_os="macos")]
pub(in crate::proxy) fn authorize_provider_retirement()->Result<()>{provider_retirement::installed()}
#[cfg(target_os="macos")]
pub(in crate::proxy) fn check_retired_processes()->Result<()>{retired_processes::installed()}
#[cfg(target_os="macos")]
pub(in crate::proxy) fn seal_network_lifecycle()->Result<()>{network_coordinator::installed_seal()}
#[cfg(target_os="macos")]
pub(in crate::proxy) fn prepare_installation() -> Result<()> {
    let started = Instant::now();
    if unsafe { libc::getuid() } != 0 || unsafe { libc::geteuid() } != 0 { return Err(refused()); }
    let bytes = provision::read_input_bounded(libc::STDIN_FILENO,
        started + std::time::Duration::from_secs(30), crate::proxy::tls_material::issuer::UPSTREAM_INPUT_LIMIT)?;
    installed(Phase::Preparation(bytes, started))
}
#[cfg(target_os="macos")]
pub(in crate::proxy) fn complete_installation()->Result<()>{complete::installed()}
#[cfg(target_os="macos")]
pub(in crate::proxy) fn bootstrap_installation()->Result<()>{bootstrap::installed()}
#[cfg(target_os="macos")]
pub(in crate::proxy) fn finish_installation() -> Result<()> {
    let started = Instant::now();
    if unsafe { libc::getuid() } != 0 || unsafe { libc::geteuid() } != 0 { return Err(refused()); }
    let bytes = provision::read_input_bounded(libc::STDIN_FILENO,
        started + std::time::Duration::from_secs(30), crate::proxy::tls_material::issuer::UPSTREAM_INPUT_LIMIT)?;
    installed(Phase::Finish(bytes, started))
}
#[cfg(target_os="macos")]
pub(in crate::proxy) fn probe_network_coordinator()->Result<()>{network_coordinator::installed_probe()}
#[cfg(target_os="macos")]
pub(in crate::proxy) fn prepare_review_layout()->Result<()>{
    let started=Instant::now();
    if unsafe{libc::getuid()}!=0||unsafe{libc::geteuid()}!=0{return Err(refused());}
    let bytes=provision::read_input_bounded(libc::STDIN_FILENO,started+std::time::Duration::from_secs(30),crate::proxy::review_user::REQUEST_LIMIT)?;
    installed(Phase::ReviewLayout(bytes,started))
}
#[cfg(any(target_os="macos",all(test,unix)))]
enum Phase{Anchor,Service,ServiceLayout,ServiceJobs,PublishServiceJobs,StartServiceJobs,Binaries,ReviewBundle,ApplicationBundle,Components,ServicePreflight,Preparation(Zeroizing<Vec<u8>>,Instant),Finish(Zeroizing<Vec<u8>>,Instant),ReviewLayout(Zeroizing<Vec<u8>>,Instant),Tls,IssueTls,RenewTls,PrepareTlsMaintenance,MaintainTls,TlsProfile,Upstreams(Zeroizing<Vec<u8>>),TlsPolicy(Zeroizing<Vec<u8>>)}
#[cfg(any(target_os="macos",all(test,unix)))]
impl Phase{
    fn restore_started(&self,source:&mut Source,started:Instant)->Result<()>{
        if matches!(self,Phase::PrepareTlsMaintenance|Phase::ServiceLayout|Phase::ServiceJobs|Phase::PublishServiceJobs|Phase::StartServiceJobs|Phase::Binaries|Phase::ReviewBundle|Phase::ApplicationBundle|Phase::Components|Phase::ServicePreflight|Phase::Preparation(..)|Phase::Finish(..)|Phase::ReviewLayout(..)){source.identity.started=started;source.check()?;}Ok(())
    }
}
#[cfg(target_os="macos")]
fn installed(phase:Phase)->Result<()>{
    let started=match &phase{Phase::Preparation(_,started)|Phase::Finish(_,started)|Phase::ReviewLayout(_,started)=>*started,_=>Instant::now()};
    if started.elapsed()>=std::time::Duration::from_secs(30){return Err(refused());}
    if unsafe{libc::getuid()}!=0||unsafe{libc::geteuid()}!=0{return Err(refused());}
    let path=std::path::Path::new("/Library/Application Support/Milvago").join(crate::extension_update::EDITION);
    let public=RootDirectory::open(&path,false)?;
    let expected=super::super::runtime::read_client(public.directory())?.service_uid();
    let observe=||->Result<(Account,String)>{
        let account=Account::installed(expected)?;
        let machine=format!("macos|{}",crate::macos::platform_uuid().ok_or_else(refused)?);Ok((account,machine))
    };
    let(account,machine)=observe()?;
    retirement::require_active_path()?;
    if let Phase::MaintainTls=phase{
        let mut identity=Identity::load(public,RootDirectory::open(&path.join("installation"),true)?,RootDirectory::open(&path.join("installation/registration"),true)?,account,machine)?;
        identity.started=started;identity.check()?;return tls_maintenance::installed(identity,observe);
    }
    if let Phase::TlsPolicy(bytes)=phase{
        let identity=Identity::load(public,RootDirectory::open(&path.join("installation"),true)?,RootDirectory::open(&path.join("installation/registration"),true)?,account,machine)?;
        return tls_policy::perform(identity,&bytes,observe);
    }
    let mut identity = Identity::load(public, RootDirectory::open(&path.join("installation"),true)?,
        RootDirectory::open(&path.join("installation/registration"),true)?,account,machine)?;
    if matches!(phase, Phase::StartServiceJobs) {
        identity.started = started;
        let global = RootDirectory::open(std::path::Path::new(crate::proxy::service_launchd::DIRECTORY),false)?;
        let refreshed = service_start::refresh_partial(&identity, &global, service_start::native_manager(), observe);
        if let Err(error) = refreshed.and(global.close()) {
            identity.finish()?;
            return Err(error);
        }
    }
    let mut source = Source::from_identity(identity)?;
    phase.restore_started(&mut source,started)?;
    if matches!(&phase, Phase::ServicePreflight) {
        browser_hosts::verify(&source)?;
    }
    match phase{Phase::Service=>handoff_source(source,observe),Phase::ServiceLayout=>service_layout::prepare(source,observe),Phase::ServiceJobs=>service_jobs::prepare(source,observe),Phase::Binaries=>binaries::install(source,observe),Phase::ReviewBundle=>review_bundle::install(source,observe),Phase::ApplicationBundle=>application_bundle::install(source,observe),Phase::Components=>components::installed(source,observe),Phase::ServicePreflight=>preflight::installed(source,observe),Phase::Preparation(bytes,_)=>preparation::installed(source,&bytes,observe),Phase::Finish(bytes,_)=>flow::installed(source,&bytes,observe),Phase::PublishServiceJobs=>service_launchd::installed(source,observe),Phase::StartServiceJobs=>service_start::installed(source,observe),Phase::ReviewLayout(bytes,_)=>review_layout::installed(source,&bytes,observe),Phase::Anchor=>publish_source(source,observe),Phase::Tls=>import_tls_source(source,observe),Phase::IssueTls=>tls_issue::installed(source,observe),Phase::RenewTls=>tls_renewal::installed(source,observe),Phase::PrepareTlsMaintenance=>tls_maintenance::prepare(source,observe),Phase::TlsProfile=>tls_profile::installed(source,observe),Phase::Upstreams(bytes)=>upstreams::perform(source,&bytes,observe),Phase::TlsPolicy(_)|Phase::MaintainTls=>Err(refused())}
}

#[cfg(test)]
mod tests{
    use super::*;
    include!("install_macos_account_binding_tests.rs");
    use std::{fs,os::unix::fs::{PermissionsExt,MetadataExt,symlink},path::Path};
    const MACHINE:&str="macos|ab123456-1234-4321-abcd-0123456789ab";
    const ACCOUNT:Account=Account{uid:1000,gid:1001,user_record:uuid::Uuid::from_bytes([17;16]),group_record:uuid::Uuid::from_bytes([18;16])};
    fn changed_record(group:bool)->Account{
        if group{Account{group_record:uuid::Uuid::from_bytes([19;16]),..ACCOUNT}}else{Account{user_record:uuid::Uuid::from_bytes([19;16]),..ACCOUNT}}
    }
    #[test]
    fn macos_account_profile_root_identity_validates_both_record_guids(){
        assert!(ACCOUNT.validate().is_ok());assert!(changed_record(false).validate().is_ok()&&changed_record(true).validate().is_ok());
        assert!(ACCOUNT!=changed_record(false)&&ACCOUNT!=changed_record(true));
        for record in [uuid::Uuid::nil(),uuid::Uuid::max()]{
            assert!(Account{user_record:record,..ACCOUNT}.validate().is_err());assert!(Account{group_record:record,..ACCOUNT}.validate().is_err());
        }
        assert!(Account{group_record:ACCOUNT.user_record,..ACCOUNT}.validate().is_err());
        for id in [0,i32::MAX as u32+1,u32::MAX]{assert!(Account{uid:id,..ACCOUNT}.validate().is_err());assert!(Account{gid:id,..ACCOUNT}.validate().is_err());}
        assert!(Account{uid:i32::MAX as u32,gid:i32::MAX as u32,..ACCOUNT}.validate().is_ok());
    }
    struct Fixture{root:tempfile::TempDir,prepared:Option<std::path::PathBuf>}
    impl Fixture{
        fn path(&self)->&Path{self.prepared.as_deref().unwrap_or_else(||self.root.path())}
        fn installation(&self)->std::path::PathBuf{self.path().join("installation")}
        fn registration(&self)->std::path::PathBuf{self.installation().join("registration")}
        fn private(&self)->std::path::PathBuf{self.installation().join("proxy-installation.json")}
        fn public(&self)->std::path::PathBuf{self.path().join("anchor.json")}
        fn source(&self)->Result<Source>{
            Source::load(RootDirectory::fixture(self.path(),false)?,RootDirectory::fixture(&self.installation(),true)?,
                RootDirectory::fixture(&self.registration(),true)?,ACCOUNT,MACHINE.into())
        }
        fn publish(&self)->Result<()>{publish_source(self.source()?,||Ok((ACCOUNT,MACHINE.into())))}
        fn update_state(&self,change:impl FnOnce(&mut State)){
            let store=crate::Store::open(&self.registration()).unwrap();let mut state=store.load().unwrap();change(&mut state);store.save(&state).unwrap();
        }
    }
    fn fixture()->Fixture{
        assert_eq!(unsafe{libc::getuid()},0);assert_eq!(unsafe{libc::geteuid()},0);
        let root=tempfile::tempdir_in(std::env::var_os("TMPDIR").expect("isolated TMPDIR")).unwrap();
        fs::set_permissions(root.path(),fs::Permissions::from_mode(0o755)).unwrap();
        let fixture=Fixture{root,prepared:None};
        for path in [fixture.installation(),fixture.registration()]{fs::create_dir(&path).unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o700)).unwrap();}
        let(mut state,_,_,_)=super::super::tests::fixture();
        state.credential=URL_SAFE_NO_PAD.encode([83;32]);let release_key=STANDARD.encode(ed25519_dalek::SigningKey::from_bytes(&[42;32]).verifying_key().to_bytes());state.update_public_key=Some(release_key.clone());
        let provision=InstallerProvision{server_url:state.server_url.clone(),policy_public_key:state.public_key.clone(),update_public_key:release_key,
            bootstrap_token:URL_SAFE_NO_PAD.encode([84;32]),profile_id:uuid::Uuid::new_v4(),edition:crate::extension_update::EDITION.into(),
            platform:"macos".into(),version:env!("CARGO_PKG_VERSION").into(),expires_at:milvago_browser_agent::Timestamp::now()+time::Duration::hours(1)};
        state.machine=Some(crate::bootstrap::MachineBinding{fingerprint:MACHINE.into(),host:"synthetic".into(),label:"synthetic".into(),provision:Some(provision.clone())});
        crate::Store::open(&fixture.registration()).unwrap().save(&state).unwrap();
        let path=fixture.installation().join("provision.json");fs::write(&path,serde_json::to_vec(&provision).unwrap()).unwrap();fs::set_permissions(path,fs::Permissions::from_mode(0o600)).unwrap();
        let runtime=serde_json::json!({"schema":2,"edition":crate::extension_update::EDITION,"release":env!("CARGO_PKG_VERSION"),"team_id":"AAAAAAAAAA","service_uid":ACCOUNT.uid,
            "agent":{"cdhashes":["07".repeat(20)]},"helpers":{"verifier":{"cdhashes":["08".repeat(20)]},"review":{"cdhashes":["09".repeat(20)]},"flow":{"cdhashes":["0a".repeat(20)]}}});
        let path=fixture.path().join("runtime.json");fs::write(&path,serde_json::to_vec(&runtime).unwrap()).unwrap();fs::set_permissions(path,fs::Permissions::from_mode(0o644)).unwrap();
        let bytes=fs::read(fixture.path().join("runtime.json")).unwrap();let path=fixture.installation().join("runtime-bootstrap.json");fs::write(&path,super::runtime::fixture_intent(&bytes,ACCOUNT,MACHINE).unwrap()).unwrap();fs::set_permissions(path,fs::Permissions::from_mode(0o600)).unwrap();
        fixture
    }
    #[test]#[ignore="isolated root-only filesystem fixture"]
    fn macos_install_root_publishes_only_public_binding_and_keeps_registration_private(){
        let fixture=fixture();let before=fs::read(fixture.registration().join("state.bin")).unwrap();fixture.publish().unwrap();
        let private=fs::read(fixture.private()).unwrap();assert_eq!(private,fs::read(fixture.public()).unwrap());
        let binding=Binding::parse(&private,crate::extension_update::EDITION).unwrap();assert_eq!(binding.enrollment.agent_uid,ACCOUNT.uid);
        let text=String::from_utf8(private).unwrap();assert!(!text.contains("bootstrap_token")&&!text.contains("credential")&&!text.contains("signing_key"));
        assert_eq!(fs::metadata(fixture.private()).unwrap().mode()&0o7777,0o600);assert_eq!(fs::metadata(fixture.public()).unwrap().mode()&0o7777,0o644);
        assert_eq!(before,fs::read(fixture.registration().join("state.bin")).unwrap());assert!(!fixture.path().join(".anchor.pending").exists());
    }
    #[test]#[ignore="isolated root-only filesystem fixture"]
    fn macos_install_root_identical_retry_preserves_the_same_uuid_and_bytes(){
        let fixture=fixture();fixture.publish().unwrap();let before=fs::read(fixture.private()).unwrap();
        fixture.publish().unwrap();assert_eq!(before,fs::read(fixture.private()).unwrap());assert_eq!(before,fs::read(fixture.public()).unwrap());
    }
    #[test]#[ignore="isolated root-only filesystem fixture"]
    fn macos_install_root_runtime_binding_refuses_recreated_records_between_commands(){
        for handoff in [false,true]{for group in [false,true]{let f=fixture();if handoff{f.publish().unwrap();}assert!(f.source().is_ok());let state=fs::read(f.registration().join("state.bin")).unwrap();let account=changed_record(group);
            let source=Source::load(RootDirectory::fixture(f.path(),false).unwrap(),RootDirectory::fixture(&f.installation(),true).unwrap(),RootDirectory::fixture(&f.registration(),true).unwrap(),account,MACHINE.into());
            let result=source.and_then(|s|if handoff{handoff_source(s,||Ok((account,MACHINE.into())))}else{publish_source(s,||Ok((account,MACHINE.into())))});assert!(result.is_err());assert_eq!(fs::read(f.registration().join("state.bin")).unwrap(),state);assert!(!f.path().join("state").exists());assert_eq!(f.public().exists(),handoff);
        }}
    }
    #[test]#[ignore="isolated root-only filesystem fixture"]
    fn macos_install_root_lost_runtime_private_binding_never_falls_back_to_public_requirements(){let f=fixture();assert!(f.source().is_ok());let runtime=fs::read(f.path().join("runtime.json")).unwrap();fs::remove_file(f.installation().join("runtime-bootstrap.json")).unwrap();assert!(f.publish().is_err());assert_eq!(fs::read(f.path().join("runtime.json")).unwrap(),runtime);assert!(!f.private().exists()&&!f.public().exists());}
    #[test]#[ignore="isolated root-only filesystem fixture"]
    fn macos_install_root_private_only_retry_never_mints_another_identity(){
        let fixture=fixture();let mut calls=0;
        assert!(publish_source(fixture.source().unwrap(),||{calls+=1;if calls==3{Err(refused())}else{Ok((ACCOUNT,MACHINE.into()))}}).is_err());
        let before=fs::read(fixture.private()).unwrap();assert!(!fixture.public().exists());
        fixture.publish().unwrap();assert_eq!(before,fs::read(fixture.private()).unwrap());assert_eq!(before,fs::read(fixture.public()).unwrap());
    }
    #[test]#[ignore="isolated root-only filesystem fixture"]
    fn macos_install_root_missing_private_record_cannot_reconstruct_from_public(){
        let fixture=fixture();fixture.publish().unwrap();let before=fs::read(fixture.public()).unwrap();fs::remove_file(fixture.private()).unwrap();
        assert!(fixture.publish().is_err());assert!(!fixture.private().exists());assert_eq!(before,fs::read(fixture.public()).unwrap());
    }
    #[test]#[ignore="isolated root-only filesystem fixture"]
    fn macos_install_root_divergent_public_record_is_not_overwritten(){
        let fixture=fixture();fixture.publish().unwrap();let private=fs::read(fixture.private()).unwrap();
        let mut binding=Binding::parse(&private,crate::extension_update::EDITION).unwrap();binding.enrollment.installation_id=uuid::Uuid::new_v4().to_string();
        let changed=serde_json::to_vec(&binding).unwrap();fs::write(fixture.public(),&changed).unwrap();
        assert!(fixture.publish().is_err());assert_eq!(changed,fs::read(fixture.public()).unwrap());assert_eq!(private,fs::read(fixture.private()).unwrap());
    }
    #[test]#[ignore="isolated root-only filesystem fixture"]
    fn macos_install_root_malformed_pending_or_private_state_is_never_repaired(){
        for private in [false,true]{let fixture=fixture();let path=if private{fixture.private()}else{fixture.path().join(".anchor.pending")};
            fs::write(&path,b"{").unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(if private{0o600}else{0o644})).unwrap();
            assert!(fixture.publish().is_err());assert_eq!(fs::read(&path).unwrap(),b"{");assert!(!fixture.public().exists());
            if !private{assert!(!fixture.private().exists());}
        }
    }
    #[test]#[ignore="isolated root-only filesystem fixture"]
    fn macos_install_root_source_change_after_intent_prevents_publication(){
        let fixture=fixture();let mut calls=0;
        assert!(publish_source(fixture.source().unwrap(),||{calls+=1;if calls==3{
            use std::io::Write;let mut file=fs::OpenOptions::new().append(true).open(fixture.installation().join("provision.json")).unwrap();file.write_all(b" ").unwrap();
        }Ok((ACCOUNT,MACHINE.into()))}).is_err());assert!(fixture.private().exists());assert!(!fixture.public().exists());
    }
    #[test]#[ignore="isolated root-only filesystem fixture"]
    fn macos_install_root_replaced_state_lock_cannot_authorize_publication(){
        let fixture=fixture();let mut calls=0;
        assert!(publish_source(fixture.source().unwrap(),||{calls+=1;if calls==3{
            fs::rename(fixture.registration().join("state.lock"),fixture.registration().join("old.lock")).unwrap();
            fs::write(fixture.registration().join("state.lock"),b"").unwrap();
        }Ok((ACCOUNT,MACHINE.into()))}).is_err());assert!(!fixture.public().exists());
    }
    #[test]#[ignore="isolated root-only filesystem fixture"]
    fn macos_install_root_exclusive_publication_preserves_a_racing_entry(){
        let fixture=fixture();let mut calls=0;
        assert!(publish_source(fixture.source().unwrap(),||{calls+=1;if calls==5{
            fs::write(fixture.public(),b"foreign").unwrap();fs::set_permissions(fixture.public(),fs::Permissions::from_mode(0o644)).unwrap();
        }Ok((ACCOUNT,MACHINE.into()))}).is_err());assert_eq!(fs::read(fixture.public()).unwrap(),b"foreign");assert!(fixture.path().join(".anchor.pending").exists());
    }
    #[test]#[ignore="isolated root-only filesystem fixture"]
    fn macos_install_root_refuses_unenrolled_mismatched_or_unsigned_registration(){
        for case in 0..7{let fixture=fixture();fixture.update_state(|state|match case{
            0=>state.credential="invalid".into(),1=>state.machine.as_mut().unwrap().fingerprint="macos|bb123456-1234-4321-abcd-0123456789ab".into(),
            2=>state.public_key=STANDARD.encode([0;32]),3=>state.device_id=uuid::Uuid::new_v4().to_string(),
            4=>state.shadow_policy.as_mut().unwrap().signature.clear(),5=>state.detection.envelope.as_mut().unwrap().signature.clear(),
            _=>state.pending_installation=Some(crate::bootstrap::PendingInstallation{provision:state.machine.as_ref().unwrap().provision.as_ref().unwrap().clone(),installation_id:uuid::Uuid::new_v4(),installation_secret:"pending".into(),hostname:"synthetic".into()}),
        });assert!(fixture.publish().is_err());assert!(!fixture.private().exists()&&!fixture.public().exists());}
    }
    #[test]#[ignore="isolated root-only filesystem fixture"]
    fn macos_install_root_refuses_linked_secret_or_public_input(){
        for public in [false,true]{let fixture=fixture();if public{
            fs::write(fixture.path().join("other"),b"foreign").unwrap();symlink(fixture.path().join("other"),fixture.public()).unwrap();
        }else{fs::hard_link(fixture.registration().join("state.key"),fixture.registration().join("key-alias")).unwrap();}
            assert!(fixture.publish().is_err());assert!(!fixture.private().exists());
        }
    }
    #[test]#[ignore="isolated root-only filesystem fixture"]
    fn macos_install_root_recreated_account_refuses_each_publication_phase(){
        for group in [false,true]{for phase in 0..4{
            let fixture=fixture();let state=fs::read(fixture.registration().join("state.bin")).unwrap();let mut called=false;
            let result=publish_source(fixture.source().unwrap(),||{
                let trigger=match phase{0=>true,1=>fixture.private().exists(),2=>fixture.path().join(".anchor.pending").exists(),_=>fixture.public().exists()};
                if trigger{called=true;Ok((changed_record(group),MACHINE.into()))}else{Ok((ACCOUNT,MACHINE.into()))}
            });
            assert!(called&&result.is_err());assert_eq!(fs::read(fixture.registration().join("state.bin")).unwrap(),state);
            assert_eq!(fixture.private().exists(),phase!=0);assert_eq!(fixture.public().exists(),phase==3);
            assert_eq!(fixture.path().join(".anchor.pending").exists(),phase==2);
            if phase==3{assert_eq!(fs::read(fixture.private()).unwrap(),fs::read(fixture.public()).unwrap());}
        }}
    }
    #[test]#[ignore="isolated root-only filesystem fixture"]
    fn macos_install_root_requires_live_account_machine_and_exclusive_lock(){
        let fixture=fixture();let source=fixture.source().unwrap();assert!(fixture.source().is_err());drop(source);
        assert!(publish_source(fixture.source().unwrap(),||Ok((Account{uid:1001,..ACCOUNT},MACHINE.into()))).is_err());assert!(!fixture.private().exists());
        assert!(publish_source(fixture.source().unwrap(),||Ok((ACCOUNT,"macos|bb123456-1234-4321-abcd-0123456789ab".into()))).is_err());assert!(!fixture.private().exists());
    }
    #[test]#[ignore="isolated root-only filesystem fixture"]
    fn macos_install_root_expired_provision_does_not_erase_an_enrolled_identity(){
        let fixture=fixture();fixture.publish().unwrap();let before=fs::read(fixture.private()).unwrap();
        let path=fixture.installation().join("provision.json");let mut provision:InstallerProvision=serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        provision.expires_at=milvago_browser_agent::Timestamp::now()-time::Duration::days(1);fs::write(path,serde_json::to_vec(&provision).unwrap()).unwrap();
        fixture.publish().unwrap();assert_eq!(before,fs::read(fixture.private()).unwrap());
    }
    #[test]#[ignore="isolated root-only filesystem fixture"]
    fn macos_install_root_injected_private_write_failures_do_not_reset_identity(){
        use files::Fault;
        for point in [Fault::PrivateBeforeCreate,Fault::PrivateAfterCreate,Fault::PrivateAfterWrite]{
            let fixture=fixture();files::inject(point);assert!(fixture.publish().is_err());assert!(files::fault_consumed());assert!(!fixture.public().exists());
            match point{
                Fault::PrivateBeforeCreate=>{assert!(!fixture.private().exists());fixture.publish().unwrap();},
                Fault::PrivateAfterCreate=>{assert!(fs::read(fixture.private()).unwrap().is_empty());assert!(fixture.publish().is_err());assert!(!fixture.public().exists());},
                _=>{let before=fs::read(fixture.private()).unwrap();fixture.publish().unwrap();assert_eq!(before,fs::read(fixture.private()).unwrap());assert_eq!(before,fs::read(fixture.public()).unwrap());},
            }
        }
    }
    #[test]#[ignore="isolated root-only filesystem fixture"]
    fn macos_install_root_injected_publication_failures_keep_the_same_identity(){
        use files::Fault;
        for point in [Fault::PublicStaged,Fault::BeforeRename,Fault::AfterRename,Fault::AfterSync]{
            let fixture=fixture();files::inject(point);assert!(fixture.publish().is_err());assert!(files::fault_consumed());
            let before=fs::read(fixture.private()).unwrap();
            assert_eq!(fixture.public().exists(),matches!(point,Fault::AfterRename|Fault::AfterSync));
            fixture.publish().unwrap();assert_eq!(before,fs::read(fixture.private()).unwrap());assert_eq!(before,fs::read(fixture.public()).unwrap());
            assert!(!fixture.path().join(".anchor.pending").exists());
        }
    }
    #[test]#[ignore="isolated root-only filesystem fixture"]
    fn macos_install_root_expired_signed_documents_do_not_create_a_record(){
        use ed25519_dalek::Signer;
        let fixture=fixture();fixture.update_state(|state|{
            let envelope=state.shadow_policy.as_mut().unwrap();let bytes=STANDARD.decode(&envelope.payload).unwrap();
            let mut value:serde_json::Value=serde_json::from_slice(&bytes).unwrap();
            value["issued_at"]=serde_json::json!(milvago_browser_agent::Timestamp::now()-time::Duration::minutes(20));
            value["expires_at"]=serde_json::json!(milvago_browser_agent::Timestamp::now()-time::Duration::minutes(10));
            let bytes=serde_json::to_vec(&value).unwrap();envelope.payload=STANDARD.encode(&bytes);
            envelope.signature=STANDARD.encode(ed25519_dalek::SigningKey::from_bytes(&[81;32]).sign(&bytes).to_bytes());
            assert!(crate::shadow::verify(envelope,&state.public_key,state.shadow_revision,milvago_browser_agent::Timestamp::now()-time::Duration::minutes(15)).is_ok());
            state.shadow_online=true;state.shadow_synced_at=Some(milvago_browser_agent::Timestamp::now());
        });assert!(fixture.publish().is_err());assert!(!fixture.private().exists()&&!fixture.public().exists());
    }
    #[test]
    fn macos_campaign_steps_stop_at_the_first_failed_authorization() {
        use release_transition::CampaignStep::{Admit, Idle, RestoreSupervisor};
        let events = std::cell::RefCell::new(Vec::new());
        let run = |step: release_transition::CampaignStep, fail| {
            events.borrow_mut().clear();
            let phase = |label| {
                events.borrow_mut().push(label);
                if label == fail { Err(refused()) } else { Ok(()) }
            };
            step.run(|| phase(1), || phase(2), || phase(3))
        };
        run(Idle, 0).unwrap();
        assert!(events.borrow().is_empty());
        for (step, fail, expected) in [(Admit, 1, vec![1]), (Admit, 2, vec![1, 2]),
            (Admit, 3, vec![1, 2, 3]), (RestoreSupervisor, 1, vec![1]), (RestoreSupervisor, 3, vec![1, 3])] {
            assert!(run(step, fail).is_err());
            assert_eq!(*events.borrow(), expected);
        }
        run(Admit, 0).unwrap();
        assert_eq!(*events.borrow(), [1, 2, 3]);
        run(RestoreSupervisor, 0).unwrap();
        assert_eq!(*events.borrow(), [1, 3]);
    }

    include!("install_macos_handoff_tests.rs");
#[cfg(target_os="linux")]
include!("install_macos_release_transition_tests.rs");
#[cfg(target_os="linux")]
include!("install_macos_release_handoff_tests.rs");
#[cfg(target_os="linux")]
include!("install_macos_release_executable_tests.rs");
#[cfg(target_os="linux")]
include!("install_macos_release_successor_tests.rs");
#[cfg(target_os="linux")]
include!("install_macos_retirement_recovery_tests.rs");
#[cfg(target_os="linux")]
include!("install_macos_mutation_worker_tests.rs");
#[cfg(target_os="linux")]
include!("install_macos_release_origin_tests.rs");
#[cfg(target_os="linux")]
include!("install_macos_release_runtime_tests.rs");
#[cfg(target_os="linux")]
include!("install_macos_release_lifecycle_tests.rs");
#[cfg(target_os="linux")]
include!("install_macos_release_commit_tests.rs");
#[cfg(target_os="linux")]
include!("install_macos_release_forward_tests.rs");
#[cfg(target_os="linux")]
include!("install_macos_release_parent_tests.rs");
#[cfg(target_os="linux")]
include!("install_macos_release_parent_code_tests.rs");
#[cfg(target_os="linux")]
include!("install_macos_release_parent_metadata_tests.rs");
#[cfg(target_os="linux")]
include!("install_macos_release_parent_layout_tests.rs");
#[cfg(target_os="linux")]
include!("install_macos_release_parent_components_tests.rs");
#[cfg(target_os="linux")]
include!("install_macos_release_parent_read_tests.rs");
#[cfg(target_os="linux")]
include!("install_macos_release_parent_auth_tests.rs");
#[cfg(target_os="linux")]
include!("install_macos_release_recovery_runtime_tests.rs");
#[cfg(target_os="linux")]
include!("install_macos_release_recovery_code_tests.rs");
#[cfg(target_os="linux")]
include!("install_macos_release_recovery_prepared_tests.rs");
#[cfg(target_os="linux")]
include!("install_macos_release_recovery_catalog_tests.rs");
#[cfg(target_os="linux")]
include!("install_macos_release_recovery_service_tests.rs");
#[cfg(target_os="linux")]
include!("install_macos_release_recovery_publication_tests.rs");
#[cfg(target_os="linux")]
include!("install_macos_release_recovery_final_metadata_tests.rs");
#[cfg(target_os="linux")]
include!("install_macos_release_recovery_decision_tests.rs");
#[cfg(target_os="linux")]
include!("install_macos_release_parent_read_context_tests.rs");
#[cfg(target_os="linux")]
include!("install_macos_release_parent_service_tests.rs");
#[cfg(target_os="linux")]
include!("install_macos_release_parent_preparation_tests.rs");
#[cfg(target_os="linux")]
include!("install_macos_release_parent_launchd_tests.rs");
#[cfg(target_os="linux")]
include!("install_macos_release_parent_final_metadata_tests.rs");
#[cfg(target_os="linux")]
include!("install_macos_release_parent_driver_tests.rs");
#[cfg(target_os="linux")]
include!("install_macos_release_binaries_tests.rs");
#[cfg(target_os="linux")]
include!("install_macos_release_review_tests.rs");
#[cfg(target_os="linux")]
include!("install_macos_release_application_tests.rs");
#[cfg(target_os="linux")]
include!("install_macos_release_metadata_tests.rs");
#[cfg(target_os="linux")]
include!("install_macos_review_profiles_tests.rs");
#[cfg(target_os="linux")]
include!("install_macos_release_components_tests.rs");
#[cfg(target_os="linux")]
include!("install_macos_release_read_tests.rs");
#[cfg(target_os="linux")]
include!("install_macos_release_readiness_tests.rs");
#[cfg(target_os="linux")]
include!("install_macos_release_launchd_tests.rs");
#[cfg(target_os="linux")]
include!("install_macos_release_start_tests.rs");
#[cfg(target_os="linux")]
include!("install_macos_release_coordinator_tests.rs");
#[cfg(target_os="linux")]
include!("install_macos_release_plan_tests.rs");
    include!("install_macos_enroll_tests.rs");
    include!("install_macos_bootstrap_tests.rs");
    include!("install_macos_tls_tests.rs");
    include!("install_macos_provision_tests.rs");
    include!("install_macos_tls_import_tests.rs");
    include!("install_macos_tls_issue_tests.rs");
    include!("install_macos_tls_archive_tests.rs");
    include!("install_macos_tls_renewal_tests.rs");
    include!("install_macos_tls_renewal_service_tests.rs");
    include!("install_macos_tls_maintenance_tests.rs");
    include!("install_macos_tls_maintenance_service_tests.rs");
    include!("install_macos_service_layout_tests.rs");
    include!("install_macos_service_layout_service_tests.rs");
    include!("install_macos_review_layout_tests.rs");
    include!("install_macos_review_installed_tests.rs");
    include!("install_macos_review_layout_user_tests.rs");
    include!("install_macos_service_jobs_tests.rs");
    include!("install_macos_service_launchd_tests.rs");
    include!("install_macos_binaries_tests.rs");
    include!("install_macos_review_bundle_tests.rs");
    include!("install_macos_application_bundle_tests.rs");
    include!("install_macos_components_tests.rs");
    #[cfg(target_os="linux")]
    include!("install_macos_bound_preflight_tests.rs");
    #[cfg(target_os="linux")]
    include!("install_macos_service_start_tests.rs");
    #[cfg(target_os="linux")]
    include!("install_macos_network_job_tests.rs");
    #[cfg(target_os="linux")]
    include!("install_macos_discovery_tests.rs");
    #[cfg(target_os="linux")]
    include!("install_macos_coordinator_freeze_tests.rs");
    #[cfg(target_os="linux")]
    include!("install_macos_network_generation_tests.rs");
    #[cfg(target_os="linux")]
    include!("install_macos_complete_tests.rs");
    #[cfg(target_os="linux")]
    include!("install_macos_package_tests.rs");
    #[cfg(target_os="linux")]
    include!("install_macos_service_retirement_tests.rs");
    #[cfg(target_os="linux")]
    include!("install_macos_service_unpublish_tests.rs");
    #[cfg(target_os="linux")]
    include!("install_macos_provider_retirement_tests.rs");
    #[cfg(target_os="linux")]
    include!("install_macos_network_coordinator_tests.rs");
    #[cfg(target_os="linux")]
    include!("install_macos_retained_retirement_tests.rs");
    #[cfg(target_os="linux")]
    include!("install_macos_retirement_relay_tests.rs");
    #[cfg(target_os="linux")]
    include!("install_macos_release_retirement_tests.rs");
    #[cfg(target_os="linux")]
    include!("install_macos_retired_processes_tests.rs");
    #[cfg(target_os="linux")]
    include!("install_macos_retired_refresh_tests.rs");
    include!("install_macos_upstreams_tests.rs");
    include!("install_macos_tls_profile_tests.rs");
    include!("install_macos_tls_policy_tests.rs");
}
