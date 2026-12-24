//! Fixed root enrollment producer. No generic Store path, clone or repair branch.
use super::{Account,PrivateProvision,BootstrapBudget,refused,files::{RootDirectory,Record}};
use crate::{Result,bootstrap::{InstallerProvision,PendingInstallation,MachineBinding}};
use base64::{Engine as _,engine::general_purpose::{STANDARD,URL_SAFE_NO_PAD}};
use serde::{Serialize,Deserialize};
use std::{fs::File,time::{Instant,Duration}};
use zeroize::{Zeroize,Zeroizing};
const CAPABILITIES:[&str;3]=["browser.conversation","browser.navigation","local.inspection"];
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Intent{schema:u32,provision:[u8;32],installation_id:uuid::Uuid,machine:String,uid:u32,gid:u32,
    hostname:String,platform:String,version:String,capabilities:Vec<String>}
pub(super) struct Enrollment{public:RootDirectory,installation:RootDirectory,registration:RootDirectory,
    runtime:Record,runtime_binding:super::runtime::Binding,provision_record:Record,provision:PrivateProvision,lock:File,account:Account,machine:String,hostname:String,budget:BootstrapBudget}
fn token(text:&str)->Result<()>{
    let raw=Zeroizing::new(URL_SAFE_NO_PAD.decode(text)?);
    if raw.len()!=32||URL_SAFE_NO_PAD.encode(&raw)!=text{return Err(refused());}Ok(())
}
fn version(text:&str)->bool{
    let parts=text.split('.').collect::<Vec<_>>();parts.len()==3&&parts.iter().all(|p|
        !p.is_empty()&&p.len()<=5&&p.bytes().all(|b|b.is_ascii_digit())&&(p.len()==1||!p.starts_with('0'))&&p.parse::<u16>().is_ok())
}
pub(super) fn hostname(text:&str)->bool{
    !text.is_empty()&&text.len()<=120&&text.trim()==text&&!text.chars().any(|c|
        c.is_control()||matches!(c,'\u{061c}'|'\u{200e}'|'\u{200f}'|'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}'|'\u{2028}'|'\u{2029}'))
}
pub(super) fn provision_identity(provision:&InstallerProvision,http_fixture:bool)->Result<[u8;32]>{
    if provision.edition!=crate::extension_update::EDITION||provision.platform!="macos"
        ||provision.profile_id.is_nil()||provision.profile_id==uuid::Uuid::max()||!version(&provision.version){return Err(refused());}
    let origin=crate::installation_binding::origin(&provision.server_url)?;
    if crate::trusted_url(&origin)?.scheme()!="https"&&!http_fixture{return Err(refused());}
    for text in [&provision.policy_public_key,&provision.update_public_key]{
        let key:[u8;32]=STANDARD.decode(text)?.try_into().map_err(|_|refused())?;
        if STANDARD.encode(key)!=*text{return Err(refused());}ed25519_dalek::VerifyingKey::from_bytes(&key)?;
    }
    token(&provision.bootstrap_token)?;
    let raw=Zeroizing::new(serde_json::to_vec(&(origin,&provision.policy_public_key,&provision.update_public_key,
        &provision.bootstrap_token,provision.profile_id,&provision.edition,&provision.platform))?);
    Ok(super::super::digest(b"milvago.macos.root-provision.v1",&[&raw]))
}
impl Enrollment{
    #[cfg(test)]
    pub(super) fn load(public:RootDirectory,installation:RootDirectory,registration:RootDirectory,
        account:Account,machine:String,name:String)->Result<Self>{
        Self::load_at(public,installation,registration,account,machine,name,BootstrapBudget::capture(Duration::from_secs(45))?)
    }
    pub(super) fn load_at(public:RootDirectory,installation:RootDirectory,registration:RootDirectory,
        account:Account,machine:String,name:String,budget:BootstrapBudget)->Result<Self>{
        Self::load_held(public,installation,registration,account,machine,name,budget,None)
    }
    pub(super) fn load_held(public:RootDirectory,installation:RootDirectory,registration:RootDirectory,
        account:Account,machine:String,name:String,budget:BootstrapBudget,held:Option<&super::files::EnrollmentLock>)->Result<Self>{
        budget.check()?;
        account.validate()?;
        let uuid=machine.strip_prefix("macos|").and_then(crate::bootstrap::canonical_hardware_uuid).ok_or_else(refused)?;
        if machine!=format!("macos|{uuid}")||!hostname(&name){return Err(refused());}
        public.check()?;installation.check()?;registration.check()?;
        markers(&public,&installation)?;
        let runtime=public.record("runtime.json",16384,false)?;
        if super::super::super::runtime::read_client(public.directory())?.service_uid()!=account.uid{return Err(refused());}
        let provision_record=installation.record("provision.json",16384,true)?;
        let provision=PrivateProvision(serde_json::from_slice(provision_record.bytes())?);provision_identity(&provision.0,public.http_fixture())?;
        let runtime_binding=super::runtime::Binding::load(&installation,runtime.bytes(),account,&machine)?;runtime_binding.provision(&provision.0)?;
        let lock=match held{Some(lock)=>lock.duplicate(&installation)?,None=>installation.enrollment_lock_leased(&||{budget.check()})?};
        let value=Self{public,installation,registration,runtime,runtime_binding,provision_record,provision,lock,account,machine,hostname:name,budget};
        value.check()?;Ok(value)
    }
    fn finish(self)->Result<()>{
        let binding=self.runtime_binding.close();let runtime=self.runtime.close();let provision=self.provision_record.close();let public=self.public.close();let installation=self.installation.close();let registration=self.registration.close();let lock=super::files::close(self.lock);
        binding?;runtime?;provision?;public?;installation?;registration?;lock
    }
    fn check(&self)->Result<()>{
        self.budget.check()?;
        self.public.check()?;self.installation.check()?;self.registration.check()?;
        self.installation.check_lock("enrollment.lock",&self.lock)?;
        self.runtime.check(&self.public)?;self.provision_record.check(&self.installation)?;
        self.runtime_binding.check(&self.installation,self.runtime.bytes(),self.account,&self.machine)?;self.runtime_binding.provision(&self.provision.0)?;
        markers(&self.public,&self.installation)?;self.budget.check()
    }
}
pub(super) fn markers(public:&RootDirectory,installation:&RootDirectory)->Result<()>{
    for name in ["anchor.json",".anchor.pending","state",".state.pending"]{if public.has_entry(name)?{return Err(refused());}}
    for name in ["proxy-installation.json","service-state.intent.json","service-state.prepared.json","service-state.delegating.json","service-state.complete.json"]{
        if installation.has_entry(name)?{return Err(refused());}
    }
    Ok(())
}
fn intent(record:&Record,context:&Enrollment)->Result<Intent>{parse_intent(record,context.account,&context.machine,&context.provision.0,context.public.http_fixture())}
fn parse_intent(record:&Record,account:Account,machine:&str,provision:&InstallerProvision,http_fixture:bool)->Result<Intent>{
    let value:Intent=serde_json::from_slice(record.bytes())?;
    if serde_json::to_vec(&value)?.as_slice()!=record.bytes()||value.schema!=1||value.provision!=provision_identity(provision,http_fixture)?
        ||value.machine!=machine||value.uid!=account.uid||value.gid!=account.gid||value.platform!="macos"
        ||value.installation_id.is_nil()||value.installation_id==uuid::Uuid::max()||!hostname(&value.hostname)||!version(&value.version)
        ||value.capabilities.len()>50||value.capabilities.iter().any(|s|s.is_empty()||s.len()>64
            ||!s.bytes().all(|b|b.is_ascii_lowercase()||b.is_ascii_digit()||b"_.-".contains(&b))
            ||!s.as_bytes()[0].is_ascii_alphanumeric())
        ||value.capabilities.windows(2).any(|p|p[0]>=p[1]){return Err(refused());}Ok(value)
}
#[cfg(test)]
pub(super) fn historical_test_intent(bytes:&[u8])->Result<Vec<u8>>{
    let mut value:Intent=serde_json::from_slice(bytes)?;value.version="0.1.2".into();value.capabilities=vec!["browser.navigation".into()];
    Ok(serde_json::to_vec(&value)?)
}
fn check_state(state:&crate::State,context:&Enrollment,request:&Intent)->Result<()>{
    if state.pending_reinstallation.is_some()||state.unsettled_update.is_some()||state.proxy_authority_floor.is_some()
        ||state.machine.as_ref().is_none_or(|m|m.fingerprint!=context.machine)
        ||crate::installation_binding::origin(&state.server_url)?!=crate::installation_binding::origin(&context.provision.0.server_url)?
        ||state.public_key!=context.provision.0.policy_public_key||state.update_public_key.as_deref()!=Some(context.provision.0.update_public_key.as_str()){
        return Err(refused());
    }
    #[cfg(feature="hybrid-channel")]
    crate::hybrid::validate_binding(state)?;
    if state.credential.is_empty(){
        if !state.device_id.is_empty(){return Err(refused());}
        let pending=state.pending_installation.as_ref().ok_or_else(refused)?;token(&pending.installation_secret)?;
        if pending.installation_id!=request.installation_id||pending.hostname!=request.hostname
            ||provision_identity(&pending.provision,context.public.http_fixture())?!=request.provision{return Err(refused());}
    }else{
        if state.pending_installation.is_some(){return Err(refused());}
        #[cfg(feature="hybrid-channel")]
        if state.hybrid.is_some(){
            if crate::hybrid::PIN.is_none(){return Err(refused());}
            crate::hybrid::retained::check(state,true)?;
        }else{token(&state.credential)?;}
        #[cfg(not(feature="hybrid-channel"))]
        token(&state.credential)?;
        let id=uuid::Uuid::parse_str(&state.device_id)?;
        if id.is_nil()||id==uuid::Uuid::max()||id.to_string()!=state.device_id{return Err(refused());}
    }
    Ok(())
}
fn fetch(state:&mut crate::State,path:&str,limit:u64,policy:bool,budget:BootstrapBudget)->Result<()>{
    #[cfg(feature="hybrid-channel")]
    if crate::hybrid::PIN.is_some() || state.hybrid.is_some(){
        return crate::hybrid::retained::fetch(state,policy,&||budget.remaining());
    }
    let request=crate::device_request(state,reqwest::Method::GET,path)?.header("X-Milvago-Native-Services","1");
    let response=request.timeout(budget.remaining()?.min(Duration::from_secs(8))).send()?;
    budget.check()?;
    if matches!(response.status().as_u16(),401|403){
        crate::shadow::revoke_authorization(state);state.detection.envelope=None;return Err(refused());
    }
    let envelope:crate::Envelope=crate::bounded_json(response.error_for_status()?,limit)?;
    if policy{
        let parsed=crate::shadow::verify(&envelope,&state.public_key,state.shadow_revision,milvago_browser_agent::Timestamp::now())?;
        if parsed.version!=4||parsed.config["dlp_context"]["device_id"].as_str()!=Some(state.device_id.as_str()){return Err(refused());}
        state.shadow_revision=parsed.revision;state.shadow_policy=Some(envelope);
    }else{
        let parsed=crate::detection::verify(&envelope,&state.public_key,state.detection.revision,&state.detection.content_hash,milvago_browser_agent::Timestamp::now())?;
        state.detection.revision=parsed.header.revision;state.detection.content_hash=parsed.header.content_hash;state.detection.envelope=Some(envelope);
    }
    Ok(())
}
pub(super) fn perform_retained(context:Enrollment,mut observe:impl FnMut()->Result<(Account,String,String)>)->Result<Enrolled>{
    let lease=||context.budget.check();
    let result=(||->Result<(Record,super::files::EnrolledStore,super::AdmissionBudget)>{
    let mut guard=||->Result<()>{
        context.check()?;
        if observe()? !=(context.account,context.machine.clone(),context.hostname.clone()){return Err(refused());}context.check()
    };
    guard()?;
    // The CA/proxy configuration is the service's root-owned sibling config,
    // not anything in registration or an ambient environment variable.
    crate::config::open(&context.public.service_home());
    let old=context.installation.enrollment_intent()?;
    let fresh=old.is_none();
    #[cfg(feature="hybrid-channel")]
    if crate::hybrid::PIN.is_some()&&(!fresh||!cfg!(target_os="macos")){
        crate::hybrid::retained::preflight()?;
    }
    if old.is_none()&&(context.provision.0.version!=env!("CARGO_PKG_VERSION")||context.provision.0.expires_at<=milvago_browser_agent::Timestamp::now()){return Err(refused());}
    let initial_lease=||{
        lease()?;
        if fresh&&context.provision.0.expires_at<=milvago_browser_agent::Timestamp::now(){return Err(refused());}
        Ok(())
    };
    let mut store=context.registration.registration(old.is_none(),&initial_lease)?;
    guard()?;
    let record=match old{
        Some(value)=>value,
        None=>{
            if serde_json::to_value(&store.state.0)?!=serde_json::to_value(crate::State::default())?{return Err(refused());}
            #[cfg(all(feature="hybrid-channel",target_os="macos"))]
            if crate::hybrid::PIN.is_some(){
                // Only a verified first installation, before committing any
                // enrollment intent, can create a device wrapping key.
                let budget=context.runtime_binding.binary_publication_budget(context.budget)?;
                let client=context.runtime_binding.client(context.public.directory())?;
                if client.service_uid()!=context.account.uid||context.runtime_binding.version()!=env!("CARGO_PKG_VERSION"){return Err(refused());}
                let lease=||->Result<()>{
                    initial_lease()?;budget.check()?;context.check()?;store.check_bytes()?;
                    if context.installation.enrollment_intent()?.is_some(){return Err(refused());}
                    initial_lease()?;budget.check()
                };
                crate::hybrid::retained::first_install(client.agent(),context.budget.deadline,&lease)?;
                guard()?;
            }
            let value=Intent{schema:1,provision:provision_identity(&context.provision.0,context.public.http_fixture())?,installation_id:uuid::Uuid::new_v4(),
                machine:context.machine.clone(),uid:context.account.uid,gid:context.account.gid,hostname:context.hostname.clone(),platform:"macos".into(),
                version:env!("CARGO_PKG_VERSION").into(),capabilities:CAPABILITIES.iter().map(|s|s.to_string()).collect()};
            let value=context.installation.save_enrollment_intent(&serde_json::to_vec(&value)?,&initial_lease)?;
            #[cfg(test)]
            super::files::fault(super::files::Fault::EnrollIntent)?;
            value
        },
    };
    record.durable(&context.installation)?;
    let request=intent(&record,&context)?;
    let mut check=||->Result<()>{guard()?;record.check(&context.installation)};
    if store.state.0.pending_installation.is_none()&&store.state.0.credential.is_empty(){
        // Only a newly created intent may create its secret. An intent whose
        // initial pending write was lost is ambiguous and must be reconciled.
        if !fresh||store.state.0.machine.is_some(){return Err(refused());}
        let mut secret=Zeroizing::new([0u8;32]);crate::fill_random(&mut *secret);
        store.state.0.server_url=crate::installation_binding::origin(&context.provision.0.server_url)?;
        store.state.0.public_key=context.provision.0.policy_public_key.clone();store.state.0.update_public_key=Some(context.provision.0.update_public_key.clone());
        store.state.0.pending_installation=Some(PendingInstallation{provision:context.provision.0.clone(),installation_id:request.installation_id,
            installation_secret:URL_SAFE_NO_PAD.encode(&*secret),hostname:request.hostname.clone()});
        store.state.0.machine=Some(MachineBinding{fingerprint:context.machine.clone(),host:request.hostname.clone(),label:request.hostname.clone(),provision:Some(context.provision.0.clone())});
        store=store.save(&mut check,&initial_lease)?;
        #[cfg(test)]
        super::files::fault(super::files::Fault::EnrollPending)?;
    }
    check_state(&store.state.0,&context,&request)?;store.check()?;check()?;
    if store.state.0.credential.is_empty(){
        if context.provision.0.expires_at<=milvago_browser_agent::Timestamp::now(){return Err(refused());}
        let pending=store.state.0.pending_installation.as_ref().ok_or_else(refused)?;
        let capabilities=request.capabilities.iter().map(String::as_str).collect::<Vec<_>>();
        let mut reply=crate::bootstrap::installation_exchange_with_budget(pending,&request.platform,&request.version,&capabilities,&||{
            if context.provision.0.expires_at<=milvago_browser_agent::Timestamp::now(){return Err(refused());}
            context.budget.remaining()
        })?;
        token(&reply.credential)?;
        if reply.device_id.is_nil()||reply.device_id==uuid::Uuid::max(){reply.credential.zeroize();return Err(refused());}
        store.check()?;check()?;
        let mut pending=store.state.0.pending_installation.take().ok_or_else(refused)?;
        store.state.0.device_id=reply.device_id.to_string();store.state.0.credential=std::mem::take(&mut reply.credential);
        pending.installation_secret.zeroize();pending.provision.bootstrap_token.zeroize();
        store=store.save(&mut check,&lease)?;
        #[cfg(test)]
        super::files::fault(super::files::Fault::EnrollReply)?;
    }
    check_state(&store.state.0,&context,&request)?;
    #[cfg(feature="hybrid-channel")]
    if crate::hybrid::PIN.is_some(){
        use crate::hybrid::retained;
        let remaining=||context.budget.remaining();
        if store.state.0.hybrid.is_none(){
            store.check_bytes()?;check()?;
            retained::stage(&mut store.state.0,crate::config::current().proxy.transpose()?,&remaining)?;
            store=store.save(&mut check,&lease)?;
        }
        // A server-side commit may outlive this process. Always retry the
        // persistently staged identity before requesting another certificate.
        store.check_bytes()?;check()?;
        let active=retained::activate(&mut store.state.0,&remaining)?;
        store=store.save(&mut check,&lease)?;
        if !active{return Err(refused());}
        check_state(&store.state.0,&context,&request)?;
    }
    for (path,limit,policy) in [("/v4/policy",768*1024,true),("/v3/detection-catalog",1400*1024,false)]{
        store.check()?;check()?;
        let result=fetch(&mut store.state.0,path,limit,policy,context.budget);
        store.check()?;check()?;
        // Persist an authenticated refusal as well as a successful document.
        store=store.save(&mut check,&lease)?;
        result?;
        #[cfg(test)]
        super::files::fault(if policy{super::files::Fault::EnrollPolicy}else{super::files::Fault::EnrollCatalogue})?;
    }
    check_state(&store.state.0,&context,&request)?;store.check()?;check()?;store.check_bytes()?;
    super::super::documents(&store.state.0,&context.provision.0.policy_public_key,milvago_browser_agent::Timestamp::now())?;
    let admission=super::AdmissionBudget{bootstrap:context.budget,documents:super::tls_policy::current_budget_at(&store.state.0,context.budget)?,release:None};
    let store=store.seal(&lease)?;
    record.check_bytes(&context.installation)?;store.check(&context.registration)?;context.check()?;admission.check()?;
    Ok((record,store,admission))
    })();
    match result{
        Ok((intent,store,budget))=>{let value=Enrolled{context,intent,store,budget};value.check()?;Ok(value)}
        Err(error)=>{context.finish()?;Err(error)}
    }
}
pub(super) struct InitialEvidence{pub(super) intent:Record,pub(super) budget:super::AdmissionBudget}
impl InitialEvidence{
    pub(super) fn check(&self,installation:&RootDirectory)->Result<()>{self.budget.check()?;self.intent.check_bytes(installation)?;self.budget.check()}
    pub(super) fn close(self)->Result<()>{let closed=self.intent.close();closed.and_then(|_|self.budget.check())}
}
pub(super) struct Enrolled{context:Enrollment,intent:Record,store:super::files::EnrolledStore,budget:super::AdmissionBudget}
impl Enrolled{
    pub(super) fn check(&self)->Result<()>{
        self.budget.check()?;self.context.check()?;self.intent.check_bytes(&self.context.installation)?;
        self.store.check(&self.context.registration)?;super::validate_identity(&self.store.state.0,&self.context.provision.0,self.context.account,&self.context.machine)?;
        self.budget.check()
    }
    pub(super) fn close(self)->Result<()>{
        let checked=self.check();let intent=self.intent.close();let store=self.store.close();let context=self.context.finish();
        checked.and(intent).and(store).and(context).and_then(|_|self.budget.check())
    }
    pub(super) fn into_source(self)->Result<super::Source>{
        self.check()?;
        let Self{context,intent,store,budget}=self;
        let Enrollment{public,installation,registration,runtime,runtime_binding,provision_record,provision,lock,account,machine,hostname:_,budget:bootstrap}=context;
        let super::files::EnrolledStore{key,record,lock:state_lock,state}=store;
        let mut identity=super::Identity{recovery:false,withdrawn:false,public,installation,registration,_enrollment_lock:lock,_state_lock:state_lock,
            runtime_record:runtime,provision_record,key_record:key,state_record:record,provision,state,account,machine,runtime_binding,
            origin:None,started:bootstrap.started,operation_limit:bootstrap.limit(),initial:Some(InitialEvidence{intent,budget})};
        identity.check()?;identity.origin=super::release_origin::Origin::load(&identity)?;identity.check()?;super::Source::from_identity(identity)
    }
}
pub(super) fn perform(context:Enrollment,observe:impl FnMut()->Result<(Account,String,String)>)->Result<()>{perform_retained(context,observe)?.close()}
pub(super) fn existing_intent(record:&Record,identity:&super::Identity)->Result<()>{
    let request=parse_intent(record,identity.account,&identity.machine,&identity.provision.0,identity.public.http_fixture())?;
    let state=&identity.state.0;
    super::validate_identity(state,&identity.provision.0,identity.account,&identity.machine)?;
    if state.machine.as_ref().is_none_or(|m|m.host!=request.hostname){return Err(refused());}Ok(())
}
#[cfg(target_os="macos")]
pub(super) fn installed()->Result<()>{
    let budget=BootstrapBudget::capture(Duration::from_secs(45))?;
    if unsafe{libc::getuid()}!=0||unsafe{libc::geteuid()}!=0{return Err(refused());}
    let path=std::path::Path::new("/Library/Application Support/Milvago").join(crate::extension_update::EDITION);
    let public=RootDirectory::open(&path,false)?;
    let uid=super::super::super::runtime::read_client(public.directory())?.service_uid();
    let observe=||->Result<(Account,String,String)>{
        Ok((Account::installed(uid)?,format!("macos|{}",crate::macos::platform_uuid().ok_or_else(refused)?),
            crate::macos::hostname().ok_or_else(refused)?))
    };
    let(account,machine,name)=observe()?;
    let context=Enrollment::load_at(public,RootDirectory::open(&path.join("installation"),true)?,
        RootDirectory::open(&path.join("installation/registration"),true)?,account,machine,name,budget)?;
    perform(context,observe)
}
