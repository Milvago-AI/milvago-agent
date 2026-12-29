//! Complete signed inputs for the proxy. No IPC projection is policy authority.
use crate::{Result, State, browser_cache::Pin, detection, shadow};
use base64::{Engine, engine::general_purpose::STANDARD};
use milvago_browser_agent::Timestamp;
use sha2::{Digest, Sha256};
use std::{time::{Duration,Instant},sync::{Arc,atomic::{AtomicBool,Ordering}}};

const MAX_LEASE: Duration = Duration::from_secs(90);

#[cfg(any(windows,target_os="macos",target_os="linux",all(unix,test)))]
#[path="installed.rs"]
pub(super) mod installed;
#[cfg(any(target_os="macos",all(test,unix)))]
#[path="install_macos.rs"]
pub(super) mod installation;

/// Different installation formats retain their own identity domains. Unix
/// installations must not manufacture a browser update key for proxy policy.
#[derive(Clone,Copy)]
pub(super) enum BindingRef<'a>{
    Browser(&'a Pin),
    #[cfg(target_os="linux")]
    Linux(&'a crate::linux_proxy_binding::Binding),
    #[cfg(any(target_os="macos",test))]
    Mac(&'a crate::macos_proxy_binding::Binding),
}
impl<'a> BindingRef<'a>{
    fn key(self)->&'a str{match self{
        Self::Browser(pin)=>&pin.organization_anchor,
        #[cfg(target_os="linux")]
        Self::Linux(pin)=>&pin.organization_anchor,
        #[cfg(any(target_os="macos",test))]
        Self::Mac(pin)=>&pin.enrollment.organization_anchor,
    }}
    pub(super) fn installation(self,state:&State)->Result<[u8;32]>{match self{
        Self::Browser(pin)=>installation_binding(state,pin),
        #[cfg(target_os="linux")]
        Self::Linux(pin)=>{
            pin.validate(crate::extension_update::EDITION)?;
            if state.device_id!=pin.device_id||state.public_key!=pin.organization_anchor
                ||state.credential.is_empty()||state.credential.len()>8192||state.credential.chars().any(char::is_control)
                ||crate::linux_proxy_binding::origin(&state.server_url)?!=pin.origin{
                return Err("proxy Linux installation changed".into());
            }
            Ok(digest(b"milvago.proxy.installation.linux.v1",&[
                pin.installation_id.as_bytes(),pin.edition.as_bytes(),&pin.agent_uid.to_be_bytes(),&pin.agent_gid.to_be_bytes(),
                pin.origin.as_bytes(),pin.organization_anchor.as_bytes(),pin.device_id.as_bytes(),
            ]))
        },
        #[cfg(any(target_os="macos",test))]
        Self::Mac(pin)=>{
            pin.validate(crate::extension_update::EDITION)?;let pin=&pin.enrollment;
            if state.device_id!=pin.device_id||state.public_key!=pin.organization_anchor
                ||state.credential.is_empty()||state.credential.len()>8192||state.credential.chars().any(char::is_control)
                ||crate::installation_binding::origin(&state.server_url)?!=pin.origin{
                return Err("proxy macOS installation changed".into());
            }
            Ok(digest(b"milvago.proxy.installation.macos.v1",&[
                pin.installation_id.as_bytes(),pin.edition.as_bytes(),&pin.agent_uid.to_be_bytes(),&pin.agent_gid.to_be_bytes(),
                pin.origin.as_bytes(),pin.organization_anchor.as_bytes(),pin.device_id.as_bytes(),
            ]))
        },
    }}
    fn authority(self,state:&State,installation:[u8;32])->[u8;32]{
        let credential=digest(b"milvago.proxy.credential.v1",&[state.credential.as_bytes()]);
        match self{
            Self::Browser(pin)=>digest(b"milvago.proxy.authority.v1",&[
                pin.installation.as_bytes(),pin.edition.as_bytes(),pin.origin.as_bytes(),pin.organization_anchor.as_bytes(),
                pin.signing_key.as_bytes(),state.device_id.as_bytes(),&state.authorization_generation.to_be_bytes(),&credential,
            ]),
            #[cfg(target_os="linux")]
            Self::Linux(_)=>digest(b"milvago.proxy.authority.linux.v1",&[
                &installation,&state.authorization_generation.to_be_bytes(),&credential,
            ]),
            #[cfg(any(target_os="macos",test))]
            Self::Mac(_)=>digest(b"milvago.proxy.authority.macos.v1",&[
                &installation,&state.authorization_generation.to_be_bytes(),&credential,
            ]),
        }
    }
}

/// Only the installed-source adapters below this module may create this seal.
/// Signature verification relative to caller-supplied keys cannot create it.
pub(super) trait PublicationGuard:Send+Sync{fn check(&self)->Result<()>;}
#[cfg(test)]
impl PublicationGuard for std::fs::File{fn check(&self)->Result<()>{Ok(())}}
pub(super) struct PublicationLock{_resources:Box<dyn PublicationGuard>}
impl PublicationLock{pub(super) fn check(&self)->Result<()>{self._resources.check()}}
pub(crate) struct InstalledInputs { verified:VerifiedInputs, source:[u8;32], publication_lock:Option<PublicationLock> }
impl InstalledInputs {
    pub(crate) fn verified(&self)->&VerifiedInputs{&self.verified}
    pub(crate) fn source_digest(&self)->[u8;32]{self.source}
    pub(super) fn take_publication_lock(&mut self)->Option<PublicationLock>{self.publication_lock.take()}
    pub(super) fn check_publication(&self)->Result<()>{match &self.publication_lock{Some(lock)=>lock.check(),None=>Ok(())}}
    pub(crate) fn refusal_token(&self)->RefusalToken{
        RefusalToken{installation:self.verified.installation_digest(),source:self.source,
            identity:self.verified.refusal_identity(),generation:self.verified.authorization_generation(),
            floor:crate::proxy_state::AuthorityFloor::new(self)}
    }
}

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) enum RefusalOutcome{Persisted,Superseded}

/// Tightens only the installed source already authenticated by this process.
/// It is not serializable and cannot be constructed from an IPC State payload.
#[derive(Clone)]
pub(crate) struct RefusalToken{
    installation:[u8;32],source:[u8;32],identity:[u8;32],generation:u64,
    floor:crate::proxy_state::AuthorityFloor,
}

/// Correlation for trusted in-process control-plane outcomes, never OS proof.
pub(super) fn notice_identity(state:&State)->[u8;32]{
    let credential=digest(b"milvago.proxy.credential.v1",&[state.credential.as_bytes()]);
    digest(b"milvago.proxy.refusal-identity.v1",&[
        state.server_url.as_bytes(),state.public_key.as_bytes(),state.device_id.as_bytes(),&credential,
    ])
}

/// The installer/store adapter supplies the protected pin and locked state.
/// This authenticates their signed documents and mutual binding, not the OS
/// origin of the pin, a process, a document, or an offline-cache observation.
/// It cannot publish a transfer Context or start a listener on its own.
pub(crate) struct VerifiedInputs {
    documents: Arc<Documents>,
    authority: [u8; 32],
    refusal_identity:[u8;32],
    installation: [u8;32],
    policy_digest: [u8; 32],
    catalog_digest: [u8; 32],
    policy_content: [u8;32],
    catalog_content: [u8;32],
    authorization_generation: u64,
    device_id: String,
    observation:std::sync::Mutex<Arc<Observation>>,
}

/// A local observation, never a flow deadline. Shared terminal state prevents
/// an old observer from reopening after suspension or a clock failure.
pub(super) struct Observation {
    deadline:Instant,wall_deadline:Timestamp,continuous:Option<Arc<super::clock::Cap>>,lapsed:AtomicBool,
}
pub(super) struct ObservationRenewal<'a>{slot:std::sync::MutexGuard<'a,Arc<Observation>>,next:Arc<Observation>}
impl ObservationRenewal<'_>{
    pub(super) fn check(&self)->Result<()>{self.slot.remaining(Instant::now(),Timestamp::now())?;self.next.remaining(Instant::now(),Timestamp::now())?;Ok(())}
    pub(super) fn commit(mut self){*self.slot=self.next;}
}
impl Observation {
    fn captured(started:Instant,wall:Timestamp,capture:Option<super::clock::Capture>)->Result<Arc<Self>> {
        #[cfg(target_os="macos")]
        if capture.is_none(){return Err("proxy continuous clock unavailable".into());}
        let continuous=capture.map(|sample|sample.cap(MAX_LEASE).map(Arc::new)).transpose()?;
        let deadline=started.checked_add(MAX_LEASE).ok_or("proxy observation clock exhausted")?;
        let wall_deadline=wall.checked_add(time::Duration::seconds(90)).ok_or("proxy observation clock exhausted")?;
        let value=Arc::new(Self{deadline,wall_deadline,continuous,lapsed:AtomicBool::new(false)});
        value.remaining(Instant::now(),Timestamp::now())?;Ok(value)
    }
    pub(super) fn remaining(&self,mono:Instant,wall:Timestamp)->Result<Duration>{
        if self.lapsed.load(Ordering::Acquire){return Err("proxy observation expired".into());}
        let result:Result<Duration>=(||{
            let mono=self.deadline.checked_duration_since(mono).filter(|v|!v.is_zero()).ok_or("proxy observation expired")?;
            let utc=std::time::Duration::try_from(self.wall_deadline-wall).map_err(|_|"proxy observation expired")?;
            if utc.is_zero(){return Err("proxy observation expired".into());}
            Ok(mono.min(utc).min(match &self.continuous{Some(cap)=>cap.remaining()?,None=>mono}))
        })();
        if result.is_err(){if let Some(cap)=&self.continuous{cap.close();}self.lapsed.store(true,Ordering::Release);}
        if self.lapsed.load(Ordering::Acquire){return Err("proxy observation expired".into());}result
    }
}

pub(super) fn digest(domain: &[u8], fields: &[&[u8]]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update((domain.len() as u64).to_be_bytes());
    hash.update(domain);
    for field in fields {
        hash.update((field.len() as u64).to_be_bytes());
        hash.update(field);
    }
    hash.finalize().into()
}

fn identity(value: &str) -> bool {
    uuid::Uuid::parse_str(value).is_ok_and(|id| !id.is_nil() && id.to_string() == value)
}

pub(super) fn installation_binding(state:&State,pin:&Pin)->Result<[u8;32]>{
        // Pin::validate parses URLs and keys, so apply small input bounds first.
        if pin.origin.len() > 2048 || pin.organization_anchor.len() != 44 || pin.signing_key.len() != 44
            || pin.edition != crate::extension_update::EDITION || !identity(&pin.installation)
            || !identity(&state.device_id) || state.server_url.len() > 2048
            || state.credential.is_empty() || state.credential.len() > 8192
            || state.credential.chars().any(char::is_control)
            || state.public_key != pin.organization_anchor
        { return Err("proxy installation binding unavailable".into()); }
        pin.validate()?;
        if crate::trusted_url(&state.server_url)?.as_str().trim_end_matches('/') != pin.origin {
            return Err("proxy server binding changed".into());
        }
        Ok(digest(b"milvago.proxy.installation.v1", &[
            pin.installation.as_bytes(),pin.edition.as_bytes(),pin.origin.as_bytes(),
            pin.organization_anchor.as_bytes(),pin.signing_key.as_bytes(),state.device_id.as_bytes(),
        ]))
}

enum PolicySource{
 Legacy(crate::Envelope),
 #[cfg(feature="hybrid-channel")]
 Hybrid([u8;32]),
}
impl PolicySource {
 fn matches(&self,state:&State)->bool{
  match self{
   Self::Legacy(left)=>state.shadow_policy.as_ref().is_some_and(|right|same_envelope(left,right)),
   #[cfg(feature="hybrid-channel")]
   Self::Hybrid(left)=>state.hybrid.as_ref().is_some_and(|b|b.evidence().is_ok_and(|v|v==*left)),
  }
 }
}
pub(super) struct PolicyReceipt{source:PolicySource,parsed:shadow::ShadowPolicy,verified_at:Timestamp}
impl std::ops::Deref for PolicyReceipt{type Target=shadow::ShadowPolicy;fn deref(&self)->&Self::Target{&self.parsed}}
pub(super) struct CatalogueReceipt{envelope:crate::Envelope,parsed:detection::Catalog,verified_at:Timestamp}
impl std::ops::Deref for CatalogueReceipt{type Target=detection::Catalog;fn deref(&self)->&Self::Target{&self.parsed}}
struct Documents{policy:Arc<PolicyReceipt>,catalog:Arc<CatalogueReceipt>,policy_digest:[u8;32],catalog_digest:[u8;32],policy_content:[u8;32],catalog_content:[u8;32]}
fn same_envelope(left:&crate::Envelope,right:&crate::Envelope)->bool{left.payload==right.payload&&left.signature==right.signature}
fn documents(state:&State,key:&str,now:Timestamp)->Result<Documents>{documents_current(state,key,now,None)}
fn documents_current(state:&State,key:&str,now:Timestamp,current:Option<&Documents>)->Result<Documents>{
    // Enforce the compiled profile even on an already cached receipt.
    #[cfg(feature="hybrid-channel")]
    if crate::hybrid::PIN.is_some() && state.hybrid.is_none(){
        return Err("strict proxy requires a hybrid policy".into());
    }
    #[cfg(feature="hybrid-channel")]
    if state.hybrid.is_some() || state.credential.starts_with("mtls-v1:"){
        if state.public_key!=key{return Err("proxy profile pin changed".into());}
        crate::hybrid::validate_binding(state)?;
    }
    #[cfg(not(feature="hybrid-channel"))]
    if state.credential.starts_with("mtls-v1:"){return Err("proxy certificate support required".into());}
    let legacy=||->Result<Arc<PolicyReceipt>>{
        let envelope=state.shadow_policy.as_ref().ok_or("proxy policy missing")?;
        if envelope.signature.len()!=88{return Err("proxy policy signature invalid".into());}
        let parsed=shadow::verify(envelope,key,state.shadow_revision,now)?;
        if parsed.version!=4{return Err("wrong classic policy version".into())}
        Ok(Arc::new(PolicyReceipt{source:PolicySource::Legacy(envelope.clone()),parsed,verified_at:now}))
    };
    let policy=match current.filter(|old|state.shadow_revision==old.policy.revision&&old.policy.source.matches(state)){
        Some(old)=>old.policy.clone(),
        None=>{
            #[cfg(feature="hybrid-channel")]
            if let Some(binding)=&state.hybrid{
                if state.public_key!=key{return Err("proxy profile pin changed".into())}
                let parsed=binding.cached(state)?;
                if parsed.version!=5||parsed.expires_at<=now{return Err("proxy policy expired".into())}
                Arc::new(PolicyReceipt{source:PolicySource::Hybrid(binding.evidence()?),parsed,verified_at:now})
            }else{legacy()?}
            #[cfg(not(feature="hybrid-channel"))]
            legacy()?
        },
    };
    if policy.revision==0||policy.config["dlp_context"]["device_id"].as_str()!=Some(state.device_id.as_str()){
        return Err("proxy signed device context unavailable".into());
    }
    let envelope=state.detection.envelope.as_ref().ok_or("proxy catalog missing")?;
    #[cfg(feature="hybrid-channel")]
    if let Some(binding)=&state.hybrid{
        binding.verify_catalog(state.detection.revision,envelope,binding.catalog_proof.as_ref().ok_or("missing proxy catalog proof")?)?;
    }
    let catalog=match current.filter(|old|state.detection.revision==old.catalog.header.revision&&state.detection.content_hash==old.catalog.header.content_hash
        &&same_envelope(&old.catalog.envelope,envelope)){
        Some(old)=>old.catalog.clone(),None=>{
            if envelope.signature.len()!=88{return Err("proxy catalog signature invalid".into());}
            Arc::new(CatalogueReceipt{envelope:envelope.clone(),parsed:detection::verify(envelope,key,state.detection.revision,&state.detection.content_hash,now)?,verified_at:now})
        },
    };
    let policy_digest=match &policy.source{
        PolicySource::Legacy(envelope)=>digest(b"milvago.proxy.policy.v1",&[&STANDARD.decode(&envelope.payload)?]),
        #[cfg(feature="hybrid-channel")]
        PolicySource::Hybrid(proof)=>digest(b"milvago.proxy.policy.v2",&[proof]),
    };
    let catalog_digest=digest(b"milvago.proxy.catalog.v1",&[&STANDARD.decode(&catalog.envelope.payload)?]);
    let policy_content=digest(b"milvago.proxy.policy-content.v1",&[&serde_json::to_vec(&(policy.version,&policy.config,&policy.capabilities))?]);
    let catalog_content=digest(b"milvago.proxy.catalog-content.v1",&[catalog.header.kind.as_bytes(),&catalog.header.schema.to_be_bytes(),
        catalog.header.min_engine.bridge.as_bytes(),catalog.header.min_engine.extension.as_bytes(),catalog.header.content_hash.as_bytes()]);
    Ok(Documents{policy,catalog,policy_digest,catalog_digest,policy_content,catalog_content})
}
impl Documents{
    fn decision_digest(&self)->[u8;32]{digest(b"milvago.proxy.reply-decision.v1",&[
        &self.policy.revision.to_be_bytes(),&self.catalog.header.revision.to_be_bytes(),&self.policy_content,&self.catalog_content,
    ])}
}
/// A trusted post-save control-plane observation only. Relative verification
/// here cannot install a pin, publish inputs, create a Context or authorize IO.
#[derive(Clone)]
pub(super) struct OnlineContinuity{
    policy:Arc<PolicyReceipt>,catalogue:Arc<CatalogueReceipt>,
    pub(super) identity:[u8;32],pub(super) generation:u64,pub(super) decision:[u8;32],
    policy_revision:u64,catalog_revision:u64,policy_content:[u8;32],catalog_content:[u8;32],
    policy_issued:Timestamp,catalog_issued:Timestamp,policy_expires:Timestamp,catalog_expires:Timestamp,
}
impl OnlineContinuity{
    pub(super) fn floor(&self,previous:&crate::proxy_state::AuthorityFloor)->std::result::Result<crate::proxy_state::AuthorityFloor,crate::proxy_state::Error>{
        previous.observe_documents(self.generation,self.policy_revision,self.catalog_revision,self.policy_content,self.catalog_content,
            self.policy_issued,self.catalog_issued,self.policy_expires,self.catalog_expires)
    }
    pub(super) fn live(&self)->bool{let now=Timestamp::now();self.policy_expires>now&&self.catalog_expires>now}
    pub(super) fn live_current(&self,policy:&Arc<PolicyReceipt>,catalogue:&Arc<CatalogueReceipt>)->bool{
        let now=Timestamp::now();(self.policy_expires>now||Arc::ptr_eq(&self.policy,policy))
            &&(self.catalog_expires>now||Arc::ptr_eq(&self.catalogue,catalogue))
    }
}
pub(super) fn online_continuity(state:&State)->Result<OnlineContinuity>{online_continuity_from(state,None)}
pub(super) fn online_continuity_current(state:&State,current:&VerifiedInputs)->Result<OnlineContinuity>{
    current.remaining_at(Instant::now(),Timestamp::now())?;
    if notice_identity(state)!=current.refusal_identity||state.authorization_generation!=current.authorization_generation{return Err("proxy online identity changed".into());}
    online_continuity_from(state,Some(&current.documents))
}
fn online_continuity_from(state:&State,current:Option<&Documents>)->Result<OnlineContinuity>{
    if state.public_key.len()!=44{return Err("proxy online key unavailable".into());}
    let documents=documents_current(state,&state.public_key,Timestamp::now(),current)?;
    let result=OnlineContinuity{policy:documents.policy.clone(),catalogue:documents.catalog.clone(),identity:notice_identity(state),generation:state.authorization_generation,decision:documents.decision_digest(),
        policy_revision:documents.policy.revision,catalog_revision:documents.catalog.header.revision,
        policy_content:documents.policy_content,catalog_content:documents.catalog_content,
        policy_issued:documents.policy.issued_at,catalog_issued:documents.catalog.header.issued_at,
        policy_expires:documents.policy.expires_at,catalog_expires:documents.catalog.header.expires_at};
    if current.is_none()&&!result.live(){return Err("proxy online documents expired".into());}Ok(result)
}

impl VerifiedInputs {
    pub(crate) fn authenticate(state: &State, pin: &Pin) -> Result<Self> {
        let continuous=super::clock::capture()?;
        let started = Instant::now();
        let input=Self::authenticate_captured(state,pin,Timestamp::now(),started,continuous)?;
        input.remaining_at(Instant::now(),Timestamp::now())?;Ok(input)
    }

    #[cfg(test)]
    fn authenticate_at(state: &State, pin: &Pin, now: Timestamp, started: Instant) -> Result<Self> {
        Self::authenticate_captured(state,pin,now,started,super::clock::capture()?)
    }
    fn authenticate_captured(state:&State,pin:&Pin,now:Timestamp,started:Instant,continuous:Option<super::clock::Capture>)->Result<Self>{
        let observation=Observation::captured(started,now,continuous)?;
        Self::from_documents(state,pin,Arc::new(documents(state,&pin.organization_anchor,now)?),observation)
    }
    fn from_documents(state:&State,pin:&Pin,documents:Arc<Documents>,observation:Arc<Observation>)->Result<Self>{
        Self::from_binding_documents(state,BindingRef::Browser(pin),documents,observation)
    }
    fn from_binding_documents(state:&State,pin:BindingRef<'_>,documents:Arc<Documents>,observation:Arc<Observation>)->Result<Self>{
        let installation=pin.installation(state)?;
        let authority=pin.authority(state,installation);
        observation.remaining(Instant::now(),Timestamp::now())?;
        Ok(Self{policy_digest:documents.policy_digest,catalog_digest:documents.catalog_digest,policy_content:documents.policy_content,
            catalog_content:documents.catalog_content,documents,authority,refusal_identity:notice_identity(state),installation,
            authorization_generation:state.authorization_generation,device_id:state.device_id.clone(),observation:std::sync::Mutex::new(observation)})
    }
    pub(super) fn matches_authority(&self,state:&State,pin:&Pin)->bool{
        self.matches_binding_authority(state,BindingRef::Browser(pin))
    }
    pub(super) fn matches_binding_authority(&self,state:&State,pin:BindingRef<'_>)->bool{
        fn same(left:&crate::Envelope,right:Option<&crate::Envelope>)->bool{right.is_some_and(|right|left.payload==right.payload&&left.signature==right.signature)}
        pin.installation(state).is_ok_and(|binding|binding==self.installation)&&notice_identity(state)==self.refusal_identity
            &&state.authorization_generation==self.authorization_generation&&state.shadow_revision==self.policy().revision
            &&state.detection.revision==self.catalog().header.revision&&state.detection.content_hash==self.catalog().header.content_hash
            &&self.documents.policy.source.matches(state)&&same(&self.documents.catalog.envelope,state.detection.envelope.as_ref())
    }
    // Only an installed adapter with a separately checked CURRENT candidate may
    // pass a prior input. The returned bool requires a second publication check.
    pub(super) fn observe(state:&State,pin:&Pin,current:Option<&Self>)->Result<(Self,bool)>{
        Self::observe_binding(state,BindingRef::Browser(pin),current)
    }
    pub(super) fn observe_binding(state:&State,pin:BindingRef<'_>,current:Option<&Self>)->Result<(Self,bool)>{
        let capture=super::clock::capture()?;let started=Instant::now();let now=Timestamp::now();
        let observation=Observation::captured(started,now,capture)?;
        let held=current.filter(|old|pin.installation(state).is_ok_and(|binding|binding==old.installation)
            &&notice_identity(state)==old.refusal_identity&&state.authorization_generation==old.authorization_generation&&old.remaining_at(started,now).is_ok());
        let admitted=documents_current(state,pin.key(),now,held.map(|old|old.documents.as_ref()))?;
        let historical=held.is_some_and(|old|Arc::ptr_eq(&old.documents.policy,&admitted.policy)||Arc::ptr_eq(&old.documents.catalog,&admitted.catalog));
        let documents=match held.filter(|old|Arc::ptr_eq(&old.documents.policy,&admitted.policy)&&Arc::ptr_eq(&old.documents.catalog,&admitted.catalog)){
            Some(old)=>old.documents.clone(),None=>Arc::new(admitted),
        };
        Ok((Self::from_binding_documents(state,pin,documents,observation)?,historical))
    }
    pub(super) fn for_observation(state:&State,pin:&Pin,current:&Self)->Result<Self>{
        Self::for_binding_observation(state,BindingRef::Browser(pin),current)
    }
    pub(super) fn for_binding_observation(state:&State,pin:BindingRef<'_>,current:&Self)->Result<Self>{
        current.remaining_at(Instant::now(),Timestamp::now())?;
        if pin.installation(state)?!=current.installation||notice_identity(state)!=current.refusal_identity||state.authorization_generation!=current.authorization_generation{return Err("proxy observation identity changed".into());}
        let documents=Arc::new(documents_current(state,pin.key(),Timestamp::now(),Some(&current.documents))?);
        Self::from_binding_documents(state,pin,documents,current.observation()?)
    }
    #[cfg(test)]
    pub(super) fn for_observation_fresh(state:&State,pin:&Pin,expected:&Self)->Result<Self>{
        Self::for_binding_observation_fresh(state,BindingRef::Browser(pin),expected)
    }
    #[cfg(test)]
    pub(super) fn for_binding_observation_fresh(state:&State,pin:BindingRef<'_>,expected:&Self)->Result<Self>{
        Self::from_binding_documents(state,pin,Arc::new(documents(state,pin.key(),Timestamp::now())?),expected.observation()?)
    }
    pub(super) fn receipts(&self)->(Arc<PolicyReceipt>,Arc<CatalogueReceipt>){(self.documents.policy.clone(),self.documents.catalog.clone())}
    pub(super) fn observation(&self)->Result<Arc<Observation>>{self.observation.lock().map(|v|v.clone()).map_err(|_|"proxy observation unavailable".into())}
    pub(super) fn prepare_observation(&self,next:&Self)->Result<ObservationRenewal<'_>>{
        let next=next.observation()?;
        let slot=self.observation.lock().map_err(|_|"proxy observation unavailable")?;
        let value=ObservationRenewal{slot,next};value.check()?;Ok(value)
    }

    pub(super) fn reply_decision_digest(&self)->[u8;32]{digest(b"milvago.proxy.reply-decision.v1",&[
        &self.policy().revision.to_be_bytes(),&self.catalog().header.revision.to_be_bytes(),&self.policy_content,&self.catalog_content,
    ])}
    pub(crate) fn remaining_at(&self,mono:Instant,wall:Timestamp)->Result<Duration>{self.observation()?.remaining(mono,wall)}
    pub(super) fn continuous_cap(&self)->Result<Arc<super::clock::Cap>>{
        self.remaining_at(Instant::now(),Timestamp::now())?;
        self.observation()?.continuous.as_ref().cloned().ok_or_else(||"proxy continuous clock unavailable".into())
    }
    pub(super) fn io_monotonic_cap(&self,captured:Instant)->Result<Instant>{
        self.remaining_at(captured,Timestamp::now())?;
        let observation=self.observation()?;
        match &observation.continuous{
            Some(cap)=>Ok(captured.checked_add(cap.remaining()?).ok_or("proxy lease clock exhausted")?.min(observation.deadline)),
            None=>Ok(observation.deadline),
        }
    }

    pub(crate) fn policy(&self) -> &shadow::ShadowPolicy { &self.documents.policy }
    pub(crate) fn catalog(&self) -> &detection::Catalog { &self.documents.catalog }
    pub(crate) fn authority_digest(&self) -> [u8; 32] { self.authority }
    pub(crate) fn refusal_identity(&self)->[u8;32]{self.refusal_identity}
    pub(crate) fn installation_digest(&self)->[u8;32]{self.installation}
    pub(crate) fn policy_content_digest(&self)->[u8;32]{self.policy_content}
    pub(crate) fn catalog_content_digest(&self)->[u8;32]{self.catalog_content}
    pub(crate) fn policy_digest(&self) -> [u8; 32] { self.policy_digest }
    pub(crate) fn catalog_digest(&self) -> [u8; 32] { self.catalog_digest }
    pub(crate) fn authorization_generation(&self) -> u64 { self.authorization_generation }
    pub(crate) fn device_id(&self) -> &str { &self.device_id }
    pub(crate) fn deadline(&self) -> Instant { self.observation().map(|v|v.deadline).unwrap_or_else(|_|Instant::now()) }
    pub(crate) fn wall_deadline(&self)->Timestamp{self.observation().map(|v|v.wall_deadline).unwrap_or_else(|_|Timestamp::now())}
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::Envelope;
    use ed25519_dalek::{Signer, SigningKey};
    use serde_json::{Value, json};
    fn macos_fixture()->(State,crate::macos_proxy_binding::Binding){
        let(state,pin,_,_)=fixture();
        let binding=crate::macos_proxy_binding::Binding{schema:1,platform:"macos".into(),enrollment:crate::installation_binding::Binding{
            version:1,edition:pin.edition,installation_id:pin.installation,agent_uid:1000,agent_gid:1001,
            device_id:state.device_id.clone(),origin:pin.origin,organization_anchor:pin.organization_anchor}};
        (state,binding)
    }
    #[test]
    fn macos_binding_policy_preserves_signed_documents_and_distinct_identity_domains(){
        let(state,pin)=macos_fixture();let(input,historical)=VerifiedInputs::observe_binding(&state,BindingRef::Mac(&pin),None).unwrap();
        assert!(!historical);assert!(input.matches_binding_authority(&state,BindingRef::Mac(&pin)));
        let(_,browser,_,_)=fixture();let old=VerifiedInputs::authenticate(&state,&browser).unwrap();
        assert_ne!(input.installation_digest(),old.installation_digest());assert_ne!(input.authority_digest(),old.authority_digest());
        assert_eq!(input.policy_digest(),old.policy_digest());assert_eq!(input.catalog_digest(),old.catalog_digest());
        #[cfg(target_os="linux")]
        {let linux=VerifiedInputs::observe_binding(&state,BindingRef::Linux(&pin.enrollment),None).unwrap().0;
         assert_ne!(input.installation_digest(),linux.installation_digest());assert_ne!(input.authority_digest(),linux.authority_digest());}
    }
    #[test]
    fn macos_binding_policy_commits_accounts_installation_and_credentials(){
        let(mut state,pin)=macos_fixture();let original=VerifiedInputs::observe_binding(&state,BindingRef::Mac(&pin),None).unwrap().0;
        for field in 0..3{
            let mut changed=pin.clone();match field{0=>changed.enrollment.agent_uid+=1,1=>changed.enrollment.agent_gid+=1,
                _=>changed.enrollment.installation_id="33333333-3333-4333-8333-333333333333".into()}
            let next=VerifiedInputs::observe_binding(&state,BindingRef::Mac(&changed),None).unwrap().0;
            assert_ne!(original.installation_digest(),next.installation_digest());assert_ne!(original.authority_digest(),next.authority_digest());
        }
        state.authorization_generation+=1;let next=VerifiedInputs::observe_binding(&state,BindingRef::Mac(&pin),None).unwrap().0;
        assert_eq!(original.installation_digest(),next.installation_digest());assert_ne!(original.authority_digest(),next.authority_digest());
        state.credential.push('x');let changed=VerifiedInputs::observe_binding(&state,BindingRef::Mac(&pin),None).unwrap().0;
        assert_eq!(next.installation_digest(),changed.installation_digest());assert_ne!(next.authority_digest(),changed.authority_digest());
    }
    #[test]
    fn macos_binding_policy_refuses_changed_device_origin_key_and_signatures(){
        for field in 0..6{
            let(mut state,mut pin)=macos_fixture();match field{
                0=>pin.enrollment.device_id="33333333-3333-4333-8333-333333333333".into(),
                1=>pin.enrollment.origin="https://other.example.invalid".into(),
                2=>pin.enrollment.organization_anchor=fixture().1.signing_key,
                3=>state.shadow_policy.as_mut().unwrap().signature.clear(),
                4=>state.detection.envelope.as_mut().unwrap().signature.clear(),_=>state.credential.clear(),
            }
            assert!(VerifiedInputs::observe_binding(&state,BindingRef::Mac(&pin),None).is_err());
        }
    }
    #[cfg(target_os="linux")]
    fn linux_fixture()->(State,crate::linux_proxy_binding::Binding){
        let(state,pin,_,_)=fixture();
        let binding=crate::linux_proxy_binding::Binding{version:1,edition:pin.edition,installation_id:pin.installation,
            agent_uid:1000,agent_gid:1001,device_id:state.device_id.clone(),origin:pin.origin,organization_anchor:pin.organization_anchor};
        (state,binding)
    }
    #[test]
    #[cfg(target_os="linux")]
    fn proxy_linux_policy_binding_uses_original_signed_documents_without_browser_key(){
        let(state,pin)=linux_fixture();let(input,historical)=VerifiedInputs::observe_binding(&state,BindingRef::Linux(&pin),None).unwrap();
        assert!(!historical);assert!(input.matches_binding_authority(&state,BindingRef::Linux(&pin)));
        assert_eq!(input.policy().revision,state.shadow_revision);assert_eq!(input.catalog().header.revision,state.detection.revision);
        let(_,browser,_,_)=fixture();let original=VerifiedInputs::authenticate(&state,&browser).unwrap();
        assert_ne!(input.installation_digest(),original.installation_digest());assert_ne!(input.authority_digest(),original.authority_digest());
        assert_eq!(input.policy_digest(),original.policy_digest());assert_eq!(input.catalog_digest(),original.catalog_digest());
    }
    #[test]
    #[cfg(target_os="linux")]
    fn proxy_linux_policy_binding_commits_to_installation_accounts_and_credential(){
        let(mut state,pin)=linux_fixture();let original=VerifiedInputs::observe_binding(&state,BindingRef::Linux(&pin),None).unwrap().0;
        for field in 0..3{let mut changed=pin.clone();match field{0=>changed.agent_uid+=1,1=>changed.agent_gid+=1,
            _=>changed.installation_id="33333333-3333-4333-8333-333333333333".into()}
            let next=VerifiedInputs::observe_binding(&state,BindingRef::Linux(&changed),None).unwrap().0;
            assert_ne!(original.installation_digest(),next.installation_digest());assert_ne!(original.authority_digest(),next.authority_digest());
            assert!(!original.matches_binding_authority(&state,BindingRef::Linux(&changed)));
        }
        state.authorization_generation+=1;let next=VerifiedInputs::observe_binding(&state,BindingRef::Linux(&pin),None).unwrap().0;
        assert_eq!(original.installation_digest(),next.installation_digest());assert_ne!(original.authority_digest(),next.authority_digest());
        state.credential.push('x');let changed=VerifiedInputs::observe_binding(&state,BindingRef::Linux(&pin),None).unwrap().0;
        assert_eq!(next.installation_digest(),changed.installation_digest());assert_ne!(next.authority_digest(),changed.authority_digest());
    }
    #[test]
    #[cfg(target_os="linux")]
    fn proxy_linux_policy_binding_rejects_changed_device_origin_key_and_signatures(){
        for field in 0..6{let(mut state,mut pin)=linux_fixture();match field{
            0=>pin.device_id="33333333-3333-4333-8333-333333333333".into(),
            1=>pin.origin="https://other.example.invalid".into(),
            2=>pin.organization_anchor=fixture().1.signing_key,
            3=>state.shadow_policy.as_mut().unwrap().signature.clear(),
            4=>state.detection.envelope.as_mut().unwrap().signature.clear(),
            _=>state.credential.clear(),
        }
        assert!(VerifiedInputs::observe_binding(&state,BindingRef::Linux(&pin),None).is_err());}
    }
    pub(in crate::proxy) fn receipt_verified_at(input:&VerifiedInputs)->Timestamp{input.documents.catalog.verified_at}
    pub(in crate::proxy) fn same_receipt(a:&VerifiedInputs,b:&VerifiedInputs)->bool{Arc::ptr_eq(&a.documents,&b.documents)}
    pub(in crate::proxy) fn same_catalogue_receipt(a:&VerifiedInputs,b:&VerifiedInputs)->bool{Arc::ptr_eq(&a.documents.catalog,&b.documents.catalog)}
    pub(in crate::proxy) fn hold_observation(input:&VerifiedInputs)->std::sync::MutexGuard<'_,Arc<Observation>>{input.observation.lock().unwrap()}

    #[test]
    fn proxy_policy_network_expiry_does_not_shorten_the_local_observation(){
        for policy in [true,false]{
            let(mut state,pin,now,_)=fixture();
            let envelope=if policy{&mut state.shadow_policy}else{&mut state.detection.envelope};
            let mut value=decoded(envelope.as_ref().unwrap());value["expires_at"]=json!(now+time::Duration::seconds(2));
            *envelope=Some(signed(&value));
            let(sample,clock)=super::super::clock::Capture::fixture(1).unwrap();let started=Instant::now();
            let input=VerifiedInputs::authenticate_captured(&state,&pin,now,started,Some(sample)).unwrap();
            clock.set(3_000_000_001);
            let remaining=input.remaining_at(started+Duration::from_secs(3),now+time::Duration::seconds(3)).unwrap();
            assert_eq!(remaining,Duration::from_secs(87));
        }
    }
    #[test]
    fn proxy_policy_local_observation_has_its_own_ninety_second_budget(){
        let(state,pin,now,_)=fixture();let(sample,clock)=super::super::clock::Capture::fixture(1).unwrap();
        let started=Instant::now();let input=VerifiedInputs::authenticate_captured(&state,&pin,now,started,Some(sample)).unwrap();
        clock.set(89_000_000_001);
        assert_eq!(input.remaining_at(started+Duration::from_secs(89),now+time::Duration::seconds(89)).unwrap(),Duration::from_secs(1));
        clock.set(90_000_000_001);assert!(input.remaining_at(started,now).is_err());
        clock.set(1);assert!(input.remaining_at(started,now-time::Duration::minutes(1)).is_err());
    }

    pub(in crate::proxy) fn signed(value: &Value) -> Envelope {
        let bytes = serde_json::to_vec(value).unwrap();
        Envelope { payload: STANDARD.encode(&bytes), signature: STANDARD.encode(SigningKey::from_bytes(&[81; 32]).sign(&bytes).to_bytes()) }
    }
    pub(in crate::proxy) fn decoded(envelope: &Envelope) -> Value { serde_json::from_slice(&STANDARD.decode(&envelope.payload).unwrap()).unwrap() }
    pub(in crate::proxy) fn installed(change:impl FnOnce(&mut State,&mut Pin))->InstalledInputs{
        let (mut state,mut pin,_,_)=fixture();change(&mut state,&mut pin);
        InstalledInputs{verified:VerifiedInputs::authenticate(&state,&pin).unwrap(),source:[71;32],publication_lock:None}
    }
    pub(in crate::proxy) fn with_continuous(mut input:InstalledInputs,start:u64,duration:Duration)->(InstalledInputs,super::super::clock::FixtureClock){
        assert!(!input.verified.observation().unwrap().lapsed.load(Ordering::Acquire));
        let(sample,clock)=super::super::clock::Capture::fixture(start).unwrap();
        let observation=Arc::get_mut(input.verified.observation.get_mut().unwrap()).unwrap();
        observation.continuous=Some(Arc::new(sample.cap(duration.min(MAX_LEASE)).unwrap()));(input,clock)
    }

    #[test]fn proxy_reply_policy_observation_lapse_stays_terminal(){
        let(input,clock)=with_continuous(installed(|_,_|{}),1,MAX_LEASE);
        let observation=input.verified.observation().unwrap();clock.set(90_000_000_001);
        assert!(observation.remaining(Instant::now(),Timestamp::now()).is_err());clock.set(1);
        assert!(input.verified.remaining_at(Instant::now(),Timestamp::now()).is_err());
    }
    #[test]fn proxy_reply_policy_network_expiry_does_not_clip_preverification_capture(){
        let(mut state,pin,now,_)=fixture();let mut value=decoded(state.shadow_policy.as_ref().unwrap());value["expires_at"]=json!(now+time::Duration::seconds(2));state.shadow_policy=Some(signed(&value));
        let(sample,clock)=super::super::clock::Capture::fixture(1).unwrap();clock.set(1_500_000_001);
        let input=VerifiedInputs::authenticate_captured(&state,&pin,now,Instant::now(),Some(sample)).unwrap();
        assert_eq!(input.observation().unwrap().continuous.as_ref().unwrap().remaining().unwrap(),Duration::from_millis(88500));
        clock.set(3_000_000_001);assert!(input.remaining_at(Instant::now(),now+time::Duration::seconds(3)).is_ok());
    }
    #[test]
    fn proxy_policy_continuous_budget_starts_before_signature_verification(){
        let(state,pin,_,_)=fixture();let(sample,clock)=super::super::clock::Capture::fixture(1_000_000_000).unwrap();
        clock.set(92_000_000_000);
        assert!(VerifiedInputs::authenticate_captured(&state,&pin,Timestamp::now(),Instant::now(),Some(sample)).is_err());
    }
    #[test]
    fn proxy_policy_continuous_expiry_closes_a_lease_even_when_original_clocks_look_live(){
        let(input,clock)=with_continuous(installed(|_,_|{}),1_000_000_000,Duration::from_secs(1));
        clock.set(1_500_000_000);assert_eq!(input.verified().remaining_at(Instant::now(),Timestamp::now()).unwrap(),Duration::from_millis(500));
        clock.set(2_000_000_000);assert!(input.verified().remaining_at(Instant::now(),Timestamp::now()).is_err());
        clock.set(1_250_000_000);assert!(input.verified().remaining_at(Instant::now(),Timestamp::now()-time::Duration::seconds(10)).is_err());
    }
    #[test]
    fn proxy_policy_observed_wall_expiry_closes_shared_continuous_handles_after_rollback(){
        let(input,_)=with_continuous(installed(|_,_|{}),1_000_000_000,MAX_LEASE);let cap=input.verified().continuous_cap().unwrap();
        assert!(input.verified().remaining_at(Instant::now(),input.verified().wall_deadline()+time::Duration::seconds(1)).is_err());
        assert!(cap.remaining().is_err());assert!(input.verified().remaining_at(Instant::now(),Timestamp::now()-time::Duration::seconds(1)).is_err());
    }
    #[test]
    fn proxy_policy_continuous_read_failure_cannot_reopen_the_same_input(){
        let(input,clock)=with_continuous(installed(|_,_|{}),1_000_000_000,MAX_LEASE);clock.fail(true);
        assert!(input.verified().remaining_at(Instant::now(),Timestamp::now()).is_err());clock.fail(false);
        assert!(input.verified().remaining_at(Instant::now(),Timestamp::now()).is_err());assert!(input.verified().continuous_cap().is_err());
    }
    #[test]
    fn proxy_policy_continuous_budget_never_extends_either_original_clock(){
        let(mut input,_)=with_continuous(installed(|_,_|{}),1_000_000_000,MAX_LEASE);
        Arc::get_mut(input.verified.observation.get_mut().unwrap()).unwrap().deadline=Instant::now()+Duration::from_secs(1);assert!(input.verified().remaining_at(Instant::now(),Timestamp::now()).unwrap()<=Duration::from_secs(1));
        let(mut input,_)=with_continuous(installed(|_,_|{}),1_000_000_000,MAX_LEASE);
        Arc::get_mut(input.verified.observation.get_mut().unwrap()).unwrap().wall_deadline=Timestamp::now()+time::Duration::seconds(1);assert!(input.verified().remaining_at(Instant::now(),Timestamp::now()).unwrap()<=Duration::from_secs(1));
    }
    pub(in crate::proxy) fn installed_from(state:&State,pin:&Pin)->Result<InstalledInputs>{
        Ok(InstalledInputs{verified:VerifiedInputs::authenticate(state,pin)?,source:[71;32],publication_lock:None})
    }
    pub(in crate::proxy) fn with_publication_lock(mut input:InstalledInputs,lock:std::fs::File)->InstalledInputs{
        input.publication_lock=Some(PublicationLock{_resources:Box::new(lock)});input
    }
    pub(in crate::proxy) fn near_expiry(mut input:InstalledInputs)->InstalledInputs{
        Arc::get_mut(input.verified.observation.get_mut().unwrap()).unwrap().deadline=Instant::now()+Duration::from_secs(1);input
    }
    pub(in crate::proxy) fn expired(mut input:InstalledInputs)->InstalledInputs{
        Arc::get_mut(input.verified.observation.get_mut().unwrap()).unwrap().deadline=Instant::now();input
    }
    pub(in crate::proxy) fn wall_expired(catalog:bool)->InstalledInputs{
        let mut input=installed(|_,_|{});
        let _=catalog;
        Arc::get_mut(input.verified.observation.get_mut().unwrap()).unwrap().wall_deadline=Timestamp::now()-time::Duration::seconds(1);
        input
    }
    pub(in crate::proxy) fn fixture() -> (State, Pin, Timestamp, Instant) {
        let (state, pin, now) = fixture_template();
        let started = Instant::now();
        VerifiedInputs::authenticate_at(&state, &pin, now, started)
            .unwrap_or_else(|error| panic!("valid baseline must be admitted before mutation: {error}"));
        (state, pin, now, started)
    }

    // Test documents only. Each profile must authenticate the resulting state.
    pub(in crate::proxy) fn fixture_template() -> (State, Pin, Timestamp) {
        let now = Timestamp::now();
        let anchor = STANDARD.encode(SigningKey::from_bytes(&[81; 32]).verifying_key().as_bytes());
        let device = "11111111-1111-4111-8111-111111111111";
        let raw = serde_json::to_vec(&json!({"providers":[{"id":"synthetic","label":"Synthetic",
            "domains":["ai.example.invalid"],"conversation_path":"/c/","conversation_segment":1,
            "dom":{"editor":"textarea","send":"button","response":"article"},"network":[],"qualified_at":"2026-01-01T00:00:00Z"}],
            "heuristics":{"keys":[],"mime_types":[]}})).unwrap();
        let catalog = json!({"kind":"detection_catalog","schema":1,"revision":3,
            "issued_at":now,"expires_at":now+time::Duration::hours(1),
            "min_engine":{"bridge":detection::ENGINE_VERSION,"extension":detection::ENGINE_VERSION},
            "content_hash":crate::sha256_hex(&raw),"content":STANDARD.encode(&raw)});
        let policy = json!({"version":4,"revision":7,"issued_at":now,"expires_at":now+time::Duration::minutes(10),
            "config":{"collection":{"enabled":false},"services":[],"dlp_legacy_disabled":true,
                "dlp_fingerprint":"1".repeat(64),"dlp_context":{"device_id":device,"organization_id":"none","group_id":"none"},
                "dlp":{"schema_version":1,"domain":"endpoint","inspection":true,"native_inspection":false,
                    "journal":false,"detectors":[],"rules":[]}}});
        let state = State { server_url:"https://server.example.invalid/".into(), public_key:anchor.clone(),
            device_id:device.into(),credential:"synthetic-credential".into(),authorization_generation:5,
            shadow_revision:7,shadow_policy:Some(signed(&policy)),detection:detection::Cache {
                revision:3,content_hash:crate::sha256_hex(&raw),envelope:Some(signed(&catalog)),..Default::default()
            },..State::default() };
        let pin = Pin { installation:"22222222-2222-4222-8222-222222222222".into(),
            edition:crate::extension_update::EDITION.into(),origin:"https://server.example.invalid".into(),
            organization_anchor:anchor,signing_key:STANDARD.encode(SigningKey::from_bytes(&[82; 32]).verifying_key().as_bytes()) };
        (state, pin, now)
    }
    fn admitted(state: &State, pin: &Pin, now: Timestamp, started: Instant) -> VerifiedInputs {
        VerifiedInputs::authenticate_at(state, pin, now, started).unwrap()
    }

    #[test]
    fn proxy_policy_authenticates_complete_documents_and_distinct_installation() {
        let (state, pin, now, start) = fixture();
        let inputs = admitted(&state, &pin, now, start);
        assert_ne!(pin.installation, inputs.device_id());
        assert_eq!(inputs.policy().config["dlp_context"]["device_id"], inputs.device_id());
        assert_eq!(inputs.catalog().header.revision, 3);
        assert_eq!(inputs.authorization_generation(), 5);
        assert_eq!(inputs.deadline(), start + MAX_LEASE);
        assert!(VerifiedInputs::authenticate(&state, &pin).is_ok());
    }

    #[test]
    fn proxy_policy_refuses_missing_unsigned_or_tampered_policy() {
        for kind in 0..4 {
            let (mut state, pin, now, start) = fixture();
            match kind {
                0 => state.shadow_policy = None,
                1 => state.shadow_policy.as_mut().unwrap().signature = STANDARD.encode([0;64]),
                2 => state.shadow_policy.as_mut().unwrap().signature = "x".repeat(8192),
                _ => { let mut value = decoded(state.shadow_policy.as_ref().unwrap()); value["config"]["collection"]["enabled"] = json!(true);
                    state.shadow_policy.as_mut().unwrap().payload = STANDARD.encode(serde_json::to_vec(&value).unwrap()); },
            }
            assert!(VerifiedInputs::authenticate_at(&state, &pin, now, start).is_err());
        }
    }

    #[test]
    fn proxy_policy_refuses_unsigned_tampered_or_equivocating_catalog() {
        for kind in 0..5 {
            let (mut state, pin, now, start) = fixture();
            match kind {
                0 => state.detection.envelope = None,
                1 => state.detection.envelope.as_mut().unwrap().signature = STANDARD.encode([0;64]),
                2 => state.detection.content_hash = "0".repeat(64),
                3 => state.detection.envelope.as_mut().unwrap().signature = "x".repeat(8192),
                _ => { let mut value = decoded(state.detection.envelope.as_ref().unwrap()); value["content_hash"] = json!("0".repeat(64)); state.detection.envelope = Some(signed(&value)); },
            }
            assert!(VerifiedInputs::authenticate_at(&state, &pin, now, start).is_err());
        }
    }

    #[test]
    fn proxy_policy_refuses_rollback_and_expiry_of_either_document() {
        for kind in 0..4 {
            let (mut state, pin, now, start) = fixture();
            match kind {
                0 => state.shadow_revision += 1,
                1 => state.detection.revision += 1,
                _ => { let target = if kind == 2 { &mut state.shadow_policy } else { &mut state.detection.envelope };
                    let mut value = decoded(target.as_ref().unwrap()); value["issued_at"] = json!(now-time::Duration::minutes(2));
                    value["expires_at"] = json!(now); *target = Some(signed(&value)); },
            }
            assert!(VerifiedInputs::authenticate_at(&state, &pin, now, start).is_err());
        }
    }

    #[test]
    fn proxy_policy_refuses_changed_origin_anchor_edition_and_local_key() {
        for kind in 0..5 {
            let (mut state, mut pin, now, start) = fixture();
            match kind {
                0 => state.server_url = "https://other.example.invalid/".into(),
                1 => pin.organization_anchor = pin.signing_key.clone(),
                2 => pin.edition = "invalid-edition".into(),
                3 => pin.signing_key = "invalid-key".into(),
                _ => pin.origin.push('/'),
            }
            assert!(VerifiedInputs::authenticate_at(&state, &pin, now, start).is_err());
        }
    }

    #[test]
    fn proxy_policy_requires_the_signed_device_and_v4_complete_document() {
        for kind in 0..5 {
            let (mut state, pin, now, start) = fixture();
            let mut value = decoded(state.shadow_policy.as_ref().unwrap());
            match kind {
                0 => value["config"]["dlp_context"]["device_id"] = json!(pin.installation),
                1 => value["config"]["dlp_context"]["device_id"] = json!("none"),
                2 => value["config"]["dlp_context"] = json!({}),
                3 => { value["version"] = json!(3); value["config"].as_object_mut().unwrap().remove("dlp");
                    value["config"].as_object_mut().unwrap().remove("dlp_legacy_disabled"); },
                _ => value["config"]["dlp"] = json!([137,80,78,71]),
            }
            state.shadow_policy = Some(signed(&value));
            assert!(VerifiedInputs::authenticate_at(&state, &pin, now, start).is_err());
        }
    }

    #[test]
    fn proxy_policy_digests_bind_full_documents_and_authorization_generation() {
        let (mut state, mut pin, now, start) = fixture();
        let original = admitted(&state, &pin, now, start);
        let mut value = decoded(state.shadow_policy.as_ref().unwrap());
        value["config"]["collection"]["enabled"] = json!(true);
        state.shadow_policy = Some(signed(&value));
        let changed = admitted(&state, &pin, now, start);
        assert_ne!(original.policy_digest(), changed.policy_digest());
        assert_eq!(original.catalog_digest(), changed.catalog_digest());
        assert_eq!(original.authority_digest(), changed.authority_digest());
        state.authorization_generation += 1;
        let generation = admitted(&state, &pin, now, start);
        assert_ne!(changed.authority_digest(), generation.authority_digest());
        state.credential.push('x');
        let credential = admitted(&state, &pin, now, start);
        assert_ne!(generation.authority_digest(), credential.authority_digest());
        pin.signing_key = STANDARD.encode(SigningKey::from_bytes(&[83;32]).verifying_key().as_bytes());
        assert_ne!(credential.authority_digest(), admitted(&state, &pin, now, start).authority_digest());
        let mut catalog = decoded(state.detection.envelope.as_ref().unwrap());
        catalog["expires_at"] = json!(now+time::Duration::minutes(30));
        state.detection.envelope = Some(signed(&catalog));
        assert_ne!(original.catalog_digest(), admitted(&state, &pin, now, start).catalog_digest());
    }

    #[test]
    fn proxy_policy_owned_inputs_keep_the_original_deadline_and_content() {
        let (mut state, pin, now, start) = fixture();
        let mut value = decoded(state.shadow_policy.as_ref().unwrap());
        value["expires_at"] = json!(now+time::Duration::seconds(4));
        state.shadow_policy = Some(signed(&value));
        let inputs = admitted(&state, &pin, now, start);
        state.shadow_policy = None;
        state.detection.envelope = None;
        assert_eq!(inputs.policy().revision, 7);
        assert_eq!(inputs.catalog().header.revision, 3);
        assert_eq!(inputs.deadline(), start+MAX_LEASE);
        assert_eq!(inputs.wall_deadline(),now+time::Duration::seconds(90));
        assert!(VerifiedInputs::authenticate_at(&state, &pin, now, start).is_err());
    }

    #[test]
    fn proxy_policy_refuses_invalid_identity_and_oversized_binding_inputs() {
        for kind in 0..6 {
            let (mut state, mut pin, now, start) = fixture();
            match kind {
                0 => state.device_id = uuid::Uuid::nil().to_string(),
                1 => pin.installation = uuid::Uuid::nil().to_string(),
                2 => state.credential.clear(),
                3 => state.credential = "x".repeat(8193),
                4 => pin.origin = "x".repeat(2049),
                _ => state.credential.push('\n'),
            }
            assert!(VerifiedInputs::authenticate_at(&state, &pin, now, start).is_err());
        }
    }
    #[test]
    fn proxy_policy_refusal_identity_binds_credentials_with_generation_separate(){
        let (mut state,pin,_,_)=fixture();let first=VerifiedInputs::authenticate(&state,&pin).unwrap();let identity=notice_identity(&state);
        assert_eq!(first.refusal_identity(),identity);state.authorization_generation+=1;
        let next=VerifiedInputs::authenticate(&state,&pin).unwrap();assert_eq!(next.refusal_identity(),identity);assert_ne!(first.authority_digest(),next.authority_digest());
        state.credential="another-synthetic-credential".into();assert_ne!(notice_identity(&state),identity);
    }

}
