//! Current signed documents are separate from immutable enrollment/issuer data.
//! A snapshot is policy input, never a receipt granting trust or activation.
use super::*;
use serde::{Deserialize,Serialize};
use milvago_browser_agent::Timestamp;
pub(in crate::proxy) const INPUT_LIMIT:usize=2*1024*1024;
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Request{schema:u32,edition:String,release:String,installation:String,policy:crate::Envelope,catalogue:crate::Envelope,
    #[cfg(feature="hybrid-channel")]
    #[serde(default,skip_serializing_if="Option::is_none")]
    hybrid:Option<crate::hybrid::retained::Evidence>,
}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Snapshot{schema:u32,source:[u8;32],request:Request}
#[derive(Clone,Copy)]
pub(super) struct Budget{expires:Timestamp,deadline:Instant}
impl Budget{
    fn capture(floor:&Floor)->Result<Self>{
        Self::capture_at(floor,BootstrapBudget::capture(std::time::Duration::from_secs(30))?)
    }
    fn capture_at(floor:&Floor,operation:BootstrapBudget)->Result<Self>{
        operation.check()?;
        let expires=floor.policy_expires.min(floor.catalogue_expires);
        let left=std::time::Duration::try_from(expires-Timestamp::now()).map_err(|_|refused())?;
        if left.is_zero(){return Err(refused());}
        let deadline=operation.deadline.min(Instant::now().checked_add(left).ok_or_else(refused)?);
        let value=Self{expires,deadline};value.check()?;Ok(value)
    }
    #[cfg(test)]pub(super) fn elapsed_for_test(self)->Self{Self{expires:self.expires,deadline:Instant::now()-std::time::Duration::from_secs(1)}}
    #[cfg(test)]pub(super) fn cap_for_test(self,limit:std::time::Duration)->Self{Self{deadline:self.deadline.min(Instant::now()+limit),..self}}
    pub(super) fn check(self)->Result<()>{if Timestamp::now()>=self.expires||Instant::now()>=self.deadline{Err(refused())}else{Ok(())}}
    pub(super) fn remaining(self)->Result<(Timestamp,std::time::Duration)>{
        self.check()?;
        let wall=std::time::Duration::try_from(self.expires-Timestamp::now()).map_err(|_|refused())?;
        let mono=self.deadline.checked_duration_since(Instant::now()).ok_or_else(refused)?;
        let left=wall.min(mono);if left.is_zero(){return Err(refused());}Ok((self.expires,left))
    }
}
pub(super) fn current_budget(state:&State)->Result<Budget>{
    let documents=super::super::documents(state,&state.public_key,Timestamp::now())?;Budget::capture(&Floor::documents(&documents))
}
pub(super) fn current_budget_at(state:&State,operation:BootstrapBudget)->Result<Budget>{
    operation.check()?;
    let documents=super::super::documents(state,&state.public_key,Timestamp::now())?;
    Budget::capture_at(&Floor::documents(&documents),operation)
}
fn parse_request(bytes:&[u8])->Result<Request>{
    if bytes.is_empty()||bytes.len()>INPUT_LIMIT{return Err(refused());}
    let value:Request=serde_json::from_slice(bytes)?;
    if serde_json::to_vec(&value)?.as_slice()!=bytes{return Err(refused());}Ok(value)
}
#[cfg(test)]
pub(super) fn canonical_request_for_test(value:serde_json::Value)->Result<Vec<u8>>{Ok(serde_json::to_vec(&serde_json::from_value::<Request>(value)?)?)}
#[cfg(test)]
pub(super) fn validate_request_for_test(identity:&Identity,bytes:&[u8])->Result<()>{
    let value=parse_request(bytes)?;let(private,public,binding)=anchors(identity)?;
    let result=(||->Result<()>{let(state,next)=projection(&value,&identity.state.0,&binding,false)?;let baseline=request(&identity.state.0,&binding)?;let(_,floor)=projection(&baseline,&identity.state.0,&binding,true)?;floor.admits(&next)?;super::super::VerifiedInputs::observe_binding(&state.0,super::super::BindingRef::Mac(&binding),None)?;private.check(&identity.installation)?;public.check(&identity.public)})();
    let a=private.close();let b=public.close();result.and(a).and(b)
}
#[derive(Clone)]
struct Floor{epoch:Option<(i64,[u8;32])>,policy:u64,catalogue:u64,policy_content:[u8;32],catalogue_content:[u8;32],policy_issued:Timestamp,catalogue_issued:Timestamp,policy_expires:Timestamp,catalogue_expires:Timestamp}
impl Floor{
    fn documents(documents:&super::super::Documents)->Self{Self{
        epoch:None,policy:documents.policy.revision,catalogue:documents.catalog.header.revision,
        policy_content:documents.policy_content,catalogue_content:documents.catalog_content,
        policy_issued:documents.policy.issued_at,catalogue_issued:documents.catalog.header.issued_at,
        policy_expires:documents.policy.expires_at,catalogue_expires:documents.catalog.header.expires_at,
    }}
    fn admits(&self,next:&Self)->Result<()>{
        match (self.epoch,next.epoch){
            (None,None)=>{},
            (Some((t,key)),Some((at,next_key))) if at>t || (at==t && key==next_key)=>{},
            _=>return Err(refused()),
        }
        if next.policy<self.policy||next.catalogue<self.catalogue||next.policy_issued<self.policy_issued||next.catalogue_issued<self.catalogue_issued{return Err(refused());}
        for(same,content,same_issue,expiry_backwards)in [
            (next.policy==self.policy,next.policy_content==self.policy_content,next.policy_issued==self.policy_issued,next.policy_expires<self.policy_expires),
            (next.catalogue==self.catalogue,next.catalogue_content==self.catalogue_content,next.catalogue_issued==self.catalogue_issued,next.catalogue_expires<self.catalogue_expires),
        ]{if same&&(!content||same_issue&&expiry_backwards){return Err(refused());}}Ok(())
    }
}
fn request(state:&State,binding:&Binding)->Result<Request>{
    let installation=super::super::BindingRef::Mac(binding).installation(state)?;
    #[cfg(feature="hybrid-channel")]
    let (schema,policy,hybrid)=if state.hybrid.is_some(){
        let (profile,evidence)=crate::hybrid::retained::export(state)?;
        (2,profile,Some(evidence))
    }else{
        if crate::hybrid::PIN.is_some(){return Err(refused());}
        (1,state.shadow_policy.clone().ok_or_else(refused)?,None)
    };
    #[cfg(not(feature="hybrid-channel"))]
    let (schema,policy)=(1,state.shadow_policy.clone().ok_or_else(refused)?);
    Ok(Request{schema,edition:crate::extension_update::EDITION.into(),release:env!("CARGO_PKG_VERSION").into(),installation:installation.iter().map(|v|format!("{v:02x}")).collect(),
        #[cfg(feature="hybrid-channel")]
        hybrid,
        policy,catalogue:state.detection.envelope.clone().ok_or_else(refused)?})
}
fn shape(value:&Request,original:&State,binding:&Binding,release:&str)->Result<()>{
    let expected=super::super::BindingRef::Mac(binding).installation(original)?.iter().map(|v|format!("{v:02x}")).collect::<String>();
    #[cfg(feature="hybrid-channel")]
    let schema=match (original.hybrid.is_some(),value.hybrid.is_some()){
        (false,false) if crate::hybrid::PIN.is_none()=>1,
        (true,true)=>2,
        _=>return Err(refused()),
    };
    #[cfg(not(feature="hybrid-channel"))]
    let schema=1;
    if value.schema!=schema||value.edition!=crate::extension_update::EDITION||value.release!=release||value.installation!=expected
        ||value.policy.signature.len()!=88||value.catalogue.signature.len()!=88{return Err(refused());}Ok(())
}
// Historical dates are used ONLY to authenticate comparative floors. No live
// inputs, flow permit, certificate or authorization can be made from this path.
fn projection(value:&Request,original:&State,binding:&Binding,historical:bool)->Result<(PrivateState,Floor)>{
    projection_for(value,original,binding,historical,env!("CARGO_PKG_VERSION"))
}
fn projection_for(value:&Request,original:&State,binding:&Binding,historical:bool,release:&str)->Result<(PrivateState,Floor)>{
    shape(value,original,binding,release)?;
    let policy_bytes=Zeroizing::new(STANDARD.decode(&value.policy.payload)?);
    let header_bytes=Zeroizing::new(STANDARD.decode(&value.catalogue.payload)?);
    if policy_bytes.len()>1024*1024||header_bytes.len()>1024*1024{return Err(refused());}
    let catalogue_header:crate::detection::Header=serde_json::from_slice(&header_bytes)?;
    let now=Timestamp::now();
    let catalogue=crate::detection::verify(&value.catalogue,&original.public_key,original.detection.revision,&original.detection.content_hash,
        if historical{catalogue_header.issued_at}else{now})?;
    let legacy=||->Result<crate::shadow::ShadowPolicy>{
        let header:crate::shadow::ShadowPolicy=serde_json::from_slice(&policy_bytes)?;
        let policy=crate::shadow::verify(&value.policy,&original.public_key,original.shadow_revision,if historical{header.issued_at}else{now})?;
        if policy.version!=4{return Err(refused());}
        Ok(policy)
    };
    #[cfg(feature="hybrid-channel")]
    let (policy,hybrid,epoch)=if let Some(evidence)=&value.hybrid{
        let (binding,policy,epoch)=crate::hybrid::retained::project(original,&value.policy,evidence,&catalogue,&value.catalogue,historical)?;
        (policy,Some(binding),Some(epoch))
    }else{(legacy()?,None,None)};
    #[cfg(not(feature="hybrid-channel"))]
    let (policy,epoch)=(legacy()?,None);
    if policy.revision==0||policy.config["dlp_context"]["device_id"].as_str()!=Some(original.device_id.as_str()){return Err(refused());}
    let state=PrivateState(State{
        server_url:original.server_url.clone(),public_key:original.public_key.clone(),device_id:original.device_id.clone(),credential:original.credential.clone(),
        update_public_key:original.update_public_key.clone(),authorization_generation:original.authorization_generation,max_revision:original.max_revision,
        #[cfg(feature="hybrid-channel")]
        hybrid,
        shadow_revision:policy.revision,shadow_policy:(value.schema==1).then(||value.policy.clone()),
        detection:crate::detection::Cache{revision:catalogue.header.revision,content_hash:catalogue.header.content_hash.clone(),envelope:Some(value.catalogue.clone()),..Default::default()},
        ..Default::default()
    });
    // Match the existing proxy floor's semantic content domains, excluding
    // refresh timestamps but including complete policy capabilities/config.
    let policy_content=super::super::digest(b"milvago.proxy.policy-content.v1",&[&serde_json::to_vec(&(policy.version,&policy.config,&policy.capabilities))?]);
    let catalogue_content=super::super::digest(b"milvago.proxy.catalog-content.v1",&[catalogue.header.kind.as_bytes(),&catalogue.header.schema.to_be_bytes(),
        catalogue.header.min_engine.bridge.as_bytes(),catalogue.header.min_engine.extension.as_bytes(),catalogue.header.content_hash.as_bytes()]);
    let floor=Floor{epoch,policy:policy.revision,catalogue:catalogue.header.revision,policy_content,catalogue_content,policy_issued:policy.issued_at,catalogue_issued:catalogue.header.issued_at,
        policy_expires:policy.expires_at,catalogue_expires:catalogue.header.expires_at};
    if !historical{let docs=super::super::documents(&state.0,&original.public_key,now)?;if Floor::documents(&docs).policy_content!=floor.policy_content{return Err(refused());}}
    Ok((state,floor))
}
pub(super) fn anchors(identity:&Identity)->Result<(Record,Record,Binding)>{
    identity.check()?;let private=identity.installation.private_binding()?.ok_or_else(refused)?;let public=identity.public.public_binding()?.ok_or_else(refused)?;
    if private.bytes()!=public.bytes()||identity.public.pending_binding()?.is_some(){return Err(refused());}
    let binding=Binding::parse(private.bytes(),crate::extension_update::EDITION)?;
    if candidate(identity,binding.enrollment.installation_id.clone())?!=binding||serde_json::to_vec(&binding)?.as_slice()!=private.bytes(){return Err(refused());}
    Ok((private,public,binding))
}
pub(super) fn context(identity:&Identity,anchor:&[u8])->[u8;32]{
    super::super::digest(b"milvago.macos.tls-policy-source.v1",&[identity.origin_runtime(),identity.provision_record.bytes(),identity.key_record.bytes(),identity.state_record.bytes(),anchor,
        &identity.account.uid.to_be_bytes(),&identity.account.gid.to_be_bytes(),identity.account.user_record.as_bytes(),identity.account.group_record.as_bytes(),identity.machine.as_bytes()])
}
fn stored(identity:&Identity,binding:&Binding,source:[u8;32],record:&Record,historical:bool)->Result<(PrivateState,Floor)>{
    let value:Snapshot=serde_json::from_slice(record.bytes())?;
    if value.schema!=1||value.source!=source||serde_json::to_vec(&value)?.as_slice()!=record.bytes(){return Err(refused());}
    let release=identity.origin_version();let mut baseline=request(&identity.state.0,binding)?;baseline.release=release.into();
    let(_,floor)=projection_for(&baseline,&identity.state.0,binding,true,release)?;
    let(state,next)=projection_for(&value.request,&identity.state.0,binding,historical,release)?;floor.admits(&next)?;Ok((state,next))
}
pub(super) enum Current{Original,Snapshot{record:Record,state:PrivateState,private:Record,public:Record,source:[u8;32]}}
impl Current{
    pub(super) fn load(identity:&Identity)->Result<Self>{
        if !identity.installation.has_entry("tls-policy.json")?{return Ok(Self::Original);}
        let(private,public,binding)=anchors(identity)?;let source=context(identity,private.bytes());
        let record=files::tls_policy_record(&identity.installation,"tls-policy.json")?;
        let(state,_)=stored(identity,&binding,source,&record,false)?;private.check(&identity.installation)?;public.check(&identity.public)?;
        Ok(Self::Snapshot{record,state,private,public,source})
    }
    pub(super) fn state<'a>(&'a self,identity:&'a Identity)->&'a State{match self{Self::Original=>&identity.state.0,Self::Snapshot{state,..}=>&state.0}}
    pub(super) fn check(&self,identity:&Identity)->Result<()>{if let Self::Snapshot{record,private,public,source,..}=self{
        record.check(&identity.installation)?;private.check(&identity.installation)?;public.check(&identity.public)?;
        if identity.public.pending_binding()?.is_some()||context(identity,private.bytes())!=*source{return Err(refused());}
    }Ok(())}
    pub(super) fn close(self)->Result<()>{match self{Self::Original=>Ok(()),Self::Snapshot{record,private,public,..}=>{let a=record.close();let b=private.close();let c=public.close();a.and(b).and(c)}}}
}

// A stored snapshot was authenticated against both the enrollment documents and
// the previous floor by stored()/refresh(). Equal revisions additionally require
// identical semantic content there. Tie that exact baseline to the preparation.
pub(super) fn start_documents(source: &Source, prepared: [[u8; 32]; 2]) -> Result<[[u8; 32]; 2]> {
    let Current::Snapshot { state, .. } = &source.policy else { return Ok(prepared); };
    source.check()?;
    let documents = start_document_pair(&source.identity.state.0, &state.0, prepared)?;
    source.check()?;
    Ok(documents)
}
fn start_document_pair(original: &State, current: &State, prepared: [[u8; 32]; 2]) -> Result<[[u8; 32]; 2]> {
    let documents = document_digests(current)?;
    if documents != prepared && (current.shadow_revision != original.shadow_revision
        || current.detection.revision != original.detection.revision || document_digests(original)? != prepared) {
        return Err(refused());
    }
    Ok(documents)
}

pub(super) fn document_digests(state: &State) -> Result<[[u8; 32]; 2]> {
    #[cfg(feature="hybrid-channel")]
    if let Some(binding)=&state.hybrid{
        let catalogue=state.detection.envelope.as_ref().ok_or_else(refused)?;
        return Ok([super::super::digest(b"milvago.proxy.policy.v2",&[&binding.evidence()?]),
            super::super::digest(b"milvago.proxy.catalog.v1",&[&STANDARD.decode(&catalogue.payload)?])]);
    }
    let catalogue = state.detection.envelope.as_ref().ok_or_else(refused)?;
    let policy = state.shadow_policy.as_ref().ok_or_else(refused)?;
    Ok([super::super::digest(b"milvago.proxy.policy.v1", &[&STANDARD.decode(&policy.payload)?]),
        super::super::digest(b"milvago.proxy.catalog.v1", &[&STANDARD.decode(&catalogue.payload)?])])
}

pub(super) fn refresh_for_start(identity: &Identity, binding: &Binding, bytes: &[u8], prepared: [[u8; 32]; 2],
    successor: Option<&runtime::Replacement>, check_start: &dyn Fn() -> Result<()>,
    observe: impl FnMut() -> Result<(Account, String)>) -> Result<()> {
    let authorize = || {
        check_start()?;
        match successor {
            Some(paired) => {
                identity.check()?;
                paired.check()?;
                if paired.previous() != identity.runtime_binding.release_commitment() { return Err(refused()); }
                retirement::require_active(&identity.public, &identity.installation)?;
            }
            None => active(identity)?,
        }
        check_start()
    };
    authorize()?;
    let release = identity.runtime_binding.version();
    let request = parse_request(bytes)?;
    let (state, _) = projection_for(&request, &identity.state.0, binding, false, release)?;
    // A verified successor may stage newer signed inputs for a live service
    // preflight. The snapshot alone never qualifies a startup.
    if successor.is_none() || document_digests(&identity.state.0)? != prepared {
        start_document_pair(&identity.state.0, &state.0, prepared)?;
    }
    authorize()?;
    refresh_verified(identity, bytes, release, successor.is_some(), &authorize, observe)?.check()
}

// Export only signed public documents and their data binding. No state key,
// credential, queue, device private data, CA key or local admission is exported.
pub(in crate::proxy) fn export(state:&State,binding:&Binding)->Result<Vec<u8>>{
    if state.proxy_authority_floor.as_ref().is_some_and(|floor|floor.has_refused(state.authorization_generation)){return Err(refused());}
    let value=request(state,binding)?;projection(&value,state,binding,false)?;
    let bytes=serde_json::to_vec(&value)?;if bytes.len()>INPUT_LIMIT{return Err(refused());}Ok(bytes)
}
// Identity also serves read-only historical retirement consumers. Active
// mutation is a separate purpose and must be checked under its retained locks.
fn active(identity:&Identity)->Result<()> {
    identity.check()?;
    if identity.runtime_binding.version()!=env!("CARGO_PKG_VERSION"){return Err(refused());}
    retirement::require_active(&identity.public,&identity.installation)?;
    identity.check()
}
pub(super) fn refresh(identity:&Identity,bytes:&[u8],observe:impl FnMut()->Result<(Account,String)>)->Result<Budget>{
    refresh_verified(identity, bytes, env!("CARGO_PKG_VERSION"), false, &|| active(identity), observe)
}
fn refresh_verified(identity: &Identity, bytes: &[u8], release: &str, repair_pending: bool, authorize: &dyn Fn() -> Result<()>,
    mut observe: impl FnMut() -> Result<(Account, String)>) -> Result<Budget> {
        authorize()?;
        let mut value=parse_request(bytes)?;
        let(private,public,binding)=anchors(&identity)?;let source=context(&identity,private.bytes());
        let(state,next)=projection_for(&value,&identity.state.0,&binding,false,release)?;
        let budget=Budget::capture_at(&next,identity.operation())?;
        let mut baseline=request(&identity.state.0,&binding)?;
        baseline.release=release.into();
        let(_,floor)=projection_for(&baseline,&identity.state.0,&binding,true,release)?;floor.admits(&next)?;
        let old=if identity.installation.has_entry("tls-policy.json")?{Some(files::tls_policy_record(&identity.installation,"tls-policy.json")?)}else{None};
        let committed = old.as_ref().map(|record| stored(identity, &binding, source, record, true).map(|(_, floor)| floor)).transpose()?;
        if let Some(floor) = &committed { floor.admits(&next)?; }
        let(inputs,_)=super::super::VerifiedInputs::observe_binding(&state.0,super::super::BindingRef::Mac(&binding),None)?;
        // The outer release is local storage metadata. Incoming requests were
        // validated for the exact enrolled runtime above; signed envelopes stay intact.
        value.release=identity.origin_version().into();
        let snapshot=serde_json::to_vec(&Snapshot{schema:1,source,request:value})?;if snapshot.len()>INPUT_LIMIT{return Err(refused());}
        let mut guard=||->Result<()>{
            authorize()?;private.check(&identity.installation)?;public.check(&identity.public)?;
            if identity.public.pending_binding()?.is_some()||observe()?!=(identity.account,identity.machine.clone()){return Err(refused());}
            authorize()?;private.check(&identity.installation)?;public.check(&identity.public)?;
            if identity.public.pending_binding()?.is_some(){return Err(refused());}
            inputs.remaining_at(Instant::now(),Timestamp::now())?;budget.check()?;authorize()
        };
        if repair_pending && identity.installation.has_entry(".tls-policy.pending")? {
            let pending = files::tls_policy_record(&identity.installation, ".tls-policy.pending")?;
            if pending.bytes() != snapshot {
                let (_, staged) = stored(identity, &binding, source, &pending, true)?;
                committed.as_ref().ok_or_else(refused)?.admits(&staged)?;
                staged.admits(&next)?;
                // A historical signature authenticates the interrupted write. Only
                // a fresh reissue of BOTH of its documents can replace that write.
                if staged.policy_expires.min(staged.catalogue_expires) > Timestamp::now()
                    || staged.policy != next.policy || staged.catalogue != next.catalogue
                    || staged.policy_content != next.policy_content || staged.catalogue_content != next.catalogue_content
                    || next.policy_expires < staged.policy_expires || next.catalogue_expires < staged.catalogue_expires {
                    return Err(refused());
                }
                let previous = old.as_ref().ok_or_else(refused)?;
                files::renew_pending_tls_policy(&identity.installation, &pending, &snapshot, || {
                    guard()?;
                    previous.check_bytes(&identity.installation)
                })?;
            }
            pending.close()?;
        }
        let published=files::refresh_tls_policy(&identity.installation,old.as_ref(),&snapshot,guard);
        let a=old.map(Record::close).transpose();let b=private.close();let c=public.close();published?;a?;b?;c?;budget.check()?;Ok(budget)
}
pub(super) fn perform(identity:Identity,bytes:&[u8],observe:impl FnMut()->Result<(Account,String)>)->Result<()>{
    let result=refresh(&identity,bytes,observe);
    let started=identity.operation();let closed=identity.finish();
    let time=if let Err(error)=started.check(){Err(error)}else{result.as_ref().map_or(Ok(()),|budget|budget.check())};result.map(|_|()).and(closed).and(time)
}

#[cfg(test)]
#[path="tls_policy_tests.rs"]
mod tests;

#[cfg(all(debug_assertions,feature="hybrid-channel",target_os="macos"))]
#[path="install_macos_hybrid_probe.rs"]
pub(in crate::proxy) mod probe;
