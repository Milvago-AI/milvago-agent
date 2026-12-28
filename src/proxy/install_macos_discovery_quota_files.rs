//! Explicit Root quota initialization, bound to the immutable coordinator intent.
//! Opening or retrying a published job cannot invent a missing quota ledger.
use super::*;
use aes_gcm::{Aes256Gcm,aead::{Aead,KeyInit,Payload}};
use base64::{Engine as _,engine::general_purpose::STANDARD};
use serde::{Deserialize,Serialize};
use crate::discovery_reservation::Ledger;

pub(in crate::proxy::policy::installation) const CURRENT:&str="discovery-quota.bin";
pub(in crate::proxy::policy::installation) const STAGE:&str=".discovery-quota.pending";
pub(in crate::proxy::policy::installation) const MARKER:&str="discovery-quota.initialized.json";
pub(in crate::proxy::policy::installation) const REQUEST:&str=".discovery-quota.request";
pub(in crate::proxy::policy::installation) const LIMIT:usize=65536+29;
pub(in crate::proxy::policy::installation) const REQUEST_LIMIT:usize=512*1024+29;
const AAD:&[u8]=b"milvago.macos.host-discovery-quota.aead.v1";
#[path="install_macos_discovery_quota_transactions.rs"]
mod transactions;
#[cfg_attr(target_os = "macos", allow(unused_imports))]
pub(in crate::proxy::policy::installation) use transactions::{Clock,Stamp,Outcome,PendingOutcome,Recovery,consume,recover_only};
#[cfg(target_os="macos")]
pub(in crate::proxy::policy::installation) use transactions::NativeClock;

pub(in crate::proxy::policy::installation) struct Seed<'a>{binding:[u8;32],key:&'a[u8],settings:u64,catalogue:u64}
impl<'a> Seed<'a>{
    pub(in crate::proxy::policy::installation) fn capture(identity:&'a super::super::Identity)->Result<Self>{
        identity.check()?;
        let context=super::super::network_lifecycle::Context::capture_origin(identity)?.digest();
        let state=&identity.state.0;let account=identity.account;
        let binding=crate::proxy::policy::digest(b"milvago.macos.host-discovery-quota.binding.v1",&[
            &context,crate::extension_update::EDITION.as_bytes(),state.device_id.as_bytes(),state.server_url.as_bytes(),state.public_key.as_bytes(),
            &account.uid.to_be_bytes(),&account.gid.to_be_bytes(),account.user_record.as_bytes(),account.group_record.as_bytes(),
        ]);
        let value=Self{binding,key:identity.key_record.bytes(),settings:state.discovery.settings_revision,catalogue:state.discovery.catalog_revision};
        value.validate()?;identity.check()?;Ok(value)
    }
    fn validate(&self)->Result<()>{if self.key.len()!=32||self.binding==[0;32]||self.binding==[255;32]{Err(refused())}else{Ok(())}}
}
// Retain only the original initialization checker across runtime replacement.
// There is no key/Seed getter and no quota mutation operation on this object.
pub(in crate::proxy::policy::installation) struct RetainedSeed{binding:[u8;32],key:Zeroizing<Vec<u8>>,settings:u64,catalogue:u64}
impl RetainedSeed{
    pub(in crate::proxy::policy::installation) fn capture(identity:&super::super::Identity)->Result<Self>{
        let seed=Seed::capture(identity)?;
        Ok(Self{binding:seed.binding,key:Zeroizing::new(seed.key.to_vec()),settings:seed.settings,catalogue:seed.catalogue})
    }
    pub(in crate::proxy::policy::installation) fn check_initialization(&self,initial:&Initialization,id:uuid::Uuid)->Result<()>{
        initial.check(&Seed{binding:self.binding,key:&self.key,settings:self.settings,catalogue:self.catalogue},id)
    }
}
#[derive(Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::proxy::policy::installation) struct Initialization{binding:[u8;32],initialization:uuid::Uuid,encrypted:String}
#[derive(Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct State{
    schema:u32,kind:String,binding:[u8;32],initialization:uuid::Uuid,revision:u64,previous:[u8;32],ledger:Ledger,
    last_boot:Option<uuid::Uuid>,last_continuous_ns:Option<u64>,
    #[serde(default,skip_serializing_if="zero_hash")]
    last_attempt:[u8;32],
}
fn zero_hash(value:&[u8;32])->bool{*value==[0;32]}
fn valid_uuid(id:uuid::Uuid)->bool{!id.is_nil()&&id!=uuid::Uuid::max()}
fn binding_text(binding:[u8;32])->String{binding.iter().map(|v|format!("{v:02x}")).collect()}
impl State{
    fn initial(seed:&Seed<'_>,id:uuid::Uuid)->Self{Self{schema:1,kind:"macos-host-discovery-quota".into(),binding:seed.binding,initialization:id,revision:0,previous:[0;32],
        ledger:Ledger{binding:binding_text(seed.binding),settings_revision:seed.settings,catalog_revision:seed.catalogue,..Ledger::default()},last_boot:None,last_continuous_ns:None,last_attempt:[0;32]}}
    fn check(&self,seed:&Seed<'_>,initial:&Initialization)->Result<()>{
        seed.validate()?;
        if self.schema!=1||self.kind!="macos-host-discovery-quota"||self.binding!=seed.binding||initial.binding!=seed.binding
            ||!valid_uuid(self.initialization)||self.initialization!=initial.initialization||self.ledger.binding!=binding_text(seed.binding)
            ||self.ledger.settings_revision<seed.settings||self.ledger.catalog_revision<seed.catalogue||self.ledger.used_runs.len()>256
            ||self.ledger.used_runs.keys().any(|id|uuid::Uuid::parse_str(id).map_or(true,|v|v.to_string()!=*id))
            ||(self.revision==0)!=(self.previous==[0;32])||(self.revision==0)!=(self.last_attempt==[0;32])||self.last_boot.is_some()!=self.last_continuous_ns.is_some()
            ||self.last_boot.is_some_and(|id|!valid_uuid(id))||self.last_continuous_ns==Some(0)
            ||self.last_boot.is_some()!=self.ledger.not_before.is_some(){return Err(refused());}
        if self.revision==0&&serde_json::to_vec(self)?!=serde_json::to_vec(&Self::initial(seed,self.initialization))?{return Err(refused());}Ok(())
    }
}
fn encoded(value:&impl Serialize,limit:usize)->Result<Zeroizing<Vec<u8>>>{
    if crate::shadow::serialized_size(value)?>limit{return Err(refused());}Ok(Zeroizing::new(serde_json::to_vec(value)?))
}
fn aad(domain:&[u8],binding:[u8;32])->Vec<u8>{[domain,&binding].concat()}
fn seal_bytes(seed:&Seed<'_>,plaintext:&[u8],domain:&[u8],limit:usize)->Result<Vec<u8>>{
    seed.validate()?;if plaintext.len()>limit.saturating_sub(29){return Err(refused());}
    // Fresh random nonce for each encryption. Exact retries reuse the stored
    // ciphertext, never re-encrypt with an earlier nonce under this Root key.
    let mut nonce=[0;12];crate::fill_random(&mut nonce);
    let cipher=Aes256Gcm::new_from_slice(seed.key).map_err(|_|refused())?;
    let ciphertext=cipher.encrypt((&nonce).try_into().map_err(|_|refused())?,Payload{msg:plaintext,aad:&aad(domain,seed.binding)}).map_err(|_|refused())?;
    let mut bytes=vec![1];bytes.extend_from_slice(&nonce);bytes.extend_from_slice(&ciphertext);if bytes.len()>limit{return Err(refused());}Ok(bytes)
}
fn open_bytes(seed:&Seed<'_>,bytes:&[u8],domain:&[u8],limit:usize)->Result<Zeroizing<Vec<u8>>>{
    seed.validate()?;if bytes.len()<29||bytes.len()>limit||bytes[0]!=1{return Err(refused());}
    let cipher=Aes256Gcm::new_from_slice(seed.key).map_err(|_|refused())?;
    Ok(Zeroizing::new(cipher.decrypt((&bytes[1..13]).try_into().map_err(|_|refused())?,Payload{msg:&bytes[13..],aad:&aad(domain,seed.binding)}).map_err(|_|refused())?))
}
fn seal(seed:&Seed<'_>,state:&State)->Result<Vec<u8>>{seal_bytes(seed,&encoded(state,65536)?,AAD,LIMIT)}
fn open(seed:&Seed<'_>,initial:&Initialization,bytes:&[u8])->Result<State>{
    let plaintext=open_bytes(seed,bytes,AAD,LIMIT)?;
    let state:State=serde_json::from_slice(&plaintext)?;state.check(seed,initial)?;
    if serde_json::to_vec(&state)?!=*plaintext{return Err(refused());}Ok(state)
}
pub(in crate::proxy::policy::installation) fn check_current(root:&RootDirectory,seed:&Seed<'_>,initial:&Initialization,record:&Record)->Result<()>{
    root.check()?;clear_stage(root)?;
    if !root.private||record.name!=CURRENT{return Err(refused());}
    initial.check(seed,initial.id())?;record.check_bytes(root)?;
    let _=open(seed,initial,record.bytes())?;
    record.check_bytes(root)?;clear_stage(root)?;root.check()
}
impl Initialization{
    pub(in crate::proxy::policy::installation) fn new(seed:&Seed<'_>,id:uuid::Uuid)->Result<Self>{
        if !valid_uuid(id){return Err(refused());}let bytes=seal(seed,&State::initial(seed,id))?;
        Ok(Self{binding:seed.binding,initialization:id,encrypted:STANDARD.encode(bytes)})
    }
    pub(super) fn bytes(&self)->Result<Vec<u8>>{
        if !valid_uuid(self.initialization)||self.binding==[0;32]||self.binding==[255;32]||self.encrypted.len()>4*((LIMIT+2)/3){return Err(refused());}
        let bytes=STANDARD.decode(&self.encrypted)?;if bytes.len()<29||bytes.len()>LIMIT||STANDARD.encode(&bytes)!=self.encrypted{return Err(refused());}Ok(bytes)
    }
    pub(in crate::proxy::policy::installation) fn check(&self,seed:&Seed<'_>,id:uuid::Uuid)->Result<()>{
        if self.initialization!=id||self.binding!=seed.binding{return Err(refused());}
        let state=open(seed,self,&self.bytes()?)?;if state.revision!=0{return Err(refused());}Ok(())
    }
    pub(in crate::proxy::policy::installation) fn id(&self)->uuid::Uuid{self.initialization}
}
#[derive(Serialize)]
struct Marker{schema:u32,initialization:uuid::Uuid,binding:[u8;32],intent:[u8;32],initial:[u8;32]}
pub(super) fn marker_bytes(initial:&Initialization,intent:&Record)->Result<Vec<u8>>{
    Ok(serde_json::to_vec(&Marker{schema:1,initialization:initial.initialization,binding:initial.binding,intent:intent.witness(),
        initial:crate::proxy::policy::digest(b"milvago.macos.host-discovery-quota.initial.v1",&[&initial.bytes()?])})?)
}
pub(in crate::proxy::policy::installation) fn absent(root:&RootDirectory)->Result<()>{
    root.check()?;if !root.private{return Err(refused());}for name in [CURRENT,STAGE,MARKER,REQUEST]{if root.has_entry(name)?{return Err(refused());}}Ok(())
}
pub(in crate::proxy::policy::installation) fn marker(root:&RootDirectory,initial:&Initialization,intent:&Record)->Result<Record>{
    if !root.private{return Err(refused());}intent.check_bytes(root)?;
    let record=root.record_exact(MARKER,4096,0o600)?;if record.bytes()!=marker_bytes(initial,intent)?{return Err(refused());}record.check_bytes(root)?;Ok(record)
}
pub(in crate::proxy::policy::installation) fn clear_stage(root:&RootDirectory)->Result<()>{
    root.check()?;if !root.private||root.has_entry(STAGE)?||root.has_entry(REQUEST)?{return Err(refused());}Ok(())
}
pub(in crate::proxy::policy::installation) fn initialize(root:&RootDirectory,seed:&Seed<'_>,initial:&Initialization,intent:&Record,
    may_initialize:&impl Fn()->Result<bool>,lease:&impl Fn()->Result<()>)->Result<Record>{
    lease()?;clear_stage(root)?;initial.check(seed,initial.initialization)?;intent.check_bytes(root)?;
    let checked_lease=||->Result<()>{lease()?;clear_stage(root)?;intent.check_bytes(root)};
    let existing=root.has_entry(MARKER)?;
    if !existing&&!may_initialize()?{return Err(refused());}
    let expected=initial.bytes()?;
    let current=if root.has_entry(CURRENT)?{root.record_exact(CURRENT,LIMIT,0o600)?}else{
        if existing||!may_initialize()?{return Err(refused());}
        root.create_leased(CURRENT,&expected,0o600,&||{checked_lease()?;intent.check_bytes(root)?;if root.has_entry(MARKER)?||!may_initialize()?{return Err(refused());}Ok(())})?
    };
    let result=(||->Result<Record>{
        let state=open(seed,initial,current.bytes())?;
        if state.revision==0&&current.bytes()!=expected{return Err(refused());}
        if !existing&&(state.revision!=0||current.bytes()!=expected||!may_initialize()?){return Err(refused());}
        current.durable(root)?;checked_lease()?;intent.check_bytes(root)?;current.check_bytes(root)?;
        #[cfg(test)]fault(Fault::GenerationQuotaLedger)?;
        let marker=if existing{marker(root,initial,intent)?}else{
            root.create_leased(MARKER,&marker_bytes(initial,intent)?,0o600,&||{checked_lease()?;intent.check_bytes(root)?;current.check_bytes(root)?;if !may_initialize()?{return Err(refused());}Ok(())})?
        };
        marker.durable(root)?;checked_lease()?;intent.check_bytes(root)?;current.check_bytes(root)?;marker.check_bytes(root)?;Ok(marker)
    })();let closed=current.close();match result{Ok(marker)=>{closed?;Ok(marker)},Err(error)=>{closed?;Err(error)}}
}
