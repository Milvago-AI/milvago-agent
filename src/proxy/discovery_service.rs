//! Host metadata contract. Neither decoded fields nor a cursor confer authority.
use crate::{Envelope,Result};
use serde::{Deserialize,Serialize};
use std::time::{Duration,Instant};
pub(super) const REQUEST_LIMIT:usize=384*1024;
pub(super) const RESPONSE_LIMIT:usize=512*1024;
pub(super) const WORKER:&str="--macos-host-discovery-worker";
fn refused()->Box<dyn std::error::Error+Send+Sync>{"host discovery exchange refused".into()}
#[derive(Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Request{
    schema:u32,nonce:uuid::Uuid,pub runtime:[u8;32],pub collect:bool,pub sequence:u64,
    pub host_cursor:usize,pub authorization:Envelope,
}
impl Request{
    pub(super) fn new(runtime:[u8;32],authorization:Envelope,collect:bool,sequence:u64,host_cursor:usize)->Result<Self>{
        let value=Self{schema:1,nonce:uuid::Uuid::new_v4(),runtime,authorization,collect,sequence,host_cursor};value.check()?;Ok(value)
    }
    fn check(&self)->Result<()>{
        if self.schema!=1||self.nonce.is_nil()||self.nonce==uuid::Uuid::max()||(self.runtime==[0;32]||self.runtime==[255;32])
            ||self.collect!=(self.sequence!=0)||self.host_cursor>16384
            ||self.authorization.payload.len()>256*1024||self.authorization.signature.len()>128{return Err(refused());}Ok(())
    }
    pub(super) fn bytes(&self)->Result<Vec<u8>>{self.check()?;encode(self,REQUEST_LIMIT)}
    pub(super) fn parse(bytes:&[u8])->Result<Self>{
        if bytes.is_empty()||bytes.len()>REQUEST_LIMIT{return Err(refused());}
        let value:Self=serde_json::from_slice(bytes)?;if value.bytes()?.as_slice()!=bytes{return Err(refused());}Ok(value)
    }
    pub(super) fn digest(&self)->Result<[u8;32]>{Ok(super::policy::digest(b"milvago.macos.host-discovery.request.v1",&[&self.bytes()?]))}
}
pub(super) fn encode(value:&impl Serialize,limit:usize)->Result<Vec<u8>>{
    if crate::shadow::serialized_size(value)?>limit{return Err(refused());}Ok(serde_json::to_vec(value)?)
}
#[derive(Clone,Copy,Serialize,Deserialize,PartialEq,Eq)]
#[serde(rename_all="snake_case")]
pub(super) enum Status{Collected,Waiting,Disabled,Recovered}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Listener{pub address:std::net::SocketAddr,pub owner:Option<String>}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Response{
    schema:u32,nonce:uuid::Uuid,request:[u8;32],pub status:Status,pub snapshot:Option<milvago_discovery_engine::Snapshot>,
    pub listeners:Vec<Listener>,pub host_cursor:usize,
}
impl Response{
    pub(super) fn new(request:&Request,status:Status,snapshot:Option<milvago_discovery_engine::Snapshot>,listeners:Vec<Listener>,host_cursor:usize)->Result<Self>{
        let value=Self{schema:1,nonce:request.nonce,request:request.digest()?,status,snapshot,listeners,host_cursor};value.check(request)?;Ok(value)
    }
    fn check(&self,request:&Request)->Result<()>{
        if self.schema!=1||self.nonce!=request.nonce||self.request!=request.digest()?||self.listeners.len()>2048||self.host_cursor>16384{return Err(refused());}
        if self.status!=Status::Collected{
            if self.snapshot.is_some()||!self.listeners.is_empty()||self.host_cursor!=request.host_cursor{return Err(refused());}return Ok(());
        }
        if !request.collect{return Err(refused());}
        let snapshot=self.snapshot.as_ref().ok_or_else(refused)?;milvago_discovery_engine::validate_snapshot(snapshot)?;
        if snapshot.scope!="endpoint"||snapshot.sequence!=request.sequence||snapshot.complete
            ||snapshot.facts.iter().any(|f|!matches!(f.source,milvago_discovery_engine::Source::HostProcess))
            ||snapshot.coverage.iter().any(|c|!matches!(c.adapter.as_str(),"host")){return Err(refused());}
        for listener in &self.listeners{
            let address=listener.address;
            if address.port()==0||address.ip().is_multicast()||listener.owner.as_ref().is_some_and(|id|!snapshot.entities.iter().any(|entity|&entity.id==id)){return Err(refused());}
            if let std::net::SocketAddr::V6(v)=address{if v.ip().is_unicast_link_local()!=(v.scope_id()!=0){return Err(refused());}}
        }Ok(())
    }
    pub(super) fn bytes(&self,request:&Request)->Result<Vec<u8>>{self.check(request)?;encode(self,RESPONSE_LIMIT)}
    pub(super) fn parse(bytes:&[u8],request:&Request)->Result<Self>{
        if bytes.is_empty()||bytes.len()>RESPONSE_LIMIT{return Err(refused());}
        let value:Self=serde_json::from_slice(bytes)?;if value.bytes(request)?.as_slice()!=bytes{return Err(refused());}Ok(value)
    }
}
impl Drop for Response{fn drop(&mut self){if let Some(snapshot)=&mut self.snapshot{for f in &mut snapshot.facts{for values in f.fields.values_mut(){for v in values{zeroize::Zeroize::zeroize(v);}}}}}}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Delivery{schema:u32,boot:uuid::Uuid,raw_end:u64,expires:milvago_browser_agent::Timestamp,pub response:Response}
#[derive(Serialize)]
struct DeliveryRef<'a>{schema:u32,boot:uuid::Uuid,raw_end:u64,expires:milvago_browser_agent::Timestamp,response:&'a Response}
pub(super) fn delivery_bytes(response:&Response,request:&Request,boot:uuid::Uuid,raw_end:u64,expires:milvago_browser_agent::Timestamp)->Result<Vec<u8>>{
    response.check(request)?;if boot.is_nil()||boot==uuid::Uuid::max()||raw_end==0{return Err(refused());}
    encode(&DeliveryRef{schema:1,boot,raw_end,expires,response},RESPONSE_LIMIT)
}
impl Delivery{
    pub(super) fn parse(bytes:&[u8],request:&Request)->Result<Self>{
        if bytes.is_empty()||bytes.len()>RESPONSE_LIMIT{return Err(refused());}let value:Self=serde_json::from_slice(bytes)?;
        if value.schema!=1||value.bytes(request)?.as_slice()!=bytes{return Err(refused());}Ok(value)
    }
    pub(super) fn bytes(&self,request:&Request)->Result<Vec<u8>>{delivery_bytes(&self.response,request,self.boot,self.raw_end,self.expires)}
    pub(super) fn check_at(&self,now:&Origin)->Result<()>{
        if self.boot!=now.boot||self.raw_end<=now.raw||now.utc>=self.expires{return Err(refused());}Ok(())
    }
    #[cfg(target_os="macos")]
    pub(super) fn check(&self,deadline:&Deadline)->Result<()>{
        deadline.check()?;let now=Origin::capture()?;
        self.check_at(&now)?;deadline.sample(&now)
    }
}

// A priority admission is a local scheduling barrier, not a global OS drain.
// Sequentially consistent atomics order the claim against a new child start.
pub(super) struct Gate{priority:std::sync::atomic::AtomicUsize,active:std::sync::atomic::AtomicBool,failed:std::sync::atomic::AtomicBool}
pub(super) struct Priority<'a>(&'a Gate);
pub(super) struct Work<'a>{gate:&'a Gate,finished:bool}
impl Gate{
    pub(super) const fn new()->Self{Self{priority:std::sync::atomic::AtomicUsize::new(0),active:std::sync::atomic::AtomicBool::new(false),failed:std::sync::atomic::AtomicBool::new(false)}}
    pub(super) fn failed(&self)->bool{self.failed.load(std::sync::atomic::Ordering::SeqCst)}
    pub(super) fn priority_pending(&self)->bool{self.priority.load(std::sync::atomic::Ordering::SeqCst)!=0}
    pub(super) fn priority(&self)->Priority<'_>{self.priority.fetch_add(1,std::sync::atomic::Ordering::SeqCst);Priority(self)}
    pub(super) fn begin(&self)->Result<Work<'_>>{
        use std::sync::atomic::Ordering::SeqCst;
        if self.failed()||self.priority_pending()||self.active.compare_exchange(false,true,SeqCst,SeqCst).is_err(){return Err(refused());}
        if self.failed()||self.priority_pending(){self.active.store(false,SeqCst);return Err(refused());}
        Ok(Work{gate:self,finished:false})
    }
}
impl Priority<'_>{
    pub(super) fn wait(&self,deadline:Instant)->Result<()>{
        loop{if Instant::now()>=deadline||self.0.failed(){return Err(refused());}
            if !self.0.active.load(std::sync::atomic::Ordering::SeqCst){return Ok(());}std::thread::sleep(Duration::from_millis(1));}
    }
}
impl Drop for Priority<'_>{fn drop(&mut self){self.0.priority.fetch_sub(1,std::sync::atomic::Ordering::SeqCst);}}
impl Work<'_>{
    pub(super) fn complete(mut self){self.finished=true;self.gate.active.store(false,std::sync::atomic::Ordering::SeqCst);}
}
impl Drop for Work<'_>{fn drop(&mut self){if !self.finished{self.gate.failed.store(true,std::sync::atomic::Ordering::SeqCst);}}}

// Carried only over the inherited Root-created socket. Public request bytes
// never supply this origin; the worker authenticates that original parent.
#[derive(Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Origin{pub utc:milvago_browser_agent::Timestamp,pub raw:u64,pub boot:uuid::Uuid}
pub(super) struct Deadline{pub origin:Origin,started:Instant}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RootRequest{schema:u32,pub origin:Origin,pub request:Request,peer:Vec<u8>}
impl RootRequest{
    pub(super) fn new(origin:Origin,request:Request,peer:&super::lifecycle_service::Request)->Result<Self>{
        if peer.kind()!=super::lifecycle_service::Kind::ServiceAuthenticate{return Err(refused());}
        Ok(Self{schema:1,origin,request,peer:peer.bytes()?})
    }
    pub(super) fn peer(&self)->Result<super::lifecycle_service::Request>{
        let peer=super::lifecycle_service::Request::parse(&self.peer)?;
        if peer.kind()!=super::lifecycle_service::Kind::ServiceAuthenticate{return Err(refused());}Ok(peer)
    }
    pub(super) fn bytes(&self)->Result<Vec<u8>>{if self.schema!=1{return Err(refused());}self.request.check()?;self.peer()?;encode(self,RESPONSE_LIMIT)}
    pub(super) fn parse(bytes:&[u8])->Result<Self>{
        if bytes.is_empty()||bytes.len()>RESPONSE_LIMIT{return Err(refused());}
        let value:Self=serde_json::from_slice(bytes)?;if value.bytes()?.as_slice()!=bytes{return Err(refused());}Ok(value)
    }
}
impl Deadline{
    pub(super) fn inherited(origin:Origin)->Result<Self>{
        let value=Self{origin,started:Instant::now()};value.check()?;Ok(value)
    }
    pub(super) fn sample(&self,now:&Origin)->Result<()>{
        if self.origin.boot.is_nil()||self.origin.boot==uuid::Uuid::max()||self.origin.raw==0||self.origin.raw.checked_add(30_000_000_000).is_none()||self.origin.utc.checked_add(time::Duration::seconds(30)).is_none()
            ||now.boot!=self.origin.boot||now.raw<self.origin.raw||now.raw-self.origin.raw>=30_000_000_000
            ||now.utc<self.origin.utc||now.utc-self.origin.utc>=time::Duration::seconds(30)||self.started.elapsed()>=Duration::from_secs(30){return Err(refused());}Ok(())
    }
    pub(super) fn check(&self)->Result<()>{
        #[cfg(target_os="macos")]{self.sample(&Origin::capture()?)}
        #[cfg(not(target_os="macos"))]{Err(refused())}
    }
    #[cfg(target_os="macos")]
    pub(super) fn capture()->Result<Self>{Self::inherited(Origin::capture()?)}
    #[cfg(target_os="macos")]
    pub(super) fn io(&self)->Result<super::transport::IoDeadline>{
        self.check()?;let now=Origin::capture()?;self.sample(&now)?;
        let raw=Duration::from_nanos(30_000_000_000-(now.raw-self.origin.raw));
        let wall=std::time::Duration::try_from(self.origin.utc+time::Duration::seconds(30)-now.utc)?;
        super::transport::IoDeadline::from_instant(Instant::now()+raw.min(wall)).map_err(|_|refused())
    }
}
#[cfg(target_os="macos")]
impl Origin{
    pub(super) fn capture()->Result<Self>{
        let mut bytes=[0u8;37];let mut length=bytes.len();
        if unsafe{libc::sysctlbyname(c"kern.bootsessionuuid".as_ptr(),bytes.as_mut_ptr().cast(),&mut length,std::ptr::null_mut(),0)}!=0||length!=37||bytes[36]!=0{return Err(refused());}
        let boot=uuid::Uuid::parse_str(std::str::from_utf8(&bytes[..36])?)?;
        if boot.is_nil()||boot==uuid::Uuid::max(){return Err(refused());}
        let raw=super::clock::now()?;Ok(Self{utc:milvago_browser_agent::Timestamp::now(),raw,boot})
    }
}
