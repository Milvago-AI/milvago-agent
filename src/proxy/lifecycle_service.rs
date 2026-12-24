//! Closed lifecycle messages. External frames contain no PID, UID or audit token.
//! Internal requests travel only over authenticated Root supervisor channels.
use crate::Result;
use serde::{Deserialize,Serialize};
use std::time::{Duration,Instant,SystemTime};
const MAGIC:u32=0x4d4c564e;
const LIMIT:usize=8192;
pub(super) const WORKER:&str="--macos-network-lifecycle-worker";
fn refused()->Box<dyn std::error::Error+Send+Sync>{"network lifecycle exchange refused".into()}
fn uuid(value:uuid::Uuid)->bool{!value.is_nil()&&value!=uuid::Uuid::max()}

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(super) enum AppAction{Activate,Retire,Status,Settle(uuid::Uuid),Validate(uuid::Uuid),ObserveRetirement(uuid::Uuid)}
impl AppAction{
    pub(super) fn decode(words:[u32;8])->Result<Self>{
        if words[0]!=MAGIC||words[1]!=1||words[7]!=0{return Err(refused());}
        let bytes:[u8;16]=words[3..7].iter().flat_map(|v|v.to_be_bytes()).collect::<Vec<_>>().try_into().map_err(|_|refused())?;
        let ticket=uuid::Uuid::from_bytes(bytes);
        match words[2]{
            1 if ticket.is_nil()=>Ok(Self::Activate),2 if ticket.is_nil()=>Ok(Self::Retire),
            3 if ticket.is_nil()=>Ok(Self::Status),4 if uuid(ticket)=>Ok(Self::Settle(ticket)),
            5 if uuid(ticket)=>Ok(Self::Validate(ticket)),6 if uuid(ticket)=>Ok(Self::ObserveRetirement(ticket)),_=>Err(refused()),
        }
    }
}
#[derive(Clone,Copy,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(rename_all="snake_case")]
pub(super) enum NetworkOperation{Activation,Retirement}
#[derive(Clone,Copy,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(rename_all="snake_case")]
pub(super) enum Kind{Describe,Authenticate,Activate,Retire,Status,Settle,Validate,ObserveRetirement,RootAuthenticate,RootReadiness,ServiceAuthenticate}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(super) enum CallerRole{App,RootAgent,ServiceAgent}
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Pins{pub team:String,pub edition:String,pub agent:[u8;20],pub app:[u8;20],pub context:[u8;32]}
impl Pins{
    pub(super) fn validate(&self)->Result<()>{
        if self.edition!=crate::extension_update::EDITION||!matches!(self.edition.as_str(),"community"|"commercial")
            ||self.context==[0;32]||self.agent==self.app{return Err(refused());}
        self.agent_policy()?;self.app_policy()?;Ok(())
    }
    pub(super) fn agent_policy(&self)->Result<super::peer::MacPeerPolicy>{
        super::peer::MacPeerPolicy::new(&self.team,&format!("ai.milvago.{}.agent",self.edition),vec![self.agent]).map_err(|_|refused())
    }
    pub(super) fn app_policy(&self)->Result<super::peer::MacPeerPolicy>{
        super::peer::MacPeerPolicy::new(&self.team,&format!("ai.milvago.{}",self.edition),vec![self.app]).map_err(|_|refused())
    }
    pub(super) fn service_name(&self)->Result<String>{self.validate()?;Ok(format!("{}.ai.milvago.{}.network-lifecycle",self.team,self.edition))}
    pub(super) fn readiness_name(&self)->Result<String>{self.validate()?;Ok(format!("{}.ai.milvago.{}.network-readiness",self.team,self.edition))}
    pub(super) fn discovery_name(&self)->Result<String>{self.validate()?;Ok(format!("{}.ai.milvago.{}.host-discovery",self.team,self.edition))}
}
// A readiness challenge binds the current historical installation and boot.
// It is observational and cannot grant, validate or settle an App operation.
pub(super) fn readiness_facts(pins:&Pins,boot:uuid::Uuid)->Result<[u8;32]>{
    pins.validate()?;if !uuid(boot){return Err(refused());}
    Ok(super::policy::digest(b"milvago.macos.network-root-readiness.v1",&[
        &pins.context,&pins.agent,&pins.app,pins.team.as_bytes(),pins.edition.as_bytes(),boot.as_bytes(),
    ]))
}
// This private worker claim is accepted only on the owned Root socket. The
// supervisor derives a local deadline from its own PRE-spawn clock samples.
#[derive(Clone,Copy,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ActiveWindow{expires_ms:u64,ttl_ns:u64}
impl ActiveWindow{
    pub(super) fn new(expires:milvago_browser_agent::Timestamp,left:Duration)->Result<Self>{
        let value=Self{expires_ms:expires.timestamp_millis().try_into().map_err(|_|refused())?,ttl_ns:left.as_nanos().try_into().map_err(|_|refused())?};value.validate()?;Ok(value)
    }
    fn validate(self)->Result<()>{
        if self.expires_ms==0||self.ttl_ns==0||self.ttl_ns>30_000_000_000{return Err(refused());}
        let ms:i64=self.expires_ms.try_into().map_err(|_|refused())?;
        milvago_browser_agent::Timestamp::from_millis(ms).ok_or_else(refused)?;self.expires()?;Ok(())
    }
    fn expires(self)->Result<SystemTime>{SystemTime::UNIX_EPOCH.checked_add(Duration::from_millis(self.expires_ms)).ok_or_else(refused)}
}
// No wire constructor or serialization. Only the owned supervisor/worker may
// turn a private claim into a cap anchored before its own operation began.
pub(super) struct Delivery{reply:Reply,deadline:Option<super::transport::IoDeadline>,continuous:Option<super::clock::Cap>}
impl Delivery{
    pub(super) fn pins(&self)->&Pins{&self.reply.pins}
    pub(super) fn readiness_boot(&self)->Result<uuid::Uuid>{
        self.check()?;match self.reply.outcome{Outcome::RootReady{boot}if uuid(boot)=>Ok(boot),_=>Err(refused())}
    }
    pub(super) fn check(&self)->Result<()>{
        if let Some(deadline)=self.deadline{deadline.remaining().map_err(|_|refused())?;}
        if let Some(continuous)=&self.continuous{continuous.remaining()?;}Ok(())
    }
    pub(super) fn bytes(&self,request:&Request)->Result<Vec<u8>>{self.check()?;let bytes=self.reply.bytes(request)?;self.check()?;Ok(bytes)}
    pub(super) fn response_deadline(&self,local:super::transport::IoDeadline)->Result<super::transport::IoDeadline>{
        self.check()?;let mut deadline=self.deadline.map_or(local,|active|local.capped(active));
        if let Some(continuous)=&self.continuous{deadline=deadline.cap_monotonic(Instant::now().checked_add(continuous.remaining()?).ok_or_else(refused)?);}
        deadline.remaining().map_err(|_|refused())?;Ok(deadline)
    }
    // A late observational probe loses its reply, not the daemon. This never
    // creates a new timeout and cannot be used for any App permission reply.
    pub(super) fn readiness_response_deadline(&self,local:super::transport::IoDeadline)->Option<super::transport::IoDeadline>{
        if !matches!(self.reply.outcome,Outcome::RootReady{..}){return None;}
        self.response_deadline(local).ok()
    }
    pub(super) fn wire(&self)->Result<[u32;16]>{
        self.check()?;let mut words=self.reply.wire()?;
        if let Some(deadline)=self.deadline{
            let mut left=deadline.remaining().map_err(|_|refused())?;if let Some(continuous)=&self.continuous{left=left.min(continuous.remaining()?);}
            words[15]=left.as_millis().try_into().map_err(|_|refused())?;if words[15]==0{return Err(refused());}
        }self.check()?;Ok(words)
    }
}
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Request{
    schema:u32,nonce:[u8;32],kind:Kind,audit:Option<[u32;8]>,ticket:Option<uuid::Uuid>,
    #[serde(default,skip_serializing_if="Option::is_none")]
    readiness:Option<[u8;32]>,
}
impl Request{
    pub(super) fn describe()->Self{Self::new(Kind::Describe,None,None)}
    fn new(kind:Kind,audit:Option<[u32;8]>,ticket:Option<uuid::Uuid>)->Self{
        let mut nonce=[0;32];crate::fill_random(&mut nonce);Self{schema:1,nonce,kind,audit,ticket,readiness:None}
    }
    #[cfg(target_os="macos")]
    pub(super) fn authenticate(sender:&super::mach::KernelSender)->Self{Self::new(Kind::Authenticate,Some(sender.audit()),None)}
    #[cfg(target_os="macos")]
    pub(super) fn root_authenticate(sender:&super::mach::KernelSender)->Self{Self::new(Kind::RootAuthenticate,Some(sender.audit()),None)}
    // Private Root worker observation only. No AppAction selects this role and
    // an authentication reply cannot authorize a later metadata collection.
    #[cfg(target_os="macos")]
    pub(super) fn service_authenticate(sender:&super::mach::KernelSender)->Self{Self::new(Kind::ServiceAuthenticate,Some(sender.audit()),None)}
    #[cfg(target_os="macos")]
    pub(super) fn root_readiness(sender:&super::mach::KernelSender,facts:[u8;32])->Self{
        let mut value=Self::new(Kind::RootReadiness,Some(sender.audit()),None);value.readiness=Some(facts);value
    }
    #[cfg(target_os="macos")]
    pub(super) fn received(sender:&super::mach::KernelSender,action:AppAction)->Self{
        let(kind,ticket)=match action{
            AppAction::Activate=>(Kind::Activate,Some(uuid::Uuid::new_v4())),
            AppAction::Retire=>(Kind::Retire,Some(uuid::Uuid::new_v4())),
            AppAction::Status=>(Kind::Status,None),AppAction::Settle(ticket)=>(Kind::Settle,Some(ticket)),
            AppAction::Validate(ticket)=>(Kind::Validate,Some(ticket)),
            AppAction::ObserveRetirement(ticket)=>(Kind::ObserveRetirement,Some(ticket)),
        };Self::new(kind,Some(sender.audit()),ticket)
    }
    #[cfg(test)]
    pub(super) fn fixture(kind:Kind,audit:Option<[u32;8]>,ticket:Option<uuid::Uuid>)->Self{Self::new(kind,audit,ticket)}
    fn validate(&self)->Result<()>{
        if self.schema!=1||self.nonce==[0;32]||self.audit.is_some_and(|v|v==[0;8]||v==[u32::MAX;8])
            ||(self.kind==Kind::Describe)!=self.audit.is_none()
            ||matches!(self.kind,Kind::Activate|Kind::Retire|Kind::Settle|Kind::Validate|Kind::ObserveRetirement)!=self.ticket.is_some()
            ||(self.kind==Kind::RootReadiness)!=self.readiness.is_some()
            ||self.readiness.is_some_and(|v|v==[0;32]||v==[u8::MAX;32])
            ||self.ticket.is_some_and(|v|!uuid(v)){return Err(refused());}Ok(())
    }
    pub(super) fn kind(&self)->Kind{self.kind}
    pub(super) fn caller_role(&self)->Option<CallerRole>{match self.kind{
        Kind::Describe=>None,Kind::RootAuthenticate|Kind::RootReadiness=>Some(CallerRole::RootAgent),
        Kind::ServiceAuthenticate=>Some(CallerRole::ServiceAgent),_=>Some(CallerRole::App),
    }}
    pub(super) fn audit(&self)->Result<[u32;8]>{self.audit.ok_or_else(refused)}
    pub(super) fn ticket(&self)->Result<uuid::Uuid>{self.ticket.ok_or_else(refused)}
    pub(super) fn readiness(&self)->Result<[u8;32]>{self.readiness.ok_or_else(refused)}
    #[cfg(test)]
    pub(super) fn fixture_readiness(audit:[u32;8],facts:[u8;32])->Self{
        let mut value=Self::new(Kind::RootReadiness,Some(audit),None);value.readiness=Some(facts);value
    }
    pub(super) fn bytes(&self)->Result<Vec<u8>>{self.validate()?;bound(serde_json::to_vec(self)?)}
    pub(super) fn parse(bytes:&[u8])->Result<Self>{
        if bytes.is_empty()||bytes.len()>LIMIT{return Err(refused());}let value:Self=serde_json::from_slice(bytes)?;
        if value.bytes()?!=bytes{return Err(refused());}Ok(value)
    }
    fn digest(&self)->Result<[u8;32]>{Ok(super::policy::digest(b"milvago.network-lifecycle.request.v1",&[&self.bytes()?]))}
    pub(super) fn reply(&self,pins:Pins,outcome:Outcome)->Result<Reply>{
        self.reply_with_window(pins,outcome,None)
    }
    pub(super) fn reply_with_window(&self,pins:Pins,outcome:Outcome,active:Option<ActiveWindow>)->Result<Reply>{
        let reply=Reply{schema:1,nonce:self.nonce,request:self.digest()?,pins,outcome,active};reply.check(self)?;Ok(reply)
    }
}
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(tag="kind",rename_all="snake_case",deny_unknown_fields)]
pub(super) enum Outcome{
    Described,Authenticated,RootAuthenticated,RootReady{boot:uuid::Uuid},ServiceAuthenticated{uid:u32},
    Granted{operation:NetworkOperation,ticket:uuid::Uuid,boot:uuid::Uuid,retiring:bool},
    Validated{operation:NetworkOperation,ticket:uuid::Uuid,boot:uuid::Uuid,retiring:bool},
    Pending{operation:NetworkOperation,ticket:uuid::Uuid,boot:uuid::Uuid,retiring:bool},
    Settled{operation:NetworkOperation,ticket:uuid::Uuid,boot:uuid::Uuid,retiring:bool},
    Idle{retiring:bool},Busy{retiring:bool},
}
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Reply{schema:u32,nonce:[u8;32],request:[u8;32],pub pins:Pins,pub outcome:Outcome,active:Option<ActiveWindow>}
impl Reply{
    pub(super) fn delivery(self,started:Instant,wall:SystemTime,capture:Option<super::clock::Capture>)->Result<Delivery>{
        let(deadline,continuous)=if let Some(active)=self.active{
            active.validate()?;let expires=active.expires()?;
            let left=Duration::from_nanos(active.ttl_ns).min(expires.duration_since(wall).map_err(|_|refused())?);
            let mono=started.checked_add(left).ok_or_else(refused)?;let utc=wall.checked_add(left).ok_or_else(refused)?.min(expires);
            (Some(super::transport::IoDeadline::new(mono,utc).map_err(|_|refused())?),capture.map(|value|value.cap(left)).transpose()?)
        }else{(None,None)};
        let delivery=Delivery{reply:self,deadline,continuous};delivery.check()?;Ok(delivery)
    }
    pub(super) fn check(&self,request:&Request)->Result<()>{
        request.validate()?;self.pins.validate()?;
        if self.schema!=1||self.nonce!=request.nonce||self.request!=request.digest()?{return Err(refused());}
        let matches=match (&request.kind,&self.outcome){
            (Kind::Describe,Outcome::Described)|(Kind::Authenticate,Outcome::Authenticated)=>true,
            (Kind::RootAuthenticate,Outcome::RootAuthenticated)=>true,
            (Kind::ServiceAuthenticate,Outcome::ServiceAuthenticated{uid})=>*uid>0&&*uid<=i32::MAX as u32,
            (Kind::RootReadiness,Outcome::RootReady{boot})=>uuid(*boot)&&request.readiness()?==readiness_facts(&self.pins,*boot)?,
            (Kind::Activate,Outcome::Granted{operation:NetworkOperation::Activation,ticket,retiring:false,..})
            |(Kind::Retire,Outcome::Granted{operation:NetworkOperation::Retirement,ticket,retiring:true,..})=>Some(*ticket)==request.ticket,
            (Kind::Settle,Outcome::Settled{ticket,..})|(Kind::Validate,Outcome::Validated{ticket,..})=>Some(*ticket)==request.ticket,
            (Kind::ObserveRetirement,Outcome::Settled{operation:NetworkOperation::Retirement,ticket,retiring:true,..})=>Some(*ticket)==request.ticket,
            (Kind::Status,Outcome::Pending{..}|Outcome::Settled{..}|Outcome::Idle{..}|Outcome::Busy{..})=>true,
            _=>false,
        };
        if !matches{return Err(refused());}
        let active=matches!(self.outcome,Outcome::Granted{operation:NetworkOperation::Activation,..}|Outcome::Validated{operation:NetworkOperation::Activation,..});
        if active!=self.active.is_some(){return Err(refused());}if let Some(window)=self.active{window.validate()?;}
        if matches!(self.outcome,Outcome::Validated{operation:NetworkOperation::Activation,retiring:true,..}){return Err(refused());}
        match &self.outcome{
            Outcome::Granted{ticket,boot,operation,retiring}|Outcome::Validated{ticket,boot,operation,retiring}|Outcome::Pending{ticket,boot,operation,retiring}
            |Outcome::Settled{ticket,boot,operation,retiring}=>{
                if !uuid(*ticket)||!uuid(*boot)||*operation==NetworkOperation::Retirement&&!*retiring{return Err(refused());}
            },_=>{},
        }Ok(())
    }
    pub(super) fn bytes(&self,request:&Request)->Result<Vec<u8>>{self.check(request)?;bound(serde_json::to_vec(self)?)}
    pub(super) fn parse(bytes:&[u8],request:&Request)->Result<Self>{
        if bytes.is_empty()||bytes.len()>LIMIT{return Err(refused());}let value:Self=serde_json::from_slice(bytes)?;
        if value.bytes(request)?!=bytes{return Err(refused());}Ok(value)
    }
    pub(super) fn wire(&self)->Result<[u32;16]>{
        let mut words=[0;16];words[0]=MAGIC;words[1]=1;
        let(operation,ticket,boot,retiring)=match self.outcome{
            Outcome::Granted{operation,ticket,boot,retiring}=>{words[2]=1;(Some(operation),ticket,boot,retiring)},
            Outcome::Validated{operation,ticket,boot,retiring}=>{words[2]=6;(Some(operation),ticket,boot,retiring)},
            Outcome::Pending{operation,ticket,boot,retiring}=>{words[2]=2;(Some(operation),ticket,boot,retiring)},
            Outcome::Settled{operation,ticket,boot,retiring}=>{words[2]=3;(Some(operation),ticket,boot,retiring)},
            Outcome::Idle{retiring}=>{words[2]=4;(None,uuid::Uuid::nil(),uuid::Uuid::nil(),retiring)},
            Outcome::Busy{retiring}=>{words[2]=5;(None,uuid::Uuid::nil(),uuid::Uuid::nil(),retiring)},
            _=>return Err(refused()),
        };
        words[3]=match operation{Some(NetworkOperation::Activation)=>1,Some(NetworkOperation::Retirement)=>2,None=>0};
        for(i,bytes)in ticket.as_bytes().chunks_exact(4).chain(boot.as_bytes().chunks_exact(4)).enumerate(){
            words[4+i]=u32::from_be_bytes(bytes.try_into().map_err(|_|refused())?);
        }words[12]=u32::from(retiring);
        if let Some(active)=self.active{active.validate()?;words[13]=(active.expires_ms>>32)as u32;words[14]=active.expires_ms as u32;
            words[15]=(active.ttl_ns/1_000_000).try_into().map_err(|_|refused())?;if words[15]==0{return Err(refused());}}
        Ok(words)
    }
}
fn bound(bytes:Vec<u8>)->Result<Vec<u8>>{if bytes.is_empty()||bytes.len()>LIMIT{Err(refused())}else{Ok(bytes)}}

#[cfg(test)]
#[path="lifecycle_service_tests.rs"]
mod tests;
