//! Correlation for one owned old/new mutation exchange. Frames are data, never
//! activation, peer, clock or filesystem authority. Both live role adapters
//! retain their own original clocks, authenticated peers and lock descriptions.
use super::*;
use super::release_exchange::Facts;
use serde::{Deserialize,Serialize};
const LIMIT:usize=8192;
pub(in crate::proxy) const MAX_ROUNDS:u32=1024;
fn denied()->Box<dyn std::error::Error+Send+Sync>{"macOS owned release exchange refused".into()}
fn digest(value:[u8;32])->bool{value!=[0;32]&&value!=[u8::MAX;32]}
fn hash(bytes:&[u8])->[u8;32]{super::super::digest(b"milvago.macos.owned-release-mutation.v1",&[bytes])}
fn nonce()->Result<[u8;32]>{let mut value=[0;32];crate::fill_random(&mut value);if !digest(value){return Err(denied());}Ok(value)}
#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub(in crate::proxy) enum Step{Runtime,Code,Metadata,Commit,Rollback}
impl Step{
    fn follows(self,previous:Option<Self>)->bool{match previous{
        None=>self==Self::Runtime,
        Some(old)=>self==old||self==Self::Rollback||matches!((old,self),(Self::Runtime,Self::Code)|(Self::Code,Self::Metadata)|(Self::Metadata,Self::Commit)),
    }}
}
#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub(in crate::proxy) enum Outcome{Applied,RolledBack}
impl Outcome{fn matches(self,step:Option<Step>)->bool{matches!((self,step),(Self::Applied,Some(Step::Commit))|(Self::RolledBack,Some(Step::Rollback)))}}
pub(in crate::proxy) enum Incoming{Observe(Step),Done(Outcome,[u8;32])}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
enum Kind{#[serde(rename="macos_owned_release_mutation")]Mutation}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope{schema:u32,kind:Kind,body:Frame}
#[derive(Serialize,Deserialize)]
#[serde(tag="message",rename_all="snake_case",deny_unknown_fields)]
enum Frame{
    Prepare{nonce:[u8;32],original_end:u64,facts:Facts},
    AdminReady{request:[u8;32],nonce:[u8;32],observed:[u8;32]},
    Go{request:[u8;32],ready:[u8;32],stopped:[u8;32]},
    Observe{session:[u8;32],sequence:u32,step:Step,previous:[u8;32]},
    Observed{session:[u8;32],request:[u8;32],witness:[u8;32]},
    Done{session:[u8;32],sequence:u32,previous:[u8;32],outcome:Outcome,evidence:[u8;32]},
    Settle{session:[u8;32],done:[u8;32]},
    Closed{session:[u8;32],settle:[u8;32]},
}
fn packet(body:Frame)->Result<Vec<u8>>{
    let raw=serde_json::to_vec(&Envelope{schema:1,kind:Kind::Mutation,body})?;
    if raw.is_empty()||raw.len()>LIMIT{return Err(denied());}Ok(raw)
}
fn read(raw:&[u8])->Result<Frame>{
    if raw.is_empty()||raw.len()>LIMIT{return Err(denied());}
    let value:Envelope=serde_json::from_slice(raw)?;
    if value.schema!=1||serde_json::to_vec(&value)?!=raw{return Err(denied());}Ok(value.body)
}
fn facts_hash(facts:&Facts)->Result<[u8;32]>{facts.check()?;Ok(hash(&serde_json::to_vec(facts)?))}
fn session(prepare:&[u8],ready:&[u8],go:&[u8])->[u8;32]{super::super::digest(b"milvago.macos.owned-release-session.v1",&[prepare,ready,go])}
// Read the additional bound before slow source verification. This returns
// untrusted data only; the adapter retains its independently captured cap.
pub(in crate::proxy) fn prepare_end(raw:&[u8])->Result<u64>{
    let Frame::Prepare{nonce,original_end,facts}=read(raw)?else{return Err(denied());};facts.check()?;
    if !digest(nonce)||original_end==0||original_end==u64::MAX{return Err(denied());}Ok(original_end)
}
#[derive(Clone,Copy,PartialEq,Eq)]
enum ParentState{New,WaitingReady,Retiring,Observing,Pending,Settling,WaitingClosed,Closed,Failed}
#[derive(Clone,Copy,PartialEq,Eq)]
enum ChildState{Accepted,WaitingGo,Mutating,WaitingObservation,WaitingSettle,Closing,Closed,Failed}
struct Pending{request:[u8;32],sequence:u32,step:Step}
pub(in crate::proxy) struct Parent{
    prepare:Vec<u8>,facts:[u8;32],ready:Vec<u8>,session:[u8;32],sequence:u32,step:Option<Step>,previous:[u8;32],
    pending:Option<Pending>,done:Vec<u8>,settle:Vec<u8>,state:ParentState,
}
impl Parent{
    pub(in crate::proxy) fn original_end(&self)->Result<u64>{prepare_end(&self.prepare)}
    pub(in crate::proxy) fn retiring(&self)->bool{self.state==ParentState::Retiring}
    pub(in crate::proxy) fn new(facts:Facts,original_end:u64)->Result<Self>{
        let commitment=facts_hash(&facts)?;if original_end==0||original_end==u64::MAX{return Err(denied());}
        Ok(Self{prepare:packet(Frame::Prepare{nonce:nonce()?,original_end,facts})?,facts:commitment,ready:Vec::new(),session:[0;32],sequence:0,step:None,previous:[0;32],pending:None,done:Vec::new(),settle:Vec::new(),state:ParentState::New})
    }
    pub(in crate::proxy) fn prepare(&mut self)->Result<Vec<u8>>{
        if std::mem::replace(&mut self.state,ParentState::Failed)!=ParentState::New{return Err(denied());}
        self.state=ParentState::WaitingReady;Ok(self.prepare.clone())
    }
    pub(in crate::proxy) fn admin_ready(&mut self,raw:&[u8])->Result<()>{
        if std::mem::replace(&mut self.state,ParentState::Failed)!=ParentState::WaitingReady{return Err(denied());}
        match read(raw)?{Frame::AdminReady{request,nonce,observed}if request==hash(&self.prepare)&&digest(nonce)&&observed==self.facts=>{},_=>return Err(denied())}
        self.ready=raw.to_vec();self.state=ParentState::Retiring;Ok(())
    }
    // The caller must actually retire/freeze/survey under the original live
    // context before invoking this method. The digest is only correlation.
    pub(in crate::proxy) fn go(&mut self,stopped:[u8;32])->Result<Vec<u8>>{
        if std::mem::replace(&mut self.state,ParentState::Failed)!=ParentState::Retiring||!digest(stopped){return Err(denied());}
        let raw=packet(Frame::Go{request:hash(&self.prepare),ready:hash(&self.ready),stopped})?;
        self.session=session(&self.prepare,&self.ready,&raw);self.state=ParentState::Observing;Ok(raw)
    }
    pub(in crate::proxy) fn observe(&mut self,raw:&[u8])->Result<Step>{
        if std::mem::replace(&mut self.state,ParentState::Failed)!=ParentState::Observing{return Err(denied());}
        let Frame::Observe{session,sequence,step,previous}=read(raw)?else{return Err(denied());};
        if session!=self.session||sequence==0||sequence>MAX_ROUNDS||sequence!=self.sequence+1||previous!=self.previous||!step.follows(self.step){return Err(denied());}
        self.pending=Some(Pending{request:hash(raw),sequence,step});self.state=ParentState::Pending;Ok(step)
    }
    pub(in crate::proxy) fn incoming(&mut self,raw:&[u8])->Result<Incoming>{
        match read(raw){
            Ok(Frame::Observe{..})=>self.observe(raw).map(Incoming::Observe),
            Ok(Frame::Done{..})=>self.done(raw).map(|(outcome,evidence)|Incoming::Done(outcome,evidence)),
            _=>{self.state=ParentState::Failed;Err(denied())},
        }
    }
    pub(in crate::proxy) fn observed(&mut self,witness:[u8;32])->Result<Vec<u8>>{
        if std::mem::replace(&mut self.state,ParentState::Failed)!=ParentState::Pending||!digest(witness){return Err(denied());}
        let pending=self.pending.take().ok_or_else(denied)?;
        let raw=packet(Frame::Observed{session:self.session,request:pending.request,witness})?;
        self.previous=hash(&raw);self.sequence=pending.sequence;self.step=Some(pending.step);self.state=ParentState::Observing;Ok(raw)
    }
    pub(in crate::proxy) fn done(&mut self,raw:&[u8])->Result<(Outcome,[u8;32])>{
        if std::mem::replace(&mut self.state,ParentState::Failed)!=ParentState::Observing{return Err(denied());}
        let Frame::Done{session,sequence,previous,outcome,evidence}=read(raw)?else{return Err(denied());};
        if session!=self.session||sequence==0||sequence!=self.sequence||previous!=self.previous||!outcome.matches(self.step)||!digest(evidence){return Err(denied());}
        self.done=raw.to_vec();self.state=ParentState::Settling;Ok((outcome,evidence))
    }
    pub(in crate::proxy) fn settle(&mut self)->Result<Vec<u8>>{
        if std::mem::replace(&mut self.state,ParentState::Failed)!=ParentState::Settling{return Err(denied());}
        let raw=packet(Frame::Settle{session:self.session,done:hash(&self.done)})?;self.settle=raw.clone();self.state=ParentState::WaitingClosed;Ok(raw)
    }
    // The role adapter must receive this with final EOF and subsequently reap
    // its owned child with exit0; this parser cannot attest either event.
    pub(in crate::proxy) fn closed(&mut self,raw:&[u8])->Result<()>{
        if std::mem::replace(&mut self.state,ParentState::Failed)!=ParentState::WaitingClosed{return Err(denied());}
        match read(raw)?{Frame::Closed{session,settle}if session==self.session&&settle==hash(&self.settle)=>{},_=>return Err(denied())}
        self.state=ParentState::Closed;Ok(())
    }
}
pub(in crate::proxy) struct Child{
    prepare:Vec<u8>,ready:Vec<u8>,original_end:u64,session:[u8;32],sequence:u32,step:Option<Step>,previous:[u8;32],
    pending:Option<Pending>,done:Vec<u8>,settle:Vec<u8>,state:ChildState,
}
impl Child{
    pub(in crate::proxy) fn accept(raw:&[u8],observed:&Facts)->Result<Self>{
        observed.check()?;
        let Frame::Prepare{nonce,original_end,facts}=read(raw)?else{return Err(denied());};
        if !digest(nonce)||original_end==0||original_end==u64::MAX||facts!=*observed{return Err(denied());}
        let ready=packet(Frame::AdminReady{request:hash(raw),nonce:self::nonce()?,observed:facts_hash(observed)?})?;
        Ok(Self{prepare:raw.to_vec(),ready,original_end,session:[0;32],sequence:0,step:None,previous:[0;32],pending:None,done:Vec::new(),settle:Vec::new(),state:ChildState::Accepted})
    }
    // An upper bound to compare with the child's already-captured local cap
    // under the authenticated role. Never import it as a clock capability.
    pub(in crate::proxy) fn original_end(&self)->u64{self.original_end}
    // Called from the retained administrative phase only after checked policy
    // close. The parser cannot attest that local ownership transition.
    pub(in crate::proxy) fn admin_ready(&mut self)->Result<Vec<u8>>{
        if std::mem::replace(&mut self.state,ChildState::Failed)!=ChildState::Accepted{return Err(denied());}
        self.state=ChildState::WaitingGo;Ok(self.ready.clone())
    }
    pub(in crate::proxy) fn go(&mut self,raw:&[u8])->Result<[u8;32]>{
        if std::mem::replace(&mut self.state,ChildState::Failed)!=ChildState::WaitingGo{return Err(denied());}
        let Frame::Go{request,ready,stopped}=read(raw)?else{return Err(denied());};
        if request!=hash(&self.prepare)||ready!=hash(&self.ready)||!digest(stopped){return Err(denied());}
        self.session=session(&self.prepare,&self.ready,raw);self.state=ChildState::Mutating;Ok(stopped)
    }
    pub(in crate::proxy) fn observe(&mut self,step:Step)->Result<Vec<u8>>{
        if std::mem::replace(&mut self.state,ChildState::Failed)!=ChildState::Mutating||self.sequence>=MAX_ROUNDS||!step.follows(self.step){return Err(denied());}
        let sequence=self.sequence+1;let raw=packet(Frame::Observe{session:self.session,sequence,step,previous:self.previous})?;
        self.pending=Some(Pending{request:hash(&raw),sequence,step});self.state=ChildState::WaitingObservation;Ok(raw)
    }
    pub(in crate::proxy) fn observed(&mut self,raw:&[u8])->Result<[u8;32]>{
        if std::mem::replace(&mut self.state,ChildState::Failed)!=ChildState::WaitingObservation{return Err(denied());}
        let pending=self.pending.take().ok_or_else(denied)?;
        let Frame::Observed{session,request,witness}=read(raw)?else{return Err(denied());};
        if session!=self.session||request!=pending.request||!digest(witness){return Err(denied());}
        self.sequence=pending.sequence;self.step=Some(pending.step);self.previous=hash(raw);self.state=ChildState::Mutating;Ok(witness)
    }
    pub(in crate::proxy) fn done(&mut self,outcome:Outcome,evidence:[u8;32])->Result<Vec<u8>>{
        if std::mem::replace(&mut self.state,ChildState::Failed)!=ChildState::Mutating||!outcome.matches(self.step)||!digest(evidence){return Err(denied());}
        let raw=packet(Frame::Done{session:self.session,sequence:self.sequence,previous:self.previous,outcome,evidence})?;
        self.done=raw.clone();self.state=ChildState::WaitingSettle;Ok(raw)
    }
    pub(in crate::proxy) fn settle(&mut self,raw:&[u8])->Result<()>{
        if std::mem::replace(&mut self.state,ChildState::Failed)!=ChildState::WaitingSettle{return Err(denied());}
        match read(raw)?{Frame::Settle{session,done}if session==self.session&&done==hash(&self.done)=>{},_=>return Err(denied())}
        self.settle=raw.to_vec();self.state=ChildState::Closing;Ok(())
    }
    // Only after the role checks all Source/identity/artifact/peer closes.
    pub(in crate::proxy) fn closed(&mut self)->Result<Vec<u8>>{
        if std::mem::replace(&mut self.state,ChildState::Failed)!=ChildState::Closing{return Err(denied());}
        let raw=packet(Frame::Closed{session:self.session,settle:hash(&self.settle)})?;self.state=ChildState::Closed;Ok(raw)
    }
}

#[cfg(test)]
#[path="install_macos_release_mutation_tests.rs"]
mod tests;
