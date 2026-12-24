//! Old-parent read exchange data. Parsing this purpose never authenticates a
//! parent, creates a clock capability, starts a process or ignores a fence.
use super::*;
use crate::{protected_unix::Directory,proxy::service_release_read::{Snapshot,ProspectiveSnapshot}};
const KIND:&str="macos-parent-release-read";
fn exchange_hash(bytes:&[u8])->[u8;32]{super::super::policy::digest(b"milvago.service-parent-release-read.exchange.v1",&[bytes])}

#[derive(Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::proxy) struct ParentReleaseRequest{
    schema:u32,kind:String,nonce:[u8;32],snapshot:[u8;32],operation:uuid::Uuid,
    previous:[u8;32],current:[u8;32],original_end:u64,expected:Facts,
}
impl ParentReleaseRequest{
    pub(in crate::proxy) fn new(expected:Facts,snapshot:&ProspectiveSnapshot,original_end:u64)->Result<Self>{
        let mut nonce=[0;32];crate::fill_random(&mut nonce);let(operation,previous,current)=snapshot.mutation_context();
        let value=Self{schema:1,kind:KIND.into(),nonce,snapshot:snapshot.commitment()?,operation,previous,current,original_end,expected};
        value.validate()?;value.check_prospective_snapshot(snapshot)?;Ok(value)
    }
    fn validate(&self)->Result<()>{
        if self.schema!=1||self.kind!=KIND||[self.nonce,self.snapshot,self.previous,self.current].contains(&[0;32])
            ||self.operation.is_nil()||self.operation==uuid::Uuid::max()||self.previous==self.current
            ||self.original_end==0||self.original_end==u64::MAX{return Err(refused());}self.expected.validate()
    }
    pub(in crate::proxy) fn bytes(&self)->Result<Vec<u8>>{self.validate()?;bounded(serde_json::to_vec(self)?)}
    pub(in crate::proxy) fn parse(bytes:&[u8])->Result<Self>{
        if bytes.is_empty()||bytes.len()>LIMIT{return Err(refused());}
        let value:Self=serde_json::from_slice(bytes)?;value.validate()?;if value.bytes()?!=bytes{return Err(refused());}Ok(value)
    }
    pub(in crate::proxy) fn expected(&self)->&Facts{&self.expected}
    pub(in crate::proxy) fn mutation_context(&self)->(uuid::Uuid,[u8;32],[u8;32]){(self.operation,self.previous,self.current)}
    pub(in crate::proxy) fn original_end(&self)->u64{self.original_end}
    // The caller samples its own kernel and retains its original typed caps.
    // This numeric check alone supplies no clock, budget or authorization.
    pub(in crate::proxy) fn check_time(&self,now:u64)->Result<()>{
        self.validate()?;if now==0||now>=self.original_end{return Err(refused());}Ok(())
    }
    pub(in crate::proxy) fn check_prospective_snapshot(&self,snapshot:&ProspectiveSnapshot)->Result<()>{
        self.validate()?;
        if snapshot.commitment()?!=self.snapshot||snapshot.mutation_context()!=self.mutation_context()
            ||self.expected.runtime!=snapshot.runtime_digest(){return Err(refused());}Ok(())
    }
    pub(in crate::proxy) fn check_current_snapshot(&self,snapshot:&Snapshot,root:&Directory)->Result<()>{
        self.validate()?;
        if snapshot.commitment()?!=self.snapshot||snapshot.mutation_context(root)?!=self.mutation_context()
            ||self.expected.runtime!=snapshot.runtime_digest(){return Err(refused());}Ok(())
    }
    pub(in crate::proxy) fn reply_current(&self,observed:Facts,snapshot:&Snapshot,root:&Directory)->Result<Vec<u8>>{
        self.check_current_snapshot(snapshot,root)?;observed.validate()?;if observed!=self.expected{return Err(refused());}
        bounded(serde_json::to_vec(&ParentReply{schema:1,kind:KIND.into(),nonce:self.nonce,request:exchange_hash(&self.bytes()?),snapshot:snapshot.commitment()?,observed})?)
    }
    pub(in crate::proxy) fn check_reply(&self,bytes:&[u8])->Result<()>{
        self.validate()?;if bytes.is_empty()||bytes.len()>LIMIT{return Err(refused());}
        let value:ParentReply=serde_json::from_slice(bytes)?;value.observed.validate()?;
        if value.schema!=1||value.kind!=KIND||value.nonce!=self.nonce||value.request!=exchange_hash(&self.bytes()?)
            ||value.snapshot!=self.snapshot||value.observed!=self.expected||serde_json::to_vec(&value)?!=bytes{return Err(refused());}Ok(())
    }
}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct ParentReply{schema:u32,kind:String,nonce:[u8;32],request:[u8;32],snapshot:[u8;32],observed:Facts}

#[cfg(test)]
#[path="service_check_parent_tests.rs"]
mod tests;
