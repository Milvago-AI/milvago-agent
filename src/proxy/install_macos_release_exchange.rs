//! A four-message, nonce-bound read-only successor check. Parsed frames are
//! public observations; owned live peer and retained Source checks authorize it.
use super::*;
use serde::{Deserialize,Serialize};
const LIMIT:usize=8192;
#[derive(Clone,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::proxy) struct Facts{
    pub operation:uuid::Uuid,pub predecessor:[u8;32],pub successor:[u8;32],pub admission:[u8;32],pub staged:[u8;32],
    pub handoff:[u8;32],pub executable:[u8;32],pub context:[u8;32],pub ledger:[u8;32],
}
impl Facts{
    pub(super) fn check(&self)->Result<()>{
        if self.operation.is_nil()||self.operation==uuid::Uuid::max()||self.predecessor==self.successor
            ||[self.predecessor,self.successor,self.admission,self.staged,self.handoff,self.executable,self.context,self.ledger].contains(&[0;32]){return Err(refused());}Ok(())
    }
}
fn hash(bytes:&[u8])->[u8;32]{super::super::digest(b"milvago.macos.release-exchange.v1",&[bytes])}
fn bounded<T:Serialize>(value:&T)->Result<Vec<u8>>{let raw=serde_json::to_vec(value)?;if raw.is_empty()||raw.len()>LIMIT{return Err(refused());}Ok(raw)}
fn parse<T:serde::de::DeserializeOwned+Serialize>(bytes:&[u8])->Result<T>{
    if bytes.is_empty()||bytes.len()>LIMIT{return Err(refused());}let value=serde_json::from_slice(bytes)?;
    if bounded(&value)?!=bytes{return Err(refused());}Ok(value)
}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::proxy) struct Request{schema:u32,nonce:[u8;32],facts:Facts}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::proxy) struct Response{schema:u32,nonce:[u8;32],request:[u8;32],facts:Facts}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Finish{schema:u32,nonce:[u8;32],request:[u8;32],response:[u8;32]}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Closed{schema:u32,nonce:[u8;32],finish:[u8;32]}
impl Request{
    #[cfg(test)]pub(in crate::proxy) fn fixture_response(&self)->Result<Response>{self.respond(self.facts.clone())}
    pub(in crate::proxy) fn new(facts:Facts)->Result<Self>{
        facts.check()?;let mut nonce=[0;32];crate::fill_random(&mut nonce);if nonce==[0;32]{return Err(refused());}Ok(Self{schema:1,nonce,facts})
    }
    pub(in crate::proxy) fn parse(bytes:&[u8])->Result<Self>{let value:Self=parse(bytes)?;value.bytes()?;Ok(value)}
    pub(in crate::proxy) fn bytes(&self)->Result<Vec<u8>>{
        if self.schema!=1||self.nonce==[0;32]{return Err(refused());}self.facts.check()?;bounded(self)
    }
    pub(in crate::proxy) fn respond(&self,observed:Facts)->Result<Response>{
        observed.check()?;if observed!=self.facts{return Err(refused());}
        Ok(Response{schema:1,nonce:self.nonce,request:hash(&self.bytes()?),facts:observed})
    }
    pub(in crate::proxy) fn response(&self,bytes:&[u8])->Result<Response>{
        let response:Response=parse(bytes)?;
        if response.bytes()?!=self.respond(response.facts.clone())?.bytes()?{return Err(refused());}Ok(response)
    }
    pub(in crate::proxy) fn finish(&self,response:&Response)->Result<Vec<u8>>{
        self.response(&response.bytes()?)?;
        bounded(&Finish{schema:1,nonce:self.nonce,request:hash(&self.bytes()?),response:hash(&response.bytes()?)})
    }
    pub(in crate::proxy) fn check_finish(&self,response:&Response,bytes:&[u8])->Result<()>{
        let value:Finish=parse(bytes)?;if bounded(&value)?!=self.finish(response)?{return Err(refused());}Ok(())
    }
    pub(in crate::proxy) fn closed(&self,response:&Response,finish:&[u8])->Result<Vec<u8>>{
        self.check_finish(response,finish)?;bounded(&Closed{schema:1,nonce:self.nonce,finish:hash(finish)})
    }
    pub(in crate::proxy) fn check_closed(&self,response:&Response,bytes:&[u8])->Result<()>{
        let value:Closed=parse(bytes)?;
        if bounded(&value)?!=self.closed(response,&self.finish(response)?)?{return Err(refused());}Ok(())
    }
}
impl Response{pub(in crate::proxy) fn bytes(&self)->Result<Vec<u8>>{self.facts.check()?;if self.schema!=1||self.nonce==[0;32]||self.request==[0;32]{return Err(refused());}bounded(self)}}

#[cfg(test)]
mod tests{
    use super::*;
    use serde_json::json;
    fn facts()->Facts{Facts{operation:uuid::Uuid::from_bytes([5;16]),predecessor:[1;32],successor:[2;32],admission:[3;32],staged:[4;32],handoff:[5;32],executable:[6;32],context:[7;32],ledger:[8;32]}}
    #[test]fn macos_release_exchange_wire_exact_four_message_round_trip(){
        let request=Request::new(facts()).unwrap();let incoming=Request::parse(&request.bytes().unwrap()).unwrap();let response=incoming.respond(facts()).unwrap();
        let accepted=request.response(&response.bytes().unwrap()).unwrap();let finish=request.finish(&accepted).unwrap();incoming.check_finish(&response,&finish).unwrap();
        let closed=incoming.closed(&response,&finish).unwrap();request.check_closed(&accepted,&closed).unwrap();assert!(request.check_closed(&accepted,&finish).is_err());
        assert!(Request::parse(&response.bytes().unwrap()).is_err());assert!(request.response(&finish).is_err());
    }
    #[test]fn macos_release_exchange_wire_nonce_and_complete_facts_prevent_replay(){
        let first=Request::new(facts()).unwrap();let second=Request::new(facts()).unwrap();let response=first.respond(facts()).unwrap();
        assert!(second.response(&response.bytes().unwrap()).is_err());assert!(second.check_finish(&response,&first.finish(&response).unwrap()).is_err());
        for field in ["operation","predecessor","successor","admission","staged","handoff","executable","context","ledger"]{
            let mut changed=serde_json::to_value(facts()).unwrap();changed[field]=if field=="operation"{json!(uuid::Uuid::new_v4())}else{json!([9;32].to_vec())};
            assert!(first.respond(serde_json::from_value(changed).unwrap()).is_err(),"EXCHANGE_FACT_REQUIRED:{field}");
        }
    }
    #[test]fn macos_release_exchange_wire_refuses_invalid_shapes_bounds_and_noncanonical_data(){
        let request=Request::new(facts()).unwrap();let raw=request.bytes().unwrap();
        for bytes in [Vec::new(),b"\x89PNG\r\n".to_vec(),b"null".to_vec(),vec![b'x';LIMIT+1],serde_json::to_vec_pretty(&serde_json::from_slice::<serde_json::Value>(&raw).unwrap()).unwrap()]{assert!(Request::parse(&bytes).is_err());}
        for(field,value)in[("schema",json!(true)),("nonce",json!([0;32].to_vec())),("nonce",json!({"image":"synthetic"})),("facts",json!(null)),("unknown",json!(true))]{
            let mut value_wire=serde_json::to_value(&request).unwrap();value_wire[field]=value;assert!(Request::parse(&serde_json::to_vec(&value_wire).unwrap()).is_err());
        }
        let duplicate=String::from_utf8(raw).unwrap().replacen('{',"{\"schema\":1,",1);assert!(Request::parse(duplicate.as_bytes()).is_err());
        let mut invalid=facts();invalid.operation=uuid::Uuid::nil();assert!(Request::new(invalid).is_err());
        let mut invalid=facts();invalid.successor=invalid.predecessor;assert!(Request::new(invalid).is_err());
        let mut invalid=facts();invalid.ledger=[0;32];assert!(Request::new(invalid).is_err());
    }
    #[test]fn macos_release_exchange_wire_finish_binds_both_original_messages(){
        let request=Request::new(facts()).unwrap();let response=request.respond(facts()).unwrap();let finish=request.finish(&response).unwrap();
        for(field,value)in[("schema",json!(2)),("nonce",json!([9;32].to_vec())),("request",json!([9;32].to_vec())),("response",json!([9;32].to_vec())),("unknown",json!(true))]{
            let mut changed:serde_json::Value=serde_json::from_slice(&finish).unwrap();changed[field]=value;
            assert!(request.check_finish(&response,&serde_json::to_vec(&changed).unwrap()).is_err());
        }
    }
    #[test]fn macos_release_exchange_channel_keeps_child_until_finish_and_requires_final_eof(){
        use crate::proxy::service_check::Channel;
        let(mut parent,child)=Channel::pair().unwrap();let deadline=Instant::now()+std::time::Duration::from_secs(3);
        let guard=move||->Result<()>{if Instant::now()>=deadline{Err(refused())}else{Ok(())}};
        let worker=std::thread::spawn(move||{
            let mut child=Channel::fixture(child).unwrap();let request=Request::parse(&child.receive_frame(&guard).unwrap()).unwrap();let response=request.respond(facts()).unwrap();
            child.send_frame(&response.bytes().unwrap(),&guard).unwrap();let finish=child.receive(&guard).unwrap();request.check_finish(&response,&finish).unwrap();
            child.send(&request.closed(&response,&finish).unwrap(),&guard).unwrap();child.close().unwrap();
        });
        let request=Request::new(facts()).unwrap();parent.send_frame(&request.bytes().unwrap(),&guard).unwrap();let response=request.response(&parent.receive_frame(&guard).unwrap()).unwrap();
        parent.send(&request.finish(&response).unwrap(),&guard).unwrap();request.check_closed(&response,&parent.receive(&guard).unwrap()).unwrap();parent.close().unwrap();worker.join().unwrap();
    }
    #[test]fn macos_release_exchange_wire_closed_rejects_replay_shape_and_message_substitution(){
        let request=Request::new(facts()).unwrap();let response=request.respond(facts()).unwrap();let finish=request.finish(&response).unwrap();let closed=request.closed(&response,&finish).unwrap();
        for(field,value)in[("schema",json!(2)),("nonce",json!([9;32].to_vec())),("finish",json!([9;32].to_vec())),("finish",json!({"image":"synthetic"})),("unknown",json!(true))]{
            let mut changed:serde_json::Value=serde_json::from_slice(&closed).unwrap();changed[field]=value;assert!(request.check_closed(&response,&serde_json::to_vec(&changed).unwrap()).is_err());
        }
        for bad in [request.bytes().unwrap(),response.bytes().unwrap(),finish,vec![b'x';LIMIT+1],b"null".to_vec()]{assert!(request.check_closed(&response,&bad).is_err());}
        let other=Request::new(facts()).unwrap();assert!(other.check_closed(&other.respond(facts()).unwrap(),&closed).is_err());
    }
}
