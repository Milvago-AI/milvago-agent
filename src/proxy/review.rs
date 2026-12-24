//! Closed private review document. Parsing alone never authenticates a view.
//! Only the native AgentConnection reader can construct the client View below.
use super::{inspection::dlp,transport::IoDeadline};
use serde::{Deserialize,Serialize};
use std::{io,time::{Duration,SystemTime}};

#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Document{schema:u32,id:u32,expires_unix_ms:u64,host:String,reason:String,transformed:bool,texts:Vec<String>}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt{schema:u32,kind:String,id:u32}
pub(super) fn receipt(id:u32)->io::Result<Vec<u8>>{
    if !(1..=i32::MAX as u32).contains(&id){return Err(invalid());}
    serde_json::to_vec(&Receipt{schema:1,kind:"decision_received".into(),id}).map_err(|_|invalid())
}
pub(super) fn check_receipt(bytes:&[u8],id:u32)->io::Result<()>{
    if bytes.is_empty()||bytes.len()>16*1024{return Err(invalid());}
    let value:Receipt=serde_json::from_slice(bytes).map_err(|_|invalid())?;
    if value.schema!=1||value.kind!="decision_received"||value.id!=id||!(1..=i32::MAX as u32).contains(&id){return Err(invalid());}Ok(())
}
fn invalid()->io::Error{io::ErrorKind::InvalidData.into()}
fn fresh(deadline:IoDeadline)->io::Result<()>{deadline.remaining().map(|_|()).map_err(|_|io::Error::from(io::ErrorKind::TimedOut))}
fn validate(document:&Document)->io::Result<()>{
    if document.host.is_empty()||document.host.len()>253||document.schema!=1||!(1..=i32::MAX as u32).contains(&document.id)||document.reason.len()>dlp::MAX_TEXT
        ||document.texts.len()>dlp::MAX_LARGE_UNIT_VALUES||document.texts.iter().try_fold(0usize,|total,value|total.checked_add(value.len())).is_none_or(|total|total>dlp::MAX_LARGE_UNIT_TEXT){return Err(invalid());}
    // The displayed host is the exact qualified route host, never a URL/label.
    let scope=super::custody::Scope::new([document.host.clone()]).map_err(|_|invalid())?;
    let raw=format!("POST / HTTP/1.1\r\nHost: {}\r\nContent-Length: 0\r\n\r\n",document.host).into_bytes();
    let request=super::custody::Request::parse(&scope,&document.host,raw).map_err(|_|invalid())?;
    if request.host()!=document.host{return Err(invalid());}Ok(())
}
fn expiry(document:&Document,original:IoDeadline)->io::Result<IoDeadline>{
    let wall=SystemTime::UNIX_EPOCH.checked_add(Duration::from_millis(document.expires_unix_ms)).ok_or_else(invalid)?;
    // Cap first, so an unreasonably distant wire time cannot renew this channel.
    let wall=wall.min(original.wall());
    let cap=IoDeadline::new(original.monotonic(),wall).map_err(|_|invalid())?;
    let deadline=original.capped(cap);fresh(deadline)?;Ok(deadline)
}
fn decode(bytes:&[u8],original:IoDeadline)->io::Result<(Document,IoDeadline)>{
    fresh(original)?;
    if bytes.is_empty()||bytes.len()>super::private_ipc::MAX_REVIEW_FRAME{return Err(invalid());}
    let document:Document=serde_json::from_slice(bytes).map_err(|_|invalid())?;validate(&document)?;
    let deadline=expiry(&document,original)?;fresh(deadline)?;Ok((document,deadline))
}
fn encode(id:u32,preview:&super::inspection::ReviewPreview,reason:&str,transformed:bool,deadline:IoDeadline)->io::Result<Vec<u8>>{
    fresh(deadline)?;
    let millis=deadline.wall().duration_since(SystemTime::UNIX_EPOCH).map_err(|_|invalid())?.as_millis();
    let document=Document{schema:1,id,expires_unix_ms:u64::try_from(millis).map_err(|_|invalid())?,host:preview.host().into(),reason:reason.into(),transformed,texts:preview.texts().to_vec()};
    validate(&document)?;
    let bytes=serde_json::to_vec(&document).map_err(|_|invalid())?;
    if bytes.len()>super::private_ipc::MAX_REVIEW_FRAME{return Err(invalid());}fresh(deadline)?;Ok(bytes)
}

#[cfg(target_os="macos")]
pub(super) struct View{document:Document,connection:super::private_ipc::AgentConnection,deadline:IoDeadline}
#[cfg(target_os="macos")]
impl View{
    pub(super) fn read(mut connection:super::private_ipc::AgentConnection)->io::Result<Self>{
        let bytes=connection.read_view()?;let(document,deadline)=decode(&bytes,connection.deadline())?;
        connection.restrict(deadline)?;Ok(Self{document,connection,deadline})
    }
    pub(super) fn into_parts(self)->(u32,IoDeadline,super::private_ipc::AgentConnection,Display){
        (self.document.id,self.deadline,self.connection,Display(self.document))
    }
}

/// Read-only display data carried with its one-use native decision object.
/// Never render these strings as HTML, markup, commands or attributed text.
#[cfg(target_os="macos")]
pub(super) struct Display(Document);
#[cfg(target_os="macos")]
impl Display{
    pub(super) fn host(&self)->&str{&self.0.host}
    pub(super) fn reason(&self)->&str{&self.0.reason}
    pub(super) fn transformed(&self)->bool{self.0.transformed}
    pub(super) fn texts(&self)->&[String]{&self.0.texts}
}

#[cfg(target_os="macos")]
pub(super) fn publish(id:u32,pending:&super::mach::native::PendingReview,connection:&mut super::private_ipc::ReviewConnection)->io::Result<()>{
    let deadline=pending.io_deadline();connection.restrict(deadline)?;
    let preview=pending.preview().map_err(|_|invalid())?;
    let bytes=encode(id,preview,pending.reason(),pending.transformed(),deadline)?;
    connection.write_view(&bytes)?;fresh(deadline)
}

#[cfg(test)]
mod tests{
    use super::*;
    use serde_json::{json,Value};
    use std::time::Instant;
    fn clock()->IoDeadline{IoDeadline::new(Instant::now()+Duration::from_secs(5),SystemTime::now()+Duration::from_secs(4)).unwrap()}
    fn document()->Value{json!({"schema":1,"id":7,"expires_unix_ms":(SystemTime::now()+Duration::from_secs(3)).duration_since(SystemTime::UNIX_EPOCH).unwrap().as_millis() as u64,"host":"ai.example.invalid","reason":"Synthetic confirmation","transformed":false,"texts":["synthetic"]})}
    fn wire(document:&Value)->Vec<u8>{serde_json::to_vec(document).unwrap()}
    fn rejects(document:&Value){assert!(decode(&wire(document),clock()).is_err());}
    #[test]
    fn proxy_review_receipt_binds_the_same_id_without_claiming_upstream_delivery(){
        let bytes=receipt(73).unwrap();check_receipt(&bytes,73).unwrap();assert!(check_receipt(&bytes,74).is_err());
        let value:Value=serde_json::from_slice(&bytes).unwrap();assert_eq!(value["kind"],"decision_received");assert!(value.get("sent").is_none());assert!(receipt(0).is_err());
    }
    #[test]
    fn proxy_review_receipt_refuses_extra_duplicate_wrong_kind_and_malformed_data(){
        for bytes in [br#"{"schema":1,"kind":"sent","id":7}"#.as_slice(),br#"{"schema":1,"kind":"decision_received","id":7,"pid":42}"#,br#"{"schema":1,"kind":"decision_received","id":7,"id":7}"#,br#"{"schema":1,"kind":"decision_received","id":"7"}"#,b"{}{}",b"null"]{assert!(check_receipt(bytes,7).is_err());}
        assert!(check_receipt(&vec![b' ';16*1024+1],7).is_err());
    }
    #[test]
    fn proxy_review_document_keeps_every_literal_text_and_bounds_original_clocks(){
        let mut value=document();value["texts"]=json!(["<tag>\n\"value\"","é\u{0}",""]);
        let original=clock();let(doc,deadline)=decode(&wire(&value),original).unwrap();
        assert_eq!(doc.texts,["<tag>\n\"value\"","é\0",""]);assert_eq!(doc.id,7);assert!(!doc.transformed);
        assert_eq!(deadline.monotonic(),original.monotonic());assert!(deadline.wall()<=original.wall());
    }
    #[test]
    fn proxy_review_document_refuses_unknown_duplicate_missing_and_non_object_fields(){
        let mut extra=document();extra["pid"]=json!(42);rejects(&extra);
        for key in ["schema","id","expires_unix_ms","host","reason","transformed","texts"]{let mut missing=document();missing.as_object_mut().unwrap().remove(key);rejects(&missing);}
        let bytes=wire(&document());let duplicated=format!("{{\"id\":7,{}",std::str::from_utf8(&bytes[1..]).unwrap());assert!(decode(duplicated.as_bytes(),clock()).is_err());
        for bytes in [b"null".as_slice(),b"[]",b"{}{}",b"{\"host\":\"\xff\"}"]{assert!(decode(bytes,clock()).is_err());}
    }
    #[test]
    fn proxy_review_document_refuses_images_objects_arrays_and_numbers_as_text(){
        for value in [Value::Null,json!({"image":"synthetic"}),json!(["nested"]),json!(42),json!(true)]{
            let mut invalid=document();invalid["texts"]=json!([value]);rejects(&invalid);
        }
        for (key,value) in [("host",json!({"image":"synthetic"})),("reason",json!([])),("id",json!("7")),("transformed",json!(1)),("expires_unix_ms",json!(-1))]{let mut invalid=document();invalid[key]=value;rejects(&invalid);}
    }
    #[test]
    fn proxy_review_document_refuses_noncanonical_hosts_and_invalid_ids(){
        for host in ["", "AI.EXAMPLE.INVALID", "https://ai.example.invalid", "ai.example.invalid/path", "ai.example.invalid:443", "ai.example.invalid\r\nOther: value"]{let mut invalid=document();invalid["host"]=json!(host);rejects(&invalid);}
        for id in [0,i32::MAX as u64+1,u64::MAX]{let mut invalid=document();invalid["id"]=json!(id);rejects(&invalid);}
        let mut invalid=document();invalid["schema"]=json!(2);rejects(&invalid);
    }
    #[test]
    fn proxy_review_document_refuses_oversize_units_values_messages_and_wire(){
        for (key,value) in [("texts",json!(["x".repeat(dlp::MAX_LARGE_UNIT_TEXT+1)])),("texts",json!(vec!["";dlp::MAX_LARGE_UNIT_VALUES+1])),("reason",json!("x".repeat(dlp::MAX_TEXT+1)))]{let mut invalid=document();invalid[key]=value;rejects(&invalid);}
        assert!(decode(&vec![b' ';super::super::private_ipc::MAX_REVIEW_FRAME+1],clock()).is_err());
    }
    #[test]
    fn proxy_review_document_accepts_complete_maximum_escaped_unit_without_truncation(){
        let mut value=document();let text="\0".repeat(dlp::MAX_LARGE_UNIT_TEXT);value["texts"]=json!([text]);value["reason"]=json!("\0".repeat(dlp::MAX_TEXT));
        let bytes=wire(&value);assert!(bytes.len()>dlp::MAX_LARGE_UNIT_TEXT*6);assert!(bytes.len()<super::super::private_ipc::MAX_REVIEW_FRAME);
        let(doc,_)=decode(&bytes,clock()).unwrap();assert_eq!(doc.texts[0],text);assert_eq!(doc.reason.len(),dlp::MAX_TEXT);
        let mut value=document();value["texts"]=json!(vec!["";dlp::MAX_LARGE_UNIT_VALUES]);assert_eq!(decode(&wire(&value),clock()).unwrap().0.texts.len(),dlp::MAX_LARGE_UNIT_VALUES);
    }
    #[test]
    fn proxy_review_document_refuses_expired_utc_and_never_renews_a_channel(){
        let mut old=document();old["expires_unix_ms"]=json!(0);rejects(&old);
        let original=clock();let mut future=document();future["expires_unix_ms"]=json!(u64::MAX);
        let(_,deadline)=decode(&wire(&future),original).unwrap();assert_eq!(deadline,original);
        let wall=SystemTime::now()+Duration::from_millis(20);let original=IoDeadline::new(Instant::now()+Duration::from_secs(5),wall).unwrap();std::thread::sleep(Duration::from_millis(30));assert!(decode(&wire(&document()),original).is_err());
    }
    #[test]
    fn proxy_review_encoder_uses_real_inspection_preview_and_final_bytes(){
        use super::super::{custody::{Context,Request,Scope},inspection::{self,Field,JsonRoute,Schema,Snapshot}};
        use dlp::*;use std::collections::BTreeMap;
        let context=Context::new([1;32],[2;32],[3;32],"uid:501".into(),[4;32],[5;32],1,1).unwrap();
        let mut rule=Rule{application:None,id:"synthetic.rule".into(),revision:1,name:"Synthetic".into(),mode:Mode::Active,priority:1,condition:Expr::True,scope:Expr::True,consequence:Effect::Replace{value:"original".into(),replacement:"final".into(),ignore_case:false,whole_word:false},review:true,message:String::new()};
        rule.condition=Expr::Contains{field:"prompt".into(),value:"original".into(),ignore_case:false,whole_word:false};
        let policy=Policy{schema_version:1,domain:Domain::Endpoint,inspection:true,native_inspection:false,journal:false,detectors:vec![],rules:vec![rule]};
        let facts=BTreeMap::from([("channel".into(),"browser".into()),("tool".into(),"safari".into()),("provider".into(),"synthetic".into())]);
        let snapshot=Snapshot::new(context,policy,facts).unwrap();let host="ai.example.invalid";
        let route=JsonRoute::new("synthetic".into(),host.into(),"POST".into(),"/send".into(),Schema::Object(vec![Field{name:"prompt".into(),required:true,schema:Schema::Text}])).unwrap();
        let body=br#"{"prompt":"original"}"#;let mut raw=format!("POST /send HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",body.len()).into_bytes();raw.extend_from_slice(body);
        let request=Request::parse(&Scope::new([host.into()]).unwrap(),host,raw).unwrap();let deadline=clock();
        let inspection=inspection::inspect_json(request,&snapshot,&route,deadline.monotonic()).unwrap();
        let bytes=encode(19,inspection.review_preview().unwrap(),inspection.reason(),inspection.transformed(),deadline).unwrap();
        let(doc,_)=decode(&bytes,deadline).unwrap();assert_eq!(doc.id,19);assert_eq!(doc.texts,["final"]);assert!(doc.transformed);assert!(!std::str::from_utf8(&bytes).unwrap().contains("original"));
    }
}
