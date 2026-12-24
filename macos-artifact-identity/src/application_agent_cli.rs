//! This role inspects one selected Agent before the containing App is built.
use super::*;
use milvago_macos_artifact_identity::prepare_application_agent_pins;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Part{bytes:u64,sha256:String}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Capture{artifact:String,executable:Part}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Agent{artifact:String,executable:Part,build_input:Capture}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input{schema:u32,role:String,edition:String,team_id:String,release:String,source_sha256:String,architecture:String,
    native_freeze_sha256:String,reservation_sha256:String,claim_sha256:String,agent:Agent}
fn digest(value:&str)->bool{value.len()==64&&value.bytes().all(|v|v.is_ascii_digit()||(b'a'..=b'f').contains(&v))&&value.bytes().any(|v|v!=b'0')}
fn paths(before:&str,after:&str,binary:&str)->Result<(),Error>{
    if before==after{return Err(Error::Expected);}
    for path in [before,after]{
        if !path.starts_with('/')||path.len()>1023||!path.bytes().all(|v|(32..=126).contains(&v)){return Err(Error::Expected);}
        let parts:Vec<_>=path.split('/').skip(1).collect();
        if parts.is_empty()||parts.iter().any(|p|p.is_empty()||matches!(*p,"."|".."))||parts[..parts.len()-1].iter().any(|p|p.ends_with(".app"))
            ||parts.last().copied()!=Some(binary){return Err(Error::Expected);}
    }Ok(())
}
fn prepare(bytes:&[u8])->Result<(Input,ExpectedAgent,ExpectedUnsignedAgent),Error>{
    if bytes.is_empty()||bytes.len()>16384{return Err(Error::Expected);}
    let value:Input=serde_json::from_slice(bytes).map_err(|_|Error::Expected)?;
    if value.schema!=1||value.role!="application-agent-pins"||![&value.native_freeze_sha256,&value.reservation_sha256,&value.claim_sha256].into_iter().all(|v|digest(v)){return Err(Error::Expected);}
    let ed=edition(&value.edition)?;let architecture=Architecture::parse(&value.architecture)?;
    let binary=if ed==Edition::Community{"milvago-browser-agent"}else{"milvago-commercial-bridge"};
    paths(&value.agent.build_input.artifact,&value.agent.artifact,binary)?;
    let expected=ExpectedAgent::new(ed,&value.team_id,&value.release,&value.source_sha256,binary,true,&[architecture],value.agent.executable.bytes,&value.agent.executable.sha256)?;
    let unsigned=ExpectedUnsignedAgent::new(value.agent.build_input.executable.bytes,&value.agent.build_input.executable.sha256)?;
    if unsigned.bytes()>=value.agent.executable.bytes{return Err(Error::Expected);}Ok((value,expected,unsigned))
}
pub(super) fn execute(bytes:&[u8])->Result<serde_json::Value,Error>{
    let(value,expected,unsigned)=prepare(bytes)?;
    let observed=inspect_build(&expected,&unsigned,Path::new(&value.agent.build_input.artifact),Path::new(&value.agent.artifact))?;
    let input=prepare_application_agent_pins(&observed)?;let pins=input.pins();let frame=pins.encoded();
    // These bindings were declared by the coordinator. Inspecting code bytes
    // does not authenticate a reservation, claim, compiler or signer operation.
    Ok(json!({"status":"measured_application_agent_pin_input","schema":1,"kind":"containing-app-agent-pin-input",
        "edition":value.edition,"team_id":value.team_id,"release":value.release,"source_sha256":value.source_sha256,"target":pins.architecture().target(),
        "native_freeze_sha256":value.native_freeze_sha256,"reservation_sha256":value.reservation_sha256,"claim_sha256":value.claim_sha256,
        "agent":{"bytes":input.signed_agent().bytes(),"sha256":hex(input.signed_agent().sha256()),"cdhash":hex(pins.agent_cdhash())},
        "unsigned_agent":{"bytes":input.unsigned_agent().bytes(),"sha256":hex(input.unsigned_agent().sha256())},
        "section":{"bytes":frame.len(),"hex":hex(frame)},
        "source_provenance_verified":false,"signer_operation_observed":false,"signing_authorized":false,"reservation_authenticated":false,"claim_authenticated":false,"installable":false,"native_agent_runtime_qualified":false}))
}

#[cfg(test)]
mod tests{
    use super::*;
    fn valid()->serde_json::Value{json!({"schema":1,"role":"application-agent-pins","edition":"community","team_id":"AAAAAAAAAA","release":"9.99.1","source_sha256":"11".repeat(32),"architecture":"aarch64-apple-darwin","native_freeze_sha256":"44".repeat(32),"reservation_sha256":"55".repeat(32),"claim_sha256":"66".repeat(32),"agent":{"artifact":"/signed/milvago-browser-agent","executable":{"bytes":16384,"sha256":"22".repeat(32)},"build_input":{"artifact":"/unsigned/milvago-browser-agent","executable":{"bytes":8192,"sha256":"33".repeat(32)}}}})}
    #[test]fn application_agent_cli_accepts_thin_both_editions_and_targets(){
        for ed in ["community","commercial"]{for arch in ["aarch64-apple-darwin","x86_64-apple-darwin"]{
            let mut v=valid();v["edition"]=ed.into();v["architecture"]=arch.into();if ed=="commercial"{v["agent"]["artifact"]="/signed/milvago-commercial-bridge".into();v["agent"]["build_input"]["artifact"]="/unsigned/milvago-commercial-bridge".into();}
            let raw=serde_json::to_vec(&v).unwrap();let(_,_,unsigned)=prepare(&raw).unwrap();assert_eq!(unsigned.bytes(),8192);
            #[cfg(not(target_os="macos"))]
            assert!(matches!(execute(&raw),Err(Error::Unavailable)));
        }}
    }
    #[test]fn application_agent_cli_refuses_unknown_duplicate_binary_and_type_inputs(){
        let v=serde_json::to_vec(&valid()).unwrap();let text=String::from_utf8(v.clone()).unwrap();
        for raw in [b"\x89PNG\r\n".to_vec(),vec![b'x';16385],text.replacen("{","{\"uid\":0,",1).into_bytes(),text.replacen("{","{\"schema\":1,",1).into_bytes()]{assert!(prepare(&raw).is_err());}
        for field in ["native_freeze_sha256","claim_sha256","reservation_sha256"]{for bad in [json!(null),json!(7),json!("00".repeat(32)),json!("X".repeat(64))]{let mut v=valid();v[field]=bad;assert!(prepare(&serde_json::to_vec(&v).unwrap()).is_err());}}
    }
    #[test]fn application_agent_cli_refuses_alias_paths_missing_build_and_unselected_architecture(){
        for path in ["/signed/milvago-browser-agent","/unsigned/../milvago-browser-agent","/unsigned/a.app/milvago-browser-agent","/unsigned//milvago-browser-agent","/unsigned/other"]{let mut v=valid();v["agent"]["build_input"]["artifact"]=path.into();assert!(prepare(&serde_json::to_vec(&v).unwrap()).is_err());}
        for bad in [json!(null),json!({})]{let mut v=valid();v["agent"]["build_input"]=bad;assert!(prepare(&serde_json::to_vec(&v).unwrap()).is_err());}
        for bad in [json!("all"),json!(["aarch64-apple-darwin","x86_64-apple-darwin"])]{let mut v=valid();v["architecture"]=bad;assert!(prepare(&serde_json::to_vec(&v).unwrap()).is_err());}
    }
}
