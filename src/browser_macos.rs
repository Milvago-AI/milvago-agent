//! Safari's browser-only adapter. Application proxy activation is independent.
use milvago_macos_browser_ipc as transport;
use serde::{Deserialize, de::{self, MapAccess, SeqAccess, Visitor}};
use serde_json::{Map, Value, json};
use std::{fmt, path::{Path, PathBuf}, sync::Arc};

const PROFILE_LIMIT: usize = 16 * 1024;
const TOOL: &str = "safari";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    schema: u32, edition: String, release: String, team_id: String,
    agent_uid: u32, agent_cdhashes: Vec<String>, safari_cdhashes: Vec<String>,
}
struct Pins { uid: u32, service: String, client_requirement: String }
fn hashes(values: &mut [String]) -> crate::Result<()> {
    if !(1..=4).contains(&values.len()) || values.iter().any(|s| s.len()!=40 || s==&"0".repeat(40)
        || !s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))) {
        return Err("invalid browser role hashes".into());
    }
    values.sort();
    if values.windows(2).any(|pair| pair[0]==pair[1]) { return Err("duplicate browser role hash".into()); }
    Ok(())
}
fn requirement(team: &str, role: &str, values: &[String]) -> String {
    let alternatives=values.iter().map(|hash|format!("cdhash H\"{hash}\"")).collect::<Vec<_>>().join(" or ");
    format!("(anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = \"{team}\" and identifier \"{role}\") and ({alternatives})")
}
#[cfg(test)]
fn pins(bytes: &[u8], edition: &str, release: &str) -> crate::Result<Pins> {
    if bytes.is_empty() || bytes.len()>PROFILE_LIMIT || !matches!(edition,"community"|"commercial") { return Err("invalid browser authority".into()); }
    profile_pins(serde_json::from_slice(bytes)?,edition,release)
}
fn profile_pins(mut profile:Profile,edition:&str,release:&str)->crate::Result<Pins>{
    if !matches!(edition,"community"|"commercial"){return Err("invalid browser authority".into());}
    if profile.schema!=1 || profile.edition!=edition || profile.release!=release || profile.agent_uid==0 || profile.agent_uid==u32::MAX
        || profile.team_id.len()!=10 || !profile.team_id.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit()) {
        return Err("browser authority does not match this installation".into());
    }
    hashes(&mut profile.agent_cdhashes)?;hashes(&mut profile.safari_cdhashes)?;
    let group=format!("{}.ai.milvago.{edition}.browser",profile.team_id);
    let client_requirement=requirement(&profile.team_id,&format!("ai.milvago.{edition}.safari-extension"),&profile.safari_cdhashes);
    Ok(Pins{uid:profile.agent_uid,service:format!("{group}.requests"),client_requirement})
}

#[cfg(unix)]
struct InstalledAuthority{application:Vec<u8>,runtime:Vec<u8>,uid:u32,gid:u32}
#[cfg(unix)]
impl InstalledAuthority{
    fn decode(application:Vec<u8>,runtime:Vec<u8>,edition:&str,release:&str,
        architecture:milvago_macos_artifact_identity::Architecture,uid:u32,gid:u32)->crate::Result<(Self,Pins)>{
        use milvago_macos_artifact_identity::{ApplicationOperationalInput,Edition,APPLICATION_EXPECTED_BYTES};
        use sha2::{Digest,Sha256};
        if application.len()!=APPLICATION_EXPECTED_BYTES||runtime.is_empty()||runtime.len()>PROFILE_LIMIT{return Err("invalid installed browser identity".into());}
        let input=ApplicationOperationalInput::from_bytes(&application).map_err(|_|"invalid installed browser identity")?;
        let selected=match edition{"community"=>Edition::Community,"commercial"=>Edition::Commercial,_=>return Err("invalid browser edition".into())};
        let role=input.browser_pins(selected,release,architecture).map_err(|_|"browser identity context changed")?;
        let digest:[u8;32]=Sha256::digest(&runtime).into();
        if input.service_uid()!=uid||input.service_gid()!=gid||input.runtime_sha256()!=&digest{return Err("browser installation binding changed".into());}
        let hex=|hash:&[u8;20]|hash.iter().map(|byte|format!("{byte:02x}")).collect::<String>();
        let profile=Profile{schema:1,edition:edition.into(),release:release.into(),team_id:role.team_id().into(),agent_uid:uid,
            agent_cdhashes:role.agent_cdhashes().iter().map(hex).collect(),safari_cdhashes:vec![hex(role.safari_cdhash())]};
        let pins=profile_pins(profile,edition,release)?;
        Ok((Self{application,runtime,uid,gid},pins))
    }
    fn check(&self,application:&[u8],runtime:&[u8],uid:u32,gid:u32)->crate::Result<()>{
        if self.uid!=uid||self.gid!=gid||self.application!=application||self.runtime!=runtime{return Err("browser installation identity changed".into());}Ok(())
    }
}

#[cfg(unix)]
fn installed_bytes(mut read:impl FnMut(&str,usize)->crate::Result<Vec<u8>>)->crate::Result<(Vec<u8>,Vec<u8>)>{
    use milvago_macos_artifact_identity::APPLICATION_EXPECTED_BYTES;
    let application=read("application-runtime.expected",APPLICATION_EXPECTED_BYTES)?;
    let runtime=read("runtime.json",PROFILE_LIMIT)?;
    // Keep a single generation across the two independently protected files.
    if read("application-runtime.expected",APPLICATION_EXPECTED_BYTES)?!=application{return Err("browser installation changed while reading".into());}
    Ok((application,runtime))
}

#[cfg(target_os="macos")]
fn installed_root_bytes(root:&Path)->crate::Result<(Vec<u8>,Vec<u8>)>{
    // Browser identity comes from the Root installer, independently of native
    // proxy policy, TLS activation, or a provider-retirement decision.
    installed_bytes(|name,limit|Ok(crate::protected_unix::read_regular(&root.join(name),0,limit)?))
}

// Reject duplicate object keys at every depth before interpreting an operation.
// serde_json's default recursion limit and the transport byte cap still apply.
struct Unique(Value);
impl<'de> Deserialize<'de> for Unique {
    fn deserialize<D:serde::Deserializer<'de>>(decoder:D)->Result<Self,D::Error>{
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value=Unique;
            fn expecting(&self,f:&mut fmt::Formatter<'_>)->fmt::Result{f.write_str("unambiguous JSON")}
            fn visit_bool<E:de::Error>(self,v:bool)->Result<Unique,E>{Ok(Unique(v.into()))}
            fn visit_i64<E:de::Error>(self,v:i64)->Result<Unique,E>{Ok(Unique(v.into()))}
            fn visit_u64<E:de::Error>(self,v:u64)->Result<Unique,E>{Ok(Unique(v.into()))}
            fn visit_f64<E:de::Error>(self,v:f64)->Result<Unique,E>{serde_json::Number::from_f64(v).map(|v|Unique(Value::Number(v))).ok_or_else(||E::custom("invalid number"))}
            fn visit_str<E:de::Error>(self,v:&str)->Result<Unique,E>{Ok(Unique(v.into()))}
            fn visit_string<E:de::Error>(self,v:String)->Result<Unique,E>{Ok(Unique(v.into()))}
            fn visit_unit<E:de::Error>(self)->Result<Unique,E>{Ok(Unique(Value::Null))}
            fn visit_seq<A:SeqAccess<'de>>(self,mut seq:A)->Result<Unique,A::Error>{
                let mut out=Vec::new();while let Some(Unique(v))=seq.next_element()?{if out.len()>=2048{return Err(de::Error::custom("array bound"));}out.push(v);}Ok(Unique(out.into()))
            }
            fn visit_map<A:MapAccess<'de>>(self,mut map:A)->Result<Unique,A::Error>{
                let mut out=Map::new();while let Some((k,Unique(v)))=map.next_entry::<String,Unique>()?{
                    if out.len()>=256 || out.contains_key(&k){return Err(de::Error::custom("object fields refused"));}out.insert(k,v);
                }Ok(Unique(out.into()))
            }
        }
        decoder.deserialize_any(V)
    }
}

fn prepare(data:&[u8],uid:u32,user:Option<String>)->crate::Result<Value>{
    if uid==0 || uid==u32::MAX || data.is_empty() || data.len()>transport::MAX_FRAME { return Err("browser request refused".into()); }
    let Unique(mut request)=serde_json::from_slice(data)?;
    let object=request.as_object_mut().ok_or("browser object required")?;
    let op=object.get("op").and_then(Value::as_str).ok_or("browser operation required")?;
    let allowed:&[&str]=match op {
        "health"|"status"|"browser_context"|"policy_v2"|"policy_v3"=>&["op","tool","caller"],
        "catalog"=>&["op","tool","caller","browser_authority"],
        "event_receipt"=>&["op","tool","delivery_id","caller","browser_authority"],
        "event_v2"=>&["op","tool","event","delivery_id","caller","browser_authority"],
        "event_complete"=>&["op","tool","delivery_id","completion","caller","browser_authority"],
        "detector_health"=>&["op","tool","batch","caller","browser_authority"],
        // Page control: the decisions are the managed browsers' own, the enforcement is not.
        "safari_inspect" if cfg!(feature="safari-page-control")=>&["op","tool","caller","browser_authority","provider","text","upload","observation","restoration"],
        "safari_submit" if cfg!(feature="safari-page-control")=>&["op","tool","caller","browser_authority","provider","text","upload","event","delivery_id","approval_id"],
        "safari_confirm"|"safari_cancelled" if cfg!(feature="safari-page-control")=>&["op","tool","caller","browser_authority","delivery_id"],
        // Safari cannot claim request custody from an unsupported BlockingResponse
        // API. Enabling inspection needs its own qualified enforcement transport.
        _=>return Err("Safari browser operation unavailable".into()),
    };
    if object.keys().any(|key|!allowed.contains(&key.as_str())){return Err("browser request fields refused".into());}
    if object.get("browser_authority").is_some_and(|value|value.as_str().is_none_or(|value|
        value.len()!=64 || !value.bytes().all(|byte|byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)))) {
        return Err("browser context required".into());
    }
    if op=="event_receipt" && !object.contains_key("delivery_id"){return Err("browser delivery identity required".into());}
    if let Some(id)=object.get("delivery_id"){
        uuid::Uuid::parse_str(id.as_str().ok_or("browser delivery identity required")?)?;
    }
    if op=="event_complete" && (!object.contains_key("delivery_id") || !object.get("completion").is_some_and(Value::is_object)){
        return Err("browser completion identity and object required".into());
    }
    if op=="event_complete" && object["completion"].as_object().is_some_and(|fields|
        fields.contains_key("decision_reason") || fields.contains_key("platform_id")) {
        return Err("Safari request prevention unavailable".into());
    }
    if object.get("tool").is_some_and(|v|v.as_str()!=Some(TOOL)){return Err("different browser refused".into());}
    object.insert("tool".into(),TOOL.into());
    object.insert("caller".into(),json!({"uid":uid,"user":user.unwrap_or_default()}));
    if let Some(event)=object.get_mut("event"){
        let event=event.as_object_mut().ok_or("browser event object required")?;
        if event.get("tool").is_some_and(|v|v.as_str()!=Some(TOOL)) || event.get("source").is_some_and(|v|v.as_str()!=Some("browser")) {
            return Err("different event source refused".into());
        }
        event.insert("tool".into(),TOOL.into());event.insert("source".into(),"browser".into());
    }
    Ok(request)
}

type Current= dyn Fn()->crate::Result<()>+Send+Sync;
struct BrowserHandler { home:PathBuf, current:Arc<Current>, handler:Arc<crate::ipc::Handler> }
// Constructed only for a page operation that passed the Safari adapter.
#[cfg(all(target_os="macos", feature="hybrid-channel", feature="safari-page-control"))]
pub(crate) struct SafariPage<'a>(&'a Value);
#[cfg(all(target_os="macos", feature="hybrid-channel", feature="safari-page-control"))]
impl<'a> SafariPage<'a> {
    pub(crate) fn request(&self)->&Value { self.0 }
}

#[cfg(all(test, target_os="macos", feature="portable-proxy", feature="hybrid-channel", feature="safari-page-control"))]
pub(crate) fn test_safari_page(home:&Path, request:Value)->crate::Result<Value>{
    let adapter=BrowserHandler{home:home.to_owned(),current:Arc::new(||Ok(())),handler:Arc::new(crate::native::native_message)};
    adapter.route(prepare(&serde_json::to_vec(&request)?,501,Some("test".into()))?)
}

impl BrowserHandler {
    fn route(&self,request:Value)->crate::Result<Value>{
        #[cfg(all(target_os="macos", feature="hybrid-channel", feature="safari-page-control"))]
        if matches!(request["op"].as_str(),Some("safari_inspect"|"safari_submit"|"safari_confirm"|"safari_cancelled")){
            return crate::browser_broker::macos::answer_safari(&self.home,SafariPage(&request));
        }
        (self.handler)(&self.home,request)
    }

    fn dispatch(&self,uid:u32,data:&[u8],deadline:&transport::Deadline)->crate::Result<Vec<u8>>{
        deadline.remaining().map_err(|_|"browser deadline expired")?;(self.current)()?;
        // An unknown OS name stays unattributed. The numeric UID remains private
        // quota metadata, never a fabricated global telemetry account.
        #[cfg(target_os="macos")]
        let user=crate::ipc::account_for_browser_uid(uid);
        #[cfg(not(target_os="macos"))]
        let user=None;
        let request=prepare(data,uid,user)?;
        deadline.remaining().map_err(|_|"browser deadline expired")?;(self.current)()?;
        let answer=self.route(request);
        // Even a failed handler may have committed a durable event. Never retry
        // it here or return a success from a withdrawn installation authority.
        deadline.remaining().map_err(|_|"browser deadline expired")?;(self.current)()?;
        let bytes=serde_json::to_vec(&answer?)?;
        if bytes.is_empty() || bytes.len()>transport::MAX_FRAME{return Err("browser answer bound".into());}
        deadline.remaining().map_err(|_|"browser deadline expired")?;(self.current)()?;
        Ok(bytes)
    }
}
impl transport::Handler for BrowserHandler {
    fn request(&self,peer:&transport::Peer,data:&[u8],deadline:&transport::Deadline)->Result<Vec<u8>,transport::Error>{
        self.dispatch(peer.uid(),data,deadline).map_err(|_|transport::Error::Refused)
    }
}

/// Explicit service startup only; loading the feature never installs a service.
/// Signed Safari packaging and OS qualification remain installation responsibilities.
pub fn start_for_service(home:&Path,stop:Arc<std::sync::atomic::AtomicBool>,handler:Arc<crate::ipc::Handler>)->crate::Result<transport::Server>{
    #[cfg(target_os="macos")]
    {
        let edition=crate::extension_update::EDITION;
        let root=Path::new("/Library/Application Support/Milvago").join(edition);
        let (application,runtime)=installed_root_bytes(&root)?;
        let architecture=milvago_macos_artifact_identity::Architecture::parse(match std::env::consts::ARCH{
            "aarch64"=>"aarch64-apple-darwin","x86_64"=>"x86_64-apple-darwin",_=>return Err("Safari Agent architecture unavailable".into()),
        }).map_err(|_|"Safari Agent architecture unavailable")?;
        let uid=unsafe{libc::getuid()};let gid=unsafe{libc::getgid()};
        if uid!=unsafe{libc::geteuid()}||gid!=unsafe{libc::getegid()}{return Err("browser Agent account mismatch".into());}
        let (authority,pins)=InstalledAuthority::decode(application,runtime,edition,env!("CARGO_PKG_VERSION"),architecture,uid,gid)?;
        let _home=crate::protected_unix::verify(home,crate::protected_unix::Leaf::Directory{owner:pins.uid,private:true})?;
        let current:Arc<Current>=Arc::new(move||->crate::Result<()>{
            if stop.load(std::sync::atomic::Ordering::Acquire){return Err("browser service stopped".into());}
            let uid=unsafe{libc::getuid()};let gid=unsafe{libc::getgid()};
            if uid!=unsafe{libc::geteuid()}||gid!=unsafe{libc::getegid()}{return Err("browser Agent account changed".into());}
            let (application,runtime)=installed_root_bytes(&root)?;
            authority.check(&application,&runtime,uid,gid)
        });
        current()?;
        let adapter=BrowserHandler{home:home.to_path_buf(),current,handler};
        transport::Server::start(&pins.service,&pins.client_requirement,Arc::new(adapter)).map_err(|_|"browser IPC unavailable".into())
    }
    #[cfg(not(target_os="macos"))]
    {let _=(home,stop,handler);Err("Safari requires macOS".into())}
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Mutex,atomic::{AtomicBool,AtomicUsize,Ordering}};
    fn profile()->Value{json!({"schema":1,"edition":"community","release":"test-release","team_id":"AAAAAAAAAA","agent_uid":501,
        "agent_cdhashes":["07".repeat(20)],"safari_cdhashes":["08".repeat(20),"09".repeat(20)]})}
    #[cfg(unix)]
    fn installed_frame(edition:&str,cpu:milvago_macos_artifact_identity::Architecture,runtime:&[u8])->Vec<u8>{
        use milvago_macos_artifact_identity::{Edition,ExpectedInstalledApplication,CapturedReviewPart};
        use sha2::{Digest,Sha256};
        let edition=if edition=="community"{Edition::Community}else{Edition::Commercial};
        ExpectedInstalledApplication::new(edition,"AAAAAAAAAA","9.99.1",&"11".repeat(32),cpu,
            [4096,8192,16384].map(|n|CapturedReviewPart::new(n,&"22".repeat(32)).unwrap()),
            [[7;20],[11;20]],[[12;20],[13;20],[10;20]],[7;20]).unwrap()
            .operational_input(501,502,Sha256::digest(runtime).into(),[2;32],[3;32]).unwrap().bytes().to_vec()
    }
    #[cfg(unix)]
    #[test]fn safari_adapter_installed_identity_uses_the_root_application_safari_pin(){
        use milvago_macos_artifact_identity::Architecture;
        let runtime=br#"{"schema":2,"fixture":true}"#;
        for edition in ["community","commercial"]{for cpu in [Architecture::Arm64,Architecture::Intel64]{
            let frame=installed_frame(edition,cpu,runtime);
            let (authority,pins)=InstalledAuthority::decode(frame.clone(),runtime.to_vec(),edition,"9.99.1",cpu,501,502).unwrap();
            assert_eq!(pins.uid,501);assert_eq!(pins.service,format!("AAAAAAAAAA.ai.milvago.{edition}.browser.requests"));
            assert!(pins.client_requirement.contains(&format!("identifier \"ai.milvago.{edition}.safari-extension\"")));
            assert!(pins.client_requirement.contains(&format!("cdhash H\"{}\"","0d".repeat(20))));
            assert!(!pins.client_requirement.contains(&"0c".repeat(20)));assert!(!pins.client_requirement.contains(&"0a".repeat(20)));
            authority.check(&frame,runtime,501,502).unwrap();
        }}
    }
    #[cfg(unix)]
    #[test]fn safari_adapter_installed_identity_refuses_a_different_runtime_digest(){
        use milvago_macos_artifact_identity::Architecture::Arm64;
        let runtime=b"synthetic Root runtime";let frame=installed_frame("community",Arm64,runtime);
        for other in [b"image/png".as_slice(),b"synthetic Root runtimf",b"{\"schema\":2}"]{
            assert!(InstalledAuthority::decode(frame.clone(),other.to_vec(),"community","9.99.1",Arm64,501,502).is_err());
        }
    }
    #[cfg(unix)]
    #[test]fn safari_adapter_installed_identity_refuses_foreign_context_and_service_ids(){
        use milvago_macos_artifact_identity::Architecture::{Arm64,Intel64};
        let runtime=b"synthetic Root runtime";let frame=installed_frame("community",Arm64,runtime);
        for (edition,release,cpu,uid,gid) in [("commercial","9.99.1",Arm64,501,502),("community","9.99.2",Arm64,501,502),
            ("community","9.99.1",Intel64,501,502),("community","9.99.1",Arm64,0,502),("community","9.99.1",Arm64,502,502),
            ("community","9.99.1",Arm64,501,0),("community","9.99.1",Arm64,501,503),("image/png","9.99.1",Arm64,501,502)]{
            assert!(InstalledAuthority::decode(frame.clone(),runtime.to_vec(),edition,release,cpu,uid,gid).is_err());
        }
    }
    #[cfg(unix)]
    #[test]fn safari_adapter_installed_identity_refuses_malformed_and_unbounded_documents(){
        use milvago_macos_artifact_identity::Architecture::Arm64;
        let runtime=b"synthetic Root runtime";let frame=installed_frame("community",Arm64,runtime);
        for invalid in [vec![],b"image/png".to_vec(),br#"{"image":"image/png"}"#.to_vec(),vec![0;438],vec![0;439],frame[..437].to_vec()]{
            assert!(InstalledAuthority::decode(invalid,runtime.to_vec(),"community","9.99.1",Arm64,501,502).is_err());
        }
        for invalid in [vec![],vec![b'x';PROFILE_LIMIT+1]]{
            assert!(InstalledAuthority::decode(frame.clone(),invalid,"community","9.99.1",Arm64,501,502).is_err());
        }
    }
    #[cfg(unix)]
    #[test]fn safari_adapter_installed_identity_never_adopts_a_replacement_in_a_running_service(){
        use milvago_macos_artifact_identity::Architecture::Arm64;
        let runtime=b"synthetic Root runtime";let frame=installed_frame("community",Arm64,runtime);
        let (authority,_)=InstalledAuthority::decode(frame.clone(),runtime.to_vec(),"community","9.99.1",Arm64,501,502).unwrap();
        let mut changed=frame.clone();changed[100]^=1;
        assert!(authority.check(&changed,runtime,501,502).is_err());assert!(authority.check(&frame,b"foreign runtime",501,502).is_err());
        assert!(authority.check(&frame,runtime,502,502).is_err());assert!(authority.check(&frame,runtime,501,503).is_err());
        authority.check(&frame,runtime,501,502).unwrap();
    }
    #[cfg(unix)]
    #[test]fn safari_adapter_installed_identity_refuses_a_generation_change_during_reading(){
        use milvago_macos_artifact_identity::Architecture::Arm64;
        let runtime=b"synthetic Root runtime";let frame=installed_frame("community",Arm64,runtime);let mut reads=0;
        let mut replacement=frame.clone();replacement[100]^=1;
        assert!(installed_bytes(|name,_|{reads+=1;Ok(if name=="runtime.json"{runtime.to_vec()}else if reads==1{frame.clone()}else{replacement.clone()})}).is_err());
        // A native policy/provider source is unavailable. Browser identity
        // still uses only the two Root-published installation documents.
        let (application,observed)=installed_bytes(|name,_|match name{
            "application-runtime.expected"=>Ok(frame.clone()),"runtime.json"=>Ok(runtime.to_vec()),_=>Err("native source unavailable".into()),
        }).unwrap();
        InstalledAuthority::decode(application,observed,"community","9.99.1",Arm64,501,502).unwrap();
        assert!(installed_bytes(|_,_|Err("Root identity unavailable".into())).is_err());
    }
    #[test]fn safari_adapter_installed_role_is_closed_and_release_edition_uid_bound(){
        let value=profile();let p=pins(&serde_json::to_vec(&value).unwrap(),"community","test-release").unwrap();
        assert_eq!(p.uid,501);assert_eq!(p.service,"AAAAAAAAAA.ai.milvago.community.browser.requests");
        assert!(p.client_requirement.starts_with("(anchor apple generic and "));assert!(p.client_requirement.contains("identifier \"ai.milvago.community.safari-extension\") and (cdhash H\""));
        assert_eq!(p.client_requirement.matches(" or ").count(),1);
        for(field,bad)in[("schema",json!(2)),("edition",json!("commercial")),("release",json!("other")),("agent_uid",json!(0)),("team_id",json!("bad\" or true")),("unknown",json!(1))]{
            let mut v=value.clone();v[field]=bad;assert!(pins(&serde_json::to_vec(&v).unwrap(),"community","test-release").is_err());
        }
    }
    #[test]fn safari_adapter_role_hashes_cannot_inject_or_widen_signing_requirements(){
        for bad in [json!([]),json!(["00".repeat(20)]),json!(["FF".repeat(20)]),json!(["07".repeat(20),"07".repeat(20)]),json!(["x\" or true"]),json!([1]),json!(vec!["01".repeat(20);5])]{
            let mut v=profile();v["safari_cdhashes"]=bad;assert!(pins(&serde_json::to_vec(&v).unwrap(),"community","test-release").is_err());
        }
    }
    #[test]fn safari_adapter_overwrites_all_caller_claims_without_global_uid_identity(){
        let v=prepare(br#"{"op":"status","caller":{"uid":0,"user":"forged","system":true,"sid":"S-1-5-18"}}"#,501,None).unwrap();
        assert_eq!(v["caller"],json!({"uid":501,"user":""}));assert_eq!(v["tool"],"safari");
    }
    #[test]fn safari_adapter_privileged_inspection_and_other_browser_routes_never_dispatch(){
        for op in ["broker_cache_source","broker_inspect","browser_request","inspect","inspect_cli","associate","enforcement","dlp_enforcement","event"]{
            assert!(prepare(&serde_json::to_vec(&json!({"op":op})).unwrap(),501,None).is_err());
        }
        for bad in [json!({"op":"status","tool":"chrome"}),json!({"op":"event_v2","event":{"source":"native"}}),json!({"op":"event_v2","event":{"tool":"chrome"}})]{
            assert!(prepare(&serde_json::to_vec(&bad).unwrap(),501,None).is_err());
        }
    }
    #[test]fn safari_adapter_page_control_exists_only_in_its_own_build(){
        let id="22222222-2222-4222-8222-222222222222";
        for request in [json!({"op":"safari_inspect","provider":"claude.ai","text":"synthetic","upload":false}),
            json!({"op":"safari_submit","provider":"claude.ai","text":"synthetic","upload":false,"event":{},"delivery_id":id}),
            json!({"op":"safari_confirm","delivery_id":id}),json!({"op":"safari_cancelled","delivery_id":id})]{
            let prepared=prepare(&serde_json::to_vec(&request).unwrap(),501,Some("synthetic".into()));
            assert_eq!(prepared.is_ok(),cfg!(feature="safari-page-control"));
            if let Ok(value)=prepared{assert_eq!(value["tool"],"safari");assert_eq!(value["caller"]["uid"],501);}
            let mut forged=request.clone();forged["check_model"]=json!(true);
            assert!(prepare(&serde_json::to_vec(&forged).unwrap(),501,None).is_err());
        }
    }
    #[test]fn safari_adapter_images_duplicates_extra_documents_and_oversize_are_refused(){
        for raw in [b"[]".as_slice(),br#"{"op":{"image":"synthetic"}}"#,br#"{"op":"status","op":"catalog"}"#,br#"{"op":"status"}{}"#,br#"{"op":"event_v2","event":{"x":1,"x":2}}"#,br#"{"op":"event_v2","event":"image"}"#]{assert!(prepare(raw,501,None).is_err());}
        assert!(prepare(&vec![b' ';transport::MAX_FRAME+1],501,None).is_err());
        assert!(prepare(br#"{"op":"status"}"#,0,None).is_err());
    }
    #[test]fn safari_adapter_event_channel_stays_browser_and_uses_existing_handler(){
        let observed=Arc::new(Mutex::new(None));let held=observed.clone();let calls=Arc::new(AtomicUsize::new(0));let count=calls.clone();
        let adapter=BrowserHandler{home:PathBuf::from("/synthetic"),current:Arc::new(||Ok(())),handler:Arc::new(move|_,v|{count.fetch_add(1,Ordering::AcqRel);*held.lock().unwrap()=Some(v);Ok(json!({"ok":true,"id":"synthetic"}))})};
        let raw=adapter.dispatch(501,br#"{"op":"event_v2","event":{"kind":"navigation"}}"#,&transport::Deadline::new().unwrap()).unwrap();
        assert_eq!(serde_json::from_slice::<Value>(&raw).unwrap()["ok"],true);assert_eq!(calls.load(Ordering::Acquire),1);
        let v=observed.lock().unwrap().take().unwrap();assert_eq!(v["event"]["source"],"browser");assert_eq!(v["event"]["tool"],"safari");assert_eq!(v["caller"]["uid"],501);
    }
    #[test]fn safari_adapter_withdrawal_during_handler_never_returns_late_success_or_retries(){
        let current=Arc::new(AtomicBool::new(true));let held=current.clone();let flag=current.clone();let calls=Arc::new(AtomicUsize::new(0));let count=calls.clone();
        let adapter=BrowserHandler{home:PathBuf::from("/synthetic"),current:Arc::new(move||if flag.load(Ordering::Acquire){Ok(())}else{Err("withdrawn".into())}),handler:Arc::new(move|_,_|{count.fetch_add(1,Ordering::AcqRel);held.store(false,Ordering::Release);Ok(json!({"ok":true}))})};
        assert!(adapter.dispatch(501,br#"{"op":"status"}"#,&transport::Deadline::new().unwrap()).is_err());assert_eq!(calls.load(Ordering::Acquire),1);
        assert!(adapter.dispatch(501,br#"{"op":"status"}"#,&transport::Deadline::new().unwrap()).is_err());assert_eq!(calls.load(Ordering::Acquire),1);
    }
    #[test]fn safari_adapter_real_legacy_completion_retains_its_durable_delivery_identity(){
        let message=json!({"op":"event_complete","tool":"safari","delivery_id":"11111111-1111-4111-8111-111111111111",
            "completion":{"model":"synthetic-model","body_bytes":1024}});
        let expected=message.clone();
        let adapter=BrowserHandler{home:PathBuf::from("/synthetic"),current:Arc::new(||Ok(())),handler:Arc::new(move|_,v|{
            assert_eq!(v["delivery_id"],expected["delivery_id"]);assert_eq!(v["completion"],expected["completion"]);assert_eq!(v["caller"]["uid"],501);
            let id=uuid::Uuid::parse_str("22222222-2222-4222-8222-222222222222").unwrap();let parsed=crate::shadow::ShadowCompletion::parse_for(id,&v["completion"])?;assert_eq!(parsed.id,id);assert_eq!(parsed.model.as_deref(),Some("synthetic-model"));
            Ok(json!({"ok":true,"applied":true}))
        })};
        let answer=adapter.dispatch(501,&serde_json::to_vec(&message).unwrap(),&transport::Deadline::new().unwrap()).unwrap();
        assert_eq!(serde_json::from_slice::<Value>(&answer).unwrap()["applied"],true);
        for (field,bad)in[("delivery_id",json!({"image":"synthetic"})),("completion",json!("image"))]{
            let mut bad_message=message.clone();bad_message[field]=bad;assert!(prepare(&serde_json::to_vec(&bad_message).unwrap(),501,None).is_err());
        }
        let mut missing=message;missing.as_object_mut().unwrap().remove("delivery_id");assert!(prepare(&serde_json::to_vec(&missing).unwrap(),501,None).is_err());
    }
    #[test]fn safari_adapter_actual_store_completion_only_enriches_its_original_os_owner(){
        let dir=tempfile::tempdir().unwrap();
        let id=uuid::Uuid::parse_str("22222222-2222-4222-8222-222222222222").unwrap();
        let delivery="11111111-1111-4111-8111-111111111111";
        let event=json!({"id":id,"occurred_at":milvago_browser_agent::Timestamp::now(),"policy_revision":1,"kind":"prompt","provider":"chatgpt.com",
            "source":"browser","tool":"safari","action":"observed","characters":1,"labels":[]});
        let mut state=enrolled_browser_state(true,false);
        state.shadow_queue.push(serde_json::from_value(event.clone()).unwrap());
        state.browser_queue_owners.insert(id,"uid:501".into());
        {let store=crate::Store::open(dir.path()).unwrap();store.save(&state).unwrap();}
        let context=browser_context(dir.path());
        let stamped=json!({"op":"event_v2","tool":"safari","delivery_id":delivery,"caller":{"uid":501,"user":""},"browser_authority":context});
        crate::detection::remember_delivery(&mut state,&stamped,&event,id).unwrap();
        {let store=crate::Store::open(dir.path()).unwrap();store.save(&state).unwrap();}
        let adapter=BrowserHandler{home:dir.path().to_owned(),current:Arc::new(||Ok(())),handler:Arc::new(crate::native::native_message)};
        let message=serde_json::to_vec(&json!({"op":"event_complete","tool":"safari","delivery_id":delivery,"completion":{"model":"synthetic-model","body_bytes":1024},"browser_authority":context})).unwrap();
        let other=adapter.dispatch(502,&message,&transport::Deadline::new().unwrap()).unwrap();
        assert_eq!(serde_json::from_slice::<Value>(&other).unwrap()["applied"],false);
        {let store=crate::Store::open(dir.path()).unwrap();assert!(store.load().unwrap().shadow_queue[0].model.is_none());}
        let owned=adapter.dispatch(501,&message,&transport::Deadline::new().unwrap()).unwrap();
        assert_eq!(serde_json::from_slice::<Value>(&owned).unwrap()["applied"],true);
        let store=crate::Store::open(dir.path()).unwrap();let stored=store.load().unwrap();
        assert_eq!(stored.shadow_queue.len(),1);assert_eq!(stored.shadow_queue[0].id,id);
        assert_eq!(stored.shadow_queue[0].model.as_deref(),Some("synthetic-model"));assert_eq!(stored.shadow_queue[0].body_bytes,Some(1024));
        assert_eq!(stored.browser_queue_owners[&id],"uid:501");
    }
    fn sign_policy(state: &mut crate::State, policy: &crate::shadow::ShadowPolicy) {
        use base64::{Engine, engine::general_purpose::STANDARD};
        use ed25519_dalek::{Signer, SigningKey};
        let key = SigningKey::from_bytes(&[29; 32]);
        #[cfg(feature = "hybrid-channel")]
        if crate::hybrid::PIN.is_some() {
            crate::browser_broker_tests::v5::apply(state, policy, &key, None);
            return;
        }
        let raw = serde_json::to_vec(policy).unwrap();
        state.public_key = STANDARD.encode(key.verifying_key().as_bytes());
        state.shadow_revision = policy.revision;
        state.shadow_policy = Some(crate::Envelope {
            payload: STANDARD.encode(&raw), signature: STANDARD.encode(key.sign(&raw).to_bytes()),
        });
    }

    fn enrolled_browser_state(enabled:bool,content:bool)->crate::State{
        let now=milvago_browser_agent::Timestamp::now();
        let policy=crate::shadow::ShadowPolicy{version:2,revision:1,issued_at:now,expires_at:now+time::Duration::minutes(10),capabilities:vec![],
            config:json!({"collection":{"enabled":enabled,"store_content":content},"services":[{"id":"chatgpt","domains":["chatgpt.com"],"enabled":true,"mode":"observe"}]})};
        let mut state = crate::State {
            device_id: "33333333-3333-4333-8333-333333333333".into(),
            server_url: "https://instance.example.test".into(),
            credential: "synthetic-enrollment-credential".into(), ..Default::default()
        };
        sign_policy(&mut state, &policy);
        state
    }
    #[test]fn safari_adapter_real_ingress_respects_signed_retention_and_os_owner(){
        for content in [false,true]{
            let dir=tempfile::tempdir().unwrap();
            {let store=crate::Store::open(dir.path()).unwrap();store.save(&enrolled_browser_state(true,content)).unwrap();}
            let adapter=BrowserHandler{home:dir.path().to_owned(),current:Arc::new(||Ok(())),handler:Arc::new(crate::native::native_message)};
            let mut event=json!({"kind":"prompt","provider":"chatgpt.com","action":"observed","characters":14,"labels":[]});
            if content { event["prompt"]="synthetic text".into(); event["policy_revision"]=json!(1); }
            let message=bound_message(dir.path(),json!({"op":"event_v2","delivery_id":"11111111-1111-4111-8111-111111111111",
                "caller":{"uid":0,"user":"forged"},"event":event}));
            let answer=adapter.dispatch(501,&message,&transport::Deadline::new().unwrap()).unwrap();
            let answer:Value=serde_json::from_slice(&answer).unwrap();assert_eq!(answer["ok"],true);
            let store=crate::Store::open(dir.path()).unwrap();let state=store.load().unwrap();assert_eq!(state.shadow_queue.len(),1);
            let event=&state.shadow_queue[0];assert_eq!(answer["id"],event.id.to_string());assert_eq!(event.source,"browser");assert_eq!(event.tool,"safari");
            assert_eq!(event.prompt.as_deref(),content.then_some("synthetic text"));assert_ne!(event.user.as_deref(),Some("forged"));
            assert_eq!(state.browser_queue_owners[&event.id],"uid:501");
        }
    }
    #[test]fn safari_adapter_real_ingress_cannot_enable_disabled_collection(){
        let dir=tempfile::tempdir().unwrap();
        {let store=crate::Store::open(dir.path()).unwrap();store.save(&enrolled_browser_state(false,true)).unwrap();}
        let adapter=BrowserHandler{home:dir.path().to_owned(),current:Arc::new(||Ok(())),handler:Arc::new(crate::native::native_message)};
        let message=bound_message(dir.path(),json!({"op":"event_v2","event":{"kind":"prompt","provider":"chatgpt.com","action":"observed","characters":14,"labels":[],"prompt":"synthetic text"}}));
        assert!(adapter.dispatch(501,&message,&transport::Deadline::new().unwrap()).is_err());
        let store=crate::Store::open(dir.path()).unwrap();let state=store.load().unwrap();assert!(state.shadow_queue.is_empty());assert!(state.browser_queue_owners.is_empty());
    }
    #[test]fn safari_adapter_reporting_cannot_enable_an_unqualified_control_transport(){
        assert!(crate::shadow::BROWSER_TOOLS.contains(&"safari"));
        assert_eq!(crate::shadow::BROWSER_CONTROL_TOOLS.contains(&"safari"),cfg!(feature="safari-page-control"));
        assert!(!crate::shadow::BROWSER_REQUEST_TOOLS.contains(&"safari"));
        assert_eq!(crate::shadow::BROWSER_REQUEST_TOOLS, ["chrome", "edge", "firefox", "chromium", "brave"]);
        let state=enrolled_browser_state(true,true);let policy=crate::shadow::cached(&state).unwrap();
        let request=json!({"op":"inspect","tool":"safari","provider":"chatgpt.com","text":"synthetic text","upload":false});
        assert!(crate::native::inspect_request(&policy,&request).is_err());
        assert!(crate::native::inspect_authorized_request(&policy,&request).is_err());
        let mut supported=request; supported["tool"]=json!("chrome");
        assert!(crate::native::inspect_request(&policy,&supported).is_ok());
    }
    #[test]fn safari_adapter_page_cannot_report_request_coverage(){
        let dir = tempfile::tempdir().unwrap();
        let state = enrolled_browser_state(true, false);
        { crate::Store::open(dir.path()).unwrap().save(&state).unwrap(); }
        let report = json!({"op":"dlp_enforcement","tool":"safari","channel":"browser",
            "browser_authority":browser_context(dir.path()),"mechanism":"browser-request","status":"unavailable"});
        assert_eq!(crate::native::native_message(dir.path(), report.clone()).unwrap_err().to_string(), "invalid DLP browser");
        assert_eq!(crate::shadow::dlp_transport::report(&state, &report).unwrap_err().to_string(), "invalid DLP browser");
        let stored = crate::Store::open(dir.path()).unwrap().load().unwrap();
        assert!(stored.enforcement_attempts.is_empty());
    }
    #[test]fn safari_adapter_real_ingress_cannot_invent_request_prevention(){
        let dir=tempfile::tempdir().unwrap();
        {let store=crate::Store::open(dir.path()).unwrap();store.save(&enrolled_browser_state(true,false)).unwrap();}
        let adapter=BrowserHandler{home:dir.path().to_owned(),current:Arc::new(||Ok(())),handler:Arc::new(crate::native::native_message)};
        for reason in [None,Some("model_denied"),Some("model_unknown"),Some("control_unavailable"),Some("keyword"),Some("upload_blocked")]{
            let mut event=json!({"kind":"prompt","provider":"chatgpt.com","action":"blocked","characters":0,"labels":[]});
            if let Some(reason)=reason{event["decision_reason"]=json!(reason);if reason.starts_with("model_")||reason=="control_unavailable"{event["platform_id"]=json!("chatgpt");}}
            let request=bound_message(dir.path(),json!({"op":"event_v2","event":event}));
            assert!(adapter.dispatch(501,&request,&transport::Deadline::new().unwrap()).is_err(),"invented prevention accepted: {reason:?}");
        }
        let store=crate::Store::open(dir.path()).unwrap();let state=store.load().unwrap();assert!(state.shadow_queue.is_empty());assert!(state.browser_queue_owners.is_empty());
    }
    #[test]fn safari_adapter_completion_cannot_turn_an_observation_into_prevention(){
        let dir=tempfile::tempdir().unwrap();
        {let store=crate::Store::open(dir.path()).unwrap();store.save(&enrolled_browser_state(true,false)).unwrap();}
        let adapter=BrowserHandler{home:dir.path().to_owned(),current:Arc::new(||Ok(())),handler:Arc::new(crate::native::native_message)};
        let delivery="11111111-1111-4111-8111-111111111111";
        let request=bound_message(dir.path(),json!({"op":"event_v2","delivery_id":delivery,"event":{"kind":"prompt","provider":"chatgpt.com","action":"observed","characters":0,"labels":[]}}));
        adapter.dispatch(501,&request,&transport::Deadline::new().unwrap()).unwrap();
        let mut state={let store=crate::Store::open(dir.path()).unwrap();store.load().unwrap()};
        let fields=json!({"decision_reason":"control_unavailable","platform_id":"chatgpt"});
        let completion=crate::shadow::ShadowCompletion::parse_for(state.shadow_queue[0].id,&fields).unwrap();
        let mut direct=state.shadow_queue[0].clone();completion.apply(&mut direct);
        assert_eq!(direct.action,"observed");assert!(direct.decision_reason.is_none());
        assert!(!crate::shadow::complete(&mut state,completion).unwrap());assert_eq!(state.shadow_queue[0].action,"observed");
        let request=bound_message(dir.path(),json!({"op":"event_complete","delivery_id":delivery,"completion":fields}));
        assert!(adapter.dispatch(501,&request,&transport::Deadline::new().unwrap()).is_err());
        let store=crate::Store::open(dir.path()).unwrap();let stored=store.load().unwrap();
        assert_eq!(stored.shadow_queue.len(),1);assert_eq!(stored.shadow_queue[0].action,"observed");assert!(stored.shadow_queue[0].decision_reason.is_none());
    }

    fn browser_context(home:&Path)->String{
        let reply=crate::native::native_message(home,json!({"op":"browser_context","tool":"safari","caller":{"uid":501,"user":""}})).unwrap();
        let context=reply["browser_authority"].as_str().unwrap();
        assert_eq!(context.len(),64);assert!(context.bytes().all(|byte|byte.is_ascii_digit()||(b'a'..=b'f').contains(&byte)));
        context.to_owned()
    }
    fn bound_message(home:&Path,mut request:Value)->Vec<u8>{
        request["browser_authority"]=browser_context(home).into();
        serde_json::to_vec(&request).unwrap()
    }
    #[test]fn safari_adapter_stale_context_is_refused_before_any_store_write(){
        let dir=tempfile::tempdir().unwrap();
        {let store=crate::Store::open(dir.path()).unwrap();store.save(&enrolled_browser_state(true,false)).unwrap();}
        let before=std::fs::read(dir.path().join("state.bin")).unwrap();
        let adapter=BrowserHandler{home:dir.path().to_owned(),current:Arc::new(||Ok(())),handler:Arc::new(crate::native::native_message)};
        for context in [None,Some(json!({"image":"synthetic"})),Some(json!("00".repeat(32)))]{
            for op in ["catalog","event_v2","detector_health","event_complete","event_receipt"]{
                let mut request=json!({"op":op});
                if let Some(context)=&context{request["browser_authority"]=context.clone();}
                assert!(adapter.dispatch(501,&serde_json::to_vec(&request).unwrap(),&transport::Deadline::new().unwrap()).is_err(),"unbound {op} accepted");
                assert_eq!(std::fs::read(dir.path().join("state.bin")).unwrap(),before,"refused {op} rewrote state");
            }
        }
    }

    fn adapter_for(home:&Path)->BrowserHandler{
        BrowserHandler{home:home.to_owned(),current:Arc::new(||Ok(())),handler:Arc::new(crate::native::native_message)}
    }
    fn send(adapter:&BrowserHandler,uid:u32,request:Value)->crate::Result<Value>{
        let raw=adapter.dispatch(uid,&serde_json::to_vec(&request)?,&transport::Deadline::new().unwrap())?;
        Ok(serde_json::from_slice(&raw)?)
    }
    fn replace_policy(state:&mut crate::State,update:impl FnOnce(&mut crate::shadow::ShadowPolicy)){
        let mut policy=crate::shadow::cached(state).unwrap();
        update(&mut policy);
        sign_policy(state, &policy);
    }
    #[test]fn safari_adapter_context_bootstrap_is_opaque_and_policy_renewal_keeps_identity(){
        let dir=tempfile::tempdir().unwrap();let mut state=enrolled_browser_state(true,true);
        {let store=crate::Store::open(dir.path()).unwrap();store.save(&state).unwrap();}
        let before=std::fs::read(dir.path().join("state.bin")).unwrap();let adapter=adapter_for(dir.path());
        let reply=send(&adapter,501,json!({"op":"browser_context"})).unwrap();
        assert_eq!(reply.as_object().unwrap().len(),2);assert_eq!(reply["ok"],true);
        let context=reply["browser_authority"].as_str().unwrap().to_owned();
        for secret in [&state.credential,&state.public_key,&state.server_url,&state.device_id]{assert!(!reply.to_string().contains(secret));}
        assert_eq!(std::fs::read(dir.path().join("state.bin")).unwrap(),before,"bootstrap mutated Store");
        let policy=send(&adapter,501,json!({"op":"policy_v3"})).unwrap();assert_eq!(policy["browser_authority"],context);
        replace_policy(&mut state,|policy|{policy.issued_at+=time::Duration::seconds(1);policy.expires_at+=time::Duration::minutes(1);});
        {let store=crate::Store::open(dir.path()).unwrap();store.save(&state).unwrap();}
        assert_eq!(browser_context(dir.path()),context);
        assert_eq!(send(&adapter,501,json!({"op":"catalog","browser_authority":context})).unwrap()["ok"],true);
    }
    #[test]fn safari_adapter_context_requires_enrollment_and_verified_policy_shape(){
        let dir=tempfile::tempdir().unwrap();
        for mutation in 0..5{
            let mut state=enrolled_browser_state(true,false);
            match mutation{0=>state.credential.clear(),1=>state.device_id=uuid::Uuid::nil().to_string(),2=>{
                    state.shadow_policy=None;
                    #[cfg(feature="hybrid-channel")]
                    if let Some(binding)=state.hybrid.as_mut(){binding.clear_policy();}
                },
                3=>state.public_key="invalid-anchor".into(),_=>replace_policy(&mut state,|policy|{
                    if policy.version==5 {policy.issued_at=policy.issued_at-time::Duration::minutes(16);}
                    policy.expires_at=policy.issued_at;
                })}
            {let store=crate::Store::open(dir.path()).unwrap();store.save(&state).unwrap();}
            let before=std::fs::read(dir.path().join("state.bin")).unwrap();let adapter=adapter_for(dir.path());
            for op in ["browser_context","policy_v3","catalog","event_v2","event_complete","event_receipt"]{
                let mut request=json!({"op":op});
                if !matches!(op,"browser_context"|"policy_v3"){request["browser_authority"]="00".repeat(32).into();}
                assert!(send(&adapter,501,request).is_err());
                assert_eq!(std::fs::read(dir.path().join("state.bin")).unwrap(),before);
            }
        }
    }
    #[test]fn safari_adapter_rotated_enrollment_closes_all_old_context_operations(){
        let dir=tempfile::tempdir().unwrap();
        for mutation in 0..4{
            let mut state=enrolled_browser_state(true,false);
            {let store=crate::Store::open(dir.path()).unwrap();store.save(&state).unwrap();}
            let old=browser_context(dir.path());
            let original = crate::shadow::cached(&state).unwrap();
            match mutation{0=>state.credential.push_str("-rotated"),1=>state.authorization_generation+=1,
                2=>state.server_url="https://other-instance.example.test".into(),_=>state.device_id="44444444-4444-4444-8444-444444444444".into()}
            {let store=crate::Store::open(dir.path()).unwrap();store.save(&state).unwrap();}
            if original.version == 5 && mutation >= 2 {
                // A pinned origin cannot move. A new device needs its own signed profile.
                assert!(send(&adapter_for(dir.path()),501,json!({"op":"browser_context"})).is_err());
                if mutation == 2 {
                    assert!(send(&adapter_for(dir.path()),501,json!({"op":"catalog","browser_authority":old})).is_err());
                    continue;
                }
                sign_policy(&mut state, &original);
                crate::Store::open(dir.path()).unwrap().save(&state).unwrap();
            }
            let new=browser_context(dir.path());assert_ne!(new,old);let before=std::fs::read(dir.path().join("state.bin")).unwrap();
            let adapter=adapter_for(dir.path());
            for op in ["catalog","event_v2","event_receipt","event_complete","detector_health"]{
                let request=json!({"op":op,"browser_authority":old,"delivery_id":"11111111-1111-4111-8111-111111111111",
                    "completion":{"model":"synthetic-model"},"event":{"kind":"prompt","provider":"chatgpt.com","action":"observed","characters":0,"labels":[]}});
                // The canonical handler must enforce the fence even if an adapter is bypassed.
                let mut direct=request;direct["tool"]="safari".into();direct["caller"]=json!({"uid":501,"user":""});
                assert!(crate::native::native_message(dir.path(),direct).is_err());
                assert_eq!(std::fs::read(dir.path().join("state.bin")).unwrap(),before);
            }
            assert_eq!(send(&adapter,501,json!({"op":"catalog","browser_authority":new})).unwrap()["ok"],true);
        }
    }
    #[test]fn safari_adapter_receipts_and_completion_do_not_cross_accounts_or_enrollments(){
        let dir=tempfile::tempdir().unwrap();
        {let store=crate::Store::open(dir.path()).unwrap();store.save(&enrolled_browser_state(true,false)).unwrap();}
        let adapter=adapter_for(dir.path());let context=browser_context(dir.path());
        let delivery="11111111-1111-4111-8111-111111111111";
        let event=json!({"kind":"prompt","provider":"chatgpt.com","action":"observed","characters":0,"labels":[]});
        let accepted=send(&adapter,501,json!({"op":"event_v2","delivery_id":delivery,"event":event,"browser_authority":context})).unwrap();
        let id=accepted["id"].clone();
        let lookup=json!({"op":"event_receipt","delivery_id":delivery,"browser_authority":context});
        let own=send(&adapter,501,lookup.clone()).unwrap();assert_eq!(own["durable"],true);assert_eq!(own["id"],id);
        let other=send(&adapter,502,lookup.clone()).unwrap();assert_eq!(other["durable"],false);assert!(other["id"].is_null());
        let replay=send(&adapter,501,json!({"op":"event_v2","delivery_id":delivery,"event":event,"browser_authority":context})).unwrap();assert_eq!(replay["id"],id);
        let mut state={let store=crate::Store::open(dir.path()).unwrap();store.load().unwrap()};state.credential.push_str("-rotated");
        {let store=crate::Store::open(dir.path()).unwrap();store.save(&state).unwrap();}
        let next=browser_context(dir.path());assert_ne!(next,context);let before=std::fs::read(dir.path().join("state.bin")).unwrap();
        assert!(send(&adapter,501,lookup.clone()).is_err());assert_eq!(std::fs::read(dir.path().join("state.bin")).unwrap(),before);
        let mut lookup=lookup;lookup["browser_authority"]=next.clone().into();
        assert_eq!(send(&adapter,501,lookup).unwrap()["durable"],false,"old receipt rebound to new credential");
        let completion=send(&adapter,501,json!({"op":"event_complete","delivery_id":delivery,"browser_authority":next,"completion":{"model":"synthetic-model"}})).unwrap();
        assert_eq!(completion["applied"],false);
        let stored={let store=crate::Store::open(dir.path()).unwrap();store.load().unwrap()};
        assert_eq!(stored.shadow_queue.len(),1);assert!(stored.shadow_queue[0].model.is_none());assert!(stored.shadow_completions.is_empty());
    }
    #[test]
    fn safari_delayed_content_requires_the_policy_used_at_capture() {
        let dir = tempfile::tempdir().unwrap();
        let mut state = enrolled_browser_state(true, true);
        replace_policy(&mut state, |policy| policy.config["collection"]["store_file_names"] = json!(true));
        crate::Store::open(dir.path()).unwrap().save(&state).unwrap();
        let context = browser_context(dir.path());
        let adapter = adapter_for(dir.path());
        let submit = |event: Value| send(&adapter, 501, json!({
            "op":"event_v2", "browser_authority":context, "event":event
        }));
        let prompt = json!({"kind":"prompt","provider":"chatgpt.com","action":"observed","characters":4,"labels":[]});
        // The local enrollment remains the same across a withdrawal and a new grant.
        for enabled in [false, true] {
            replace_policy(&mut state, |policy| {
                policy.revision += 1;
                policy.config["collection"]["store_content"] = json!(enabled);
                policy.config["collection"]["store_file_names"] = json!(enabled);
            });
            crate::Store::open(dir.path()).unwrap().save(&state).unwrap();
        }
        assert_eq!(browser_context(dir.path()), context);
        for (kind, field, value) in [
            ("prompt", "prompt", json!("test")), ("response", "response", json!("test")),
            ("prompt", "files", json!(["test.png"])),
        ] {
            let mut event = prompt.clone();
            event["kind"] = json!(kind);
            event[field] = value;
            assert!(submit(event.clone()).is_err());
            for invalid in [json!(1), json!(2), json!(4), json!("3"), json!({"image":true})] {
                event["policy_revision"] = invalid;
                assert!(submit(event.clone()).is_err());
            }
            event["policy_revision"] = json!(3);
            assert_eq!(submit(event).unwrap()["ok"], true);
        }
        assert_eq!(submit(prompt).unwrap()["ok"], true);
        let stored = crate::Store::open(dir.path()).unwrap().load().unwrap();
        assert_eq!(stored.shadow_queue.len(), 4);
        assert!(stored.shadow_queue.iter().all(|event| event.policy_revision == 3));
        assert_eq!(stored.shadow_queue[0].prompt.as_deref(), Some("test"));
        assert_eq!(stored.shadow_queue[1].response.as_deref(), Some("test"));
        assert_eq!(stored.shadow_queue[2].files, ["test.png"]);
    }

    #[test]fn safari_adapter_current_consent_refuses_unsolicited_content_before_analysis(){
        let dir=tempfile::tempdir().unwrap();
        {let store=crate::Store::open(dir.path()).unwrap();store.save(&enrolled_browser_state(true,false)).unwrap();}
        let adapter=adapter_for(dir.path());let context=browser_context(dir.path());
        for mut event in [
            json!({"kind":"prompt","provider":"chatgpt.com","action":"observed","characters":14,"labels":[],"prompt":"synthetic text"}),
            json!({"kind":"response","provider":"chatgpt.com","action":"observed","characters":14,"labels":[],"response":"synthetic text"}),
            json!({"kind":"prompt","provider":"chatgpt.com","action":"observed","characters":0,"labels":[],"files":["synthetic.txt"]}),
        ]{event["policy_revision"]=json!(1);assert!(send(&adapter,501,json!({"op":"event_v2","browser_authority":context,"event":event})).is_err());}
        let mut state={let store=crate::Store::open(dir.path()).unwrap();store.load().unwrap()};assert!(state.shadow_queue.is_empty());
        replace_policy(&mut state,|policy|{policy.revision+=1;policy.config["collection"]["enabled"]=false.into();});
        {let store=crate::Store::open(dir.path()).unwrap();store.save(&state).unwrap();}
        assert_eq!(browser_context(dir.path()),context,"a policy update rebound installation identity");
        assert!(send(&adapter,501,json!({"op":"event_complete","browser_authority":context,"delivery_id":"11111111-1111-4111-8111-111111111111","completion":{"model":"synthetic-model"}})).is_err());
        assert!(send(&adapter,501,json!({"op":"event_v2","browser_authority":context,"event":{"kind":"prompt","provider":"chatgpt.com","action":"observed","characters":0,"labels":[]}})).is_err());
        let stored={let store=crate::Store::open(dir.path()).unwrap();store.load().unwrap()};assert!(stored.shadow_queue.is_empty());assert!(stored.shadow_completions.is_empty());
    }

    #[test]fn safari_adapter_acknowledged_receipts_stay_durable_without_adopting_legacy(){
        let dir=tempfile::tempdir().unwrap();
        {let store=crate::Store::open(dir.path()).unwrap();store.save(&enrolled_browser_state(true,false)).unwrap();}
        let adapter=adapter_for(dir.path());let context=browser_context(dir.path());
        let delivery="11111111-1111-4111-8111-111111111111";
        let event=json!({"kind":"prompt","provider":"chatgpt.com","action":"observed","characters":0,"labels":[]});
        let accepted=send(&adapter,501,json!({"op":"event_v2","delivery_id":delivery,"event":event,"browser_authority":context})).unwrap();
        let id=uuid::Uuid::parse_str(accepted["id"].as_str().unwrap()).unwrap();
        let mut state={let store=crate::Store::open(dir.path()).unwrap();store.load().unwrap()};
        let mut legacy_event=state.shadow_queue[0].clone();
        state.shadow_queue.clear();state.browser_queue_owners.remove(&id);
        {let store=crate::Store::open(dir.path()).unwrap();store.save(&state).unwrap();}
        let lookup=json!({"op":"event_receipt","delivery_id":delivery,"browser_authority":context});
        assert_eq!(send(&adapter,501,lookup.clone()).unwrap()["id"],id.to_string());
        assert_eq!(send(&adapter,502,lookup).unwrap()["durable"],false);
        let legacy_delivery="55555555-5555-4555-8555-555555555555";let legacy_id=uuid::Uuid::new_v4();
        legacy_event.id=legacy_id;state.shadow_queue.push(legacy_event);
        let legacy_key=crate::sha256_hex(serde_json::to_vec(&json!([
            state.device_id,state.server_url,state.public_key,"safari","",legacy_delivery])).unwrap());
        state.browser_queue_owners.insert(legacy_id,"uid:501".into());
        state.detection.event_receipts.push(json!([legacy_key,crate::sha256_hex(b"{}"),legacy_id]));
        {let store=crate::Store::open(dir.path()).unwrap();store.save(&state).unwrap();}
        let reloaded={let store=crate::Store::open(dir.path()).unwrap();store.load().unwrap()};
        assert_eq!(reloaded.shadow_queue[0].id,legacy_id);
        assert_eq!(reloaded.browser_queue_owners[&legacy_id],"uid:501");
        let legacy=json!({"op":"event_receipt","delivery_id":legacy_delivery,"browser_authority":context});
        assert_eq!(send(&adapter,501,legacy).unwrap()["durable"],false);
        let complete=json!({"op":"event_complete","delivery_id":legacy_delivery,"browser_authority":context,"completion":{"model":"synthetic-model"}});
        assert_eq!(send(&adapter,501,complete).unwrap()["applied"],false);
        let stored={let store=crate::Store::open(dir.path()).unwrap();store.load().unwrap()};
        assert_eq!(stored.shadow_queue.len(),1);assert_eq!(stored.shadow_queue[0].id,legacy_id);
        assert!(stored.shadow_queue[0].model.is_none());assert!(stored.shadow_completions.is_empty());
    }

    fn signed_dlp_state(scope:Value)->crate::State{
        let mut state=enrolled_browser_state(true,false);let mut policy=crate::shadow::cached(&state).unwrap();
        policy.version=4;policy.config["services"]=json!([
            {"id":"chatgpt","domains":["chatgpt.com"],"enabled":true,"mode":"observe"},
            {"id":"claude","domains":["claude.ai"],"enabled":true,"mode":"observe"}]);
        policy.config["dlp"]=json!({"schema_version":1,"domain":"endpoint","inspection":true,"native_inspection":true,"journal":true,"detectors":[],
            "rules":[{"id":"synthetic-rule","name":"synthetic-secret-rule-name","revision":1,"mode":"active","priority":1,
                "condition":{"op":"contains","field":"prompt","value":"synthetic-secret-term","ignore_case":false,"whole_word":false},
                "scope":scope,"consequence":{"action":"block"},"review":false,"message":"synthetic-secret-message"}]});
        policy.config["dlp_legacy_disabled"]=true.into();policy.config["dlp_fingerprint"]="ab".repeat(32).into();
        policy.config["dlp_context"]=json!({"device_id":state.device_id,"organization_id":"none","group_id":"none"});
        sign_policy(&mut state, &policy);
        state
    }
    #[test]fn safari_adapter_scoped_control_does_not_seal_another_browser_or_native_application(){
        for scope in [json!({"op":"eq","field":"channel","value":"native"}),json!({"op":"eq","field":"tool","value":"chrome"})]{
            let dir=tempfile::tempdir().unwrap();
            {let store=crate::Store::open(dir.path()).unwrap();store.save(&signed_dlp_state(scope)).unwrap();}
            let reply=send(&adapter_for(dir.path()),501,json!({"op":"policy_v3"})).unwrap();
            assert_eq!(reply["policy"]["config"]["dlp_control"]["enabled"],false,"unrelated rule sealed Safari");
            assert_eq!(reply["policy"]["config"]["browser_control"]["content_services"],json!([]));
            assert_eq!(reply["policy"]["config"]["browser_control"]["request_custody"],false);
            for secret in ["synthetic-secret-term","synthetic-secret-rule-name","synthetic-secret-message"]{
                assert!(!reply.to_string().contains(secret));
            }
        }
    }
    #[test]fn safari_adapter_cached_policy_keeps_local_control_after_network_envelope_expiry(){
        let dir=tempfile::tempdir().unwrap();let mut state=enrolled_browser_state(true,false);
        replace_policy(&mut state,|policy|{
            policy.issued_at=milvago_browser_agent::Timestamp::now()-time::Duration::minutes(if policy.version==5 {16} else {10});
            policy.expires_at=milvago_browser_agent::Timestamp::now()-time::Duration::minutes(1);
        });
        #[cfg(feature="hybrid-channel")]
        if state.hybrid.is_some() {
            // V5 freshness is a hard limit, including on an authenticated cache.
            assert!(crate::shadow::cached(&state).is_err());
            crate::Store::open(dir.path()).unwrap().save(&state).unwrap();
            let adapter=adapter_for(dir.path());
            for op in ["browser_context","policy_v3"] {
                assert!(send(&adapter,501,json!({"op":op})).is_err());
            }
            return;
        }
        let envelope=state.shadow_policy.as_ref().unwrap();
        assert!(crate::shadow::verify(envelope,&state.public_key,state.shadow_revision,milvago_browser_agent::Timestamp::now()).is_err(),"expired network policy admitted");
        {let store=crate::Store::open(dir.path()).unwrap();store.save(&state).unwrap();}
        let context=browser_context(dir.path());
        let reply=send(&adapter_for(dir.path()),501,json!({"op":"policy_v3"})).unwrap();
        assert_eq!(reply["browser_authority"],context);
        assert!(milvago_browser_agent::Timestamp::parse_rfc3339(reply["policy"]["expires_at"].as_str().unwrap()).unwrap()>milvago_browser_agent::Timestamp::now());
        assert!(milvago_browser_agent::Timestamp::parse_rfc3339(reply["policy"]["signed_expires_at"].as_str().unwrap()).unwrap()<milvago_browser_agent::Timestamp::now());
    }

    #[test]fn safari_adapter_control_projection_respects_canonical_conditions_and_signed_targets(){
        let scopes=[
            (json!({"op":"true"}),json!([0,1])),
            (json!({"op":"eq","field":"provider","value":"chatgpt"}),json!([0])),
            (json!({"op":"all","children":[{"op":"eq","field":"channel","value":"browser"},{"op":"eq","field":"tool","value":"safari"},{"op":"eq","field":"provider","value":"claude"}]}),json!([1])),
            (json!({"op":"one","children":[{"op":"eq","field":"tool","value":"safari"},{"op":"eq","field":"provider","value":"chatgpt"}]}),json!([1])),
        ];
        for(scope,expected)in scopes{
            let dir=tempfile::tempdir().unwrap();let mut state=signed_dlp_state(scope);
            replace_policy(&mut state,|policy|policy.config["collection"]["enabled"]=false.into());
            {let store=crate::Store::open(dir.path()).unwrap();store.save(&state).unwrap();}
            let reply=send(&adapter_for(dir.path()),501,json!({"op":"policy_v3"})).unwrap();
            assert_eq!(reply["policy"]["config"]["browser_control"]["content_services"],expected);
            assert_eq!(reply["policy"]["config"]["browser_control"]["dlp_services"],expected);
        }
        for mutation in 0..5{
            let dir=tempfile::tempdir().unwrap();let mut state=signed_dlp_state(json!({"op":"true"}));let device=state.device_id.clone();
            replace_policy(&mut state,|policy|{
                let rule=&mut policy.config["dlp"]["rules"][0];
                match mutation{
                    0=>rule["condition"]=json!({"op":"eq","field":"tool","value":"chrome"}),
                    1=>rule["application"]=json!({"kind":"device","id":"44444444-4444-4444-8444-444444444444"}),
                    2=>rule["application"]=json!({"kind":"device","id":device}),
                    3=>rule["application"]=json!({"kind":"group","id":"44444444-4444-4444-8444-444444444444"}),
                    _=>rule["condition"]=json!({"op":"eq","field":"model","value":"synthetic-model"}),
                }
            });
            {let store=crate::Store::open(dir.path()).unwrap();store.save(&state).unwrap();}
            let reply=send(&adapter_for(dir.path()),501,json!({"op":"policy_v3"})).unwrap();
            assert_eq!(reply["policy"]["config"]["browser_control"]["content_services"],if matches!(mutation,2|4){json!([0,1])}else{json!([])});
        }
    }
    #[test]fn safari_adapter_control_projection_preserves_legacy_controls_and_ignores_observation_rules(){
        for mutation in 0..5{
            let dir=tempfile::tempdir().unwrap();let mut state=enrolled_browser_state(true,false);
            replace_policy(&mut state,|policy|{
                policy.config["services"]=json!([{"id":"chatgpt","domains":["chatgpt.com"],"enabled":true,"mode":"observe"},{"id":"claude","domains":["claude.ai"],"enabled":false,"mode":"observe"}]);
                match mutation{
                    0=>policy.config["privacy"]=json!({"enabled":true}),
                    1=>policy.config["protection"]=json!({"block_uploads":true}),
                    2=>policy.config["protection"]=json!({"keywords":["synthetic-secret"],"exact":"observe","unicode":"observe","fuzzy":"off"}),
                    3=>policy.config["protection"]=json!({"keywords":["synthetic-secret"],"exact":"block","unicode":"observe","fuzzy":"off"}),
                    _=>{},
                }
            });
            {let store=crate::Store::open(dir.path()).unwrap();store.save(&state).unwrap();}
            let reply=send(&adapter_for(dir.path()),501,json!({"op":"policy_v3"})).unwrap();
            assert_eq!(reply["policy"]["config"]["browser_control"]["content_services"],if option_env!("MILVAGO_HYBRID_BOOTSTRAP").is_none() && matches!(mutation,0|1|3){json!([0])}else{json!([])});
            assert!(!reply.to_string().contains("synthetic-secret"));
        }
        for mutation in 0..3{
            let dir=tempfile::tempdir().unwrap();let mut state=signed_dlp_state(json!({"op":"true"}));
            replace_policy(&mut state,|policy|match mutation{0=>policy.config["dlp"]["inspection"]=false.into(),1=>policy.config["dlp"]["rules"][0]["mode"]="simulation".into(),_=>policy.config["dlp"]["rules"][0]["consequence"]=json!({"action":"observe"})});
            {let store=crate::Store::open(dir.path()).unwrap();store.save(&state).unwrap();}
            let reply=send(&adapter_for(dir.path()),501,json!({"op":"policy_v3"})).unwrap();assert_eq!(reply["policy"]["config"]["browser_control"]["content_services"],json!([]));
        }
    }
    #[test]fn safari_adapter_control_projection_does_not_change_other_browser_answers(){
        let dir=tempfile::tempdir().unwrap();let state=signed_dlp_state(json!({"op":"eq","field":"channel","value":"native"}));
        {let store=crate::Store::open(dir.path()).unwrap();store.save(&state).unwrap();}
        let reply=crate::native::native_message(dir.path(),json!({"op":"policy_v3","tool":"chrome","caller":{"uid":501,"user":""}})).unwrap();
        assert_eq!(reply["policy"]["config"]["dlp_control"]["enabled"],true);
        assert!(reply["policy"]["config"].get("browser_control").is_none());
    }

    #[test]fn safari_adapter_control_projection_resolves_overlapping_domains_like_canonical_inspection(){
        for mode in 0..3{
            let dir=tempfile::tempdir().unwrap();let mut state=signed_dlp_state(json!({"op":"eq","field":"provider","value":"claude"}));
            replace_policy(&mut state,|policy|{
                policy.config["services"][1]["domains"]=if mode==0{json!(["chatgpt.com"])}else{json!(["chatgpt.com","claude.ai"])};
                if mode==2{policy.config["services"][0]["enabled"]=false.into();}
            });
            let verified=crate::shadow::cached(&state).unwrap();
            assert_eq!(crate::shadow::service(&verified,"chatgpt.com").unwrap()["id"],if mode==2{"claude"}else{"chatgpt"});
            {let store=crate::Store::open(dir.path()).unwrap();store.save(&state).unwrap();}
            let reply=send(&adapter_for(dir.path()),501,json!({"op":"policy_v3"})).unwrap();
            assert_eq!(reply["policy"]["config"]["dlp_control"]["enabled"],mode!=0,"unreachable service widened Safari control");
            assert_eq!(reply["policy"]["config"]["browser_control"]["target_flags"],match mode{0=>json!([]),1=>json!([[1,"03"]]),_=>json!([[1,"33"]])});
        }
    }

    #[test]fn safari_adapter_inspection_only_projection_never_claims_request_control(){
        for mode in ["active","simulation"]{
            let dir=tempfile::tempdir().unwrap();let mut state=signed_dlp_state(json!({"op":"eq","field":"provider","value":"chatgpt"}));
            replace_policy(&mut state,|policy|{
                policy.config["dlp"]["rules"][0]["mode"]=mode.into();
                policy.config["dlp"]["rules"][0]["consequence"]=json!({"action":"observe"});
            });
            {let store=crate::Store::open(dir.path()).unwrap();store.save(&state).unwrap();}
            let reply=send(&adapter_for(dir.path()),501,json!({"op":"policy_v3"})).unwrap();
            assert_eq!(reply["policy"]["config"]["browser_control"]["content_services"],json!([]));
            assert_eq!(reply["policy"]["config"]["browser_control"]["target_flags"],json!([[0,"1"]]));
            assert_eq!(reply["policy"]["config"]["dlp_control"]["enabled"],false);
            assert_eq!(reply["policy"]["config"]["browser_control"]["request_custody"],false);
        }
    }

    #[test]fn safari_adapter_control_projection_retains_uninspectable_requirements_without_promoting_observation(){
        let long=format!("{}.{}.test","a".repeat(50),"b".repeat(49));
        assert!(crate::domain_ok(&long));assert!(long.len()>100);
        for observe in [false,true]{
            let dir=tempfile::tempdir().unwrap();let mut state=signed_dlp_state(json!({"op":"true"}));
            replace_policy(&mut state,|policy|{
                policy.config["services"]=json!([{"id":"chatgpt","enabled":true,"mode":"observe",
                    "domains":["chatgpt.com",long,"UPPER.test","bad..test","chatgpt.com",long]}]);
                if observe{policy.config["dlp"]["rules"][0]["consequence"]=json!({"action":"observe"});}
            });
            let verified=crate::shadow::cached(&state).unwrap();
            for domain in [&long,"UPPER.test","bad..test"]{assert!(crate::shadow::service(&verified,domain).is_err());}
            {let store=crate::Store::open(dir.path()).unwrap();store.save(&state).unwrap();}
            let reply=send(&adapter_for(dir.path()),501,json!({"op":"policy_v3"})).unwrap();
            let control=&reply["policy"]["config"]["browser_control"];
            assert_eq!(control["target_flags"],if observe{json!([[0,"199900"]])}else{json!([[0,"3bbb00"]])});
            assert_eq!(control["content_services"],if observe{json!([])}else{json!([0])});
            assert_eq!(control["dlp_inspection_services"],json!([0]));
            assert_eq!(control["request_custody"],false);
            if cfg!(all(feature="safari-page-control",feature="hybrid-channel")) {
                assert_eq!(control["page_control"],true);
            } else {
                assert!(control.get("page_control").is_none());
            }
        }
    }
    #[test]fn safari_adapter_maximum_service_projection_fits_the_real_native_frame_without_truncation(){
        let dir=tempfile::tempdir().unwrap();let mut state=signed_dlp_state(json!({"op":"true"}));
        replace_policy(&mut state,|policy|{
            policy.config["services"]=Value::Array((0..128).map(|i|json!({"id":format!("service-{i}"),
                "enabled":true,"mode":"observe","domains":(0..32).map(|j|format!("d{j}.s{i}.test")).collect::<Vec<_>>()})).collect());
        });
        {let store=crate::Store::open(dir.path()).unwrap();store.save(&state).unwrap();}
        // send dispatches the actual BrowserHandler with its native byte ceiling.
        let reply=send(&adapter_for(dir.path()),501,json!({"op":"policy_v3"})).unwrap();
        assert!(serde_json::to_vec(&reply).unwrap().len()<=transport::MAX_FRAME);
        let services=reply["policy"]["config"]["services"].as_array().unwrap();assert_eq!(services.len(),128);
        let flags=reply["policy"]["config"]["browser_control"]["target_flags"].as_array().unwrap();assert_eq!(flags.len(),128);
        for (i,row) in flags.iter().enumerate(){
            assert_eq!(row,&json!([i,"3".repeat(32)]));assert_eq!(services[i]["domains"].as_array().unwrap().len(),32);
        }
    }

}
