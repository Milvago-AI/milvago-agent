//! Fixed launchd documents. A prepared bundle is not an installed or loaded job.
use crate::protected_unix::Directory;
use serde::{Deserialize,Serialize};
use std::{io::{self,Read},os::unix::fs::MetadataExt};

pub(super) const NAME:&str="service-jobs";
pub(super) const LIMIT:usize=16384;
const FILES:[&str;2]=["agent.plist","tls-maintenance.plist"];
pub(super) const RECEIPT:&str="publication.json";
fn refused()->io::Error{io::Error::other("installed service jobs require reconciliation")}
enum Value{String(String),Integer(u32),Boolean(bool),Array(Vec<Value>),Dict(Vec<(String,Value)>)}
fn string(value:impl Into<String>)->Value{Value::String(value.into())}
fn dictionary(values:Vec<(&str,Value)>)->Value{Value::Dict(values.into_iter().map(|(k,v)|(k.into(),v)).collect())}
fn text(value:&str,out:&mut String){for c in value.chars(){match c{'&'=>out.push_str("&amp;"),'<'=>out.push_str("&lt;"),'>'=>out.push_str("&gt;"),'\"'=>out.push_str("&quot;"),'\''=>out.push_str("&apos;"),_=>out.push(c)}}}
fn xml(value:&Value,out:&mut String){match value{
    Value::String(v)=>{out.push_str("<string>");text(v,out);out.push_str("</string>");},
    Value::Integer(v)=>out.push_str(&format!("<integer>{v}</integer>")),
    Value::Boolean(v)=>out.push_str(if *v{"<true/>"}else{"<false/>"}),
    Value::Array(v)=>{out.push_str("<array>");for value in v{xml(value,out);}out.push_str("</array>");},
    Value::Dict(v)=>{out.push_str("<dict>");for(key,value)in v{out.push_str("<key>");text(key,out);out.push_str("</key>");xml(value,out);}out.push_str("</dict>");},
}}
fn document(value:Value)->Vec<u8>{let mut out=String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">");xml(&value,&mut out);out.push_str("</plist>\n");out.into_bytes()}
// Independent from Bundle's historical two-job commitment and withdrawal order.
pub(super) struct CoordinatorJob { bytes:Vec<u8>, commitment:[u8;32] }
impl CoordinatorJob {
    pub(super) fn names()->(&'static str,&'static str){
        if crate::extension_update::EDITION=="community" {
            (".ai.milvago.community.network-lifecycle.pending","ai.milvago.community.network-lifecycle.plist")
        } else { (".ai.milvago.commercial.network-lifecycle.pending","ai.milvago.commercial.network-lifecycle.plist") }
    }
    pub(super) fn label()->&'static str { Self::names().1.strip_suffix(".plist").expect("fixed coordinator suffix") }
    pub(super) fn path()->std::path::PathBuf { std::path::Path::new(super::service_launchd::DIRECTORY).join(Self::names().1) }
    pub(super) fn new(pins:&super::lifecycle_service::Pins)->crate::Result<Self>{
        Self::with_discovery(pins,true)
    }
    // Historical byte recipe for administrative admission only. Ordinary
    // startup and client readers never select the older service set.
    pub(super) fn legacy(pins:&super::lifecycle_service::Pins)->crate::Result<Self>{
        Self::with_discovery(pins,false)
    }
    fn with_discovery(pins:&super::lifecycle_service::Pins,discovery:bool)->crate::Result<Self>{
        pins.validate()?;
        let edition=&pins.edition;
        let binary=if edition=="community"{"milvago-browser-agent"}else{"milvago-commercial-bridge"};
        let mut services=vec![(pins.service_name()?,Value::Boolean(true)),(pins.readiness_name()?,Value::Boolean(true))];
        if discovery{services.push((pins.discovery_name()?,Value::Boolean(true)));}
        let bytes=document(dictionary(vec![
            ("Label",string(Self::names().1.strip_suffix(".plist").ok_or_else(refused)?)),
            ("ProgramArguments",Value::Array(vec![string(format!("/Library/Application Support/Milvago/{edition}/bin/{binary}")),string("coordinate-macos-network")])),
            ("UserName",string("root")),("GroupName",string("wheel")),("Umask",Value::Integer(63)),("WorkingDirectory",string("/")),
            ("RunAtLoad",Value::Boolean(true)),("KeepAlive",dictionary(vec![("SuccessfulExit",Value::Boolean(false))])),
            ("ThrottleInterval",Value::Integer(30)),("ProcessType",string("Background")),
            ("StandardInPath",string("/dev/null")),("StandardOutPath",string("/dev/null")),("StandardErrorPath",string("/dev/null")),
            ("MachServices",Value::Dict(services)),
        ]));
        if bytes.len()>LIMIT{return Err(refused().into());}
        let commitment=super::policy::digest(b"milvago.macos.network-coordinator-job.v1",&[&pins.context,&pins.agent,&pins.app,pins.team.as_bytes(),edition.as_bytes(),&bytes]);
        Ok(Self{bytes,commitment})
    }
    pub(super) fn bytes(&self)->&[u8]{&self.bytes}
    pub(super) fn commitment(&self)->[u8;32]{self.commitment}
}
pub(super) struct Bundle{files:[Vec<u8>;2],context:[u8;32],commitment:[u8;32]}
impl Bundle{
    pub(super) fn new(runtime:[u8;32],team:&str,uid:u32,gid:u32)->io::Result<Self>{
        Self::with_release(runtime,team,uid,gid,env!("CARGO_PKG_VERSION"))
    }
    #[cfg(any(target_os="macos",all(test,target_os="linux")))]
    pub(super) fn bound(runtime:[u8;32],team:&str,uid:u32,gid:u32,retained:&super::policy::installation::RetainedRuntime<'_>)->io::Result<Self>{
        let release=retained.service_job_release().map_err(|_|refused())?;
        Self::with_release(runtime,team,uid,gid,release)
    }
    #[cfg(any(target_os="macos",all(test,target_os="linux")))]
    pub(super) fn prospective(expected:&super::policy::installation::ProspectiveRuntime<'_>,uid:u32,gid:u32)->io::Result<Self>{
        let pins=super::runtime::prospective_client_bytes(expected.bytes(),expected).map_err(|_|refused())?;
        if pins.service_uid()!=uid{return Err(refused());}
        let(team,_,_)=pins.agent().worker_parts();let release=expected.version_for(expected.bytes()).map_err(|_|refused())?;
        let value=Self::with_release(pins.digest(),team,uid,gid,release)?;
        expected.version_for(expected.bytes()).map_err(|_|refused())?;Ok(value)
    }
    // Historical job bytes are data checked under the paired Root binding.
    // Ordinary callers cannot select another release through this helper.
    fn with_release(runtime:[u8;32],team:&str,uid:u32,gid:u32,release:&str)->io::Result<Self>{
        if runtime==[0;32]||team.len()!=10||!team.bytes().all(|b|b.is_ascii_uppercase()||b.is_ascii_digit())
            ||uid==0||gid==0||uid>i32::MAX as u32||gid>i32::MAX as u32{return Err(refused());}
        let edition=crate::extension_update::EDITION;
        if !matches!(edition,"community"|"commercial"){return Err(refused());}
        let root=format!("/Library/Application Support/Milvago/{edition}");
        let group=format!("{team}.ai.milvago.{edition}");
        let binary=if edition=="community"{"milvago-browser-agent"}else{"milvago-commercial-bridge"};
        let channel=if edition=="community"{"browser"}else{"commercial"};let executable=format!("{root}/bin/{binary}");
        let agent=document(dictionary(vec![
            ("Label",string(format!("ai.milvago.{edition}.agent"))),
            ("ProgramArguments",Value::Array(vec![string(&executable),string("launch-macos-service"),string(uid.to_string()),string(gid.to_string())])),
            ("UserName",string("root")),("GroupName",string("wheel")),("Umask",Value::Integer(63)),
            ("RunAtLoad",Value::Boolean(true)),("KeepAlive",dictionary(vec![("SuccessfulExit",Value::Boolean(false))])),
            ("ThrottleInterval",Value::Integer(30)),("ProcessType",string("Background")),
            ("StandardInPath",string("/dev/null")),("StandardOutPath",string("/dev/null")),("StandardErrorPath",string("/dev/null")),
            ("Sockets",dictionary(vec![(channel,dictionary(vec![("SockType",string("stream")),("SockPassive",Value::Boolean(true)),
                ("SockPathName",string(format!("{root}/service/agent/{channel}.sock"))),("SockPathOwner",Value::Integer(uid)),
                ("SockPathGroup",Value::Integer(gid)),("SockPathMode",Value::Integer(438))]))])),
            ("MachServices",Value::Dict(vec![(format!("ai.milvago.{edition}.review-rendezvous"),Value::Boolean(true)),
                (format!("{group}.flow-rendezvous"),Value::Boolean(true)),(format!("{group}.flow-auth"),Value::Boolean(true)),(format!("{group}.browser.requests"),Value::Boolean(true)),
                (format!("{group}.installation-health"),Value::Boolean(true))])),
        ]));
        let maintenance=document(dictionary(vec![
            ("Label",string(format!("ai.milvago.{edition}.tls-maintenance"))),
            ("ProgramArguments",Value::Array(vec![string(executable),string("maintain-macos-tls")])),
            ("UserName",string("root")),("GroupName",string("wheel")),("Umask",Value::Integer(63)),("WorkingDirectory",string("/")),
            ("RunAtLoad",Value::Boolean(true)),("StartInterval",Value::Integer(60)),("ThrottleInterval",Value::Integer(60)),("ProcessType",string("Background")),
            ("StandardInPath",string("/dev/null")),("StandardOutPath",string("/dev/null")),("StandardErrorPath",string("/dev/null")),
        ]));
        if agent.len()>LIMIT||maintenance.len()>LIMIT{return Err(refused());}
        let context=super::policy::digest(b"milvago.macos.service-jobs-context.v1",&[&runtime,team.as_bytes(),&uid.to_be_bytes(),&gid.to_be_bytes(),edition.as_bytes(),release.as_bytes()]);
        let commitment=super::policy::digest(b"milvago.macos.service-jobs-bundle.v1",&[&context,FILES[0].as_bytes(),&agent,FILES[1].as_bytes(),&maintenance]);
        Ok(Self{files:[agent,maintenance],context,commitment})
    }
    pub(super) fn files(&self)->impl Iterator<Item=(&'static str,&[u8])>{FILES.into_iter().zip(self.files.iter().map(Vec::as_slice))}
    pub(super) fn context(&self)->[u8;32]{self.context}
    pub(super) fn commitment(&self)->[u8;32]{self.commitment}
}
#[derive(Clone,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Publication{pub schema:u32,pub intent_sha256:String,pub bundle:[u8;32],pub node:crate::macos_file_identity::PersistentIdentity}
fn stamp(m:&std::fs::Metadata)->(u64,u64,u32,u32,u32,u64,u64,i64,i64,i64,i64){(m.dev(),m.ino(),m.uid(),m.gid(),m.mode(),m.nlink(),m.len(),m.mtime(),m.mtime_nsec(),m.ctime(),m.ctime_nsec())}
fn read(tree:&Directory,name:&str)->io::Result<Vec<u8>>{
    let mut file=tree.open_regular(name,LIMIT,false)?;let before=crate::protected_unix::acl_metadata(&file)?;
    if before.uid()!=0||before.gid()!=0||before.mode()&0o7777!=0o644{return Err(refused());}
    let mut bytes=Vec::new();Read::by_ref(&mut file).take(LIMIT as u64+1).read_to_end(&mut bytes)?;
    if bytes.len()>LIMIT||bytes.len()as u64!=before.len()||stamp(&before)!=stamp(&crate::protected_unix::acl_metadata(&file)?){return Err(refused());}Ok(bytes)
}
pub(super) fn verify(public:&Directory,runtime:[u8;32],team:&str,uid:u32,gid:u32)->io::Result<()>{
    let expected=Bundle::new(runtime,team,uid,gid)?;verify_bundle(public,&expected).map(|_|())
}
// Historical archive metadata only. No Bundle, client policy or ordinary
// version override escapes. The caller supplies its retained signed pair.
#[cfg(any(target_os="macos",all(test,target_os="linux")))]
pub(super) fn historical_tree_data(tree:&Directory,runtime:[u8;32],team:&str,uid:u32,gid:u32,release:&str)->io::Result<(Publication,[u8;32],[u8;32])>{
    let expected=Bundle::with_release(runtime,team,uid,gid,release)?;
    Ok((verify_tree(tree,&expected)?,expected.context(),expected.commitment()))
}
pub(super) fn verify_files(tree:&Directory,expected:&Bundle)->io::Result<()>{
    for(name,content)in expected.files(){if read(tree,name)?!=content{return Err(refused());}}Ok(())
}
pub(super) fn verify_bundle(public:&Directory,expected:&Bundle)->io::Result<Publication>{
    let tree=public.directory(NAME,0,false)?;let node=tree.metadata()?;
    let value=verify_tree(&tree,expected)?;
    let current=public.directory(NAME,0,false)?;let after=current.metadata()?;
    if !tree.same_directory(&current)?||stamp(&node)!=stamp(&after)||verify_tree(&current,expected)?!=value{return Err(refused());}Ok(value)
}
pub(super) fn verify_tree(tree:&Directory,expected:&Bundle)->io::Result<Publication>{
    let node=tree.metadata()?;
    if node.uid()!=0||node.gid()!=0||node.mode()&0o7777!=0o755{return Err(refused());}
    let bytes=read(&tree,RECEIPT)?;let value:Publication=serde_json::from_slice(&bytes).map_err(|_|refused())?;
    if value.schema!=2||value.bundle!=expected.commitment()||value.node!=tree.persistent_identity()?
        ||value.intent_sha256.len()!=64||!value.intent_sha256.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))||value.intent_sha256.bytes().all(|b|b==b'0')
        ||serde_json::to_vec(&value).map_err(|_|refused())?!=bytes{return Err(refused());}
    verify_files(&tree,expected)?;
    let after=tree.metadata()?;
    if stamp(&node)!=stamp(&after)||read(tree,RECEIPT)?!=bytes{return Err(refused());}
    verify_files(tree,expected)?;Ok(value)
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn proxy_service_jobs_requires_bounded_runtime_team_and_numeric_accounts(){
        assert!(Bundle::new([7;32],"AAAAAAAAAA",1000,1001).is_ok());
        for team in ["","aaaaaaaaaa","AAAAAAAAA","AAAAA\"AAAA","AAAAA\0AAAA","ééééé"]{assert!(Bundle::new([7;32],team,1000,1001).is_err());}
        assert!(Bundle::new([0;32],"AAAAAAAAAA",1000,1001).is_err());
        for(uid,gid)in [(0,1001),(1000,0),(u32::MAX,1001),(1000,i32::MAX as u32+1)]{assert!(Bundle::new([7;32],"AAAAAAAAAA",uid,gid).is_err());}
    }
    #[test]fn proxy_service_jobs_context_binds_each_identity_input_without_changing_root_schedule(){
        let original=Bundle::new([7;32],"AAAAAAAAAA",1000,1001).unwrap();
        for(runtime,team,uid,gid)in [([8;32],"AAAAAAAAAA",1000,1001),([7;32],"BBBBBBBBBB",1000,1001),([7;32],"AAAAAAAAAA",1002,1001),([7;32],"AAAAAAAAAA",1000,1003)]{
            let next=Bundle::new(runtime,team,uid,gid).unwrap();assert_ne!(next.context(),original.context());assert_ne!(next.commitment(),original.commitment());assert_eq!(next.files[1],original.files[1]);
        }
    }
    #[test]fn proxy_service_jobs_xml_escapes_text_and_keeps_types_distinct(){
        let bytes=document(dictionary(vec![("<&\"'",string("<&>\"'")),("integer",Value::Integer(63)),("flag",Value::Boolean(false))]));
        let text=String::from_utf8(bytes).unwrap();assert!(text.contains("<key>&lt;&amp;&quot;&apos;</key><string>&lt;&amp;&gt;&quot;&apos;</string>"));assert!(text.contains("<integer>63</integer>")&&text.contains("<false/>"));
    }
    #[test]fn proxy_service_jobs_matches_independent_python_launchd_plan(){
        use std::{io::Write,process::{Command,Stdio}};
        let bundle=Bundle::new([7;32],"AAAAAAAAAA",1000,1001).unwrap();
        let root=CoordinatorJob::new(&super::super::lifecycle_service::Pins{team:"AAAAAAAAAA".into(),edition:crate::extension_update::EDITION.into(),agent:[7;20],app:[8;20],context:[9;32]}).unwrap();
        let input=serde_json::json!({"input":{"schema":1,"edition":crate::extension_update::EDITION,"release":env!("CARGO_PKG_VERSION"),"team_id":"AAAAAAAAAA","service_uid":1000,"service_gid":1001},
            "agent":std::str::from_utf8(&bundle.files[0]).unwrap(),"maintenance":std::str::from_utf8(&bundle.files[1]).unwrap(),"coordinator":std::str::from_utf8(root.bytes()).unwrap()});
        let script="import importlib.util,json,plistlib,sys; spec=importlib.util.spec_from_file_location('plan',sys.argv[1]); plan=importlib.util.module_from_spec(spec); spec.loader.exec_module(plan); value=json.load(sys.stdin); expected=plan.inputs(json.dumps(value['input']).encode('ascii')); assert plistlib.loads(value['agent'].encode())==plan.job(expected); assert plistlib.loads(value['maintenance'].encode())==plan.maintenance_job(expected); assert plistlib.loads(value['coordinator'].encode())==plan.coordinator_job(expected); print('SERVICE_JOBS_PLIST_ORACLE_OK')";
        let mut child=Command::new("/usr/bin/python3").args(["-I","-B","-c",script,concat!(env!("CARGO_MANIFEST_DIR"),"/scripts/macos-service-plan.py")])
            .env_clear().env("PATH","/usr/bin:/bin").env("HOME",std::env::var_os("HOME").unwrap()).env("TMPDIR",std::env::var_os("TMPDIR").unwrap())
            .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        child.stdin.take().unwrap().write_all(&serde_json::to_vec(&input).unwrap()).unwrap();let result=child.wait_with_output().unwrap();
        assert!(result.status.success(),"{}",String::from_utf8_lossy(&result.stderr));assert_eq!(result.stdout,b"SERVICE_JOBS_PLIST_ORACLE_OK\n");
    }
}
