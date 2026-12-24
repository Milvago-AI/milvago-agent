//! Minimal Agent requirements carried by the Root provider's own installed
//! bundle. These are pins, never a running peer or application-flow proof.
//! Build this resource after signing Agent; the full runtime manifest is separate.
use super::peer::MacPeerPolicy;
use serde::Deserialize;
const LIMIT:usize=8*1024;
const RESOURCE:&str="milvago-agent-pins.json";
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(super) enum Error{Identity,Source,Document,Policy}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document{schema:u32,edition:String,release:String,team_id:String,agent:Pin}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pin{cdhashes:Vec<String>}

pub(super) struct Names{rendezvous:String,authentication:String,installation_health:String}
impl Names{
    pub(super) fn for_agent(agent:&MacPeerPolicy)->Result<Self,Error>{
        let(team,identifier,_)=agent.worker_parts();let edition=crate::extension_update::EDITION;
        if identifier!=format!("ai.milvago.{edition}.agent"){return Err(Error::Policy);}
        // Fixed names are children of the provisioned App Group. The signing
        // team comes only from this exact installed Agent policy, never IPC.
        let group=format!("{team}.ai.milvago.{edition}");
        Ok(Self{rendezvous:format!("{group}.flow-rendezvous"),authentication:format!("{group}.flow-auth"),
            installation_health:format!("{group}.installation-health")})
    }
    pub(super) fn rendezvous(&self)->&str{&self.rendezvous}
    pub(super) fn authentication(&self)->&str{&self.authentication}
    pub(super) fn installation_health(&self)->&str{&self.installation_health}
}
pub(super) struct OwnBundlePins{agent:MacPeerPolicy,names:Names}
impl OwnBundlePins{
    pub(super) fn agent(&self)->&MacPeerPolicy{&self.agent}
    pub(super) fn names(&self)->&Names{&self.names}
}
fn root_identity(real:u32,effective:u32)->bool{real==0&&effective==0}
fn parse(bytes:&[u8])->Result<OwnBundlePins,Error>{
    if bytes.len()>LIMIT{return Err(Error::Document);}
    let document:Document=serde_json::from_slice(bytes).map_err(|_|Error::Document)?;
    let edition=crate::extension_update::EDITION;
    if document.schema!=1||document.edition!=edition||document.release!=env!("CARGO_PKG_VERSION")
        ||!(1..=4).contains(&document.agent.cdhashes.len()){return Err(Error::Document);}
    let mut hashes=Vec::with_capacity(document.agent.cdhashes.len());
    for text in document.agent.cdhashes{
        if text.len()!=40||!text.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)){return Err(Error::Policy);}
        let mut hash=[0;20];
        for(index,pair)in text.as_bytes().chunks_exact(2).enumerate(){
            let digit=|b:u8|if b.is_ascii_digit(){b-b'0'}else{b-b'a'+10};hash[index]=16*digit(pair[0])+digit(pair[1]);
        }hashes.push(hash);
    }
    let agent=MacPeerPolicy::new(&document.team_id,&format!("ai.milvago.{edition}.agent"),hashes).map_err(|_|Error::Policy)?;
    let names=Names::for_agent(&agent)?;Ok(OwnBundlePins{agent,names})
}
fn read(root:&crate::protected_unix::Directory)->Result<OwnBundlePins,Error>{parse(&root.read(RESOURCE,LIMIT,false).map_err(|_|Error::Source)?)}

#[cfg(target_os="macos")]
fn load()->Result<OwnBundlePins,Error>{
    use core_foundation::{base::{CFTypeRef,CFEqual,CFRelease,TCFType},string::{CFString,CFStringRef}};
    use std::{ffi::{c_void,CStr,OsStr},os::unix::ffi::OsStrExt,path::Path};
    #[link(name="CoreFoundation",kind="framework")]
    unsafe extern "C"{
        fn CFBundleGetMainBundle()->*const c_void;
        fn CFBundleCopyBundleURL(bundle:*const c_void)->CFTypeRef;
        fn CFBundleGetValueForInfoDictionaryKey(bundle:*const c_void,key:CFStringRef)->CFTypeRef;
        fn CFURLGetFileSystemRepresentation(url:CFTypeRef,resolve:u8,buffer:*mut u8,capacity:isize)->u8;
    }
    if !root_identity(unsafe{libc::getuid()},unsafe{libc::geteuid()}){return Err(Error::Identity);}
    let bundle=unsafe{CFBundleGetMainBundle()};if bundle.is_null(){return Err(Error::Source);}
    let url=unsafe{CFBundleCopyBundleURL(bundle)};if url.is_null(){return Err(Error::Source);}
    struct Owned(CFTypeRef);impl Drop for Owned{fn drop(&mut self){unsafe{CFRelease(self.0);}}}
    let url=Owned(url);let mut buffer=[0u8;4097];
    if unsafe{CFURLGetFileSystemRepresentation(url.0,1,buffer.as_mut_ptr(),buffer.len() as isize)}==0{return Err(Error::Source);}
    let bytes=CStr::from_bytes_until_nul(&buffer).map_err(|_|Error::Source)?.to_bytes();
    if bytes.is_empty()||bytes.len()>4096{return Err(Error::Source);}
    // Fixed global resource, no localized lookup, caller path, cwd or runtime
    // environment override. Every component and the read FD remain protected.
    let resources=Path::new(OsStr::from_bytes(bytes)).join("Contents/Resources");
    let root=crate::protected_unix::Directory::open(&resources,0,false).map_err(|_|Error::Source)?;
    let identifier=format!("ai.milvago.{}.network-proxy",crate::extension_update::EDITION);
    for(key,expected)in [("CFBundleIdentifier",identifier.as_str()),("CFBundleShortVersionString",env!("CARGO_PKG_VERSION")),("CFBundleVersion",env!("CARGO_PKG_VERSION"))]{
        let key=CFString::new(key);let expected=CFString::new(expected);
        let value=unsafe{CFBundleGetValueForInfoDictionaryKey(bundle,key.as_concrete_TypeRef())};
        if value.is_null()||unsafe{CFEqual(value,expected.as_CFTypeRef())}==0{return Err(Error::Document);}
    }
    let pins=read(&root)?;
    if !root_identity(unsafe{libc::getuid()},unsafe{libc::geteuid()}){return Err(Error::Identity);}Ok(pins)
}
#[cfg(target_os="macos")]
pub(super) fn installed()->Result<&'static OwnBundlePins,Error>{
    static PINS:std::sync::OnceLock<Result<OwnBundlePins,Error>>=std::sync::OnceLock::new();
    if !root_identity(unsafe{libc::getuid()},unsafe{libc::geteuid()}){return Err(Error::Identity);}
    let pins=PINS.get_or_init(load).as_ref().map_err(|e|*e)?;
    if !root_identity(unsafe{libc::getuid()},unsafe{libc::geteuid()}){return Err(Error::Identity);}Ok(pins)
}

#[cfg(test)]
mod tests{
    use super::*;
    use serde_json::{Value,json};
    fn document()->Value{json!({"schema":1,"edition":crate::extension_update::EDITION,"release":env!("CARGO_PKG_VERSION"),"team_id":"AAAAAAAAAA","agent":{"cdhashes":["11".repeat(20)]}})}
    fn decode(value:&Value)->Result<OwnBundlePins,Error>{parse(&serde_json::to_vec(value).unwrap())}
    #[test]fn proxy_root_pins_minimal_document_binds_compiled_agent_and_fixed_app_group_names(){
        let pins=decode(&document()).unwrap();let group=format!("AAAAAAAAAA.ai.milvago.{}",crate::extension_update::EDITION);
        assert_eq!(pins.names().rendezvous(),format!("{group}.flow-rendezvous"));assert_eq!(pins.names().authentication(),format!("{group}.flow-auth"));
        assert_eq!(pins.names().installation_health(), format!("{group}.installation-health"));
        assert!(pins.agent().message_requirement().contains(&format!("identifier \"ai.milvago.{}.agent\"",crate::extension_update::EDITION)));
        assert_eq!(pins.agent().admits(0x12000,&[0x11;20]),Ok(()));assert!(pins.agent().admits(0x12000,&[0x22;20]).is_err());
        for name in [pins.names().rendezvous(),pins.names().authentication(),pins.names().installation_health()]{assert!(name.len()<=127&&name.is_ascii());}
    }
    #[test]fn proxy_root_pins_refuses_other_release_edition_schema_and_dynamic_account_authority(){
        for(key,value)in [("schema",json!(2)),("edition",json!("other")),("release",json!("0.0.0")),("service_uid",json!(501)),("helpers",json!({})),("path",json!("/synthetic"))]{let mut bad=document();bad[key]=value;assert!(decode(&bad).is_err());}
        let mut bad=document();bad["agent"]["pid"]=json!(123);assert!(decode(&bad).is_err());
    }
    #[test]fn proxy_root_pins_refuses_duplicate_truncated_binary_and_oversized_documents(){
        let text=serde_json::to_string(&document()).unwrap();
        for bytes in [Vec::new(),vec![0xff],b"null".to_vec(),b"[]".to_vec(),text.as_bytes()[..text.len()-1].to_vec(),format!("{{\"schema\":1,{}",&text[1..]).into_bytes(),vec![b' ';LIMIT+1]]{assert!(parse(&bytes).is_err());}
    }
    #[test]fn proxy_root_pins_refuses_requirement_injection_and_unqualified_code_hashes(){
        for team in ["", "AAAAAAAAA", "aaaaaaaaaa", "AAAAA\"AAAA", "AAAAA\0AAAA", "ééééé"]{let mut bad=document();bad["team_id"]=json!(team);assert!(decode(&bad).is_err());}
        for hashes in [json!([]),json!(["00".repeat(20)]),json!(["AA".repeat(20)]),json!(["x".repeat(40)]),json!(["11".repeat(21)]),json!(["11".repeat(20),"11".repeat(20)]),json!(vec!["11".repeat(20);5]),json!([{"image":"synthetic"}])]{let mut bad=document();bad["agent"]["cdhashes"]=hashes;assert!(decode(&bad).is_err());}
    }
    #[test]fn proxy_root_pins_names_cannot_be_derived_from_another_signed_role(){
        for identifier in ["test.synthetic.agent",&format!("ai.milvago.{}.review",crate::extension_update::EDITION),&format!("ai.milvago.{}.network-proxy",crate::extension_update::EDITION)]{
            let other=MacPeerPolicy::new("AAAAAAAAAA",identifier,vec![[0x11;20]]).unwrap();assert!(Names::for_agent(&other).is_err());
        }
    }
    #[test]fn proxy_root_pins_qualification_changes_signature_requirement_without_changing_namespace(){
        let old=decode(&document()).unwrap();let mut next=document();next["agent"]["cdhashes"]=json!(["22".repeat(20)]);let next=decode(&next).unwrap();
        assert_ne!(old.agent().message_requirement(),next.agent().message_requirement());assert_eq!(old.names().rendezvous(),next.names().rendezvous());
        assert_eq!(old.names().installation_health(), next.names().installation_health());
        let mut other=document();other["team_id"]=json!("BBBBBBBBBB");let other=decode(&other).unwrap();assert_ne!(old.names().authentication(),other.names().authentication());
    }
    #[test]fn proxy_root_pins_factory_identity_is_root_only_without_relaxing_nonroot_workers(){
        assert!(root_identity(0,0));for(real,effective)in [(501,501),(0,501),(501,0),(u32::MAX,u32::MAX)]{assert!(!root_identity(real,effective));}
    }
    #[test]fn proxy_root_pins_resource_read_is_bounded_and_refuses_redirected_or_unknown_input(){
        use std::{fs,os::unix::fs::{symlink,PermissionsExt}};
        let dir=tempfile::tempdir().unwrap();fs::set_permissions(dir.path(),fs::Permissions::from_mode(0o700)).unwrap();
        let root=crate::protected_unix::Directory::fixture(dir.path()).unwrap();
        assert!(read(&root).is_err());fs::write(dir.path().join(RESOURCE),serde_json::to_vec(&document()).unwrap()).unwrap();assert!(read(&root).is_ok());
        fs::write(dir.path().join(RESOURCE),vec![b' ';LIMIT+1]).unwrap();assert!(read(&root).is_err());
        fs::remove_file(dir.path().join(RESOURCE)).unwrap();fs::write(dir.path().join("other.json"),serde_json::to_vec(&document()).unwrap()).unwrap();symlink("other.json",dir.path().join(RESOURCE)).unwrap();assert!(read(&root).is_err());
    }
}
