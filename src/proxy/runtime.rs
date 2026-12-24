//! Installed role requirements, not observations of running code. The package
//! must publish this root-owned document and restart the service and clients on replacement.
//! Never discover or repair these trust anchors from an untrusted executable.
use super::peer::MacPeerPolicy;
use crate::protected_unix::Directory;
use serde::Deserialize;

const LIMIT:usize=16*1024;
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(super) enum Error{Identity,Source,Document,Policy}
impl std::fmt::Display for Error{fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{write!(f,"proxy runtime installation: {self:?}")}}
impl std::error::Error for Error{}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document{schema:u32,edition:String,release:String,service_uid:u32,team_id:String,agent:Pin,helpers:Helpers}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Helpers{verifier:Pin,review:Pin,flow:Pin}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pin{cdhashes:Vec<String>}

#[derive(Clone,Copy)]
pub(super) enum Role{Agent,Verifier,Review,Flow}
pub(super) struct RuntimePins{service_uid:u32,agent:MacPeerPolicy,verifier:MacPeerPolicy,review:MacPeerPolicy,flow:MacPeerPolicy,digest:[u8;32]}
impl RuntimePins{
    pub(super) fn policy(&self,role:Role)->&MacPeerPolicy{match role{Role::Agent=>&self.agent,Role::Verifier=>&self.verifier,Role::Review=>&self.review,Role::Flow=>&self.flow}}
    pub(super) fn digest(&self)->[u8;32]{self.digest}
}
fn identity(real:u32,effective:u32)->bool{real!=0&&real!=u32::MAX&&real==effective}
fn policy(team:&str,edition:&str,role:&str,pin:Pin)->Result<MacPeerPolicy,Error>{
    if !(1..=4).contains(&pin.cdhashes.len()){return Err(Error::Policy);}
    let mut hashes=Vec::with_capacity(pin.cdhashes.len());
    for value in pin.cdhashes{
        if value.len()!=40||!value.bytes().all(|byte|byte.is_ascii_digit()||(b'a'..=b'f').contains(&byte)){return Err(Error::Policy);}
        let mut hash=[0;20];
        for (index,pair) in value.as_bytes().chunks_exact(2).enumerate(){
            let digit=|byte:u8|if byte.is_ascii_digit(){byte-b'0'}else{byte-b'a'+10};
            hash[index]=digit(pair[0])*16+digit(pair[1]);
        }
        hashes.push(hash);
    }
    MacPeerPolicy::new(team,&format!("ai.milvago.{edition}.{role}"),hashes).map_err(|_|Error::Policy)
}
fn read_document(root:&Directory)->Result<RuntimePins,Error>{
    parse_document(&root.read("runtime.json",LIMIT,false).map_err(|_|Error::Source)?,env!("CARGO_PKG_VERSION"))
}
fn parse_document(bytes:&[u8],release:&str)->Result<RuntimePins,Error>{
    let document:Document=serde_json::from_slice(bytes).map_err(|_|Error::Document)?;
    let edition=crate::extension_update::EDITION;
    if document.schema!=2||document.edition!=edition||document.release!=release||!identity(document.service_uid,document.service_uid){
        return Err(Error::Document);
    }
    let agent=policy(&document.team_id,edition,"agent",document.agent)?;
    let verifier=policy(&document.team_id,edition,"code-verifier",document.helpers.verifier)?;
    let review=policy(&document.team_id,edition,"review",document.helpers.review)?;
    let flow=policy(&document.team_id,edition,"network-proxy",document.helpers.flow)?;
    let digest=super::policy::digest(b"milvago.proxy.runtime-pins.v2",&[
        edition.as_bytes(),document.release.as_bytes(),&document.service_uid.to_be_bytes(),&agent.digest(),&verifier.digest(),&review.digest(),&flow.digest(),
    ]);
    Ok(RuntimePins{service_uid:document.service_uid,agent,verifier,review,flow,digest})
}

fn read(root:&Directory,uid:u32)->Result<RuntimePins,Error>{
    read_service_document(root,uid,read_document)
}
// Service admission is distinct from historical public requirements. The
// production reader is fixed; this private boundary also tests a mid-read change.
fn read_service_document(root:&Directory,uid:u32,load_document:impl FnOnce(&Directory)->Result<RuntimePins,Error>)->Result<RuntimePins,Error>{
    if !identity(uid,uid){return Err(Error::Identity);}
    service_directory_active(root)?;
    let pins=load_document(root)?;
    if pins.service_uid!=uid{return Err(Error::Identity);}
    service_directory_active(root)?;
    Ok(pins)
}
fn service_directory_active(root:&Directory)->Result<(),Error>{
    for name in [super::service_launchd::RETIREMENT,super::service_launchd::PROVIDER_RETIREMENT,super::service_launchd::PROVIDER_RETIREMENT_STAGE,super::service_launchd::RELEASE_MUTATION] {root.require_absent(name).map_err(|_|Error::Source)?;}Ok(())
}
// Native layout/job gates run before this final publication boundary. Close is
// checked on both outcomes; no cache or caller receives a refused set of pins.
fn finish_service_read(root:Directory,pins:RuntimePins)->Result<RuntimePins,Error>{
    let active=service_directory_active(&root);
    let closed=root.close().map_err(|_|Error::Source);
    active.and(closed)?;Ok(pins)
}

// This is a stop observer, never a source of startup/flow/cleanup authority.
// Its reference is the pins already admitted by this process, not a new file.
pub(super) struct ServiceMonitor{root:Directory,uid:u32,digest:[u8;32]}
impl ServiceMonitor{
    fn capture(root:Directory,uid:u32,expected:[u8;32])->Result<Self,Error>{
        let pins=read(&root,uid)?;
        if pins.digest()!=expected{return Err(Error::Source);}
        Ok(Self{root,uid,digest:expected})
    }
    fn check_root(&self,current:Directory)->Result<(),Error>{
        let result=(||{
            service_directory_active(&self.root)?;
            if self.root.object_identity().map_err(|_|Error::Source)?!=current.object_identity().map_err(|_|Error::Source)?{
                return Err(Error::Source);
            }
            if read(&self.root,self.uid)?.digest()!=self.digest||read(&current,self.uid)?.digest()!=self.digest{
                return Err(Error::Source);
            }
            service_directory_active(&self.root)?;service_directory_active(&current)
        })();
        let closed=current.close().map_err(|_|Error::Source);
        result.and(closed)?;service_directory_active(&self.root)
    }
    #[cfg(target_os="macos")]
    fn check_uid(&self)->Result<(),Error>{
        if unsafe{libc::getuid()}!=self.uid||unsafe{libc::geteuid()}!=self.uid{return Err(Error::Identity);}Ok(())
    }
    #[cfg(target_os="macos")]
    pub(super) fn installed()->Result<Self,Error>{
        let expected=installed()?;
        if unsafe{libc::getuid()}!=expected.service_uid||unsafe{libc::geteuid()}!=expected.service_uid{return Err(Error::Identity);}
        let value=Self::capture(installed_root()?,expected.service_uid,expected.digest())?;
        value.check()?;Ok(value)
    }
    #[cfg(target_os="macos")]
    pub(super) fn check(&self)->Result<(),Error>{
        self.check_uid()?;self.check_root(installed_root()?)?;self.check_uid()
    }
    pub(super) fn close(self)->Result<(),Error>{self.root.close().map_err(|_|Error::Source)}
    #[cfg(test)]
    pub(super) fn fixture(root:Directory,uid:u32,expected:[u8;32])->Result<Self,Error>{Self::capture(root,uid,expected)}
    #[cfg(test)]
    pub(super) fn check_fixture(&self,current:Directory)->Result<(),Error>{self.check_root(current)}
}

/// Public installation requirements for a client in any account. This is not
/// a server observation: kernel sender, signature and view binding remain required.
/// Keeping this distinct must not relax the service's own-account check.
pub(super) struct ClientPins{agent:MacPeerPolicy,service_uid:u32,digest:[u8;32]}
impl ClientPins{
    pub(super) fn service_names(&self) -> Result<super::root_pins::Names, super::root_pins::Error> {
        super::root_pins::Names::for_agent(&self.agent)
    }
    pub(super) fn agent(&self)->&MacPeerPolicy{&self.agent}
    pub(super) fn service_uid(&self)->u32{self.service_uid}
    /// Fingerprint of this complete pins document, not a unique machine or installation identity.
    pub(super) fn digest(&self)->[u8;32]{self.digest}
}
// Model a worker compiled for the synthetic predecessor in the Linux test process.
#[cfg(all(test,target_os="linux"))]
pub(super) fn fixture_predecessor(root:&Directory)->Result<ClientPins,Error>{
    let pins=parse_document(&root.read("runtime.json",LIMIT,false).map_err(|_|Error::Source)?,"0.0.0")?;
    Ok(ClientPins{agent:pins.agent,service_uid:pins.service_uid,digest:pins.digest})
}
pub(super) fn read_client(root:&Directory)->Result<ClientPins,Error>{
    let pins=read_document(root)?;
    Ok(ClientPins{agent:pins.agent,service_uid:pins.service_uid,digest:pins.digest})
}
#[cfg(any(target_os="macos",all(test,target_os="linux")))]
pub(super) fn read_bound_client(root:&Directory,binding:&super::policy::installation::RetainedRuntime<'_>)->Result<ClientPins,Error>{
    let bytes=root.read("runtime.json",LIMIT,false).map_err(|_|Error::Source)?;
    bound_client_bytes(&bytes,binding)
}
#[cfg(any(target_os="macos",all(test,target_os="linux")))]
pub(super) fn bound_client_bytes(bytes:&[u8],binding:&super::policy::installation::RetainedRuntime<'_>)->Result<ClientPins,Error>{
    let release=binding.version_for(bytes).map_err(|_|Error::Document)?;
    let pins=parse_document(bytes,release)?;
    Ok(ClientPins{agent:pins.agent,service_uid:pins.service_uid,digest:pins.digest})
}
#[cfg(any(target_os="macos",all(test,target_os="linux")))]
pub(super) fn prospective_client_bytes(bytes:&[u8],expected:&super::policy::installation::ProspectiveRuntime<'_>)->Result<ClientPins,Error>{
    let release=expected.version_for(bytes).map_err(|_|Error::Document)?;
    let pins=parse_document(bytes,release)?;
    expected.version_for(bytes).map_err(|_|Error::Document)?;
    Ok(ClientPins{agent:pins.agent,service_uid:pins.service_uid,digest:pins.digest})
}
// Layout receipt correlation only. No peer policy, ClientPins, Binding or
// service admission escapes this parser. Recovery supplies the signed version.
#[cfg(any(target_os="macos",all(test,target_os="linux")))]
pub(super) fn layout_metadata_digest(bytes:&[u8],release:&str,uid:u32)->Result<[u8;32],Error>{
    let pins=parse_document(bytes,release)?;
    if pins.service_uid!=uid{return Err(Error::Identity);}Ok(pins.digest())
}
#[cfg(target_os="macos")]
fn installed_root()->Result<Directory,Error>{
    let root=std::path::Path::new("/Library/Application Support/Milvago").join(crate::extension_update::EDITION);
    Directory::open(&root,0,false).map_err(|_|Error::Source)
}

#[cfg(target_os="macos")]
fn load(jobs:super::service_check::JobState)->Result<RuntimePins,Error>{
    let uid=unsafe{libc::geteuid()};
    if !identity(unsafe{libc::getuid()},uid){return Err(Error::Identity);}
    super::policy::installation::verify_service_credentials(uid,unsafe{libc::getegid()}).map_err(|_|Error::Identity)?;
    let root=installed_root()?;let pins=read(&root,uid)?;let gid=unsafe{libc::getegid()};
    if gid==0||gid!=unsafe{libc::getgid()}{return Err(Error::Identity);}
    super::service_layout::verify(&root,pins.digest(),uid,gid).map_err(|_|Error::Source)?;
    let(team,_,_)=pins.agent.worker_parts();super::service_jobs::verify(&root,pins.digest(),team,uid,gid).map_err(|_|Error::Source)?;
    match jobs{
        super::service_check::JobState::Prepared=>{
            super::tls_policy_mailbox::verify_writer(&root,gid).map_err(|_|Error::Source)?;
            super::service_launchd::require_undiscovered_at_boot_path(&root)
        },
        super::service_check::JobState::Published=>super::service_launchd::verify(&root,pins.digest(),team,uid,gid),
        super::service_check::JobState::Recovering => {
            super::tls_policy_mailbox::verify_writer(&root, gid).map_err(|_| Error::Source)?;
            let bundle = super::service_jobs::Bundle::new(pins.digest(), team, uid, gid).map_err(|_| Error::Source)?;
            super::service_launchd::verify_recovery_at_boot_path(&root, &bundle)
        }
    }.map_err(|_|Error::Source)?;
    finish_service_read(root,pins)
}
#[cfg(target_os="macos")]
pub(super) fn verify_preflight(jobs:super::service_check::JobState)->Result<RuntimePins,Error>{load(jobs)}
#[cfg(target_os="macos")]
pub(super) fn installed()->Result<&'static RuntimePins,Error>{
    // A missing/invalid installation stays closed in this process. An installer
    // must reconcile the complete package and restart; no ambient path override.
    static PINS:std::sync::OnceLock<Result<RuntimePins,Error>>=std::sync::OnceLock::new();
    PINS.get_or_init(||load(super::service_check::JobState::Published)).as_ref().map_err(|error|*error)
}

#[cfg(target_os="macos")]
pub(super) fn installed_for_client()->Result<&'static ClientPins,Error>{
    // The document contains public requirements, never credentials. Client UID
    // may differ from service UID, including a root provider. This does not
    // authorize a root verifier worker or a request to the service.
    static PINS:std::sync::OnceLock<Result<ClientPins,Error>>=std::sync::OnceLock::new();
    PINS.get_or_init(||read_client(&installed_root()?)).as_ref().map_err(|error|*error)
}

#[cfg(test)]
mod tests{
    use super::*;
    use serde_json::{Value,json};
    use std::{fs,os::unix::fs::{PermissionsExt,symlink}};
    // The test runner may be root; it is not the service identity represented by the document.
    const SERVICE_UID:u32=501;
    fn document()->Value{json!({"schema":2,"edition":crate::extension_update::EDITION,"release":env!("CARGO_PKG_VERSION"),
        "service_uid":SERVICE_UID,"team_id":"AAAAAAAAAA","agent":{"cdhashes":["44".repeat(20)]},"helpers":{
            "verifier":{"cdhashes":["11".repeat(20)]},"review":{"cdhashes":["22".repeat(20)]},"flow":{"cdhashes":["33".repeat(20)]},
        }})}
    fn write(root:&std::path::Path,value:&Value){
        fs::write(root.join("runtime.json"),serde_json::to_vec(value).unwrap()).unwrap();
        fs::set_permissions(root.join("runtime.json"),fs::Permissions::from_mode(0o600)).unwrap();
    }
    fn fixture()->tempfile::TempDir{
        let root=tempfile::tempdir().unwrap();fs::set_permissions(root.path(),fs::Permissions::from_mode(0o700)).unwrap();
        write(root.path(),&document());assert!(load_fixture(root.path()).is_ok());root
    }
    fn load_fixture(root:&std::path::Path)->Result<RuntimePins,Error>{read(&Directory::fixture(root).unwrap(),SERVICE_UID)}

    fn service_monitor(root:&std::path::Path)->ServiceMonitor{
        let expected=load_fixture(root).unwrap().digest();
        ServiceMonitor::capture(Directory::fixture(root).unwrap(),SERVICE_UID,expected).unwrap()
    }
    #[test]
    fn macos_service_monitor_runtime_stable_original_and_fresh_directory_remain_admitted(){
        let root=fixture();let monitor=service_monitor(root.path());
        for _ in 0..3{monitor.check_root(Directory::fixture(root.path()).unwrap()).unwrap();}
        assert_eq!(monitor.digest,load_fixture(root.path()).unwrap().digest());
    }
    #[test]
    fn macos_service_monitor_runtime_capture_never_adopts_new_pins_over_cached_requirements(){
        let root=fixture();let expected=load_fixture(root.path()).unwrap().digest();let mut changed=document();
        changed["helpers"]["flow"]["cdhashes"]=json!(["55".repeat(20)]);write(root.path(),&changed);
        assert_ne!(load_fixture(root.path()).unwrap().digest(),expected);
        assert!(ServiceMonitor::capture(Directory::fixture(root.path()).unwrap(),SERVICE_UID,expected).is_err());
    }
    #[test]
    fn macos_service_monitor_runtime_observes_all_retirement_entries_after_capture(){
        for name in [super::super::service_launchd::RETIREMENT,super::super::service_launchd::PROVIDER_RETIREMENT,super::super::service_launchd::PROVIDER_RETIREMENT_STAGE,super::super::service_launchd::RELEASE_MUTATION]{for kind in 0..3{
            let root=fixture();let monitor=service_monitor(root.path());let path=root.path().join(name);
            monitor.check_root(Directory::fixture(root.path()).unwrap()).unwrap();
            match kind{0=>fs::write(&path,b"\x89PNG\r\nretired").unwrap(),1=>fs::create_dir(&path).unwrap(),_=>symlink("absent-target",&path).unwrap()}
            assert!(fs::symlink_metadata(&path).is_ok());
            assert!(monitor.check_root(Directory::fixture(root.path()).unwrap()).is_err());
        }}
    }
    #[test]
    fn macos_service_monitor_runtime_identical_pins_in_a_replaced_directory_refuse(){
        let root=fixture();let monitor=service_monitor(root.path());let other=tempfile::tempdir().unwrap();
        fs::rename(root.path(),other.path().join("original")).unwrap();fs::create_dir(root.path()).unwrap();
        fs::set_permissions(root.path(),fs::Permissions::from_mode(0o700)).unwrap();write(root.path(),&document());
        assert_eq!(load_fixture(root.path()).unwrap().digest(),monitor.digest);
        assert!(monitor.check_root(Directory::fixture(root.path()).unwrap()).is_err());
    }
    #[test]
    fn macos_service_monitor_runtime_valid_drift_and_invalid_documents_stop_the_old_reference(){
        for invalid in [false,true]{
            let root=fixture();let monitor=service_monitor(root.path());
            if invalid{fs::write(root.path().join("runtime.json"),b"\x89PNG\r\n").unwrap();}
            else{let mut changed=document();changed["helpers"]["flow"]["cdhashes"]=json!(["55".repeat(20)]);write(root.path(),&changed);assert_ne!(load_fixture(root.path()).unwrap().digest(),monitor.digest);}
            assert!(monitor.check_root(Directory::fixture(root.path()).unwrap()).is_err());
        }
    }
    #[test]
    fn macos_service_monitor_runtime_unsafe_retained_directory_refuses_before_recovery(){
        let root=fixture();let monitor=service_monitor(root.path());let current=Directory::fixture(root.path()).unwrap();
        fs::set_permissions(root.path(),fs::Permissions::from_mode(0o777)).unwrap();
        assert!(monitor.check_root(current).is_err());
        fs::set_permissions(root.path(),fs::Permissions::from_mode(0o700)).unwrap();
        monitor.check_root(Directory::fixture(root.path()).unwrap()).unwrap();
    }

    #[test]
    fn macos_runtime_retirement_service_document_refuses_every_present_marker_kind(){
        for name in [super::super::service_launchd::RETIREMENT,super::super::service_launchd::PROVIDER_RETIREMENT,super::super::service_launchd::PROVIDER_RETIREMENT_STAGE,super::super::service_launchd::RELEASE_MUTATION] {for kind in 0..3 {
            let root=fixture();let original=load_fixture(root.path()).unwrap().digest();
            let marker=root.path().join(name);
            match kind {
                0=>fs::write(&marker,b"\x89PNG\r\nretired").unwrap(),
                1=>fs::create_dir(&marker).unwrap(),
                _=>symlink("absent-retirement-target",&marker).unwrap(),
            }
            assert!(matches!(load_fixture(root.path()),Err(Error::Source)),"service admitted marker kind {kind}");
            let directory=Directory::fixture(root.path()).unwrap();let client=read_client(&directory).unwrap();
            assert_eq!(client.digest(),original);assert_eq!(client.service_uid(),SERVICE_UID);
            directory.close().unwrap();
            if kind==1{fs::remove_dir(marker).unwrap();}else{fs::remove_file(marker).unwrap();}
            assert_eq!(load_fixture(root.path()).unwrap().digest(),original);
        }}
    }

    #[test]
    fn macos_runtime_retirement_fresh_service_read_cannot_reuse_a_previously_admitted_snapshot(){
        let root=fixture();let pins=load_fixture(root.path()).unwrap();let original=fs::read(root.path().join("runtime.json")).unwrap();
        let marker=root.path().join(super::super::service_launchd::RETIREMENT);fs::write(&marker,b"retirement now present").unwrap();
        assert!(matches!(load_fixture(root.path()),Err(Error::Source)),"fresh service admission reused bare pins after retirement");
        let directory=Directory::fixture(root.path()).unwrap();let client=read_client(&directory).unwrap();
        assert_eq!(client.digest(),pins.digest());assert_eq!(fs::read(root.path().join("runtime.json")).unwrap(),original);
        assert_eq!(fs::read(marker).unwrap(),b"retirement now present");directory.close().unwrap();
    }

    #[test]
    fn macos_runtime_retirement_marker_during_document_load_refuses_decoded_pins(){
        let root=fixture();let directory=Directory::fixture(root.path()).unwrap();let changed=std::cell::Cell::new(false);
        let result=read_service_document(&directory,SERVICE_UID,|directory|{
            let pins=read_document(directory)?;
            fs::write(root.path().join(super::super::service_launchd::RETIREMENT),b"retired during decode").unwrap();
            changed.set(true);Ok(pins)
        });
        assert!(changed.get());assert!(matches!(result,Err(Error::Source)));directory.close().unwrap();
    }
    #[test]
    fn macos_release_mutation_service_fence_is_rechecked_during_and_after_load(){
        for final_boundary in [false,true]{
            let root=fixture();let directory=Directory::fixture(root.path()).unwrap();let marker=root.path().join(super::super::service_launchd::RELEASE_MUTATION);
            if final_boundary{
                let pins=read(&directory,SERVICE_UID).unwrap();fs::write(&marker,b"incomplete replacement").unwrap();
                assert!(matches!(finish_service_read(directory,pins),Err(Error::Source)));
            }else{
                let result=read_service_document(&directory,SERVICE_UID,|directory|{let pins=read_document(directory)?;fs::write(&marker,b"\x89PNG\r\n").unwrap();Ok(pins)});
                assert!(matches!(result,Err(Error::Source)));directory.close().unwrap();
            }
            // Public requirements remain administrative data during a fence;
            // they cannot admit a service or satisfy the stop monitor.
            let directory=Directory::fixture(root.path()).unwrap();assert_eq!(read_client(&directory).unwrap().service_uid(),SERVICE_UID);
            assert!(ServiceMonitor::capture(directory,SERVICE_UID,[1;32]).is_err());
        }
    }
    #[test]
    fn macos_runtime_retirement_final_load_boundary_rechecks_after_prior_admission(){
        for retire in [false,true]{
            let root=fixture();let directory=Directory::fixture(root.path()).unwrap();let pins=read(&directory,SERVICE_UID).unwrap();let digest=pins.digest();
            if retire{fs::write(root.path().join(super::super::service_launchd::RETIREMENT),b"retired after earlier gates").unwrap();}
            let result=finish_service_read(directory,pins);
            if retire{assert!(matches!(result,Err(Error::Source)));}else{assert_eq!(result.unwrap().digest(),digest);}
        }
    }
    #[test]
    fn proxy_runtime_reads_exact_compiled_roles_from_protected_metadata(){
        let root=fixture();let pins=load_fixture(root.path()).unwrap();
        for (role,suffix,hash) in [(Role::Agent,"agent",[0x44;20]),(Role::Verifier,"code-verifier",[0x11;20]),(Role::Review,"review",[0x22;20]),(Role::Flow,"network-proxy",[0x33;20])]{
            let policy=pins.policy(role);assert!(policy.requirement().contains(&format!("ai.milvago.{}.{suffix}",crate::extension_update::EDITION)));
            assert_eq!(policy.admits(0x12000,&hash),Ok(()));assert!(policy.admits(0x12000,&[0x77;20]).is_err());
        }
        assert_ne!(pins.digest(),[0;32]);
    }
    #[test]
    fn proxy_runtime_requires_a_real_matching_nonroot_service_identity(){
        assert!(identity(501,501));
        for (real,effective) in [(0,0),(0,501),(501,0),(501,502),(u32::MAX,u32::MAX)]{assert!(!identity(real,effective));}
        let root=fixture();assert!(matches!(read(&Directory::fixture(root.path()).unwrap(),0),Err(Error::Identity)));
    }
    #[test]
    fn proxy_runtime_refuses_other_edition_release_schema_and_account(){
        let root=fixture();
        for (key,value) in [("schema",json!(1)),("edition",json!("other-edition")),("release",json!("0.0.0")),("service_uid",json!(0))]{
            let mut bad=document();bad[key]=value;write(root.path(),&bad);assert!(load_fixture(root.path()).is_err());
        }
    }
    #[test]
    fn proxy_runtime_refuses_unknown_duplicate_malformed_and_oversized_documents(){
        let root=fixture();let mut unknown=document();unknown["path"]=json!("/untrusted");write(root.path(),&unknown);assert!(load_fixture(root.path()).is_err());
        let mut unknown=document();unknown["helpers"]["flow"]["identifier"]=json!("other.helper");write(root.path(),&unknown);assert!(load_fixture(root.path()).is_err());
        let complete=serde_json::to_string(&document()).unwrap();
        let duplicate=format!("{{\"schema\":2,{}",&complete[1..]).into_bytes();
        for bytes in [b"{}".to_vec(),b"null".to_vec(),duplicate,vec![b' ';LIMIT+1],vec![0xff]]{
            fs::write(root.path().join("runtime.json"),bytes).unwrap();assert!(load_fixture(root.path()).is_err());
        }
    }
    #[test]
    fn proxy_runtime_refuses_non_numeric_or_out_of_range_account_claims(){
        let root=fixture();
        for value in [json!("501"),json!(-1),json!(1.5),json!(true),json!({"image":"synthetic"}),json!(4294967296u64),Value::Null]{
            let mut bad=document();bad["service_uid"]=value;write(root.path(),&bad);assert!(load_fixture(root.path()).is_err());
        }
    }
    #[test]
    fn proxy_runtime_requires_bounded_canonical_nonzero_version_pins(){
        let root=fixture();
        for pins in [json!([]),json!(["00".repeat(20)]),json!(["11".repeat(20),"11".repeat(20)]),json!(vec!["11".repeat(20);5]),json!(["AA".repeat(20)]),json!(["x".repeat(40)]),json!(["11".repeat(21)]),json!([{"image":"synthetic"}])]{
            let mut bad=document();bad["helpers"]["verifier"]["cdhashes"]=pins;write(root.path(),&bad);assert!(load_fixture(root.path()).is_err());
        }
        for team in ["aaaaaaaaaa","AAAAAAAAA","AAAAA\"AAAA","ééééé"]{
            let mut bad=document();bad["team_id"]=json!(team);write(root.path(),&bad);assert!(load_fixture(root.path()).is_err());
        }
    }
    #[test]
    fn proxy_runtime_digest_binds_each_role_and_signing_team(){
        let root=fixture();let original=load_fixture(root.path()).unwrap().digest();
        for role in ["verifier","review","flow"]{
            let mut changed=document();changed["helpers"][role]["cdhashes"]=json!(["77".repeat(20)]);write(root.path(),&changed);
            assert_ne!(load_fixture(root.path()).unwrap().digest(),original);
        }
        let mut changed=document();changed["agent"]["cdhashes"]=json!(["77".repeat(20)]);write(root.path(),&changed);assert_ne!(load_fixture(root.path()).unwrap().digest(),original);
        let mut changed=document();changed["team_id"]=json!("BBBBBBBBBB");write(root.path(),&changed);assert_ne!(load_fixture(root.path()).unwrap().digest(),original);
    }
    #[test]
    fn proxy_runtime_retains_owned_requirements_and_normalizes_pin_order(){
        let root=fixture();let held=load_fixture(root.path()).unwrap();let original=held.digest();
        let mut changed=document();changed["helpers"]["review"]["cdhashes"]=json!(["44".repeat(20),"22".repeat(20)]);write(root.path(),&changed);
        let next=load_fixture(root.path()).unwrap().digest();assert_ne!(next,original);assert_eq!(held.digest(),original);
        changed["helpers"]["review"]["cdhashes"]=json!(["22".repeat(20),"44".repeat(20)]);write(root.path(),&changed);
        assert_eq!(load_fixture(root.path()).unwrap().digest(),next);
    }
    #[test]
    fn proxy_runtime_rejects_symlinks_hardlinks_fifos_and_writable_pins(){
        for kind in 0..4{
            let root=fixture();let path=root.path().join("runtime.json");
            match kind{
                0=>{let target=root.path().join("target");fs::rename(&path,&target).unwrap();symlink(target,&path).unwrap();},
                1=>{fs::hard_link(&path,root.path().join("alias")).unwrap();},
                2=>{fs::remove_file(&path).unwrap();let path=std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();assert_eq!(unsafe{libc::mkfifo(path.as_ptr(),0o600)},0);},
                _=>fs::set_permissions(&path,fs::Permissions::from_mode(0o666)).unwrap(),
            }
            assert!(load_fixture(root.path()).is_err());assert!(read_client(&Directory::fixture(root.path()).unwrap()).is_err());
        }
    }
    #[test]
    fn proxy_runtime_client_pins_allow_a_distinct_account_without_weakening_service_identity(){
        let root=fixture();let directory=Directory::fixture(root.path()).unwrap();
        let client=read_client(&directory).unwrap();
        assert_eq!(client.service_uid(),SERVICE_UID);
        assert_eq!(client.agent().admits(0x12000,&[0x44;20]),Ok(()));
        for uid in [0,502,u32::MAX]{assert!(matches!(read(&directory,uid),Err(Error::Identity)));}
        assert!(read(&directory,SERVICE_UID).is_ok());
    }
    #[test]
    fn proxy_runtime_client_digest_commits_to_the_complete_pins_document(){
        let root=fixture();let directory=Directory::fixture(root.path()).unwrap();
        let original=read_client(&directory).unwrap().digest();assert_eq!(original,read(&directory,SERVICE_UID).unwrap().digest());
        for role in ["agent","verifier","review","flow"]{
            let mut changed=document();
            let pin=if role=="agent"{&mut changed["agent"]}else{&mut changed["helpers"][role]};
            pin["cdhashes"]=json!(["88".repeat(20)]);write(root.path(),&changed);
            assert_ne!(read_client(&directory).unwrap().digest(),original);
        }
        let mut changed=document();changed["service_uid"]=json!(502);write(root.path(),&changed);
        let next=read_client(&directory).unwrap();assert_eq!(next.service_uid(),502);assert_ne!(next.digest(),original);
        assert!(matches!(read(&directory,SERVICE_UID),Err(Error::Identity)));
    }
    #[test]
    fn proxy_runtime_client_requires_agent_pins_and_every_helper_role(){
        let root=fixture();let directory=Directory::fixture(root.path()).unwrap();
        for role in ["agent","verifier","review","flow"]{
            let mut missing=document();
            if role=="agent"{missing.as_object_mut().unwrap().remove(role);}else{missing["helpers"].as_object_mut().unwrap().remove(role);}
            write(root.path(),&missing);assert!(read_client(&directory).is_err());
            for value in [json!({"cdhashes":[]}),json!({"cdhashes":["00".repeat(20)]}),json!({"cdhashes":["44".repeat(20)],"identifier":"other.agent"}),json!({"image":"synthetic"})]{
                let mut bad=document();if role=="agent"{bad[role]=value;}else{bad["helpers"][role]=value;}
                write(root.path(),&bad);assert!(read_client(&directory).is_err());
            }
        }
        for uid in [0,u32::MAX]{let mut bad=document();bad["service_uid"]=json!(uid);write(root.path(),&bad);assert!(read_client(&directory).is_err());}
    }
    #[test]
    fn proxy_runtime_client_holds_owned_pins_without_following_replacements(){
        let root=fixture();let directory=Directory::fixture(root.path()).unwrap();
        let held=read_client(&directory).unwrap();let original=held.digest();
        let mut changed=document();changed["agent"]["cdhashes"]=json!(["77".repeat(20)]);write(root.path(),&changed);
        let next=read_client(&directory).unwrap();assert_ne!(next.digest(),original);
        assert_eq!(held.digest(),original);assert_eq!(held.agent().admits(0x12000,&[0x44;20]),Ok(()));
        assert!(held.agent().admits(0x12000,&[0x77;20]).is_err());
        assert_eq!(next.agent().admits(0x12000,&[0x77;20]),Ok(()));
        assert!(next.agent().admits(0x12000,&[0x44;20]).is_err());
        fs::remove_file(root.path().join("runtime.json")).unwrap();assert!(read_client(&directory).is_err());assert_eq!(held.digest(),original);
    }

}
