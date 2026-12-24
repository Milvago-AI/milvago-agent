//! Native Safari web-extension producer. It speaks only to the installed browser
//! Agent, never to an application proxy, a generic host socket or SYSTEM broker.
use milvago_macos_browser_ipc as transport;
use serde::Deserialize;
use std::{ffi::c_void, sync::{Arc, OnceLock, atomic::{AtomicBool, AtomicUsize, Ordering}}};
use transport::{Deadline, Error, MAX_FRAME};
use zeroize::Zeroizing;

const MAX_ACTIVE: usize = 8;
const PINS_LIMIT: usize = 16 * 1024;
const EDITION: &str = if cfg!(feature="commercial") { "commercial" } else { "community" };

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    schema: u32,
    edition: String,
    release: String,
    team_id: String,
    agent_cdhashes: Vec<String>,
}
struct Pins {
    release: String,
    service: String,
    agent_requirement: String,
    self_requirement: String,
    executable: String,
}
fn requirement(team: &str, role: &str) -> String {
    format!("anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = \"{team}\" and identifier \"{role}\"")
}
fn pins(bytes: &[u8], edition: &str) -> Result<Pins, Error> {
    if bytes.is_empty() || bytes.len()>PINS_LIMIT || !matches!(edition,"community"|"commercial") { return Err(Error::Configuration); }
    let mut p: Profile=serde_json::from_slice(bytes).map_err(|_|Error::Configuration)?;
    if p.schema!=1 || p.edition!=edition || p.team_id.len()!=10
        || !p.team_id.bytes().all(|b|b.is_ascii_uppercase()||b.is_ascii_digit())
        || p.release.is_empty() || p.release.len()>64 || !p.release.as_bytes()[0].is_ascii_digit()
        || !p.release.bytes().all(|b|b.is_ascii_alphanumeric()||b".+-".contains(&b))
        || !(1..=4).contains(&p.agent_cdhashes.len())
        || p.agent_cdhashes.iter().any(|hash|hash.len()!=40 || hash==&"0".repeat(40)
            || !hash.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))) { return Err(Error::Configuration); }
    p.agent_cdhashes.sort();
    if p.agent_cdhashes.windows(2).any(|v|v[0]==v[1]) { return Err(Error::Configuration); }
    let alternatives=p.agent_cdhashes.iter().map(|hash|format!("cdhash H\"{hash}\"")).collect::<Vec<_>>().join(" or ");
    let agent=requirement(&p.team_id,&format!("ai.milvago.{edition}.agent"));
    Ok(Pins {
        release:p.release,
        service:format!("{}.ai.milvago.{edition}.browser.requests",p.team_id),
        agent_requirement:format!("({agent}) and ({alternatives})"),
        self_requirement:requirement(&p.team_id,&format!("ai.milvago.{edition}.safari-extension")),
        executable:format!("/Applications/Milvago {}.app/Contents/PlugIns/Milvago Safari.appex/Contents/MacOS/milvago-safari-extension",if edition=="community"{"Community"}else{"Enterprise"}),
    })
}
// The same bytes are consumed at runtime and inspected in the unsigned file.
// Missing inputs produce an empty section and cannot authorize a request.
#[used]
#[cfg_attr(target_os="macos",unsafe(link_section="__TEXT,__mlv_spins"))]
static COMPILED_PINS: [u8;include_bytes!(env!("MILVAGO_COMPILED_SAFARI_PINS_PATH")).len()]=*include_bytes!(env!("MILVAGO_COMPILED_SAFARI_PINS_PATH"));

static PINS: OnceLock<Result<Pins, Error>> = OnceLock::new();
fn installed_pins() -> Result<&'static Pins, Error> {
    PINS.get_or_init(||pins(&COMPILED_PINS,EDITION))
        .as_ref().map_err(|e|*e)
}

static ACTIVE: OnceLock<Arc<AtomicUsize>> = OnceLock::new();
struct Slot(Arc<AtomicUsize>);
impl Slot {
    fn open(active:Arc<AtomicUsize>) -> Result<Self,Error> {
        active.fetch_update(Ordering::AcqRel,Ordering::Acquire,|n|if n<MAX_ACTIVE{n.checked_add(1)}else{None})
            .map_err(|_|Error::Refused)?;
        Ok(Self(active))
    }
}
impl Drop for Slot { fn drop(&mut self) { self.0.fetch_sub(1,Ordering::AcqRel); } }
struct Session { deadline:Deadline, used:AtomicBool, _slot:Slot }
impl Session {
    fn new(active:Arc<AtomicUsize>) -> Result<Self,Error> {
        let deadline=Deadline::new()?;
        Self::with_deadline(deadline,active)
    }
    fn with_deadline(deadline:Deadline,active:Arc<AtomicUsize>)->Result<Self,Error>{
        let slot=Slot::open(active)?;
        Ok(Self{deadline,used:AtomicBool::new(false),_slot:slot})
    }
    fn dispatch(&self,bytes:&[u8],send:impl FnOnce()->Result<Vec<u8>,Error>) -> Result<Zeroizing<Vec<u8>>,Error> {
        if self.used.swap(true,Ordering::AcqRel) { return Err(Error::Refused); }
        self.deadline.remaining()?;
        if bytes.is_empty() || bytes.len()>MAX_FRAME { return Err(Error::Configuration); }
        let answer=Zeroizing::new(send()?);
        self.deadline.remaining()?;
        if answer.is_empty() || answer.len()>MAX_FRAME { return Err(Error::Refused); }
        Ok(answer)
    }
    fn query(&self,bytes:&[u8])->Result<Zeroizing<Vec<u8>>,Error> {
        self.dispatch(bytes,||{
            let p=installed_pins()?;
            check_identity(p)?;
            self.deadline.remaining()?;
            let answer=Zeroizing::new(transport::query(&p.service,&p.agent_requirement,bytes,&self.deadline)?);
            // A signed binary copied elsewhere or an installation changing during
            // the RPC cannot return a successful browser reply.
            check_identity(p)?;
            self.deadline.remaining()?;
            Ok(answer.to_vec())
        })
    }
}
#[cfg(target_os="macos")]
fn check_identity(p:&Pins)->Result<(),Error>{
    use std::ffi::CString;
    unsafe extern "C" { fn mlv_safari_check_identity(executable:*const std::ffi::c_char,requirement:*const std::ffi::c_char,release:*const std::ffi::c_char)->i32; }
    let path=CString::new(p.executable.as_str()).map_err(|_|Error::Configuration)?;
    let requirement=CString::new(p.self_requirement.as_str()).map_err(|_|Error::Configuration)?;
    let release=CString::new(p.release.as_str()).map_err(|_|Error::Configuration)?;
    if unsafe{mlv_safari_check_identity(path.as_ptr(),requirement.as_ptr(),release.as_ptr())}!=0 { return Err(Error::Refused); } Ok(())
}
#[cfg(not(target_os="macos"))]
fn check_identity(_: &Pins)->Result<(),Error>{Err(Error::Unavailable)}

/// The native owner retains this opaque handle until its worker and timer
/// callbacks are quiescent. It releases the handle exactly once, with end().
#[unsafe(no_mangle)]
pub extern "C" fn mlv_safari_begin()->*mut c_void{
    std::panic::catch_unwind(||{
        // The first sample precedes global initialization and queue allocation.
        let Ok(deadline)=Deadline::new()else{return std::ptr::null_mut();};
        Session::with_deadline(deadline,ACTIVE.get_or_init(||Arc::new(AtomicUsize::new(0))).clone())
            .map(|s|Box::into_raw(Box::new(s)).cast()).unwrap_or(std::ptr::null_mut())
    }).unwrap_or(std::ptr::null_mut())
}
/// Safety: handle is a live begin() result held by the native owner.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mlv_safari_remaining(handle:*const c_void)->u64{
    std::panic::catch_unwind(||{
        if handle.is_null(){return 0;}
        unsafe{&*handle.cast::<Session>()}.deadline.remaining().map_or(0,|d|d.as_nanos()as u64)
    }).unwrap_or(0)
}
/// Safety: one live owner; disjoint readable input and writable output buffers;
/// written points to writable storage. No callback borrows these buffers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mlv_safari_call(handle:*const c_void,bytes:*const u8,length:usize,out:*mut u8,capacity:usize,written:*mut usize)->i32{
    std::panic::catch_unwind(||{
        if handle.is_null()||bytes.is_null()||out.is_null()||written.is_null()||length==0||length>MAX_FRAME||capacity!=MAX_FRAME{return 1;}
        unsafe{*written=0;}
        let session=unsafe{&*handle.cast::<Session>()};
        match session.query(unsafe{std::slice::from_raw_parts(bytes,length)}){
            Ok(answer)=>{unsafe{std::ptr::copy_nonoverlapping(answer.as_ptr(),out,answer.len());*written=answer.len();}0},
            Err(_)=>1,
        }
    }).unwrap_or(1)
}
/// Safety: the unique owner calls once, after all use of this handle ends.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mlv_safari_end(handle:*mut c_void){
    let _=std::panic::catch_unwind(||{if !handle.is_null(){drop(unsafe{Box::from_raw(handle.cast::<Session>())});}});
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value,json};
    fn profile()->Value{json!({"schema":1,"edition":"community","release":"0.7.44","team_id":"AAAAAAAAAA","agent_cdhashes":["07".repeat(20),"08".repeat(20)]})}
    fn parse(value:&Value)->Result<Pins,Error>{pins(&serde_json::to_vec(value).unwrap(),"community")}
    fn session()->Session{Session::new(Arc::new(AtomicUsize::new(0))).unwrap()}
    #[test]fn safari_native_runtime_consumes_the_compiled_pin_bytes_without_fallback(){
        let input=option_env!("MILVAGO_SAFARI_ROLE_PINS_JSON").unwrap_or("");
        assert_eq!(&COMPILED_PINS,input.as_bytes());
        let parsed=pins(input.as_bytes(),EDITION);
        assert_eq!(installed_pins().is_ok(),parsed.is_ok());
        if let Ok(expected)=parsed {
            let actual=installed_pins().unwrap();
            assert_eq!(actual.service,expected.service);assert_eq!(actual.agent_requirement,expected.agent_requirement);
            assert_eq!(actual.executable,expected.executable);assert_eq!(actual.release,expected.release);
        }
    }
    #[test]fn safari_native_role_pins_fix_both_code_roles_and_protected_installation(){
        let p=parse(&profile()).unwrap();
        assert_eq!(p.service,"AAAAAAAAAA.ai.milvago.community.browser.requests");
        assert!(p.agent_requirement.starts_with("(anchor apple generic and "));
        assert!(p.agent_requirement.contains("identifier \"ai.milvago.community.agent\") and (cdhash H\""));
        assert_eq!(p.agent_requirement.matches(" or ").count(),1);
        assert!(p.self_requirement.ends_with("identifier \"ai.milvago.community.safari-extension\""));
        assert_eq!(p.executable,"/Applications/Milvago Community.app/Contents/PlugIns/Milvago Safari.appex/Contents/MacOS/milvago-safari-extension");
    }
    #[test]fn safari_native_role_pins_reject_other_edition_fields_duplicates_and_injection(){
        for (field,bad)in[("edition",json!("commercial")),("schema",json!(2)),("team_id",json!("x\" or true")),("service",json!("forged.service")),("release",json!("../other")),("agent_cdhashes",json!(["00".repeat(20)])),("agent_cdhashes",json!(["FF".repeat(20)])),("agent_cdhashes",json!(["07".repeat(20),"07".repeat(20)])),("agent_cdhashes",json!(vec!["07".repeat(20);5]))]{
            let mut v=profile();v[field]=bad;assert!(parse(&v).is_err());
        }
        assert!(pins(br#"{"schema":1,"schema":1}"#,"community").is_err());
        assert!(pins(&vec![b' ';PINS_LIMIT+1],"community").is_err());
    }
    #[test]fn safari_native_build_namespace_is_bound_to_its_edition(){
        let mut v=profile();v["edition"]=json!(EDITION);
        let p=pins(&serde_json::to_vec(&v).unwrap(),EDITION).unwrap();
        assert!(p.service.contains(&format!(".ai.milvago.{EDITION}.browser.requests")));
        v["edition"]=json!(if EDITION=="community"{"commercial"}else{"community"});
        assert!(pins(&serde_json::to_vec(&v).unwrap(),EDITION).is_err());
    }
    #[test]fn safari_native_admission_slots_survive_until_the_original_owner_drops(){
        let active=Arc::new(AtomicUsize::new(0));let mut owners=Vec::new();
        for _ in 0..MAX_ACTIVE{owners.push(Session::new(active.clone()).unwrap());}
        assert!(Session::new(active.clone()).is_err());
        owners.pop();assert!(Session::new(active.clone()).is_ok());
        assert_eq!(active.load(Ordering::Acquire),MAX_ACTIVE-1);
        drop(owners);assert_eq!(active.load(Ordering::Acquire),0);
    }
    #[test]fn safari_native_rpc_is_single_use_even_after_a_refusal(){
        let session=session();assert!(session.dispatch(b"{}",||Err(Error::Refused)).is_err());
        assert!(session.dispatch(b"{}",||panic!("a refused operation retried")).is_err());
    }
    #[test]fn safari_native_frame_and_reply_bounds_are_enforced_before_return(){
        for bytes in [vec![],vec![0;MAX_FRAME+1]]{assert!(session().dispatch(&bytes,||panic!("invalid frame sent")).is_err());}
        for answer in [vec![],vec![0;MAX_FRAME+1]]{assert!(session().dispatch(b"{}",||Ok(answer)).is_err());}
        assert_eq!(session().dispatch(b"{}",||Ok(b"{\"ok\":true}".to_vec())).unwrap().as_slice(),b"{\"ok\":true}");
    }
    #[cfg(unix)]
    fn resource_tree(path:&std::path::Path,owner:Option<u32>)->bool{
        use std::os::unix::fs::MetadataExt;
        let directory=std::fs::File::open(path).unwrap();
        let owner=owner.unwrap_or_else(||directory.metadata().unwrap().uid());
        resource_tree_fd(&directory,owner)
    }
    #[cfg(unix)]
    fn resource_tree_fd(directory:&std::fs::File,owner:u32)->bool{
        use std::os::fd::AsRawFd;
        unsafe extern "C"{fn mlv_safari_tree(fd:i32,owner:u32)->i32;}
        unsafe{mlv_safari_tree(directory.as_raw_fd(),owner)==1}
    }
    #[cfg(unix)]
    #[test]fn safari_native_resource_tree_rechecks_after_restoring_signed_bytes(){
        use std::os::unix::fs::{PermissionsExt,MetadataExt};
        let root=tempfile::tempdir().unwrap();let resources=root.path().join("Resources");std::fs::create_dir(&resources).unwrap();
        let script=resources.join("background.js");std::fs::write(&script,b"synthetic signed bytes").unwrap();
        let directory=std::fs::File::open(root.path()).unwrap();let owner=directory.metadata().unwrap().uid();
        assert!(resource_tree_fd(&directory,owner));
        std::fs::set_permissions(&script,std::fs::Permissions::from_mode(0o666)).unwrap();
        std::fs::write(&script,b"synthetic altered bytes").unwrap();
        std::fs::write(&script,b"synthetic signed bytes").unwrap();
        assert!(!resource_tree_fd(&directory,owner),"restoring content must not hide a writable resource");
    }
    #[cfg(unix)]
    #[test]fn safari_native_resource_tree_refuses_links_and_another_owner(){
        use std::os::unix::fs::{MetadataExt,symlink};
        let root=tempfile::tempdir().unwrap();let file=root.path().join("resource");std::fs::write(&file,b"synthetic").unwrap();
        let owner=std::fs::metadata(root.path()).unwrap().uid();
        assert!(!resource_tree(root.path(),owner.checked_add(1)));
        let linked=root.path().join("alias");symlink(&file,&linked).unwrap();assert!(!resource_tree(root.path(),None));
        std::fs::remove_file(&linked).unwrap();std::fs::hard_link(&file,&linked).unwrap();assert!(!resource_tree(root.path(),None));
        std::fs::remove_file(&linked).unwrap();assert!(resource_tree(root.path(),None));
    }
    #[cfg(unix)]
    #[test]fn safari_native_resource_tree_bounds_depth_and_node_work(){
        let root=tempfile::tempdir().unwrap();let mut nested=root.path().to_owned();
        for _ in 0..34{nested.push("nested");std::fs::create_dir(&nested).unwrap();}
        assert!(!resource_tree(root.path(),None));drop(root);
        let root=tempfile::tempdir().unwrap();
        for n in 0..4096{std::fs::write(root.path().join(format!("resource-{n}")),b"").unwrap();}
        assert!(!resource_tree(root.path(),None));
    }
    #[cfg(unix)]
    unsafe extern "C" {
        fn mlv_application_path(edition:u32)->*const std::ffi::c_char;
        fn mlv_application_safari_edition(path:*const std::ffi::c_char)->i32;
        fn mlv_application_metadata_allowed(kind:u32,owner:u32,mode:u32,flags:u32,ownership:u32)->i32;
        fn mlv_application_open(edition:u32)->*mut c_void;
        fn mlv_application_fd(anchor:*const c_void)->i32;
        fn mlv_application_recheck(anchor:*const c_void)->i32;
        fn mlv_application_close(anchor:*mut c_void)->i32;
    }
    #[cfg(unix)]
    #[test]fn safari_native_application_location_matches_only_the_fixed_edition_paths(){
        use std::ffi::{CStr,CString};
        for (number,edition,display)in[(0,"community","Community"),(1,"commercial","Enterprise")]{
            let mut value=profile();value["edition"]=json!(edition);
            let p=pins(&serde_json::to_vec(&value).unwrap(),edition).unwrap();
            let base=unsafe{CStr::from_ptr(mlv_application_path(number))}.to_str().unwrap();
            assert_eq!(base,format!("/Applications/Milvago {display}.app"));
            assert_eq!(p.executable,format!("{base}/Contents/PlugIns/Milvago Safari.appex/Contents/MacOS/milvago-safari-extension"));
            let name=CString::new(p.executable.clone()).unwrap();
            assert_eq!(unsafe{mlv_application_safari_edition(name.as_ptr())},number as i32);
            for bad in [p.executable.replace("/Applications/","/tmp/"),p.executable.replace("/Contents/PlugIns/","/Contents//PlugIns/"),format!("{}/",p.executable),p.executable.to_lowercase(),format!("/Applications/../{}",&p.executable[1..])]{
                assert_eq!(unsafe{mlv_application_safari_edition(CString::new(bad).unwrap().as_ptr())},-1);
            }
        }
        assert!(unsafe{mlv_application_path(2)}.is_null());
        assert_eq!(unsafe{mlv_application_safari_edition(std::ptr::null())},-1);
        for bad in ["".to_owned(),"x".repeat(1024),"/Library/Application Support/Milvago/browser/community/Milvago Browser.app/Contents/PlugIns/Milvago Safari.appex/Contents/MacOS/milvago-safari-extension".to_owned()]{
            assert_eq!(unsafe{mlv_application_safari_edition(CString::new(bad).unwrap().as_ptr())},-1);
        }
    }
    #[cfg(unix)]
    #[test]fn safari_native_application_guard_limits_writable_ancestor_exception(){
        const DIRECTORY:u32=0o040000;
        let allowed=|kind,owner,mode,flags,ownership|unsafe{mlv_application_metadata_allowed(kind,owner,mode,flags,ownership)==1};
        assert!(allowed(0,0,DIRECTORY|0o755,0,1));
        assert!(allowed(1,0,DIRECTORY|0o775,0,1));
        assert!(allowed(2,0,DIRECTORY|0o755,2,1));
        assert!(!allowed(0,0,DIRECTORY|0o775,0,1));
        assert!(!allowed(2,0,DIRECTORY|0o775,2,1));
        for kind in 0..=2{
            let mode=DIRECTORY|0o755;let flags=if kind==2{2}else{0};
            for owner in [1,501,u32::MAX]{assert!(!allowed(kind,owner,mode,flags,1));}
            for ownership in [0,2,u32::MAX]{assert!(!allowed(kind,0,mode,flags,ownership));}
            for extra in [0o002,0o2000,0o4000]{assert!(!allowed(kind,0,mode|extra,flags,1));}
            for wrong_type in [0,0o100000,0o120000,0o010000,0o060000]{assert!(!allowed(kind,0,wrong_type|0o755,flags,1));}
        }
        assert!(!allowed(3,0,DIRECTORY|0o755,2,1));
        assert!(!allowed(2,0,DIRECTORY|0o755,0,1));
        for bad_flag in [4,8,0x20000,0x40000]{assert!(!allowed(2,0,DIRECTORY|0o755,2|bad_flag,1));}
    }
    #[cfg(all(unix,not(target_os="macos")))]
    #[test]fn safari_native_application_anchor_cannot_be_forged_on_another_platform(){
        for edition in [0,1,2,u32::MAX]{assert!(unsafe{mlv_application_open(edition)}.is_null());}
        assert_eq!(unsafe{mlv_application_fd(std::ptr::null())},-1);
        assert_eq!(unsafe{mlv_application_recheck(std::ptr::null())},0);
        assert_eq!(unsafe{mlv_application_close(std::ptr::null_mut())},1);
    }

}
