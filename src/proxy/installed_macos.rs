//! Fixed macOS authority, with no browser-cache key or mutable path arguments.
use super::{DataDirectory,Directory,InstalledAnchor,LockedState,decode_bound_source};
use crate::{Result,macos_proxy_binding::Binding};
use std::{path::Path,sync::Arc};
use zeroize::Zeroizing;

#[derive(Clone,Copy)]
struct Identity{users:[u32;3],groups:[u32;3]}
impl Identity{
    fn current()->Result<Self>{
        #[cfg(target_os="macos")]
        {
            let mut info=unsafe{std::mem::zeroed::<libc::proc_bsdinfo>()};let size=std::mem::size_of_val(&info) as i32;
            let pid=unsafe{libc::getpid()};
            if unsafe{libc::proc_pidinfo(pid,libc::PROC_PIDTBSDINFO,0,(&mut info as *mut libc::proc_bsdinfo).cast(),size)}!=size
                ||pid<=0||info.pbi_pid!=pid as u32||info.pbi_ruid!=unsafe{libc::getuid()}||info.pbi_uid!=unsafe{libc::geteuid()}
                ||info.pbi_rgid!=unsafe{libc::getgid()}||info.pbi_gid!=unsafe{libc::getegid()}{
                return Err("macOS service identity unavailable".into());
            }
            return Ok(Self{users:[info.pbi_ruid,info.pbi_uid,info.pbi_svuid],groups:[info.pbi_rgid,info.pbi_gid,info.pbi_svgid]});
        }
        #[cfg(all(test,target_os="linux"))]
        {
            let mut value=Self{users:[0;3],groups:[0;3]};
            let [a,b,c]=&mut value.users;let [d,e,f]=&mut value.groups;
            if unsafe{libc::getresuid(a,b,c)}!=0||unsafe{libc::getresgid(d,e,f)}!=0{return Err(std::io::Error::last_os_error().into());}
            return Ok(value);
        }
        #[cfg(not(any(target_os="macos",all(test,target_os="linux"))))]
        Err("macOS identity unavailable on this platform".into())
    }
    fn validate(self,pin:&Binding)->Result<()>{
        pin.validate(crate::extension_update::EDITION)?;
        if self.users.iter().any(|id|*id!=pin.enrollment.agent_uid||matches!(*id,0|u32::MAX))
            ||self.groups.iter().any(|id|*id!=pin.enrollment.agent_gid||matches!(*id,0|u32::MAX)){
            return Err("proxy requires its installed macOS service identity".into());
        }
        Ok(())
    }
}

fn parse_machine(bytes:&[u8])->Result<String>{
    let value=std::str::from_utf8(bytes)?;
    let id=value.strip_prefix("macos|").ok_or("invalid macOS machine identity")?;
    let canonical=crate::bootstrap::canonical_hardware_uuid(id).ok_or("invalid macOS machine identity")?;
    if id!=canonical{return Err("noncanonical macOS machine identity".into());}
    Ok(value.to_owned())
}
#[cfg(target_os="macos")]
fn machine()->Result<String>{
    let id=crate::macos::platform_uuid().ok_or("proxy platform identity unavailable")?;
    parse_machine(format!("macos|{id}").as_bytes())
}
fn binding(root:&Directory)->Result<Binding>{
    Binding::parse(&root.read("anchor.json",crate::macos_proxy_binding::LIMIT,false)?,crate::extension_update::EDITION)
}
#[cfg(target_os="macos")]
fn binding_root()->Result<Directory>{
    Ok(Directory::open(&Path::new("/Library/Application Support/Milvago").join(crate::extension_update::EDITION),0,false)?)
}

// Retain both directory objects. Rechecking the complete anchor alone would
// accept a replaced state directory with the same anchor but different floors.
pub(super) struct SourceGuard{
    root:Directory,state:Arc<DataDirectory>,pin:Binding,machine:String,
    release_read:Option<crate::proxy::service_release_read::Snapshot>,
    #[cfg(test)]
    fixture_root:Option<FixtureRoot>,
}
#[cfg(test)]
struct FixtureRoot{path:std::path::PathBuf,root_owner:u32,machine_private:bool}
#[cfg(test)]
impl FixtureRoot{fn owned(path:&Path)->Self{Self{path:path.to_owned(),root_owner:unsafe{libc::geteuid()},machine_private:true}}}
impl SourceGuard{
    pub(super) fn require_writable(&self)->Result<()>{
        if self.release_read.is_some(){return Err("release preflight is read-only".into());}Ok(())
    }
    fn check_gate(&self,root:&Directory)->Result<()>{
        if let Some(snapshot)=&self.release_read{return snapshot.check(root);}
        for name in crate::proxy::service_release_read::MARKERS{root.require_absent(name)?;}Ok(())
    }
    #[cfg(target_os="macos")]
    pub(super) fn publish_tls_policy(&self,bytes:&[u8])->Result<()>{
        self.require_writable()?;
        super::super::super::tls_policy_mailbox::publish(&self.root,self.pin.enrollment.agent_uid,self.pin.enrollment.agent_gid,bytes,||{
            crate::proxy::owner::require_tls_publisher()?;
            self.check()?;
            crate::proxy::owner::require_tls_publisher()
        })
    }
    pub(super) fn check(&self)->Result<()>{
        let identity=Identity::current()?;identity.validate(&self.pin)?;
        #[cfg(test)]
        if let Some(fixture)=&self.fixture_root{
            let root=if fixture.root_owner==unsafe{libc::geteuid()}{Directory::fixture(&fixture.path)?}else{Directory::open(&fixture.path,fixture.root_owner,false)?};
            let machine=parse_machine(&root.read("machine-id",64,fixture.machine_private)?)?;
            return self.check_observed(root,&machine);
        }
        #[cfg(target_os="macos")]
        return self.check_observed(binding_root()?,&machine()?);
        #[cfg(not(target_os="macos"))]
        Err("macOS source observation unavailable".into())
    }
    fn check_observed(&self,root:Directory,machine:&str)->Result<()>{
        let result=(||{
        self.check_gate(&self.root)?;self.check_gate(&root)?;
        if self.root.object_identity()?!=root.object_identity()?||binding(&root)?!=self.pin||machine!=self.machine{
            return Err("proxy macOS installed source changed".into());
        }
        let state=root.directory("state",self.pin.enrollment.agent_uid,true)?;
        let same=state.object_identity().and_then(|value|self.state.object_identity().map(|expected|value==expected));
        let closed=state.close();if !same?{return Err("proxy macOS state directory changed".into());}closed?;
        self.check_gate(&self.root)?;self.check_gate(&root)?;
        Ok(())
        })();
        let closed=root.close();result.and(closed.map_err(Into::into))
    }
}
#[cfg(target_os="macos")]
pub(super) fn installed(write:bool)->Result<LockedState>{
    load_at(binding_root()?,Identity::current()?,machine()?,write,#[cfg(test)] None)
}
fn load_at(root:Directory,identity:Identity,machine:String,write:bool,#[cfg(test)] fixture_root:Option<FixtureRoot>)->Result<LockedState>{
    load_checked(root,identity,machine,write,None,#[cfg(test)] fixture_root)
}
fn load_checked(root:Directory,identity:Identity,machine:String,write:bool,release_read:Option<crate::proxy::service_release_read::Snapshot>,#[cfg(test)] fixture_root:Option<FixtureRoot>)->Result<LockedState>{
    if let Some(snapshot)=&release_read{
        if write{return Err("release preflight cannot acquire a writable state".into());}snapshot.check(&root)?;
    }else{for name in crate::proxy::service_release_read::MARKERS{root.require_absent(name)?;}}
    parse_machine(machine.as_bytes())?;
    let pin=binding(&root)?;identity.validate(&pin)?;
    let directory=Arc::new(root.directory("state",pin.enrollment.agent_uid,true)?);
    let lock=if write{directory.open_regular_update("state.lock",1,false)?}else{directory.open_regular("state.lock",1,false)?};
    if lock.metadata()?.len()!=0{return Err("proxy state lock is invalid".into());}
    if write{fs2::FileExt::try_lock_exclusive(&lock)?;}else{fs2::FileExt::try_lock_shared(&lock)?;}
    let key=Zeroizing::new(directory.read("state.key",32,true)?);
    let encrypted=directory.read("state.bin",crate::STATE_LIMIT,true)?;
    let source=super::super::digest(b"milvago.proxy.source.macos.v2",&[
        &pin.enrollment.agent_uid.to_be_bytes(),&pin.enrollment.agent_gid.to_be_bytes(),machine.as_bytes(),pin.enrollment.edition.as_bytes(),
    ]);
    let mut stored=decode_bound_source(directory.clone(),lock,&key,encrypted,InstalledAnchor::Mac(pin.clone()),&machine,source)?;
    stored.macos_guard=Some(SourceGuard{root,state:directory,pin,machine,release_read,#[cfg(test)] fixture_root});
    stored.check_source()?;Ok(stored)
}

// No LockedState or InstalledInputs escapes this entry. The shared state lock,
// crypto and durable-floor checks remain those of the installed service.
#[cfg(target_os="macos")]
pub(super) fn release_preflight(expected:&Binding,snapshot:&crate::proxy::service_release_read::Snapshot,operation:impl FnOnce(&crate::proxy::policy::VerifiedInputs)->Result<()>)->Result<()>{
    let stored=load_checked(binding_root()?,Identity::current()?,machine()?,false,Some(snapshot.clone()),#[cfg(test)] None)?;
    if !matches!(&stored.anchor,InstalledAnchor::Mac(pin)if pin==expected){return Err("release preflight anchor changed".into());}
    super::inspect_readonly(stored,operation)
}

#[cfg(all(test,target_os="linux"))]
pub(super) fn fixture_release_preflight(path:&Path,machine:&str,snapshot:&crate::proxy::service_release_read::Snapshot,operation:impl FnOnce(&crate::proxy::policy::VerifiedInputs)->Result<()>)->Result<()>{
    let stored=load_checked(Directory::open(path,0,false)?,Identity::current()?,machine.into(),false,Some(snapshot.clone()),Some(FixtureRoot{path:path.into(),root_owner:0,machine_private:false}))?;
    // Even an internal caller accidentally retaining this object cannot write
    // floors or publish a mailbox using the administrative read purpose.
    assert!(stored.save().is_err());assert!(stored.sync().is_err());
    super::inspect_readonly(stored,operation)
}

#[cfg(all(test,target_os="linux"))]
pub(super) fn fixture_root_readonly(path:&Path,machine:&str)->Result<LockedState>{
    let root=Directory::open(path,0,false)?;
    load_at(root,Identity::current()?,machine.to_owned(),false,Some(FixtureRoot{path:path.to_owned(),root_owner:0,machine_private:false}))
}

#[cfg(test)]
mod tests{
    use super::*;
    use std::{fs,os::unix::fs::{PermissionsExt,symlink}};
    const MACHINE:&str="macos|ab123456-1234-4321-abcd-0123456789ab";
    fn fixture(legacy_floor:bool)->(tempfile::TempDir,Binding){
        let(root,state,pin)=super::super::tests::fixture();
        if legacy_floor{
            let source=super::super::open_source(&Directory::fixture(root.path()).unwrap(),unsafe{libc::geteuid()},MACHINE,true).unwrap();
            drop(super::super::load_locked(source,true,None).unwrap());
        }
        let identity=Identity::current().unwrap();
        let pin=Binding{schema:1,platform:"macos".into(),enrollment:crate::installation_binding::Binding{
            version:1,edition:pin.edition,installation_id:pin.installation,agent_uid:identity.users[0],agent_gid:identity.groups[0],
            device_id:state.device_id,origin:pin.origin,organization_anchor:pin.organization_anchor}};
        fs::write(root.path().join("anchor.json"),serde_json::to_vec(&pin).unwrap()).unwrap();
        fs::write(root.path().join("machine-id"),MACHINE).unwrap();
        fs::set_permissions(root.path().join("machine-id"),fs::Permissions::from_mode(0o600)).unwrap();
        (root,pin)
    }
    fn source(path:&Path)->Result<LockedState>{
        load_at(Directory::fixture(path)?,Identity::current()?,MACHINE.into(),true,Some(FixtureRoot::owned(path)))
    }
    #[test]
    fn macos_binding_source_exports_signed_current_policy_without_mutating_state(){
        let(root,_)=fixture(false);let before=fs::read(root.path().join("state/state.bin")).unwrap();
        let state=load_at(Directory::fixture(root.path()).unwrap(),Identity::current().unwrap(),MACHINE.into(),false,Some(FixtureRoot::owned(root.path()))).unwrap();
        let bytes=super::super::export_macos_policy(&state).unwrap();let value:serde_json::Value=serde_json::from_slice(&bytes).unwrap();
        assert!(value.get("policy").is_some()&&value.get("catalogue").is_some());assert!(value.get("credential").is_none()&&value.get("state").is_none()&&value.get("state_key").is_none());
        assert_eq!(fs::read(root.path().join("state/state.bin")).unwrap(),before);
    }
    fn readonly(path:&Path,operation:impl FnOnce(&crate::proxy::policy::VerifiedInputs)->crate::Result<()>)->crate::Result<()>{
        let state=load_at(Directory::fixture(path)?,Identity::current()?,MACHINE.into(),false,Some(FixtureRoot::owned(path)))?;
        super::super::inspect_readonly(state,operation)
    }
    #[test]
    fn macos_binding_source_readonly_preflight_holds_shared_lock_and_never_writes_a_floor(){
        let(root,_)=fixture(false);let before=fs::read(root.path().join("state/state.bin")).unwrap();let mut called=false;
        readonly(root.path(),|inputs|{
            called=true;assert!(inputs.policy().revision>0);
            let lock=fs::OpenOptions::new().read(true).write(true).open(root.path().join("state/state.lock"))?;
            assert_eq!(fs2::FileExt::try_lock_exclusive(&lock).unwrap_err().kind(),std::io::ErrorKind::WouldBlock);Ok(())
        }).unwrap();assert!(called);assert_eq!(fs::read(root.path().join("state/state.bin")).unwrap(),before);
        let lock=fs::OpenOptions::new().read(true).write(true).open(root.path().join("state/state.lock")).unwrap();fs2::FileExt::try_lock_exclusive(&lock).unwrap();
    }
    #[test]
    fn macos_binding_source_readonly_preflight_preserves_state_on_callback_error_and_bad_floor(){
        for bad in [false,true]{let(root,_)=fixture(bad);let before=fs::read(root.path().join("state/state.bin")).unwrap();let mut called=false;
            assert!(readonly(root.path(),|_|{called=true;Err("fixture refusal".into())}).is_err());assert_eq!(called,!bad);assert_eq!(fs::read(root.path().join("state/state.bin")).unwrap(),before);}
    }
    #[test]
    fn macos_binding_source_readonly_preflight_rechecks_source_after_tls_work(){
        let(root,_)=fixture(false);
        assert!(readonly(root.path(),|_|{fs::rename(root.path().join("state"),root.path().join("previous-state"))?;fs::create_dir(root.path().join("state"))?;Ok(())}).is_err());
    }
    fn load(path:&Path)->Result<super::super::LoadedInstalled>{super::super::load_locked(source(path)?,true,None)}
    #[test]
    fn macos_binding_source_retirement_marker_refuses_new_source(){
        for name in [crate::proxy::service_launchd::RETIREMENT,crate::proxy::service_launchd::PROVIDER_RETIREMENT,crate::proxy::service_launchd::PROVIDER_RETIREMENT_STAGE] {for kind in 0..3{
            let(root,_)=fixture(false);drop(source(root.path()).unwrap());
            let before=fs::read(root.path().join("state/state.bin")).unwrap();let marker=root.path().join(name);
            match kind{0=>fs::write(&marker,b"{}").unwrap(),1=>fs::create_dir(&marker).unwrap(),_=>symlink("absent-retirement-target",&marker).unwrap()}
            assert!(source(root.path()).is_err());assert_eq!(fs::read(root.path().join("state/state.bin")).unwrap(),before);
        }
    }}
    #[test]
    fn macos_binding_source_retirement_marker_invalidates_cached_guard(){
        for marker_name in [crate::proxy::service_launchd::RETIREMENT,crate::proxy::service_launchd::PROVIDER_RETIREMENT,crate::proxy::service_launchd::PROVIDER_RETIREMENT_STAGE]{
        let(root,_)=fixture(false);let mut loaded=load(root.path()).unwrap();
        let guard=loaded.inputs.take_publication_lock().unwrap();drop(loaded);guard.check().unwrap();
        fs::write(root.path().join(marker_name),b"{}").unwrap();assert!(guard.check().is_err());
        }
    }
    #[test]
    fn macos_binding_source_retirement_marker_after_readonly_work_refuses_ack(){
        for marker_name in [crate::proxy::service_launchd::RETIREMENT,crate::proxy::service_launchd::PROVIDER_RETIREMENT,crate::proxy::service_launchd::PROVIDER_RETIREMENT_STAGE]{
        let(root,_)=fixture(false);let before=fs::read(root.path().join("state/state.bin")).unwrap();let mut reached=false;
        assert!(readonly(root.path(),|_|{fs::write(root.path().join(marker_name),b"{}")?;reached=true;Ok(())}).is_err());
        assert!(reached);assert_eq!(fs::read(root.path().join(marker_name)).unwrap(),b"{}");assert_eq!(fs::read(root.path().join("state/state.bin")).unwrap(),before);
        }
    }
    #[test]
    fn macos_binding_source_reads_real_store_without_a_browser_key(){
        let(root,_)=fixture(false);let loaded=load(root.path()).unwrap();
        assert!(loaded.inputs.verified().policy().revision>0);assert!(loaded.inputs.verified().catalog().header.revision>0);
        let guard=loaded.inputs.publication_lock.as_ref().unwrap();guard.check().unwrap();
        let bytes=fs::read(root.path().join("anchor.json")).unwrap();assert!(!String::from_utf8(bytes).unwrap().contains("signing_key"));
    }
    #[test]
    fn macos_binding_source_refuses_legacy_floor_without_erasing_it(){
        let(root,_)=fixture(true);let before=fs::read(root.path().join("state/state.bin")).unwrap();
        assert!(load(root.path()).is_err());assert_eq!(fs::read(root.path().join("state/state.bin")).unwrap(),before);
    }
    #[test]
    fn macos_binding_source_checks_real_effective_and_saved_ids(){
        let(_,pin)=fixture(false);let original=Identity::current().unwrap();original.validate(&pin).unwrap();
        for field in 0..6{for id in [0,u32::MAX,pin.enrollment.agent_uid+100]{
            let mut value=original;if field<3{value.users[field]=id;}else{value.groups[field-3]=id;}
            assert!(value.validate(&pin).is_err());
        }}
    }
    #[test]
    fn macos_binding_source_machine_is_canonical_and_matches_store(){
        assert_eq!(parse_machine(MACHINE.as_bytes()).unwrap(),MACHINE);
        for value in ["","macos|00000000-0000-0000-0000-000000000000","macos|AB123456-1234-4321-ABCD-0123456789AB","macos|ab123456-1234-4321-abcd-0123456789ab\n","linux|ab123456-1234-4321-abcd-0123456789ab"]{
            assert!(parse_machine(value.as_bytes()).is_err());
        }
        let(root,_)=fixture(false);let other="macos|bb123456-1234-4321-abcd-0123456789ab";
        assert!(load_at(Directory::fixture(root.path()).unwrap(),Identity::current().unwrap(),other.into(),true,Some(FixtureRoot::owned(root.path()))).is_err());
    }
    #[test]
    fn macos_binding_source_retains_a_guard_until_publication(){
        for target in ["anchor.json","machine-id"]{
            let(root,mut pin)=fixture(false);let mut loaded=load(root.path()).unwrap();
            let guard=loaded.inputs.take_publication_lock().unwrap();drop(loaded);guard.check().unwrap();
            if target=="anchor.json"{pin.enrollment.installation_id="33333333-3333-4333-8333-333333333333".into();fs::write(root.path().join(target),serde_json::to_vec(&pin).unwrap()).unwrap();}
            else{fs::write(root.path().join(target),"macos|bb123456-1234-4321-abcd-0123456789ab").unwrap();}
            assert!(guard.check().is_err());
        }
    }
    #[test]
    fn macos_binding_source_refuses_replaced_state_or_root_directory(){
        for replace_root in [false,true]{
            let(root,_)=fixture(false);let mut loaded=load(root.path()).unwrap();let guard=loaded.inputs.take_publication_lock().unwrap();drop(loaded);
            if replace_root{
                let moved=root.path().with_extension("original");fs::rename(root.path(),&moved).unwrap();fs::create_dir(root.path()).unwrap();
                fs::set_permissions(root.path(),fs::Permissions::from_mode(0o700)).unwrap();
                for name in ["anchor.json","machine-id"]{
                    fs::write(root.path().join(name),fs::read(moved.join(name)).unwrap()).unwrap();
                    fs::set_permissions(root.path().join(name),fs::Permissions::from_mode(0o600)).unwrap();
                }
                // Keep the very same state inode and complete equivalent data:
                // only the root object changed, not a missing-file precondition.
                fs::rename(moved.join("state"),root.path().join("state")).unwrap();
                assert!(guard.check().is_err());drop(guard);fs::remove_dir_all(moved).unwrap();
            }else{
                fs::rename(root.path().join("state"),root.path().join("old-state")).unwrap();fs::create_dir(root.path().join("state")).unwrap();
                fs::set_permissions(root.path().join("state"),fs::Permissions::from_mode(0o700)).unwrap();assert!(guard.check().is_err());
            }
        }
    }
    #[test]
    fn macos_binding_source_rechecks_before_mutating_an_orphan_store(){
        let(root,_)=fixture(false);let stored=source(root.path()).unwrap();
        let before=fs::read(root.path().join("state/state.bin")).unwrap();
        fs::rename(root.path().join("state"),root.path().join("old-state")).unwrap();
        assert!(stored.save().is_err());assert_eq!(fs::read(root.path().join("old-state/state.bin")).unwrap(),before);
    }
    #[test]
    fn macos_binding_source_refuses_redirected_anchor_and_wrong_account(){
        let(root,mut pin)=fixture(false);pin.enrollment.agent_uid+=1;
        fs::write(root.path().join("anchor.json"),serde_json::to_vec(&pin).unwrap()).unwrap();assert!(load(root.path()).is_err());
        fs::rename(root.path().join("anchor.json"),root.path().join("original-anchor")).unwrap();
        symlink(root.path().join("original-anchor"),root.path().join("anchor.json")).unwrap();assert!(load(root.path()).is_err());
    }
}
