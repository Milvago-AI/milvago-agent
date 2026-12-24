//! Root enrollment publishes only its non-secret installation binding.
use super::{Anchor,enrollment::Installation,files::{Directory,EnrollmentLock}};
use crate::{Result,linux_proxy_binding::{Binding,LIMIT,origin}};
use std::path::Path;

pub(super) struct Prepared<'a>{binding:Binding,export:Directory,_lock:&'a EnrollmentLock}
impl<'a> Prepared<'a>{
    pub(super) fn new(home:&Directory,export_root:&Path,installation:&Installation,anchor:&Anchor,lock:&'a EnrollmentLock)->Result<Self>{
        installation.validate()?;
        if anchor.version!=1||anchor.agent_uid!=installation.agent_uid{return Err("proxy root binding disagrees with installation".into());}
        let previous=home.read_optional("proxy-binding.json",LIMIT)?.map(|bytes|serde_json::from_slice::<Binding>(&bytes)).transpose()?;
        let mut binding=Binding{version:1,edition:installation.edition.clone(),installation_id:previous.as_ref().map_or_else(||uuid::Uuid::new_v4().to_string(),|value|value.installation_id.clone()),
            agent_uid:installation.agent_uid,agent_gid:installation.agent_gid,device_id:anchor.device_id.clone(),
            origin:origin(&anchor.server_url)?,organization_anchor:anchor.public_key.clone()};
        binding.validate(&installation.edition)?;
        // The public directory is installed separately. Enrollment never opens
        // its secret configuration or creates a new writable trust path for a user.
        Directory::proxy_export(export_root)?;
        let export=Directory::proxy_export(&export_root.join(&installation.edition))?;
        if previous.is_none()&&export.has_proxy_binding()?{return Err("proxy private identity missing; explicit recovery is required".into());}
        match previous{
            Some(previous)=>{
                previous.validate(&installation.edition)?;
                if !previous.same_enrollment(&binding){return Err("proxy installation changed; explicit reprovisioning is required".into());}
                binding=previous;
            },
            None=>home.write("proxy-binding.json",&serde_json::to_vec(&binding)?)?,
        }
        Ok(Self{binding,export,_lock:lock})
    }
    pub(super) fn publish(self)->Result<()>{self.export.publish_proxy_binding(&self.binding)}
}

#[cfg(test)]mod tests{
    use super::*;
    use std::{fs,os::unix::fs::PermissionsExt};
    fn fixture()->(tempfile::TempDir,Directory,std::path::PathBuf,Installation,Anchor){
        assert_eq!(unsafe{libc::geteuid()},0);
        let root=tempfile::tempdir_in(std::env::var_os("TMPDIR").expect("isolated temporary directory required")).unwrap();
        fs::create_dir(root.path().join("state")).unwrap();
        let home=Directory::open(&root.path().join("state")).unwrap();
        let public=root.path().join("public");fs::create_dir(&public).unwrap();fs::set_permissions(&public,fs::Permissions::from_mode(0o755)).unwrap();
        fs::create_dir(public.join("community")).unwrap();fs::set_permissions(public.join("community"),fs::Permissions::from_mode(0o755)).unwrap();
        let installation=Installation{version:1,edition:"community".into(),agent_uid:1000,agent_gid:1001,enroll:true,portable:false};
        use base64::Engine as _;
        let anchor=Anchor{version:1,agent_uid:1000,server_url:"https://server.example.test".into(),public_key:base64::engine::general_purpose::STANDARD.encode(ed25519_dalek::SigningKey::from_bytes(&[91;32]).verifying_key().as_bytes()),device_id:"66666666-7777-4888-8999-000000000000".into()};
        (root,home,public,installation,anchor)
    }
    #[test]#[ignore="Requires isolated root filesystem"]
    fn linux_proxy_root_publication_is_nonsecret_stable_and_readable_under_private_umask(){
        let(root,home,public,installation,anchor)=fixture();let lock=home.enrollment_lock().unwrap();
        Prepared::new(&home,&public,&installation,&anchor,&lock).unwrap().publish().unwrap();
        let path=public.join("community/anchor.json");let first=fs::read(&path).unwrap();
        let binding:Binding=serde_json::from_slice(&first).unwrap();binding.validate("community").unwrap();
        assert_ne!(binding.installation_id,anchor.device_id);assert_eq!(binding.agent_gid,1001);
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode()&0o777,0o644);
        assert_eq!(fs::metadata(root.path().join("state/proxy-binding.json")).unwrap().permissions().mode()&0o777,0o600);
        Prepared::new(&home,&public,&installation,&anchor,&lock).unwrap().publish().unwrap();
        assert_eq!(fs::read(path).unwrap(),first);
    }
    #[test]#[ignore="Requires isolated root filesystem"]
    fn linux_proxy_root_failed_delivery_can_retry_without_a_new_identity_or_public_grant(){
        let(_root,home,public,installation,anchor)=fixture();let lock=home.enrollment_lock().unwrap();
        let prepared=Prepared::new(&home,&public,&installation,&anchor,&lock).unwrap();
        let first=home.read("proxy-binding.json",LIMIT).unwrap();drop(prepared);
        assert!(!public.join("community/anchor.json").exists());
        Prepared::new(&home,&public,&installation,&anchor,&lock).unwrap().publish().unwrap();
        assert_eq!(home.read("proxy-binding.json",LIMIT).unwrap(),first);assert_eq!(fs::read(public.join("community/anchor.json")).unwrap(),first);
    }
    #[test]#[ignore="Requires isolated root filesystem"]
    fn linux_proxy_root_enrollment_change_cannot_reuse_or_overwrite_the_old_installation(){
        let(_root,home,public,mut installation,anchor)=fixture();let lock=home.enrollment_lock().unwrap();
        Prepared::new(&home,&public,&installation,&anchor,&lock).unwrap().publish().unwrap();let first=home.read("proxy-binding.json",LIMIT).unwrap();
        installation.agent_gid+=1;assert!(Prepared::new(&home,&public,&installation,&anchor,&lock).is_err());
        assert_eq!(home.read("proxy-binding.json",LIMIT).unwrap(),first);assert_eq!(fs::read(public.join("community/anchor.json")).unwrap(),first);
    }
    #[test]#[ignore="Requires isolated root filesystem"]
    fn linux_proxy_root_enrollment_lock_serializes_publishers_without_waiting(){
        let(_root,home,_,_,_)=fixture();let lock=home.enrollment_lock().unwrap();
        assert!(home.enrollment_lock().is_err());drop(lock);assert!(home.enrollment_lock().is_ok());
    }
    #[test]#[ignore="Requires isolated root filesystem"]
    fn linux_proxy_root_unprotected_export_cannot_mint_an_installation(){
        let(_root,home,public,installation,anchor)=fixture();let lock=home.enrollment_lock().unwrap();
        fs::set_permissions(public.join("community"),fs::Permissions::from_mode(0o777)).unwrap();
        assert!(Prepared::new(&home,&public,&installation,&anchor,&lock).is_err());assert!(home.read_optional("proxy-binding.json",LIMIT).unwrap().is_none());
    }
    #[test]#[ignore="Requires isolated root filesystem"]
    fn linux_proxy_root_missing_private_identity_never_replaces_an_existing_public_binding(){
        let(root,home,public,installation,anchor)=fixture();let lock=home.enrollment_lock().unwrap();
        Prepared::new(&home,&public,&installation,&anchor,&lock).unwrap().publish().unwrap();
        let first=fs::read(public.join("community/anchor.json")).unwrap();
        fs::remove_file(root.path().join("state/proxy-binding.json")).unwrap();
        assert!(Prepared::new(&home,&public,&installation,&anchor,&lock).is_err());
        assert!(!root.path().join("state/proxy-binding.json").exists());
        assert_eq!(fs::read(public.join("community/anchor.json")).unwrap(),first);
    }
}
