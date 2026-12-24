//! Fixed installed Linux inputs. No provisioning, path arguments or OS grant.
use super::{DataDirectory,Directory,InstalledAnchor,LockedState,decode_bound_source};
use crate::{Result,linux_proxy_binding::Binding};
use std::{path::Path,sync::Arc};
use zeroize::Zeroizing;

#[derive(Clone,Copy)]
struct Identity{users:[u32;3],groups:[u32;3]}
impl Identity{
    fn current()->Result<Self>{
        let(mut real_user,mut effective_user,mut saved_user)=(0,0,0);
        let(mut real_group,mut effective_group,mut saved_group)=(0,0,0);
        if unsafe{libc::getresuid(&mut real_user,&mut effective_user,&mut saved_user)}!=0
            ||unsafe{libc::getresgid(&mut real_group,&mut effective_group,&mut saved_group)}!=0{
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(Self{users:[real_user,effective_user,saved_user],groups:[real_group,effective_group,saved_group]})
    }
    fn validate(self,pin:&Binding)->Result<()>{
        if self.users.iter().any(|id|*id!=pin.agent_uid||matches!(*id,0|u32::MAX))
            ||self.groups.iter().any(|id|*id!=pin.agent_gid||matches!(*id,0|u32::MAX)){
            return Err("proxy requires its installed Linux service identity".into());
        }
        Ok(())
    }
}

fn parse_machine(bytes:&[u8])->Result<String>{
    let value=if bytes.len()==33&&bytes.last()==Some(&b'\n'){&bytes[..32]}else{bytes};
    if value.len()!=32||!value.iter().any(|byte|*byte!=b'0')
        ||!value.iter().all(|byte|byte.is_ascii_digit()||(b'a'..=b'f').contains(byte)){
        return Err("proxy Linux machine identity unavailable".into());
    }
    Ok(std::str::from_utf8(value)?.to_owned())
}
fn machine()->Result<String>{
    parse_machine(&crate::protected_unix::read_regular(Path::new("/etc/machine-id"),0,33)?)
}
fn binding(root:&Directory)->Result<Binding>{
    let pin:Binding=serde_json::from_slice(&root.read("anchor.json",crate::linux_proxy_binding::LIMIT,false)?)?;
    pin.validate(crate::extension_update::EDITION)?;Ok(pin)
}
fn state_home(edition:&str)->Result<&'static Path>{match edition{
    "community"=>Ok(Path::new("/var/lib/milvago-browser")),
    "commercial"=>Ok(Path::new("/var/lib/milvago-commercial")),
    _=>Err("proxy Linux edition unavailable".into()),
}}
fn binding_root()->Result<Directory>{
    Ok(Directory::open(Path::new(crate::linux_proxy_binding::EXPORT_ROOT),0,false)?
        .directory(crate::extension_update::EDITION,0,false)?)
}

// Recheck protected inputs around persistence as well as when loading. This
// observes configuration changes; it is not an attestation of an application.
pub(super) struct SourceGuard{
    pin:Binding,machine:String,
    #[cfg(test)]
    fixture_root:Option<std::path::PathBuf>,
}
impl SourceGuard{
    pub(super) fn check(&self)->Result<()>{
        #[cfg(test)]
        if let Some(path)=&self.fixture_root{
            return self.check_observed(Identity::current()?,&parse_machine(&Directory::fixture(path)?.read("machine-id",33,true)?)?);
        }
        self.check_observed(Identity::current()?,&machine()?)
    }
    fn check_observed(&self,identity:Identity,machine:&str)->Result<()>{
        identity.validate(&self.pin)?;
        #[cfg(test)]
        let root=match &self.fixture_root{Some(path)=>Directory::fixture(path)?,None=>binding_root()?};
        #[cfg(not(test))]
        let root=binding_root()?;
        if binding(&root)?!=self.pin||machine!=self.machine{
            return Err("proxy Linux installed source changed".into());
        }
        Ok(())
    }
}
pub(super) fn installed(write:bool)->Result<LockedState>{
    let edition=crate::extension_update::EDITION;
    let root=binding_root()?;
    let pin=binding(&root)?;Identity::current()?.validate(&pin)?;
    let machine=machine()?;
    let directory=Arc::new(DataDirectory::open(state_home(edition)?,pin.agent_uid,true)?);
    let mut stored=open_store(directory,pin.clone(),&machine,write)?;
    stored.guard=Some(SourceGuard{pin,machine,
        #[cfg(test)]
        fixture_root:None,
    });stored.check_source()?;Ok(stored)
}
fn open_store(directory:Arc<DataDirectory>,pin:Binding,machine:&str,write:bool)->Result<LockedState>{
    pin.validate(crate::extension_update::EDITION)?;
    // Existing Store locks may be readable, but contain no data and remain
    // inside the private home. The key and ciphertext still require private modes.
    let lock=if write{directory.open_regular_update("state.lock",1,false)?}else{directory.open_regular("state.lock",1,false)?};
    if lock.metadata()?.len()!=0{return Err("proxy state lock is invalid".into());}
    if write{fs2::FileExt::try_lock_exclusive(&lock)?;}else{fs2::FileExt::try_lock_shared(&lock)?;}
    let key=Zeroizing::new(directory.read("state.key",32,true)?);
    let encrypted=directory.read("state.bin",crate::STATE_LIMIT,true)?;
    let source=super::super::digest(b"milvago.proxy.source.linux.v1",&[
        &pin.agent_uid.to_be_bytes(),&pin.agent_gid.to_be_bytes(),machine.as_bytes(),pin.edition.as_bytes(),
    ]);
    decode_bound_source(directory,lock,&key,encrypted,InstalledAnchor::Linux(pin),machine,source)
}

#[cfg(test)]
mod tests{
    use super::*;
    use std::{fs,os::unix::fs::{PermissionsExt,symlink}};
    const MACHINE:&str="a123456789abcdef0123456789abcdef";
    fn fixture()->(tempfile::TempDir,Binding){
        let root=tempfile::tempdir().unwrap();
        let(mut state,pin,_,_)=super::super::super::tests::fixture();
        state.machine=Some(crate::bootstrap::MachineBinding{fingerprint:MACHINE.into(),host:"synthetic".into(),label:"synthetic".into(),provision:None});
        let identity=Identity::current().unwrap();
        let binding=Binding{version:1,edition:crate::extension_update::EDITION.into(),installation_id:pin.installation,
            agent_uid:identity.users[0],agent_gid:identity.groups[0],device_id:state.device_id.clone(),
            origin:pin.origin,organization_anchor:pin.organization_anchor};
        crate::Store::open(root.path()).unwrap().save(&state).unwrap();(root,binding)
    }
    fn load(path:&Path,pin:Binding)->Result<super::super::LoadedInstalled>{
        let directory=Arc::new(Directory::fixture(path)?);
        super::super::load_locked(open_store(directory,pin,MACHINE,true)?,true,None)
    }
    fn guarded_load(path:&Path,pin:Binding)->Result<super::super::LoadedInstalled>{
        let mut stored=open_store(Arc::new(Directory::fixture(path)?),pin.clone(),MACHINE,true)?;
        stored.guard=Some(SourceGuard{pin,machine:MACHINE.into(),fixture_root:Some(path.into())});
        super::super::load_locked(stored,true,None)
    }
    fn publish_fixture(path:&Path,pin:&Binding){
        fs::write(path.join("anchor.json"),serde_json::to_vec(pin).unwrap()).unwrap();
        fs::write(path.join("machine-id"),format!("{MACHINE}\n")).unwrap();
        for name in ["anchor.json","machine-id"]{fs::set_permissions(path.join(name),fs::Permissions::from_mode(0o600)).unwrap();}
    }
    #[test]
    fn proxy_linux_source_requires_exact_real_effective_and_saved_accounts(){
        let(_root,mut pin)=fixture();pin.agent_uid=1000;pin.agent_gid=1001;
        let good=Identity{users:[pin.agent_uid;3],groups:[pin.agent_gid;3]};assert!(good.validate(&pin).is_ok());
        for index in 0..3{for group in [true,false]{for wrong in [0,u32::MAX,4242]{
            let mut identity=good;if group{identity.groups[index]=wrong;}else{identity.users[index]=wrong;}
            assert!(identity.validate(&pin).is_err());
        }}}
    }
    #[test]
    fn proxy_linux_source_machine_id_is_canonical_and_never_synthesized(){
        assert_eq!(parse_machine(MACHINE.as_bytes()).unwrap(),MACHINE);
        assert_eq!(parse_machine(format!("{MACHINE}\n").as_bytes()).unwrap(),MACHINE);
        for value in ["","uninitialized\n","00000000000000000000000000000000","a123456789abcdef0123456789abcdeg",
            "A123456789abcdef0123456789abcdef"," a123456789abcdef0123456789abcdef","a123456789abcdef0123456789abcdef\r\n"]{
            assert!(parse_machine(value.as_bytes()).is_err());
        }
        assert!(parse_machine(&[0xff;32]).is_err());assert!(state_home("foreign").is_err());
    }
    #[test]
    fn proxy_linux_source_empty_lock_preserves_existing_public_read_mode(){
        let(root,pin)=fixture();let path=root.path().join("state.lock");
        fs::set_permissions(&path,fs::Permissions::from_mode(0o644)).unwrap();
        drop(load(root.path(),pin).unwrap());
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode()&0o777,0o644);
        assert!(fs::read(path).unwrap().is_empty());
    }
    #[test]
    fn proxy_linux_source_reads_existing_aead_and_keeps_the_real_lock_until_publication(){
        let(root,pin)=fixture();let directory=Arc::new(Directory::fixture(root.path()).unwrap());
        let loaded=super::super::load_locked(open_store(directory.clone(),pin.clone(),MACHINE,true).unwrap(),true,None).unwrap();
        assert!(open_store(directory.clone(),pin.clone(),MACHINE,true).is_err());
        let gate=super::super::super::super::lifecycle::Lifecycle::new().unwrap();
        let lease=gate.fixture_observe(||Ok(loaded.inputs)).unwrap();
        assert_eq!(lease.inputs().device_id(),pin.device_id);
        assert!(open_store(directory,pin,MACHINE,true).is_ok());
    }
    #[test]
    fn proxy_linux_source_refuses_missing_or_redirected_state_without_repair(){
        for name in ["state.key","state.lock","state.bin"]{for redirect in [false,true]{
            let(root,pin)=fixture();let source=root.path().join(name);let retired=root.path().join("retired");
            fs::rename(&source,&retired).unwrap();if redirect{symlink(&retired,&source).unwrap();}
            let before=fs::read(&retired).unwrap();assert!(load(root.path(),pin).is_err());assert_eq!(fs::read(&retired).unwrap(),before);
            if redirect{assert!(fs::symlink_metadata(&source).unwrap().file_type().is_symlink());}else{assert!(!source.exists());}
        }}
    }
    #[test]
    fn proxy_linux_source_refuses_machine_and_enrollment_mismatches(){
        for field in 0..4{let(root,mut pin)=fixture();
            match field{0=>pin.device_id="11111111-2222-4333-8444-555555555555".into(),
                1=>pin.origin="https://other.example.test".into(),
                2=>pin.organization_anchor=super::super::super::tests::fixture().1.signing_key,
                _=>{let store=crate::Store::open(root.path()).unwrap();let mut state=store.load().unwrap();state.machine=None;store.save(&state).unwrap();}}
            let before=fs::read(root.path().join("state.bin")).unwrap();assert!(load(root.path(),pin).is_err());
            assert_eq!(fs::read(root.path().join("state.bin")).unwrap(),before);
        }
    }
    #[test]
    fn proxy_linux_source_private_permissions_and_ciphertext_are_not_repaired(){
        for field in 0..4{let(root,pin)=fixture();let state=root.path().join("state.bin");
            match field{0=>fs::set_permissions(&state,fs::Permissions::from_mode(0o644)).unwrap(),
                1=>fs::hard_link(&state,root.path().join("alias")).unwrap(),
                2=>{let mut data=fs::read(&state).unwrap();*data.last_mut().unwrap()^=1;fs::write(&state,data).unwrap();},
                _=>fs::write(root.path().join("state.lock"),b"busy").unwrap()}
            let before=fs::read(&state).unwrap();assert!(load(root.path(),pin).is_err());assert_eq!(fs::read(&state).unwrap(),before);
        }
    }
    #[test]
    fn proxy_linux_source_persisted_floor_refuses_another_installation(){
        let(root,pin)=fixture();drop(load(root.path(),pin.clone()).unwrap());
        let stored=crate::Store::read_existing(root.path()).unwrap().load().unwrap();
        assert!(stored.proxy_authority_floor.is_some());
        let before=fs::read(root.path().join("state.bin")).unwrap();
        let mut other=pin;other.installation_id="33333333-3333-4333-8333-333333333333".into();
        assert!(load(root.path(),other).is_err());assert_eq!(fs::read(root.path().join("state.bin")).unwrap(),before);
    }
    #[test]
    fn proxy_linux_source_rechecks_binding_and_machine_before_commit(){
        let(root,pin)=fixture();let path=root.path().join("anchor.json");
        fs::write(&path,serde_json::to_vec(&pin).unwrap()).unwrap();
        let guard=SourceGuard{pin:pin.clone(),machine:MACHINE.into(),fixture_root:Some(root.path().into())};
        let identity=Identity::current().unwrap();guard.check_observed(identity,MACHINE).unwrap();
        assert!(guard.check_observed(identity,"b123456789abcdef0123456789abcdef").is_err());
        let mut other=pin;other.installation_id="33333333-3333-4333-8333-333333333333".into();
        fs::write(&path,serde_json::to_vec(&other).unwrap()).unwrap();
        let before=fs::read(root.path().join("state.bin")).unwrap();assert!(guard.check_observed(identity,MACHINE).is_err());
        assert_eq!(fs::read(root.path().join("state.bin")).unwrap(),before);
    }
    #[test]
    fn proxy_linux_source_rotation_after_loading_refuses_publication_and_renewal(){
        for renewal in [false,true]{
            let(root,pin)=fixture();publish_fixture(root.path(),&pin);
            let gate=super::super::super::super::lifecycle::Lifecycle::new().unwrap();
            if renewal{gate.fixture_observe(||Ok(guarded_load(root.path(),pin.clone()).unwrap().inputs)).unwrap();}
            assert!(gate.fixture_observe(||{
                let loaded=guarded_load(root.path(),pin.clone()).unwrap();
                let mut changed=pin.clone();changed.installation_id="33333333-3333-4333-8333-333333333333".into();
                publish_fixture(root.path(),&changed);
                Ok(loaded.inputs)
            }).is_err());
            assert!(gate.current().is_err());
        }
    }
    #[test]
    fn proxy_linux_source_reopens_the_current_directory_after_replacement(){
        let(root,pin)=fixture();let export=root.path().join("export");fs::create_dir(&export).unwrap();
        fs::set_permissions(&export,fs::Permissions::from_mode(0o700)).unwrap();publish_fixture(&export,&pin);
        let guard=SourceGuard{pin:pin.clone(),machine:MACHINE.into(),fixture_root:Some(export.clone())};guard.check().unwrap();
        fs::rename(&export,root.path().join("retired")).unwrap();fs::create_dir(&export).unwrap();
        fs::set_permissions(&export,fs::Permissions::from_mode(0o700)).unwrap();
        let mut changed=pin;changed.installation_id="33333333-3333-4333-8333-333333333333".into();publish_fixture(&export,&changed);
        assert!(guard.check().is_err());
    }
    #[test]
    fn proxy_linux_source_fresh_documents_recheck_after_reply_publication_wait(){
        use std::sync::{Mutex,mpsc,atomic::{AtomicBool,AtomicUsize,Ordering}};
        use super::super::super::PublicationGuard;
        struct Probe{
            inner:Box<dyn PublicationGuard>,gate:Arc<super::super::super::super::lifecycle::Lifecycle>,
            count:AtomicUsize,waiting:mpsc::SyncSender<()>,resume:Mutex<mpsc::Receiver<()>>,inside:Arc<AtomicBool>,
        }
        impl PublicationGuard for Probe{
            fn check(&self)->Result<()>{
                match self.count.fetch_add(1,Ordering::SeqCst){
                    1=>{
                        self.inner.check()?;
                        self.waiting.send(()).map_err(|_|"fixture receiver closed")?;
                        self.resume.lock().unwrap().recv_timeout(std::time::Duration::from_secs(5)).map_err(|_|"fixture release timed out")?;
                        Ok(())
                    },
                    2=>{self.inside.store(self.gate.fixture_reply_is_locked(),Ordering::SeqCst);self.inner.check()},
                    _=>self.inner.check(),
                }
            }
        }
        let(root,pin)=fixture();publish_fixture(root.path(),&pin);
        let gate=Arc::new(super::super::super::super::lifecycle::Lifecycle::new().unwrap());
        gate.fixture_observe(||Ok(guarded_load(root.path(),pin.clone()).unwrap().inputs)).unwrap();
        {
            let store=crate::Store::open(root.path()).unwrap();let mut state=store.load().unwrap();
            let now=milvago_browser_agent::Timestamp::now();
            for (policy,envelope) in [(true,&mut state.shadow_policy),(false,&mut state.detection.envelope)]{
                let mut value=super::super::super::tests::decoded(envelope.as_ref().unwrap());
                value["issued_at"]=serde_json::json!(now);
                value["expires_at"]=serde_json::json!(now+if policy{time::Duration::minutes(10)}else{time::Duration::hours(1)});
                *envelope=Some(super::super::super::tests::signed(&value));
            }
            store.save(&state).unwrap();
        }
        let(waiting,observed)=mpsc::sync_channel(1);let(release,resume)=mpsc::sync_channel(1);
        let inside=Arc::new(AtomicBool::new(false));let worker_gate=gate.clone();let worker_inside=inside.clone();
        let path=root.path().to_owned();let worker_pin=pin.clone();
        let worker=gate.fixture_with_reply_lock(||{
            let worker=std::thread::spawn(move||worker_gate.fixture_observe(||{
                let mut loaded=guarded_load(&path,worker_pin).unwrap();
                let lock=loaded.inputs.publication_lock.take().unwrap();
                loaded.inputs.publication_lock=Some(super::super::super::PublicationLock{_resources:Box::new(Probe{
                    inner:lock._resources,gate:worker_gate.clone(),count:AtomicUsize::new(0),waiting,resume:Mutex::new(resume),inside:worker_inside,
                })});
                Ok(loaded.inputs)
            }));
            observed.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
            let mut changed=pin;changed.installation_id="33333333-3333-4333-8333-333333333333".into();
            publish_fixture(root.path(),&changed);release.send(()).unwrap();worker
        });
        assert!(worker.join().unwrap().is_err());
        assert!(inside.load(Ordering::SeqCst),"source must be rechecked inside the reply publication fence");
        assert!(gate.current().is_err());
    }
}
