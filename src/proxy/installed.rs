//! Installed authority input and durable floors. Never creates an installation.
use super::{BindingRef,InstalledInputs,VerifiedInputs,RefusalOutcome};
#[cfg(target_os="linux")]
#[path="installed_linux.rs"]
mod linux;
#[cfg(any(target_os="macos",all(unix,test)))]
#[path="installed_macos.rs"]
mod macos;
use crate::{Result, State, browser_cache::Pin};
#[cfg(unix)]
use crate::protected_unix::Directory;
#[cfg(unix)]
type DataDirectory=Directory;
#[cfg(windows)]
use crate::cache_windows::service_state::ServiceStateDirectory as DataDirectory;
use aes_gcm::{Aes256Gcm, aead::{Aead, KeyInit, Payload}};
use std::sync::Arc;
use zeroize::Zeroizing;
use super::super::lifecycle::{CurrentCandidate,LoadedInstalled};

#[cfg(any(windows,target_os="macos",target_os="linux"))]
pub(crate) fn commit_installed(current:Option<&CurrentCandidate>)->Result<LoadedInstalled>{
    load_locked(installed_source(true)?,true,current)
}

#[cfg(target_os="macos")]
fn installed_source(write:bool)->Result<LockedState>{
    macos::installed(write)
}

#[cfg(windows)]
fn installed_source(write:bool)->Result<LockedState>{
    let directory=Arc::new(DataDirectory::installed()?);
    let pin=crate::cache_service::public_pin(crate::extension_update::EDITION)?;
    let machine=crate::bootstrap::machine_fingerprint().ok_or("proxy platform identity unavailable")?;
    let source=super::digest(b"milvago.proxy.source.windows.v1",&[
        directory.service_sid().as_bytes(),machine.as_bytes(),crate::extension_update::EDITION.as_bytes(),
    ]);
    let lock=directory.lock(write)?;
    let wrapped=zeroize::Zeroizing::new(directory.read("state.key",4096)?);
    let key=Zeroizing::new(crate::os_wrap(&wrapped,false)?);
    let encrypted=directory.read("state.bin",crate::STATE_LIMIT)?;
    decode_source(directory,lock,&key,encrypted,pin,&machine,source)
}

#[cfg(unix)]
fn service_identity(real:u32,effective:u32)->bool{real!=0&&real!=u32::MAX&&real==effective}

#[cfg(all(test,unix))]
pub(in crate::proxy) fn fixture_load(root:&std::path::Path,current:Option<&CurrentCandidate>)->Result<LoadedInstalled>{
    load_mode(&Directory::fixture(root)?,unsafe{libc::geteuid()},tests::MACHINE,true,current)
}

#[cfg(all(test,unix))]
fn read(root:&Directory,uid:u32,machine:&str)->Result<InstalledInputs>{
    read_mode(root,uid,machine,false)
}
enum InstalledAnchor{
    Browser(Pin),
    #[cfg(target_os="linux")]
    Linux(crate::linux_proxy_binding::Binding),
    #[cfg(any(target_os="macos",all(unix,test)))]
    Mac(crate::macos_proxy_binding::Binding),
}
impl InstalledAnchor{
    fn binding(&self)->BindingRef<'_>{match self{
        Self::Browser(pin)=>BindingRef::Browser(pin),
        #[cfg(target_os="linux")]
        Self::Linux(pin)=>BindingRef::Linux(pin),
        #[cfg(any(target_os="macos",all(unix,test)))]
        Self::Mac(pin)=>BindingRef::Mac(pin),
    }}
}
#[cfg(target_os="macos")]
pub(in crate::proxy) fn export_tls_policy()->Result<Vec<u8>>{
    let state=macos::installed(false)?;
    export_macos_policy(&state)
}
#[cfg(target_os="macos")]
pub(in crate::proxy) fn publish_tls_policy()->Result<()>{
    let mut state=macos::installed(false)?;let bytes=export_macos_policy(&state)?;
    let guard=state.macos_guard.take().ok_or("macOS policy source guard unavailable")?;
    // The copied request remains signed data. Do not hold a Store/Owner lock
    // while synchronizing the inlet; Root independently verifies it later.
    drop(state);guard.publish_tls_policy(&bytes)
}
#[cfg(any(target_os="macos",all(test,unix)))]
fn export_macos_policy(state:&LockedState)->Result<Vec<u8>>{
    state.check_source()?;
    let InstalledAnchor::Mac(binding)=&state.anchor else{return Err("macOS installation required".into());};
    let output=super::installation::tls_policy::export(&state.decoded,binding)?;
    state.check_source()?;Ok(output)
}
struct LockedState{
    directory:Arc<DataDirectory>,lock:std::fs::File,cipher:Aes256Gcm,decoded:State,anchor:InstalledAnchor,source:[u8;32],
    #[cfg(target_os="linux")]
    guard:Option<linux::SourceGuard>,
    #[cfg(any(target_os="macos",all(unix,test)))]
    macos_guard:Option<macos::SourceGuard>,
}
struct PublicationResources{
    _directory:Arc<DataDirectory>,_lock:std::fs::File,
    #[cfg(target_os="linux")]
    _guard:Option<linux::SourceGuard>,
    #[cfg(any(target_os="macos",all(unix,test)))]
    macos_guard:Option<macos::SourceGuard>,
}
impl super::PublicationGuard for PublicationResources{
    fn check(&self)->Result<()>{
        #[cfg(target_os="linux")]
        if let Some(guard)=&self._guard{guard.check()?;}
        #[cfg(any(target_os="macos",all(unix,test)))]
        if let Some(guard)=&self.macos_guard{guard.check()?;}
        Ok(())
    }
}
#[cfg(target_os="linux")]
fn installed_source(write:bool)->Result<LockedState>{linux::installed(write)}
#[cfg(all(test,unix))]
fn open_source(root:&Directory,uid:u32,machine:&str,write:bool)->Result<LockedState>{
    let pin:Pin=serde_json::from_slice(&root.read("anchor.json",4096,false)?)?;
    let directory=Arc::new(root.directory("state",uid,true)?);
    let lock=if write{directory.open_regular_update("state.lock",1,false)?}else{directory.open_regular("state.lock",1,false)?};
    if lock.metadata()?.len()!=0{return Err("proxy state lock is invalid".into());}
    if write{fs2::FileExt::try_lock_exclusive(&lock)?;}else{fs2::FileExt::try_lock_shared(&lock)?;}
    let key=Zeroizing::new(directory.read("state.key",32,true)?);
    let encrypted=directory.read("state.bin",crate::STATE_LIMIT,true)?;
    let source=super::digest(b"milvago.proxy.source.macos.v1",&[
        &uid.to_be_bytes(),machine.as_bytes(),crate::extension_update::EDITION.as_bytes(),
    ]);
    decode_source(directory,lock,&key,encrypted,pin,machine,source)
}
fn decode_source(directory:Arc<DataDirectory>,lock:std::fs::File,key:&[u8],encrypted:Vec<u8>,pin:Pin,machine:&str,source:[u8;32])->Result<LockedState>{
    decode_bound_source(directory,lock,key,encrypted,InstalledAnchor::Browser(pin),machine,source)
}
fn decode_bound_source(directory:Arc<DataDirectory>,lock:std::fs::File,key:&[u8],encrypted:Vec<u8>,anchor:InstalledAnchor,machine:&str,source:[u8;32])->Result<LockedState>{
    if key.len()!=32{return Err("proxy state key is invalid".into());}
    if encrypted.len()<29||encrypted[0]!=1{return Err("proxy state format is invalid".into());}
    let cipher=Aes256Gcm::new_from_slice(key).map_err(|_|"proxy state key is invalid")?;
    let plain=Zeroizing::new(cipher.decrypt((&encrypted[1..13]).try_into().map_err(|_|"proxy state nonce is invalid")?,
        Payload{msg:&encrypted[13..],aad:crate::AAD}).map_err(|_|"proxy state integrity check failed")?);
    let decoded:State=serde_json::from_slice(&plain)?;
    if decoded.pending_installation.is_some()||decoded.pending_reinstallation.is_some()
        ||decoded.machine.as_ref().is_none_or(|binding|binding.fingerprint!=machine){
        return Err("proxy machine identity requires reconciliation".into());
    }
    Ok(LockedState{directory,lock,cipher,decoded,anchor,source,
        #[cfg(target_os="linux")]
        guard:None,
        #[cfg(any(target_os="macos",all(unix,test)))]
        macos_guard:None,
    })
}
impl LockedState{
    fn check_source(&self)->Result<()>{
        #[cfg(target_os="linux")]
        if let Some(guard)=&self.guard{guard.check()?;}
        #[cfg(any(target_os="macos",all(unix,test)))]
        if let Some(guard)=&self.macos_guard{guard.check()?;}
        Ok(())
    }
    fn save(&self)->Result<()>{
        #[cfg(any(target_os="macos",all(unix,test)))]
        if let Some(guard)=&self.macos_guard{guard.require_writable()?;}
        self.check_source()?;
        let plaintext=Zeroizing::new(serde_json::to_vec(&self.decoded)?);
        if plaintext.len()>crate::STATE_LIMIT-64{return Err("proxy state is full".into());}
        let mut nonce=[0;12];crate::fill_random(&mut nonce);
        let sealed=self.cipher.encrypt((&nonce).try_into().map_err(|_|"proxy state nonce is invalid")?,Payload{msg:&plaintext,aad:crate::AAD}).map_err(|_|"proxy state encryption failed")?;
        let mut output=Vec::with_capacity(13+sealed.len());output.push(1);output.extend_from_slice(&nonce);output.extend(sealed);
        #[cfg(unix)]
        self.directory.replace_existing_private("state.bin",&output,crate::STATE_LIMIT)?;
        #[cfg(windows)]
        self.directory.replace(&output)?;
        self.check_source()
    }
    fn sync(&self)->Result<()>{
        #[cfg(any(target_os="macos",all(unix,test)))]
        if let Some(guard)=&self.macos_guard{guard.require_writable()?;}
        self.check_source()?;
        #[cfg(unix)]
        self.directory.sync_existing_private("state.bin",crate::STATE_LIMIT)?;
        #[cfg(windows)]
        self.directory.sync()?;
        self.check_source()
    }
}
/// A newly loaded, exclusively locked installed state. It is deliberately not
/// a State snapshot API and cannot be serialized into a source/grant.
/// Acquire this before any Lifecycle/Authority fence, never inside a send.
pub(in crate::proxy) struct ObservationStore{stored:LockedState,verified:VerifiedInputs,current:Option<CurrentCandidate>}
impl ObservationStore{
    #[cfg(any(windows,target_os="macos",target_os="linux"))]
    pub(in crate::proxy) fn installed(token:&super::RefusalToken,expected:&VerifiedInputs,current:CurrentCandidate)->Result<Self>{
        Self::from_source(installed_source(true)?,token,expected,Some(current))
    }
    #[cfg(all(test,unix))]
    fn open(root:&Directory,uid:u32,machine:&str,token:&super::RefusalToken,expected:&VerifiedInputs)->Result<Self>{
        Self::open_current(root,uid,machine,token,expected,None)
    }
    pub(in crate::proxy) fn candidate(&self)->Result<&CurrentCandidate>{self.current.as_ref().ok_or_else(||"proxy current observation missing".into())}
    #[cfg(all(test,unix))]
    fn open_current(root:&Directory,uid:u32,machine:&str,token:&super::RefusalToken,expected:&VerifiedInputs,current:Option<CurrentCandidate>)->Result<Self>{
        Self::from_source(open_source(root,uid,machine,true)?,token,expected,current)
    }
    fn from_source(stored:LockedState,token:&super::RefusalToken,expected:&VerifiedInputs,current:Option<CurrentCandidate>)->Result<Self>{
        stored.check_source()?;
        if stored.source!=token.source||stored.anchor.binding().installation(&stored.decoded)?!=token.installation
            ||super::notice_identity(&stored.decoded)!=token.identity||stored.decoded.authorization_generation!=token.generation
            ||expected.installation_digest()!=token.installation||expected.refusal_identity()!=token.identity
            ||expected.authorization_generation()!=token.generation{
            return Err("proxy observation source changed".into());
        }
        let floor=stored.decoded.proxy_authority_floor.as_ref().ok_or("proxy durable floor missing")?;
        token.floor.admits(floor).map_err(|_|"proxy observation durable floor changed")?;
        if floor.generation()!=token.generation||floor.has_refused(token.generation){return Err("proxy observation authorization refused".into());}
        let verified=match current.as_ref(){
            Some(candidate)=>{
                candidate.check()?;
                if candidate.inputs().source_digest()!=stored.source{return Err("proxy current observation source changed".into());}
                crate::proxy_state::AuthorityFloor::new(candidate.inputs()).admits(floor).map_err(|_|"proxy state below current observation floor")?;
                VerifiedInputs::for_binding_observation(&stored.decoded,stored.anchor.binding(),candidate.inputs().verified())?
            },
            // Fixture-only callers still require a fresh signature check. An
            // old expected Lease is never an expired-document source factory.
            None=>{
                #[cfg(test)]
                {VerifiedInputs::for_binding_observation_fresh(&stored.decoded,stored.anchor.binding(),expected)?}
                #[cfg(not(test))]
                {return Err("proxy current observation missing".into());}
            },
        };
        let fresh=InstalledInputs{verified,source:stored.source,publication_lock:None};
        let next=crate::proxy_state::AuthorityFloor::new(&fresh);
        floor.admits(&next).map_err(|_|"proxy observation documents below durable floor")?;
        if fresh.verified().authority_digest()!=expected.authority_digest()
            ||fresh.verified().reply_decision_digest()!=expected.reply_decision_digest(){return Err("proxy observation decision changed".into());}
        Ok(Self{stored,verified:fresh.verified,current})
    }
    /// Consumes this transaction. The trusted producer changes only the freshly
    /// loaded state, under the retained disk lock and outer observation fences.
    /// A late guard error may follow a durable save: it is not a receipt and
    /// callers must not retry by creating a new event or a new lifetime.
    pub(in crate::proxy) fn update(mut self,operation:impl FnOnce(&VerifiedInputs,&mut State)->Result<()>,check:impl Fn()->Result<()>)->Result<()>{
        check()?;if let Some(current)=&self.current{current.check()?;}self.verified.remaining_at(std::time::Instant::now(),milvago_browser_agent::Timestamp::now())?;
        let floor=self.stored.decoded.proxy_authority_floor.clone();
        let machine=self.stored.decoded.machine.as_ref().map(|v|v.fingerprint.clone());
        let outcome=operation(&self.verified,&mut self.stored.decoded);
        let guarded=check();outcome?;guarded?;
        if self.stored.decoded.proxy_authority_floor!=floor
            ||self.stored.decoded.machine.as_ref().map(|v|v.fingerprint.clone())!=machine
            ||self.stored.decoded.pending_installation.is_some()||self.stored.decoded.pending_reinstallation.is_some(){
            return Err("proxy observation mutated installed source".into());
        }
        // Queue producers may not change their own authority during a commit.
        if !self.verified.matches_binding_authority(&self.stored.decoded,self.stored.anchor.binding()){return Err("proxy observation mutated authority".into());}
        check()?;if let Some(current)=&self.current{current.check()?;}self.verified.remaining_at(std::time::Instant::now(),milvago_browser_agent::Timestamp::now())?;
        self.stored.save()?;check()?;Ok(())
    }
}

#[cfg(all(test,unix))]
fn read_mode(root:&Directory,uid:u32,machine:&str,commit:bool)->Result<InstalledInputs>{
    Ok(load_mode(root,uid,machine,commit,None)?.inputs)
}
#[cfg(all(test,unix))]
fn load_mode(root:&Directory,uid:u32,machine:&str,commit:bool,current:Option<&CurrentCandidate>)->Result<LoadedInstalled>{
    load_locked(open_source(root,uid,machine,commit)?,commit,current)
}
fn load_locked(mut stored:LockedState,commit:bool,current:Option<&CurrentCandidate>)->Result<LoadedInstalled>{
    let(input,next,historical)=admit_locked(&stored,current)?;
    let mut input=input;
    if commit{
        if historical {current.ok_or("proxy current observation missing")?.check()?;}
        after_durable(&input,||{
            if stored.decoded.proxy_authority_floor.as_ref()!=Some(&next){
                stored.decoded.proxy_authority_floor=Some(next);stored.save()?;
            }else{stored.sync()?;}Ok(())
        })?;
        if historical {current.ok_or("proxy current observation missing")?.check()?;}
        stored.check_source()?;
        input.publication_lock=Some(super::PublicationLock{_resources:Box::new(PublicationResources{
            _directory:stored.directory,_lock:stored.lock,
            #[cfg(target_os="linux")]
            _guard:stored.guard,
            #[cfg(any(target_os="macos",all(unix,test)))]
            macos_guard:stored.macos_guard,
        })});
    }
    Ok(LoadedInstalled{inputs:input,historical:if historical{current.cloned()}else{None}})
}
fn admit_locked(stored:&LockedState,current:Option<&CurrentCandidate>)->Result<(InstalledInputs,crate::proxy_state::AuthorityFloor,bool)>{
    stored.check_source()?;
    let current=match current{
        Some(candidate) if candidate.inputs().source_digest()==stored.source=>{
            candidate.check()?;
            let minimum=crate::proxy_state::AuthorityFloor::new(candidate.inputs());
            minimum.admits(stored.decoded.proxy_authority_floor.as_ref().ok_or("proxy current durable floor missing")?).map_err(|_|"proxy current durable floor changed")?;
            Some(candidate)
        },
        Some(_)=>return Err("proxy installed source changed".into()),None=>None,
    };
    let(verified,historical)=VerifiedInputs::observe_binding(&stored.decoded,stored.anchor.binding(),current.map(|c|c.inputs().verified()))?;
    let input=InstalledInputs{verified,source:stored.source,publication_lock:None};
    let next=crate::proxy_state::AuthorityFloor::new(&input);
    let next=match &stored.decoded.proxy_authority_floor{
        Some(old)=>old.advance(next).map_err(|_|"proxy durable floor rejected configuration")?,
        None=>next,
    };
    Ok((input,next,historical))
}
#[cfg(any(target_os="macos",all(test,unix)))]
fn inspect_readonly(stored:LockedState,operation:impl FnOnce(&VerifiedInputs)->Result<()>)->Result<()>{
    let(input,_,historical)=admit_locked(&stored,None)?;
    if historical{return Err("proxy preflight requires fresh signed inputs".into());}
    input.verified().remaining_at(std::time::Instant::now(),milvago_browser_agent::Timestamp::now())?;
    operation(input.verified())?;
    stored.check_source()?;input.verified().remaining_at(std::time::Instant::now(),milvago_browser_agent::Timestamp::now())?;Ok(())
}
#[cfg(all(test,target_os="linux"))]
pub(in crate::proxy) fn fixture_macos_root_preflight(path:&std::path::Path,machine:&str,operation:impl FnOnce(&VerifiedInputs)->Result<()>)->Result<()>{
    inspect_readonly(macos::fixture_root_readonly(path,machine)?,operation)
}
#[cfg(target_os="macos")]
pub(in crate::proxy) fn preflight_macos(expected:&crate::macos_proxy_binding::Binding,operation:impl FnOnce(&VerifiedInputs)->Result<()>)->Result<()>{
    let stored=macos::installed(false)?;
    if !matches!(&stored.anchor,InstalledAnchor::Mac(pin)if pin==expected){return Err("macOS service anchor changed".into());}
    inspect_readonly(stored,operation)
}
#[cfg(target_os="macos")]
pub(in crate::proxy) fn preflight_release_macos(expected:&crate::macos_proxy_binding::Binding,snapshot:&crate::proxy::service_release_read::Snapshot,operation:impl FnOnce(&VerifiedInputs)->Result<()>)->Result<()>{
    macos::release_preflight(expected,snapshot,operation)
}
#[cfg(all(test,target_os="linux"))]
pub(in crate::proxy) fn fixture_macos_release_preflight(path:&std::path::Path,machine:&str,snapshot:&crate::proxy::service_release_read::Snapshot,operation:impl FnOnce(&VerifiedInputs)->Result<()>)->Result<()>{
    macos::fixture_release_preflight(path,machine,snapshot,operation)
}
fn after_durable(input:&InstalledInputs,operation:impl FnOnce()->Result<()>)->Result<()>{
    operation()?;
    input.verified().remaining_at(std::time::Instant::now(),milvago_browser_agent::Timestamp::now())?;Ok(())
}

#[cfg(any(windows,target_os="macos",target_os="linux"))]
pub(crate) fn refuse_installed(token:&super::RefusalToken)->Result<RefusalOutcome>{
    refuse_locked(installed_source(true)?,token)
}
#[cfg(all(test,unix))]
fn refuse(root:&Directory,uid:u32,machine:&str,token:&super::RefusalToken)->Result<RefusalOutcome>{
    refuse_locked(open_source(root,uid,machine,true)?,token)
}
fn refuse_locked(mut stored:LockedState,token:&super::RefusalToken)->Result<RefusalOutcome>{
    stored.check_source()?;
    if stored.source!=token.source||stored.anchor.binding().installation(&stored.decoded)?!=token.installation
        ||stored.decoded.authorization_generation<token.generation{
        return Err("proxy refusal source changed".into());
    }
    // A delayed scope never mutates a newer generation or another credential.
    // The owner reloads and independently verifies that successor before opening.
    if stored.decoded.authorization_generation>token.generation
        ||super::notice_identity(&stored.decoded)!=token.identity{return Ok(RefusalOutcome::Superseded);}
    let floor=stored.decoded.proxy_authority_floor.as_ref().ok_or("proxy durable floor missing")?;
    token.floor.admits(floor).map_err(|_|"proxy refusal floor changed")?;
    if stored.decoded.authorization_generation<floor.generation(){return Err("proxy refusal generation is inconsistent".into());}
    let already=floor.has_refused(token.generation)
        &&(stored.decoded.authorization_generation>token.generation
            ||stored.decoded.authorization_generation==u64::MAX&&stored.decoded.shadow_policy.is_none()&&stored.decoded.policy.is_none());
    if already{stored.sync()?;}else{crate::shadow::revoke_authorization(&mut stored.decoded);stored.save()?;}
    Ok(RefusalOutcome::Persisted)
}

#[cfg(all(test,unix))]
pub(in crate::proxy) mod tests {
    use super::*;
    #[test]
    fn proxy_installed_publication_retains_the_directory_backend_until_published(){
        let(home,_,_)=fixture();let root=Directory::fixture(home.path()).unwrap();
        let stored=open_source(&root,unsafe{libc::geteuid()},MACHINE,true).unwrap();
        let weak=Arc::downgrade(&stored.directory);
        let loaded=load_locked(stored,true,None).unwrap();
        assert!(weak.upgrade().is_some());
        let gate=super::super::super::lifecycle::Lifecycle::new().unwrap();
        gate.fixture_observe(||Ok(loaded.inputs)).unwrap();
        assert!(weak.upgrade().is_none());
    }
    #[test]
    fn proxy_installed_continuous_expiry_during_durable_work_refuses_publication(){
        let(input,clock)=super::super::tests::with_continuous(super::super::tests::installed(|_,_|{}),1_000_000_000,std::time::Duration::from_secs(30));
        let mut committed=false;
        assert!(after_durable(&input,||{committed=true;clock.set(32_000_000_000);Ok(())}).is_err());
        assert!(committed);assert!(input.publication_lock.is_none());assert!(input.verified().continuous_cap().is_err());
    }
    #[test]
    fn proxy_installed_durable_error_is_not_replaced_by_a_clock_or_publication_success(){
        let input=super::super::tests::installed(|_,_|{});
        let result=after_durable(&input,||Err("synthetic durable failure".into()));
        assert_eq!(result.unwrap_err().to_string(),"synthetic durable failure");assert!(input.publication_lock.is_none());
    }
    use std::{fs,os::unix::fs::{symlink,PermissionsExt}};
    pub(in crate::proxy) const MACHINE:&str="macos|ab123456-1234-4321-abcd-0123456789ab";

    pub(in crate::proxy) fn fixture()->(tempfile::TempDir,State,Pin){
        let root=tempfile::tempdir().unwrap();
        fs::set_permissions(root.path(),fs::Permissions::from_mode(0o700)).unwrap();
        let (mut state,pin,_,_)=super::super::tests::fixture();
        state.machine=Some(crate::bootstrap::MachineBinding{fingerprint:MACHINE.into(),host:"synthetic".into(),label:"synthetic".into(),provision:None});
        let home=root.path().join("state");
        crate::Store::open(&home).unwrap().save(&state).unwrap();
        fs::write(root.path().join("anchor.json"),serde_json::to_vec(&pin).unwrap()).unwrap();
        fs::set_permissions(root.path().join("anchor.json"),fs::Permissions::from_mode(0o600)).unwrap();
        assert!(read(&Directory::fixture(root.path()).unwrap(),unsafe{libc::geteuid()},MACHINE).is_ok());
        (root,state,pin)
    }
    fn load(root:&std::path::Path)->Result<InstalledInputs>{read(&Directory::fixture(root)?,unsafe{libc::geteuid()},MACHINE)}

    #[test]
    fn proxy_installed_reads_the_real_encrypted_store_and_authenticated_pin(){
        let (root,state,_)=fixture();let loaded=load(root.path()).unwrap();let inputs=loaded.verified();
        assert_eq!(inputs.device_id(),state.device_id);assert_eq!(inputs.authorization_generation(),state.authorization_generation);
        assert_eq!(inputs.policy().revision,state.shadow_revision);
        assert_eq!(inputs.catalog().header.revision,state.detection.revision);
    }
    #[test]
    fn proxy_installed_refuses_state_without_its_untampered_private_key(){
        for kind in 0..4{
            let (root,_,_)=fixture();let key=root.path().join("state/state.key");
            match kind{0=>fs::remove_file(&key).unwrap(),1=>fs::write(&key,[0;32]).unwrap(),
                2=>fs::write(&key,[0;33]).unwrap(),_=>fs::set_permissions(&key,fs::Permissions::from_mode(0o644)).unwrap()}
            assert!(load(root.path()).is_err());
        }
    }
    #[test]
    fn proxy_installed_rejects_redirection_links_and_changed_pin(){
        for kind in 0..4{
            let (root,_,mut pin)=fixture();let state=root.path().join("state/state.bin");
            match kind{
                0=>{fs::rename(&state,root.path().join("data")).unwrap();symlink(root.path().join("data"),&state).unwrap();},
                1=>fs::hard_link(&state,root.path().join("alias")).unwrap(),
                2=>{pin.organization_anchor=pin.signing_key.clone();fs::write(root.path().join("anchor.json"),serde_json::to_vec(&pin).unwrap()).unwrap();},
                _=>fs::set_permissions(root.path().join("state"),fs::Permissions::from_mode(0o755)).unwrap(),
            }
            assert!(load(root.path()).is_err());
        }
    }
    #[test]
    fn proxy_installed_rejects_corruption_truncation_and_lock_conflicts(){
        for kind in 0..4{
            let (root,_,_)=fixture();let path=root.path().join("state/state.bin");
            let store=if kind==3{Some(crate::Store::open(&root.path().join("state")).unwrap())}else{None};
            match kind{0=>fs::write(&path,[1;12]).unwrap(),1=>{let mut bytes=fs::read(&path).unwrap();bytes[29]^=1;fs::write(&path,bytes).unwrap();},
                2=>fs::write(root.path().join("state/state.lock"),b"not a lock").unwrap(),_=>{}}
            assert!(load(root.path()).is_err());drop(store);
        }
    }
    #[test]
    fn proxy_installed_never_defaults_missing_files_or_accepts_root_identity(){
        let (root,_,_)=fixture();fs::remove_file(root.path().join("anchor.json")).unwrap();
        assert!(load(root.path()).is_err());assert!(!root.path().join("anchor.json").exists());
        for (real,effective) in [(0,0),(1,0),(0,1),(u32::MAX,u32::MAX),(123,124)]{assert!(!service_identity(real,effective));}
        assert!(service_identity(123,123));
    }
    #[test]
    fn proxy_installed_requires_machine_reconciliation_before_authority(){
        for absent in [false,true]{
            let (root,mut state,_)=fixture();
            if absent{state.machine=None;}else{state.machine.as_mut().unwrap().fingerprint="macos|ab123456-1234-4321-abcd-0123456789ac".into();}
            crate::Store::open(&root.path().join("state")).unwrap().save(&state).unwrap();
            assert!(load(root.path()).is_err());
        }
        let (root,_,_)=fixture();
        assert!(read(&Directory::fixture(root.path()).unwrap(),unsafe{libc::geteuid()},"").is_err());
    }
    fn committed(root:&std::path::Path)->Result<InstalledInputs>{read_mode(&Directory::fixture(root)?,unsafe{libc::geteuid()},MACHINE,true)}
    fn stored(root:&std::path::Path)->State{crate::Store::open(&root.join("state")).unwrap().load().unwrap()}
    fn save(root:&std::path::Path,state:&State){crate::Store::open(&root.join("state")).unwrap().save(state).unwrap();}
    fn revise(state:&mut State,policy:bool,edit:impl FnOnce(&mut serde_json::Value)){
        let envelope=if policy{&mut state.shadow_policy}else{&mut state.detection.envelope};
        let mut value=super::super::tests::decoded(envelope.as_ref().unwrap());edit(&mut value);*envelope=Some(super::super::tests::signed(&value));
    }
    #[test]
    fn proxy_installed_commit_persists_floor_before_returning_and_keeps_unchanged_ciphertext(){
        let (root,_,_)=fixture();assert!(stored(root.path()).proxy_authority_floor.is_none());
        let old=fs::read(root.path().join("state/state.bin")).unwrap();committed(root.path()).unwrap();
        assert!(stored(root.path()).proxy_authority_floor.is_some());let first=fs::read(root.path().join("state/state.bin")).unwrap();assert_ne!(first,old);
        committed(root.path()).unwrap();assert_eq!(fs::read(root.path().join("state/state.bin")).unwrap(),first);
        assert_eq!(fs::read_dir(root.path().join("state")).unwrap().count(),3);
    }
    #[test]
    fn proxy_installed_durable_floors_reject_each_rollback_after_reopening(){
        for kind in 0..5{
            let (root,_,_)=fixture();committed(root.path()).unwrap();let mut state=stored(root.path());
            match kind{
                0=>state.authorization_generation-=1,
                1=>{state.shadow_revision-=1;let rev=state.shadow_revision;revise(&mut state,true,|v|v["revision"]=serde_json::json!(rev));},
                2=>{state.detection.revision-=1;let rev=state.detection.revision;revise(&mut state,false,|v|v["revision"]=serde_json::json!(rev));},
                _=>revise(&mut state,kind==3,|v|{let date=milvago_browser_agent::Timestamp::parse_rfc3339(v["issued_at"].as_str().unwrap()).unwrap()-time::Duration::seconds(1);v["issued_at"]=serde_json::json!(date.to_rfc3339());}),
            }
            save(root.path(),&state);let before=fs::read(root.path().join("state/state.bin")).unwrap();
            assert!(committed(root.path()).is_err());assert_eq!(fs::read(root.path().join("state/state.bin")).unwrap(),before);
        }
    }
    #[test]
    fn proxy_installed_durable_floor_rejects_equivocation_and_changed_source(){
        for kind in 0..3{
            let (root,_,mut pin)=fixture();committed(root.path()).unwrap();let mut state=stored(root.path());
            match kind{
                0=>revise(&mut state,true,|v|v["config"]["collection"]["enabled"]=serde_json::json!(true)),
                1=>{pin.installation="33333333-3333-4333-8333-333333333333".into();fs::write(root.path().join("anchor.json"),serde_json::to_vec(&pin).unwrap()).unwrap();},
                _=>{let mut raw=serde_json::to_value(&state).unwrap();let byte=raw["proxy_authority_floor"]["source"][0].as_u64().unwrap();raw["proxy_authority_floor"]["source"][0]=serde_json::json!(byte^1);state=serde_json::from_value(raw).unwrap();},
            }
            save(root.path(),&state);assert!(committed(root.path()).is_err());
        }
    }
    #[test]
    fn proxy_installed_refusal_burns_durable_generation_and_survives_reopening(){
        let (root,_,_)=fixture();committed(root.path()).unwrap();let mut state=stored(root.path());let policy=state.shadow_policy.clone();let generation=state.authorization_generation;
        crate::shadow::revoke_authorization(&mut state);assert!(state.shadow_policy.is_none());assert_eq!(state.authorization_generation,generation+1);save(root.path(),&state);
        assert!(committed(root.path()).is_err());state=stored(root.path());
        assert_eq!(serde_json::to_value(&state.proxy_authority_floor).unwrap()["revoked_through"],serde_json::json!(generation));
        state.shadow_policy=policy;state.authorization_generation=generation;save(root.path(),&state);assert!(committed(root.path()).is_err());
        state.authorization_generation=generation+1;save(root.path(),&state);committed(root.path()).unwrap();
        assert_eq!(serde_json::to_value(stored(root.path()).proxy_authority_floor).unwrap()["revoked_through"],serde_json::json!(generation));
    }
    #[test]
    fn proxy_installed_durable_floor_supports_signed_renewal_without_losing_the_floor(){
        let (root,_,_)=fixture();committed(root.path()).unwrap();let mut state=stored(root.path());
        for policy in [false,true]{revise(&mut state,policy,|v|{let date=milvago_browser_agent::Timestamp::parse_rfc3339(v["expires_at"].as_str().unwrap()).unwrap()+time::Duration::seconds(1);v["expires_at"]=serde_json::json!(date.to_rfc3339());});}
        save(root.path(),&state);committed(root.path()).unwrap();let newer=stored(root.path()).proxy_authority_floor.unwrap();
        assert_ne!(newer,state.proxy_authority_floor.unwrap());committed(root.path()).unwrap();assert_eq!(stored(root.path()).proxy_authority_floor.unwrap(),newer);
    }
    #[test]
    fn proxy_installed_durable_commit_is_exclusive_and_failure_never_repairs_permissions(){
        let (root,_,_)=fixture();let home=root.path().join("state");let before=fs::read(home.join("state.bin")).unwrap();
        let held=crate::Store::open(&home).unwrap();assert!(committed(root.path()).is_err());drop(held);
        assert_eq!(fs::read(home.join("state.bin")).unwrap(),before);
        fs::set_permissions(&home,fs::Permissions::from_mode(0o500)).unwrap();assert!(committed(root.path()).is_err());
        assert_eq!(fs::metadata(&home).unwrap().permissions().mode()&0o777,0o500);assert_eq!(fs::read(home.join("state.bin")).unwrap(),before);
        fs::set_permissions(&home,fs::Permissions::from_mode(0o700)).unwrap();assert_eq!(fs::read_dir(home).unwrap().count(),3);
    }
    #[test]
    fn proxy_installed_durable_floor_refuses_unknown_versions_and_malformed_typed_data(){
        let (root,_,_)=fixture();committed(root.path()).unwrap();let state=stored(root.path());let mut raw=serde_json::to_value(&state).unwrap();
        for (field,value) in [("unknown",serde_json::json!(1)),("generation",serde_json::json!(-1)),("source",serde_json::json!("image")),("policy_issued",serde_json::json!([1,2]))]{
            let mut malformed=raw.clone();malformed["proxy_authority_floor"][field]=value;assert!(serde_json::from_value::<State>(malformed).is_err());
        }
        raw["proxy_authority_floor"]["version"]=serde_json::json!(0);save(root.path(),&serde_json::from_value(raw).unwrap());assert!(committed(root.path()).is_err());
    }

    #[test]
    fn proxy_installed_commit_returns_the_exclusive_guard_for_publication(){
        let (root,_,_)=fixture();let mut input=committed(root.path()).unwrap();
        let directory=Directory::fixture(&root.path().join("state")).unwrap();let observer=directory.open_regular_update("state.lock",1,false).unwrap();
        assert!(fs2::FileExt::try_lock_exclusive(&observer).is_err());let guard=input.take_publication_lock().unwrap();drop(input);
        assert!(fs2::FileExt::try_lock_exclusive(&observer).is_err());drop(guard);fs2::FileExt::try_lock_exclusive(&observer).unwrap();
    }

    fn token(root:&std::path::Path)->super::super::RefusalToken{let input=committed(root).unwrap();input.refusal_token()}
    fn refusal(root:&std::path::Path,token:&super::super::RefusalToken)->Result<RefusalOutcome>{refuse(&Directory::fixture(root)?,unsafe{libc::geteuid()},MACHINE,token)}
    #[test]
    fn proxy_installed_scoped_refusal_is_durable_and_a_repeat_does_not_rewrite(){
        let (root,_,_)=fixture();let scope=token(root.path());let generation=stored(root.path()).authorization_generation;
        assert_eq!(refusal(root.path(),&scope).unwrap(),RefusalOutcome::Persisted);let current=stored(root.path());
        assert_eq!(current.authorization_generation,generation+1);assert!(current.shadow_policy.is_none());assert!(current.proxy_authority_floor.as_ref().unwrap().has_refused(generation));
        let bytes=fs::read(root.path().join("state/state.bin")).unwrap();assert_eq!(refusal(root.path(),&scope).unwrap(),RefusalOutcome::Superseded);
        assert_eq!(fs::read(root.path().join("state/state.bin")).unwrap(),bytes);
    }
    #[test]
    fn proxy_installed_delayed_refusal_never_mutates_a_committed_successor_generation(){
        let (root,_,_)=fixture();let scope=token(root.path());let mut next=stored(root.path());next.authorization_generation+=1;save(root.path(),&next);committed(root.path()).unwrap();
        let bytes=fs::read(root.path().join("state/state.bin")).unwrap();assert_eq!(refusal(root.path(),&scope).unwrap(),RefusalOutcome::Superseded);
        assert_eq!(fs::read(root.path().join("state/state.bin")).unwrap(),bytes);assert!(stored(root.path()).shadow_policy.is_some());
    }
    #[test]
    fn proxy_installed_refusal_never_erases_a_replacement_credential_at_the_same_generation(){
        let (root,_,_)=fixture();let scope=token(root.path());let mut next=stored(root.path());next.credential="replacement-synthetic-credential".into();save(root.path(),&next);
        let bytes=fs::read(root.path().join("state/state.bin")).unwrap();assert_eq!(refusal(root.path(),&scope).unwrap(),RefusalOutcome::Superseded);
        assert_eq!(fs::read(root.path().join("state/state.bin")).unwrap(),bytes);assert!(stored(root.path()).shadow_policy.is_some());
    }
    #[test]
    fn proxy_installed_refusal_rejects_rollback_changed_pin_missing_floor_and_invalid_format(){
        for kind in 0..5{
            let (root,_,mut pin)=fixture();let scope=token(root.path());let mut state=stored(root.path());
            match kind{
                0=>state.authorization_generation-=1,
                1=>{pin.installation="44444444-4444-4444-8444-444444444444".into();fs::write(root.path().join("anchor.json"),serde_json::to_vec(&pin).unwrap()).unwrap();},
                2=>state.proxy_authority_floor=None,
                3=>{let mut value=serde_json::to_value(&state).unwrap();value["proxy_authority_floor"]["version"]=serde_json::json!(0);state=serde_json::from_value(value).unwrap();},
                _=>{let mut value=serde_json::to_value(&state).unwrap();value["proxy_authority_floor"]["revoked_through"]=serde_json::json!(state.authorization_generation+1);state=serde_json::from_value(value).unwrap();},
            }
            save(root.path(),&state);let before=fs::read(root.path().join("state/state.bin")).unwrap();assert!(refusal(root.path(),&scope).is_err());assert_eq!(fs::read(root.path().join("state/state.bin")).unwrap(),before);
        }
    }
    #[test]
    fn proxy_installed_refusal_respects_the_store_lock_and_needs_no_fresh_grant(){
        let (root,_,_)=fixture();let scope=token(root.path());let home=root.path().join("state");let before=fs::read(home.join("state.bin")).unwrap();
        let lock=crate::Store::open(&home).unwrap();assert!(refusal(root.path(),&scope).is_err());assert_eq!(fs::read(home.join("state.bin")).unwrap(),before);drop(lock);
        let mut state=stored(root.path());state.shadow_policy=None;save(root.path(),&state);
        assert_eq!(refusal(root.path(),&scope).unwrap(),RefusalOutcome::Persisted);assert!(stored(root.path()).proxy_authority_floor.unwrap().has_refused(state.authorization_generation));
    }


    fn observation(root:&std::path::Path,scope:&super::super::RefusalToken,expected:&VerifiedInputs)->Result<ObservationStore>{
        ObservationStore::open(&Directory::fixture(root)?,unsafe{libc::geteuid()},MACHINE,scope,expected)
    }
    fn current_fixture(short:bool)->(tempfile::TempDir,crate::proxy::lifecycle::Lifecycle,crate::proxy::lifecycle::Lease){
        let(root,mut state,_)=fixture();
        if short{let now=milvago_browser_agent::Timestamp::now();for policy in [true,false]{revise(&mut state,policy,|value|{
            value["issued_at"]=serde_json::json!(now-time::Duration::seconds(1));value["expires_at"]=serde_json::json!(now+time::Duration::seconds(2));
        });}save(root.path(),&state);}
        let loaded=fixture_load(root.path(),None).unwrap();let gate=crate::proxy::lifecycle::Lifecycle::new().unwrap();
        let lease=gate.fixture_observe(||Ok(loaded.inputs)).unwrap();(root,gate,lease)
    }
    fn current_transaction(root:&std::path::Path,lease:&crate::proxy::lifecycle::Lease,current:CurrentCandidate)->Result<ObservationStore>{
        ObservationStore::open_current(&Directory::fixture(root)?,unsafe{libc::geteuid()},MACHINE,&lease.refusal_token(),lease.inputs(),Some(current))
    }
    #[test]
    fn proxy_installed_current_observation_records_after_real_network_expiry_without_new_clock(){
        let(root,gate,lease)=current_fixture(true);let watch=gate.with_current(&lease,|_,_|gate.prepare_reply_under_fence(&lease)).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(2100));let current=gate.candidate().unwrap();let deadline=current.inputs().verified().deadline();
        let transaction=current_transaction(root.path(),&lease,current.clone()).unwrap();
        assert!(std::sync::Arc::ptr_eq(&transaction.verified.observation().unwrap(),&current.inputs().verified().observation().unwrap()));
        gate.with_source_candidate(&current,||gate.with_reply_observation(&lease,&watch,||transaction.update(|_,state|{
            state.machine.as_mut().unwrap().host="observed-after-refresh-expiry".into();Ok(())
        },||watch.remaining().map(|_|()).map_err(Into::into)))).unwrap();
        assert_eq!(stored(root.path()).machine.unwrap().host,"observed-after-refresh-expiry");
        assert_eq!(current.inputs().verified().deadline(),deadline,"recording is not a local renewal");
    }
    #[test]
    fn proxy_installed_current_observation_rejects_signature_only_callback_mutation(){
        for policy in [true,false]{
            let(root,gate,lease)=current_fixture(false);let current=gate.candidate().unwrap();let before=fs::read(root.path().join("state/state.bin")).unwrap();
            let transaction=current_transaction(root.path(),&lease,current.clone()).unwrap();
            assert!(gate.with_source_candidate(&current,||transaction.update(|_,state|{
                let envelope=if policy{&mut state.shadow_policy}else{&mut state.detection.envelope};envelope.as_mut().unwrap().signature.push('x');Ok(())
            },||Ok(()))).is_err());assert_eq!(fs::read(root.path().join("state/state.bin")).unwrap(),before);
        }
    }
    #[test]
    fn proxy_installed_current_observation_uses_current_floor_instead_of_old_reply_floor(){
        let(root,gate,lease)=current_fixture(false);let watch=gate.with_current(&lease,|_,_|gate.prepare_reply_under_fence(&lease)).unwrap();let old=stored(root.path());
        let mut newer=stored(root.path());revise(&mut newer,true,|value|{
            let issued:milvago_browser_agent::Timestamp=serde_json::from_value(value["issued_at"].clone()).unwrap();
            let expires:milvago_browser_agent::Timestamp=serde_json::from_value(value["expires_at"].clone()).unwrap();
            value["issued_at"]=serde_json::json!(issued+time::Duration::seconds(1));value["expires_at"]=serde_json::json!(expires+time::Duration::seconds(1));
        });save(root.path(),&newer);
        let loaded=fixture_load(root.path(),None).unwrap();gate.fixture_observe(||Ok(loaded.inputs)).unwrap();assert!(watch.remaining().is_ok());
        let current=gate.candidate().unwrap();save(root.path(),&old);
        assert!(current_transaction(root.path(),&lease,current).is_err(),"an old flow cannot authorize rollback of CURRENT storage");
    }
    #[test]
    fn proxy_installed_current_observation_cannot_commit_under_a_replaced_candidate(){
        let(root,gate,lease)=current_fixture(false);let current=gate.candidate().unwrap();let transaction=current_transaction(root.path(),&lease,current.clone()).unwrap();
        drop(transaction);let loaded=fixture_load(root.path(),None).unwrap();gate.fixture_observe(||Ok(loaded.inputs)).unwrap();
        let called=std::cell::Cell::new(false);
        assert!(gate.with_source_candidate(&current,||{called.set(true);Ok::<_,()>(())}).is_err());assert!(!called.get());
    }
    #[test]
    fn proxy_installed_current_shorter_network_refresh_keeps_recording(){
        for policy in [true,false]{
            let(root,gate,lease)=current_fixture(false);let watch=gate.with_current(&lease,|_,_|gate.prepare_reply_under_fence(&lease)).unwrap();
            let mut next=stored(root.path());revise(&mut next,policy,|value|{
                let issued:milvago_browser_agent::Timestamp=serde_json::from_value(value["issued_at"].clone()).unwrap();
                let expires:milvago_browser_agent::Timestamp=serde_json::from_value(value["expires_at"].clone()).unwrap();
                value["issued_at"]=serde_json::json!(issued+time::Duration::seconds(1));value["expires_at"]=serde_json::json!(expires-time::Duration::seconds(1));
            });save(root.path(),&next);
            let loaded=fixture_load(root.path(),None).unwrap();gate.fixture_observe(||Ok(loaded.inputs)).unwrap();
            assert!(watch.remaining().is_ok(),"a newer valid refresh lifetime is provenance, not a local revocation");
            let current=gate.candidate().unwrap();let transaction=current_transaction(root.path(),&lease,current.clone()).unwrap();
            gate.with_source_candidate(&current,||gate.with_reply_observation(&lease,&watch,||transaction.update(|_,state|{
                state.machine.as_mut().unwrap().host="shorter-network-refresh".into();Ok(())
            },||watch.remaining().map(|_|()).map_err(Into::into)))).unwrap();
            assert_eq!(stored(root.path()).machine.unwrap().host,"shorter-network-refresh");
        }
    }
    #[test]
    fn proxy_installed_observation_merges_into_latest_state_and_keeps_exclusive_lock(){
        let(root,_,_)=fixture();let input=committed(root.path()).unwrap();let scope=input.refusal_token();drop(input);
        let expected=load(root.path()).unwrap();let mut newer=stored(root.path());newer.machine.as_mut().unwrap().host="newest-inventory".into();save(root.path(),&newer);
        let transaction=observation(root.path(),&scope,expected.verified()).unwrap();
        let directory=Directory::fixture(&root.path().join("state")).unwrap();
        let observer=directory.open_regular_update("state.lock",1,false).unwrap();
        assert!(fs2::FileExt::try_lock_exclusive(&observer).is_err());
        transaction.update(|_,state|{assert_eq!(state.machine.as_ref().unwrap().host,"newest-inventory");state.machine.as_mut().unwrap().host="committed-inventory".into();Ok(())},||Ok(())).unwrap();
        assert_eq!(stored(root.path()).machine.as_ref().unwrap().host,"committed-inventory");assert_eq!(stored(root.path()).proxy_authority_floor,newer.proxy_authority_floor);
    }
    #[test]
    fn proxy_installed_observation_rejects_changed_grant_or_floor_without_writing(){
        for mode in 0..9{
            let(root,_,_)=fixture();let input=committed(root.path()).unwrap();let scope=input.refusal_token();drop(input);let expected=load(root.path()).unwrap();let mut next=stored(root.path());
            match mode{
                0=>next.authorization_generation+=1,1=>next.credential.push_str("-changed"),2=>next.proxy_authority_floor=None,
                3=>next.proxy_authority_floor.as_mut().unwrap().revoke_through(next.authorization_generation),
                4=>revise(&mut next,true,|v|v["config"]["synthetic_changed"]=serde_json::json!(true)),
                5=>revise(&mut next,false,|v|v["revision"]=serde_json::json!(99)),
                6=>revise(&mut next,true,|v|{let expiry:milvago_browser_agent::Timestamp=serde_json::from_value(v["expires_at"].clone()).unwrap();v["expires_at"]=serde_json::json!(expiry-time::Duration::seconds(1));}),
                7=>next.authorization_generation-=1,_=>next.shadow_policy=None,
            }
            save(root.path(),&next);let bytes=fs::read(root.path().join("state/state.bin")).unwrap();
            assert!(observation(root.path(),&scope,expected.verified()).is_err(),"mode {mode}");assert_eq!(fs::read(root.path().join("state/state.bin")).unwrap(),bytes);
        }
    }
    #[test]
    fn proxy_installed_observation_accepts_date_only_renewal_without_publishing_a_grant(){
        let(root,_,_)=fixture();let input=committed(root.path()).unwrap();let scope=input.refusal_token();drop(input);let expected=load(root.path()).unwrap();let mut next=stored(root.path());
        for policy in [false,true]{revise(&mut next,policy,|v|{let issue:milvago_browser_agent::Timestamp=serde_json::from_value(v["issued_at"].clone()).unwrap();let expiry:milvago_browser_agent::Timestamp=serde_json::from_value(v["expires_at"].clone()).unwrap();v["issued_at"]=serde_json::json!(issue+time::Duration::seconds(1));v["expires_at"]=serde_json::json!(expiry+time::Duration::seconds(1));});}
        save(root.path(),&next);let floor=next.proxy_authority_floor.clone();
        observation(root.path(),&scope,expected.verified()).unwrap().update(|_,_|Ok(()),||Ok(())).unwrap();
        assert_eq!(stored(root.path()).proxy_authority_floor,floor);
    }
    #[test]
    fn proxy_installed_observation_guard_failure_before_save_discards_the_mutation(){
        for fail in [0,1,2]{
            let(root,_,_)=fixture();let input=committed(root.path()).unwrap();let scope=input.refusal_token();drop(input);let expected=load(root.path()).unwrap();let bytes=fs::read(root.path().join("state/state.bin")).unwrap();let calls=std::cell::Cell::new(0);
            let result=observation(root.path(),&scope,expected.verified()).unwrap().update(|_,state|{state.machine.as_mut().unwrap().host="unsaved".into();Ok(())},||{let n=calls.get();calls.set(n+1);if n==fail{Err("original guard expired".into())}else{Ok(())}});
            assert!(result.is_err());assert_eq!(fs::read(root.path().join("state/state.bin")).unwrap(),bytes);
        }
    }
    #[test]
    fn proxy_installed_observation_late_guard_failure_is_no_receipt_or_retry(){
        let(root,_,_)=fixture();let input=committed(root.path()).unwrap();let scope=input.refusal_token();drop(input);let expected=load(root.path()).unwrap();let calls=std::cell::Cell::new(0);
        let result=observation(root.path(),&scope,expected.verified()).unwrap().update(|_,state|{state.machine.as_mut().unwrap().host="durable-once".into();Ok(())},||{let n=calls.get();calls.set(n+1);if n==3{Err("late guard failure".into())}else{Ok(())}});
        assert_eq!(result.unwrap_err().to_string(),"late guard failure");assert_eq!(calls.get(),4);assert_eq!(stored(root.path()).machine.as_ref().unwrap().host,"durable-once");
    }
    #[test]
    fn proxy_installed_observation_sink_cannot_mutate_its_authority(){
        for mode in 0..6{
            let(root,_,_)=fixture();let input=committed(root.path()).unwrap();let scope=input.refusal_token();drop(input);let expected=load(root.path()).unwrap();let bytes=fs::read(root.path().join("state/state.bin")).unwrap();
            let result=observation(root.path(),&scope,expected.verified()).unwrap().update(|_,state|{match mode{0=>state.credential.push_str("-changed"),1=>state.authorization_generation+=1,2=>state.proxy_authority_floor=None,3=>state.machine.as_mut().unwrap().fingerprint.push('x'),4=>state.server_url.push('/'),_=>state.shadow_policy=None};Ok(())},||Ok(()));
            assert!(result.is_err());assert_eq!(fs::read(root.path().join("state/state.bin")).unwrap(),bytes);
        }
    }

}
