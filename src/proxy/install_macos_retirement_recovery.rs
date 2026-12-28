//! Private administrative role for a recorded retirement endpoint only.
//! It does not start services, resume a transaction or select an active runtime.
#[cfg_attr(not(target_os = "macos"), allow(unused_imports))]
use super::*;
#[cfg(target_os = "macos")]
pub(super) fn installed_relay(identity: &Identity, outer: &dyn Fn() -> Result<()>) -> Result<()> {
    use crate::proxy::macos::processes::RootPeer;

    outer()?;
    let request = release_transition::RetainedRequest::open(&identity.installation)?;
    request.recovery_scope(identity)?;
    let [expected, _] = identity.runtime_binding.installed_binaries()?;
    if std::env::current_exe()? != expected.path() { return Err(refused()); }
    let agent = service_artifacts::HeldAgent::open(identity.public.directory(), expected, identity.operation())?;
    let peers = identity.runtime_binding.lifecycle_peers()?;
    let peer = RootPeer::observe(std::process::id(), peers.agent(), identity.operation().deadline)?;
    let boot = service_start::native_boot_session()?;
    let guard = || {
        outer()?;
        identity.check()?;
        request.recovery_scope(identity)?;
        if identity.public.has_entry(crate::proxy::service_launchd::RELEASE_MUTATION)?
            || service_start::native_boot_session()? != boot { return Err(refused()); }
        peer.revalidate()?;
        agent.check(identity.public.directory())?;
        outer()
    };
    let recovered = (|| {
        guard()?;
        agent.revalidate(identity.public.directory(), service_artifacts::native)?;
        files::retirement_ownership::recover(identity, boot, &guard)?;
        guard()
    })();
    recovered.and(peer.close()).and(agent.close()).and(request.close()).and(outer())
}

#[cfg(target_os="macos")]
pub(super) fn worker()->Result<()>{
    use crate::{protected_unix,proxy::macos::processes::RootPeer};
    use std::os::unix::fs::MetadataExt;
    let budget=BootstrapBudget::capture(std::time::Duration::from_secs(30))?;
    let continuous=crate::proxy::clock::capture()?.ok_or_else(refused)?.cap(budget.remaining()?)?;
    let wall=std::time::SystemTime::now();
    let root=||{
        budget.check()?;continuous.remaining()?;
        if std::time::SystemTime::now().duration_since(wall).map_err(|_|refused())?>=budget.limit()
            ||unsafe{libc::getuid()}!=0||unsafe{libc::geteuid()}!=0{return Err(refused());}Ok(())
    };root()?;
    let path=std::path::Path::new("/Library/Application Support/Milvago").join(crate::extension_update::EDITION);
    let public=RootDirectory::open(&path,false)?;let installation=RootDirectory::open(&path.join("installation"),true)?;
    let registration=RootDirectory::open(&path.join("installation/registration"),true)?;
    let request=release_transition::RetainedRequest::open(&installation)?;
    let predecessor=runtime::Predecessor::open(&installation,request.candidate())?;
    let(_,peers)=predecessor.peers()?;let expected=predecessor.current_binary()?;
    let operation=request.operation(&installation)?;
    let location=milvago_macos_artifact_identity::ReleaseLocation::new(&operation.to_string(),milvago_macos_artifact_identity::ReleaseStage::Executable).map_err(|_|refused())?;
    let expected_path=expected.release_path(&location).map_err(|_|refused())?;
    let named=protected_unix::verify(&expected_path,protected_unix::Leaf::Executable)?;
    let current=protected_unix::verify(&std::env::current_exe()?,protected_unix::Leaf::Executable)?;
    let peer=RootPeer::observe(unsafe{libc::getpid()}as u32,peers.agent(),budget.deadline)?;
    let same=||{
        root()?;peer.check()?;let a=protected_unix::acl_metadata(&named)?;let b=protected_unix::acl_metadata(&current)?;
        if (a.dev(),a.ino())!=(b.dev(),b.ino())||a.uid()!=0||a.gid()!=0||a.mode()&0o7777!=0o500||a.nlink()!=1{return Err(refused());}
        let reopened=protected_unix::verify(&expected_path,protected_unix::Leaf::Executable)?;
        let checked=(||{let m=protected_unix::acl_metadata(&reopened)?;if (m.dev(),m.ino())!=(a.dev(),a.ino()){return Err(refused());}Ok(())})();
        let closed=files::close(reopened);checked.and(closed).and(root())
    };
    same()?;service_artifacts::hash(&named,&expected,budget)?;
    let observed=milvago_macos_artifact_identity::inspect_release_binary(&expected,&location).map_err(|_|refused())?;
    if !observed.matches(&expected,&location){return Err(refused());}peer.revalidate()?;same()?;
    let account=Account::fixed()?;let machine=format!("macos|{}",crate::macos::platform_uuid().ok_or_else(refused)?);
    let identity=Identity::load_recovery(public,installation,registration,account,machine.clone(),Some(predecessor),budget)?;
    let boot=service_start::native_boot_session()?;
    let guard=||{
        same()?;identity.check()?;request.check(&identity.installation)?;
        if Account::fixed()?!=account||format!("macos|{}",crate::macos::platform_uuid().ok_or_else(refused)?)!=machine
            ||service_start::native_boot_session()?!=boot{return Err(refused());}peer.revalidate()?;same()
    };
    let result=(||{guard()?;request.recovery_scope(&identity)?;files::retirement_ownership::recover(&identity,boot,&guard)?;guard()})();
    let request_closed=request.close();let identity_closed=identity.finish();
    let peer_closed=peer.close();let named_closed=files::close(named);let current_closed=files::close(current);
    result.and(request_closed).and(identity_closed).and(peer_closed).and(named_closed).and(current_closed).and(root())
}
