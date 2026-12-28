//! Private successor role: authenticate live parent/self, retain the original
//! locks and recheck the old installation. No active state or quota is written.
#[cfg_attr(not(target_os = "macos"), allow(unused_imports))]
use super::*;

#[cfg(target_os="macos")]
pub(super) fn worker()->Result<()>{
    use crate::{protected_unix,proxy::{macos::processes::RootPeer,service_check::Channel}};
    use std::os::unix::fs::MetadataExt;
    let budget=BootstrapBudget::capture(std::time::Duration::from_secs(30))?;
    let parent=unsafe{libc::getppid()};
    let relation=||->Result<()>{
        budget.check()?;
        if unsafe{libc::getuid()}!=0||unsafe{libc::geteuid()}!=0||parent<=1||unsafe{libc::getppid()}!=parent
            ||unsafe{libc::getpgrp()}!=parent||unsafe{libc::getsid(0)}!=parent{return Err(refused());}Ok(())
    };
    relation()?;
    // Take the inherited descriptions before any new filesystem descriptor.
    let locks=files::UnboundLocks::take()?;
    let mut channel=Channel::inherited()?;
    let path=std::path::Path::new("/Library/Application Support/Milvago").join(crate::extension_update::EDITION);
    let public=RootDirectory::open(&path,false)?;let installation=RootDirectory::open(&path.join("installation"),true)?;
    let registration=RootDirectory::open(&path.join("installation/registration"),true)?;
    let request=release_transition::RetainedRequest::open(&installation)?;
    let predecessor=runtime::Predecessor::open(&installation,request.candidate())?;
    let(old_peers,new_peers)=predecessor.peers()?;
    let parent_peer=RootPeer::observe(parent as u32,old_peers.agent(),budget.deadline)?;
    let self_peer=RootPeer::observe(unsafe{libc::getpid()}as u32,new_peers.agent(),budget.deadline)?;
    let expected=predecessor.current_binary()?;
    let location=milvago_macos_artifact_identity::ReleaseLocation::new(&request.operation(&installation)?.to_string(),
        milvago_macos_artifact_identity::ReleaseStage::Executable).map_err(|_|refused())?;
    let named=protected_unix::verify(&expected.release_path(&location).map_err(|_|refused())?,protected_unix::Leaf::Executable)?;
    let current=protected_unix::verify(&std::env::current_exe()?,protected_unix::Leaf::Executable)?;
    let same=||->Result<()>{
        relation()?;let a=protected_unix::acl_metadata(&named)?;let b=protected_unix::acl_metadata(&current)?;
        if a.dev()!=b.dev()||a.ino()!=b.ino()||a.uid()!=0||a.gid()!=0||a.mode()&0o7777!=0o500||a.nlink()!=1{return Err(refused());}Ok(())
    };
    same()?;
    service_artifacts::hash(&named,&expected,budget)?;
    let observed=milvago_macos_artifact_identity::inspect_release_binary(&expected,&location).map_err(|_|refused())?;
    if !observed.matches(&expected,&location){return Err(refused());}same()?;
    let initial=||->Result<()>{relation()?;request.check(&installation)?;predecessor.check(&installation)?;parent_peer.check()?;self_peer.check()?;same()};
    let incoming=release_exchange::Request::parse(&channel.receive_frame(&initial)?)?;
    parent_peer.revalidate()?;self_peer.revalidate()?;initial()?;
    let locks=locks.bind(&installation,&registration)?;
    let account=Account::fixed()?;let machine=format!("macos|{}",crate::macos::platform_uuid().ok_or_else(refused)?);
    let source=Source::from_identity(Identity::load_successor(public,installation,registration,account,machine,locks,predecessor,budget)?)?;
    let admission=request.bind(&source)?;
    let observe=||->Result<(Account,String)>{relation()?;Ok((Account::fixed()?,format!("macos|{}",crate::macos::platform_uuid().ok_or_else(refused)?)))};
    let global=RootDirectory::open(std::path::Path::new(crate::proxy::service_launchd::DIRECTORY),false)?;
    let mut closed_reply=None;
    let result={
        let mut complete=|source:&Source,admission:&release_transition::Admission,staged:&Record,handoff:&release_handoff::Prepared,executable:&release_executable::Prepared<'_>,lease:&dyn Fn()->Result<()>,guard:&dyn Fn()->Result<()>|->Result<()>{
            guard()?;
            let live=||->Result<()>{lease()?;source.check()?;admission.check(source)?;handoff.check(source,admission,staged)?;executable.held(source,admission,staged,handoff)?;relation()?;same()?;parent_peer.check()?;self_peer.check()};
            live()?;
            let a=protected_unix::acl_metadata(executable.file())?;let b=protected_unix::acl_metadata(&current)?;
            if a.dev()!=b.dev()||a.ino()!=b.ino(){return Err(refused());}
            parent_peer.revalidate()?;self_peer.revalidate()?;live()?;
            let response=incoming.respond(handoff.facts(source,admission,staged,executable.witness())?)?;
            channel.send_frame(&response.bytes()?,&live)?;
            let finish=channel.receive(&live)?;incoming.check_finish(&response,&finish)?;
            closed_reply=Some(incoming.closed(&response,&finish)?);
            guard()?;parent_peer.revalidate()?;self_peer.revalidate()?;live()
        };
        release_staging::retain_existing(source,global,Some(admission),observe,service_artifacts::native,release_staging::Native::open,&mut complete)
            .and_then(release_staging::Retained::finish)
    };
    let parent_closed=parent_peer.close();let self_closed=self_peer.close();
    let named_closed=files::close(named);let current_closed=files::close(current);
    let result=result.and(parent_closed).and(self_closed).and(named_closed).and(current_closed).and(budget.check());
    // Closed and EOF follow every Source/lock/observation close. An early exit0
    // or a failed close cannot stand in for this final protocol message.
    let replied=result.and_then(|_|channel.send(&closed_reply.ok_or_else(refused)?,&relation));
    let channel_closed=channel.close();
    replied.and(channel_closed).and(budget.check())
}
