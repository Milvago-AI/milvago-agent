//! Owned private mutation child. Applied means committed files/publication,
//! with the activation fence still present, not a successful active startup.
use super::*;
#[cfg(target_os="macos")]
struct SelfOwner{peer:Option<crate::proxy::macos::processes::RootPeer>,named:Option<File>,current:Option<File>,executable:std::path::PathBuf}
#[cfg(target_os="macos")]
impl SelfOwner{
    fn check(&self)->Result<()>{
        use std::os::unix::fs::MetadataExt;
        self.peer.as_ref().ok_or_else(refused)?.check()?;
        let a=crate::protected_unix::acl_metadata(self.named.as_ref().ok_or_else(refused)?)?;
        let b=crate::protected_unix::acl_metadata(self.current.as_ref().ok_or_else(refused)?)?;
        if(a.dev(),a.ino())!=(b.dev(),b.ino())||a.uid()!=0||a.gid()!=0||a.nlink()!=1||a.mode()&0o7777!=0o500{return Err(refused());}
        let reopened=crate::protected_unix::verify(&self.executable,crate::protected_unix::Leaf::Executable)?;
        let checked=(||{let m=crate::protected_unix::acl_metadata(&reopened)?;if(m.dev(),m.ino())!=(a.dev(),a.ino()){return Err(refused());}Ok(())})();
        let closed=files::close(reopened);checked.and(closed)
    }
    fn matches_file(&self,file:&File)->Result<()>{
        use std::os::unix::fs::MetadataExt;
        self.check()?;let a=crate::protected_unix::acl_metadata(file)?;let b=crate::protected_unix::acl_metadata(self.current.as_ref().ok_or_else(refused)?)?;
        if(a.dev(),a.ino())!=(b.dev(),b.ino()){return Err(refused());}self.check()
    }
    fn revalidate(&self)->Result<()>{self.check()?;self.peer.as_ref().ok_or_else(refused)?.revalidate()?;self.check()}
    fn close(mut self)->Result<()>{
        let checked=self.revalidate();let peer=self.peer.take().map(|v|v.close()).transpose().map(|_|());
        let named=self.named.take().map(files::close).transpose().map(|_|());let current=self.current.take().map(files::close).transpose().map(|_|());
        checked.and(peer).and(named).and(current)
    }
}
#[cfg(target_os="macos")]
struct NativeOperation<'a>{
    retained:Option<release_staging::Retained>,administrative:Option<release_staging::Administrative>,
    swap:Option<release_runtime::RuntimeSwap>,tree:Option<files::release_store::Tree<'static>>,global:Option<RootDirectory>,
    operation:uuid::Uuid,clocks:&'a std::cell::Cell<Option<(ObservationBudget,runtime::PublicationBudget)>>,failed:bool,
}
#[cfg(target_os="macos")]
impl crate::proxy::install_operation::mutation::ChildOperation for NativeOperation<'_>{
    fn administrative(&mut self,check:&dyn Fn()->Result<()>)->Result<()>{
        if self.failed||self.administrative.is_some()||self.swap.is_some(){return Err(refused());}self.failed=true;
        let value=self.retained.take().ok_or_else(refused)?.administrative(check)?;
        let clocks=match value.budgets().and_then(|clocks|{check()?;value.check()?;Ok(clocks)}){
            Ok(value)=>value,Err(error)=>return Err::<(),_>(error).and(value.close()).and_then(|_|Err(refused())),
        };
        self.clocks.set(Some(clocks));
        self.administrative=Some(value);self.failed=false;Ok(())
    }
    fn mutate(&mut self,check:&dyn Fn()->Result<()>,observe:&mut dyn FnMut(release_mutation::Step)->Result<[u8;32]>)->Result<(release_mutation::Outcome,[u8;32])>{
        if self.failed||self.swap.is_some(){return Err(refused());}self.failed=true;
        let(identity,observation,publication)=self.administrative.take().ok_or_else(refused)?.into_parts(check)?;
        if self.clocks.get().is_none(){return Err(refused());}
        let lease=||{observation.check()?;publication.check()};lease()?;check()?;
        let global=self.global.take().ok_or_else(refused)?;
        self.swap=Some(release_runtime::RuntimeSwap::prepare_with_launchd(identity,self.operation,global,&||check(),&lease)?);
        let swap=self.swap.as_mut().ok_or_else(refused)?;let tree=self.tree.as_ref().ok_or_else(refused)?;
        let guarded=||{lease()?;check()?;tree.check()?;lease()};
        guarded()?;observe(release_mutation::Step::Runtime)?;guarded()?;
        swap.apply(&guarded,&lease)?;observe(release_mutation::Step::Runtime)?;guarded()?;
        swap.replace_code_native(tree,&guarded,&lease)?;observe(release_mutation::Step::Code)?;guarded()?;
        swap.prepare_metadata_native(&guarded,&lease)?;observe(release_mutation::Step::Metadata)?;guarded()?;
        swap.record_commit(&guarded,&lease)?;swap.decision_witness(&guarded,&lease)?;
        observe(release_mutation::Step::Commit)?;guarded()?;
        swap.publish_coordinator_native(&guarded,&lease)?;
        observe(release_mutation::Step::Commit)?;guarded()?;
        let evidence=swap.coordinator_publication_witness(&guarded,&lease)?;
        self.failed=false;Ok((release_mutation::Outcome::Applied,evidence))
    }
    fn close(self)->Result<()>{
        let checked=self.clocks.get().map_or(Ok(()),|(a,b)|a.check().and(b.check()));
        let tree_checked=self.tree.as_ref().map(|t|t.check()).transpose().map(|_|());
        let retained=self.retained.map(release_staging::Retained::finish).transpose().map(|_|());
        let administrative=self.administrative.map(release_staging::Administrative::close).transpose().map(|_|());
        let swap=self.swap.map(release_runtime::RuntimeSwap::close).transpose().map(|_|());
        let tree=self.tree.map(files::release_store::Tree::close).transpose().map(|_|());
        let global=self.global.map(RootDirectory::close).transpose().map(|_|());
        checked.and(tree_checked).and(retained).and(administrative).and(swap).and(tree).and(global)
            .and(self.clocks.get().map_or(Ok(()),|(a,b)|a.check().and(b.check())))
    }
}

#[cfg(target_os="macos")]
pub(super) fn worker()->Result<()>{
    use crate::{protected_unix,proxy::{macos::processes::RootPeer,service_check::Channel}};
    use release_staging::Observation;
    use std::cell::{Cell,RefCell};
    let budget=BootstrapBudget::complete()?;
    let continuous=crate::proxy::clock::capture()?.ok_or_else(refused)?.cap(budget.remaining()?)?;
    let wall=std::time::SystemTime::now();let parent=unsafe{libc::getppid()};
    let pulse=||{
        budget.check()?;continuous.remaining()?;
        if std::time::SystemTime::now().duration_since(wall).map_err(|_|refused())?>=budget.limit()
            ||unsafe{libc::getuid()}!=0||unsafe{libc::geteuid()}!=0||parent<=1||unsafe{libc::getppid()}!=parent
            ||unsafe{libc::getpgrp()}!=parent||unsafe{libc::getsid(0)}!=parent{return Err(refused());}Ok(())
    };pulse()?;
    let locks=files::UnboundLocks::take()?;let mut channel=Channel::inherited()?;
    let path=std::path::Path::new("/Library/Application Support/Milvago").join(crate::extension_update::EDITION);
    let public=RootDirectory::open(&path,false)?;let installation=RootDirectory::open(&path.join("installation"),true)?;
    let registration=RootDirectory::open(&path.join("installation/registration"),true)?;
    let request=release_transition::RetainedRequest::open(&installation)?;let operation=request.operation(&installation)?;
    let predecessor=runtime::Predecessor::open(&installation,request.candidate())?;
    let(old_peers,new_peers)=predecessor.peers()?;
    let parent_peer=RootPeer::observe(parent as u32,old_peers.agent(),budget.deadline)?;
    let self_peer=RootPeer::observe(unsafe{libc::getpid()}as u32,new_peers.agent(),budget.deadline)?;
    let expected=predecessor.current_binary()?;
    let location=milvago_macos_artifact_identity::ReleaseLocation::new(&operation.to_string(),milvago_macos_artifact_identity::ReleaseStage::Executable).map_err(|_|refused())?;
    let executable=expected.release_path(&location).map_err(|_|refused())?;
    let named=protected_unix::verify(&executable,protected_unix::Leaf::Executable)?;
    let current=protected_unix::verify(&std::env::current_exe()?,protected_unix::Leaf::Executable)?;
    let owner=RefCell::new(Some(SelfOwner{peer:Some(self_peer),named:Some(named),current:Some(current),executable}));
    let same=||{pulse()?;owner.try_borrow().map_err(|_|refused())?.as_ref().ok_or_else(refused)?.check()?;pulse()};
    let revalidate=||{same()?;owner.try_borrow().map_err(|_|refused())?.as_ref().ok_or_else(refused)?.revalidate()?;same()};
    same()?;
    {let value=owner.try_borrow().map_err(|_|refused())?;service_artifacts::hash(value.as_ref().ok_or_else(refused)?.named.as_ref().ok_or_else(refused)?,&expected,budget)?;}
    let observed=milvago_macos_artifact_identity::inspect_release_binary(&expected,&location).map_err(|_|refused())?;
    if !observed.matches(&expected,&location){return Err(refused());}parent_peer.revalidate()?;revalidate()?;
    let locks=locks.bind(&installation,&registration)?;
    let account=Account::fixed()?;let machine=format!("macos|{}",crate::macos::platform_uuid().ok_or_else(refused)?);
    let source=Source::from_identity(Identity::load_successor(public,installation,registration,account,machine.clone(),locks,predecessor,budget)?)?;
    let stage_root=source.installation.reopen()?;let admission=request.bind(&source)?;
    let global=RootDirectory::open(std::path::Path::new(crate::proxy::service_launchd::DIRECTORY),false)?;
    let parts=Cell::new(None);let mut prepared=None;
    let retained={
        let mut complete=|source:&Source,admission:&release_transition::Admission,staged:&Record,handoff:&release_handoff::Prepared,held:&release_executable::Prepared<'_>,lease:&dyn Fn()->Result<()>,outer:&dyn Fn()->Result<()>|{
            outer()?;revalidate()?;parent_peer.revalidate()?;
            owner.try_borrow().map_err(|_|refused())?.as_ref().ok_or_else(refused)?.matches_file(held.file())?;
            prepared=Some((handoff.facts(source,admission,staged,held.witness())?,admission.artifacts(source)?,parts.get().ok_or_else(refused)?));lease()?;outer()
        };
        release_staging::retain_existing(source,global,Some(admission),||{
            same()?;parent_peer.check()?;Ok((Account::fixed()?,format!("macos|{}",crate::macos::platform_uuid().ok_or_else(refused)?)))
        },service_artifacts::native,|e,l|{
            let value=release_staging::Native::open(e,l)?;if *l==e.staging{parts.set(Some(value.parts()));}Ok(value)
        },&mut complete)?
    };
    let(facts,artifacts,parts)=prepared.ok_or_else(refused)?;
    if facts.operation!=operation{return Err(refused());}retained.check()?;same()?;
    let tree=files::release_store::Tree::staged_owned(stage_root,operation,files::release_store::Layout::new(&artifacts,parts)?,&||budget.check())?;
    let prepare=channel.receive_frame(&||{same()?;retained.check()?;tree.check()?;parent_peer.check()})?;
    parent_peer.revalidate()?;revalidate()?;retained.check()?;tree.check()?;same()?;
    let original_end=release_mutation::prepare_end(&prepare)?;
    let clocks:Cell<Option<(ObservationBudget,runtime::PublicationBudget)>>=Cell::new(None);
    let original=||clocks.get().map_or(Ok(()),|(a,b)|a.check().and(b.check()));
    let guard=||{revalidate()?;original()?;if crate::proxy::clock::now()?>=original_end{return Err(refused());}pulse()};
    let closed_guard=||{pulse()?;original()?;if crate::proxy::clock::now()?>=original_end{return Err(refused());}Ok(())};
    let global=RootDirectory::open(std::path::Path::new(crate::proxy::service_launchd::DIRECTORY),false)?;
    let operation=NativeOperation{retained:Some(retained),administrative:None,swap:None,tree:Some(tree),global:Some(global),operation,clocks:&clocks,failed:false};
    crate::proxy::install_operation::mutation::serve_child_finalized(channel,parent_peer,&prepare,&facts,budget.deadline,&guard,&closed_guard,operation,||{
        let checked=guard();let value=owner.try_borrow_mut().map_err(|_|refused())?.take().ok_or_else(refused)?;
        let closed=value.close();checked.and(closed).and(closed_guard())
    })
}
