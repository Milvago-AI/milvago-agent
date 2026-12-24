//! Per-request authenticated host scanner. All installation handles close
//! before the result is encoded or delivered by the isolated worker.
use super::*;
use crate::proxy::{discovery_service as wire,lifecycle_service,service_jobs::{Bundle,CoordinatorJob},service_launchd::Node};
use network_coordinator::Inspector;
use files::discovery_quota as quota;
pub(super) trait Scanner{
    fn scan(&self,request:&wire::Request,policy:&crate::discovery::Policy,check:&dyn Fn()->Result<()>)->Result<wire::Response>;
}
pub(super) fn perform<'a>(identity:Identity,global:RootDirectory,request:&wire::Request,peer:&lifecycle_service::Request,
    clock:&'a impl quota::Clock,deadline:Instant,original:&'a impl Fn()->Result<()>,inspector:&impl Inspector,manager:&impl retirement::Manager,scanner:&impl Scanner)->Result<quota::PendingOutcome<'a,wire::Response>>{
    let mut held=None;
    let result=(||{
        original()?;identity.check()?;retirement::require_active(&identity.public,&identity.installation)?;
        if peer.kind()!=lifecycle_service::Kind::ServiceAuthenticate{return Err(refused());}
        let peers=identity.runtime_binding.lifecycle_peers()?;let context=network_lifecycle::Context::capture(&identity)?;
        let pins=network_coordinator::pins(&peers,context)?;
        let public=crate::proxy::runtime::read_client(identity.public.directory())?;
        if public.digest()!=request.runtime||public.service_uid()!=identity.account.uid{return Err(refused());}
        let selected=inspector.inspect_service(&identity,&peers,peer,deadline)?;
        if !selected.valid(identity.account.uid,peer.audit()?){return Err(refused());}
        let boot=manager.boot_session()?;if boot.is_nil()||boot==uuid::Uuid::max(){return Err(refused());}
        let prepared=identity.installation.record_exact("installation-preparation.complete.json",16384,0o600)?;
        let(team,_,_)=peers.agent().worker_parts();let bundle=Bundle::new(public.digest(),team,identity.account.uid,identity.account.gid)?;
        let old=files::service_launchd::reopen_origin(&identity.public,&identity.installation,&global,service_launchd::stamp(&identity),prepared.witness(),&bundle)?;
        let job=CoordinatorJob::new(&pins)?;
        let expected=files::network_job::Context{installation:context.digest(),release:identity.runtime_binding.release_commitment(),preparation:prepared.witness(),publication:old.witnesses(),job:job.commitment(),directory:global.directory().persistent_identity()?};
        let published=files::network_job::reopen(&identity.installation,&global,expected,&job)?;
        held=Some((prepared,old,bundle,published));
        let(prepared,old,bundle,published)=held.as_ref().ok_or_else(refused)?;
        let lease=||->Result<()>{
            original()?;identity.check()?;retirement::require_active(&identity.public,&identity.installation)?;
            if inspector.observe(identity.account.uid)?!=(identity.account,identity.machine.clone())||manager.boot_session()?!=boot{return Err(refused());}
            let current=inspector.inspect_service(&identity,&peers,peer,deadline)?;
            if current!=selected||!current.valid(identity.account.uid,peer.audit()?){return Err(refused());}
            original()?;prepared.check_bytes(&identity.installation)?;old.check(&identity.public,&identity.installation,&global,bundle)?;published.check(&identity.installation,&global)?;identity.check()?;original()
        };
        published.with_host_quota(&identity,&global,&request.authorization,clock,request.collect,&lease,original,|policy,check|scanner.scan(request,policy,check))
    })();
    let closed=match held{Some((prepared,old,_,published))=>prepared.close().and(old.close()).and(published.close()),None=>Ok(())};
    let closed=closed.and(global.close()).and(identity.finish());let value=result?;closed?;original()?;value.check()?;Ok(value)
}

#[cfg(target_os="macos")]
struct NativeScanner;
#[cfg(target_os="macos")]
impl Scanner for NativeScanner{
    fn scan(&self,request:&wire::Request,policy:&crate::discovery::Policy,check:&dyn Fn()->Result<()>)->Result<wire::Response>{
        if !policy.configuration.host{return Err(refused());}check()?;
        let stop=std::sync::atomic::AtomicBool::new(false);let budget=milvago_discovery_collector::Budget::new(std::time::Duration::from_secs(3),&stop);
        let mut snapshot=milvago_discovery_collector::empty("endpoint",request.sequence,milvago_browser_agent::Timestamp::now().timestamp());
        snapshot.entities.push(milvago_discovery_engine::Entity{display:None,id:milvago_discovery_collector::identity("host",&["endpoint"]),kind:milvago_discovery_engine::EntityKind::Host});
        let mut host=request.host_cursor;
        let listeners=crate::discovery_macos_host::collect(&mut snapshot,&mut host,&budget);
        check()?;
        snapshot.complete=false;
        wire::Response::new(request,wire::Status::Collected,Some(snapshot),listeners.into_iter().map(|v|wire::Listener{address:v.address,owner:v.owner}).collect(),host)
    }
}

#[cfg(target_os="macos")]
struct Native<'a>(&'a crate::proxy::discovery_channel::Channel);
#[cfg(target_os="macos")]
impl Inspector for Native<'_>{
    fn inspect(&self,_:&Identity,_:&runtime::LifecyclePeers,_:&lifecycle_service::Request,_:Instant)->Result<Option<network_lifecycle::Caller>>{Err(refused())}
    fn inspect_service(&self,identity:&Identity,peers:&runtime::LifecyclePeers,request:&lifecycle_service::Request,deadline:Instant)->Result<network_coordinator::ServicePeer>{
        network_coordinator::inspect_service_peer(identity,peers,request,deadline,||self.0.inspect_root_parent(peers.agent(),deadline))
    }
    fn observe(&self,uid:u32)->Result<(Account,String)>{Ok((Account::installed(uid)?,format!("macos|{}",crate::macos::platform_uuid().ok_or_else(refused)?)))}
}
#[cfg(target_os="macos")]
pub(super) fn worker()->Result<()>{
    if unsafe{libc::getuid()}!=0||unsafe{libc::geteuid()}!=0{return Err(refused());}
    let input_budget=BootstrapBudget::capture(std::time::Duration::from_secs(30))?;
    let mut channel=crate::proxy::discovery_channel::Channel::inherited()?;
    let bytes=channel.receive(||input_budget.check())?;let input=wire::RootRequest::parse(&bytes)?;drop(bytes);
    let deadline=wire::Deadline::inherited(input.origin.clone())?;let local=deadline.io()?;
    let budget=BootstrapBudget::from_started(Instant::now(),local.remaining().map_err(|_|refused())?)?;
    let original=||->Result<()>{deadline.check()?;budget.check()};original()?;
    let path=std::path::Path::new("/Library/Application Support/Milvago").join(crate::extension_update::EDITION);
    let public=RootDirectory::open(&path,false)?;let uid=crate::proxy::runtime::read_client(public.directory())?.service_uid();
    let native=Native(&channel);let(account,machine)=native.observe(uid)?;original()?;
    let identity=Identity::load_inner(public,RootDirectory::open(&path.join("installation"),true)?,RootDirectory::open(&path.join("installation/registration"),true)?,account,machine,None,Some(budget))?;
    let global=RootDirectory::open(std::path::Path::new(crate::proxy::service_launchd::DIRECTORY),false)?;
    let peer=input.peer()?;let clock=quota::NativeClock;
    let pending=perform(identity,global,&input.request,&peer,&clock,local.monotonic(),&original,&native,&retirement::Native,&NativeScanner)?;
    // perform closed all installation descriptors. Keep both original and
    // quota scan windows through encoding, socket writes and socket close.
    let sent=pending.with(|outcome,check|{
        let empty;
        let response=match outcome{
            quota::Outcome::Collected(response)=>response,
            quota::Outcome::Disabled|quota::Outcome::Waiting{..}|quota::Outcome::Recovered=>{
                let status=match outcome{quota::Outcome::Disabled=>wire::Status::Disabled,quota::Outcome::Recovered=>wire::Status::Recovered,_=>wire::Status::Waiting};
                empty=wire::Response::new(&input.request,status,None,vec![],input.request.host_cursor)?;&empty
            }
        };
        let bytes=zeroize::Zeroizing::new(wire::delivery_bytes(response,&input.request,deadline.origin.boot,pending.raw_end()?,pending.utc_end()?)?);check()?;channel.send(&bytes,check)
    });
    let closed=channel.close();sent?;closed?;pending.finish()?;original()
}
