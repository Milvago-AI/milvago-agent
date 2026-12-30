//! Retirement-only routing to the owner of the original installation locks.
use super::*;
use crate::proxy::{lifecycle_service::{Delivery,Pins,Reply,Request},service_check::Channel};
use files::retirement_relay::{Endpoint,Located};
use std::{cell::Cell,os::unix::net::UnixStream,time::{Duration,SystemTime}};
const MAX_REQUESTS:u16=64;
// The coordinator authenticates each App action on a separate connection.
// Reserve the full deactivation path per known owner before stopping services:
// grant, two registry queries, stop, remove preferences, deactivate, observe.
// A shorter path cannot be assumed from the activation journal.
const REQUESTS_PER_OWNER: usize = 2 * 7;
pub(super) const MAX_UPDATE_OWNERS: usize = MAX_REQUESTS as usize / REQUESTS_PER_OWNER;
const _: () = assert!(MAX_UPDATE_OWNERS > 0);
struct LeaseInspector<'a,I>{inner:&'a I,lease:&'a dyn Fn()->Result<()>}
impl<I:network_coordinator::Inspector> network_coordinator::Inspector for LeaseInspector<'_,I>{
    fn inspect(&self,identity:&Identity,peers:&runtime::LifecyclePeers,request:&Request,deadline:Instant)->Result<Option<network_lifecycle::Caller>>{
        (self.lease)()?;let caller=self.inner.inspect(identity,peers,request,deadline)?;(self.lease)()?;Ok(caller)
    }
    fn observe(&self,uid:u32)->Result<(Account,String)>{(self.lease)()?;let value=self.inner.observe(uid)?;(self.lease)()?;Ok(value)}
}

pub(super) struct Retained<'a>{identity:&'a Identity,global:&'a RootDirectory,budget:BootstrapBudget,
    current:provider_retirement::CurrentRequest,endpoint:Endpoint<'a>,requests:Cell<u16>,pins:Pins}
impl<'a> Retained<'a>{
    pub(super) fn open(identity:&'a Identity,global:&'a RootDirectory,budget:BootstrapBudget,
        manager:&impl retirement::Manager,external:&dyn Fn()->Result<()>)->Result<Self>{
        Self::open_inner(identity,global,budget,manager,external,None)
    }
    pub(super) fn open_release(identity:&'a Identity,global:&'a RootDirectory,budget:BootstrapBudget,
        manager:&impl retirement::Manager,external:&dyn Fn()->Result<()>,boot:uuid::Uuid)->Result<Self>{
        Self::open_inner(identity,global,budget,manager,external,Some(boot))
    }
    fn open_inner(identity:&'a Identity,global:&'a RootDirectory,budget:BootstrapBudget,
        manager:&impl retirement::Manager,external:&dyn Fn()->Result<()>,boot:Option<uuid::Uuid>)->Result<Self>{
        external()?;budget.check()?;identity.check()?;
        let peers=identity.runtime_binding.lifecycle_peers()?;
        let pins=network_coordinator::pins(&peers,network_lifecycle::Context::capture(identity)?)?;
        let current=provider_retirement::CurrentRequest::capture(identity,global,budget,manager)?;
        let lease=||{external()?;budget.check()?;identity.check()?;current.check(identity,global)};
        let opened=match boot{Some(boot)=>Endpoint::open_release(identity,boot,&lease),None=>Endpoint::open(&identity.installation,&lease)};
        let endpoint=match opened{Ok(value)=>value,Err(error)=>{current.close()?;return Err(error);}};
        let value=Self{identity,global,budget,current,endpoint,requests:Cell::new(0),pins};
        value.check(external)?;Ok(value)
    }
    pub(super) fn check(&self,external:&dyn Fn()->Result<()>)->Result<()>{
        external()?;self.budget.check()?;self.identity.check()?;self.identity.operation().check()?;
        self.current.check(self.identity,self.global)?;self.endpoint.check()?;external()?;self.budget.check()
    }
    fn accept(&self,external:&dyn Fn()->Result<()>)->Result<Option<UnixStream>>{
        self.check(external)?;
        if self.requests.get()>=MAX_REQUESTS{return Err(refused());}
        let stream=self.endpoint.accept()?;
        if stream.is_some(){self.requests.set(self.requests.get()+1);}
        self.check(external)?;Ok(stream)
    }
    fn serve(&self,mut channel:Channel,external:&dyn Fn()->Result<()>,
        authorize:&dyn Fn(&Channel,Instant)->Result<()>,process:&dyn Fn(&Channel,&Request,BootstrapBudget)->Result<Reply>)->Result<()>{
        let continuous=crate::proxy::clock::capture()?;let wall=SystemTime::now();let started=Instant::now();
        let request_budget=BootstrapBudget::capture(Duration::from_secs(5))?;
        let lease=||{self.check(external)?;request_budget.check()};
        let result=(||->Result<()>{
            lease()?;authorize(&channel,request_budget.deadline)?;
            let bytes=channel.receive(&lease)?;let request=Request::parse(&bytes)?;
            if !network_coordinator::retained_kind(request.kind()){return Err(refused());}
            lease()?;authorize(&channel,request_budget.deadline)?;
            let reply=process(&channel,&request,request_budget)?;
            if reply.pins!=self.pins{return Err(refused());}
            let delivery=reply.delivery(started,wall,continuous)?;let bytes=delivery.bytes(&request)?;
            lease()?;authorize(&channel,request_budget.deadline)?;
            channel.send(&bytes,||{lease()?;delivery.check()})?;lease()?;delivery.check()
        })();
        let closed=channel.close();result.and(closed).and(self.check(external))
    }
    #[cfg(target_os="macos")]
    pub(super) fn poll(&self,manager:&impl retirement::Manager,external:&dyn Fn()->Result<()>)->Result<bool>{
        let stream=match self.accept(external)?{None=>return Ok(false),Some(value)=>value};
        let peers=self.identity.runtime_binding.lifecycle_peers()?;
        let channel=Channel::retirement_relay(stream,peers.agent(),self.budget.deadline)?;
        self.serve(channel,external,&|channel,deadline|channel.inspect_retirement_root(peers.agent(),deadline).map(|_|()),
            &|channel,request,budget|{
                let lease=||self.check(external);
                let native=network_coordinator::RetainedNative::new(channel,&peers,budget.deadline)?;
                let inspector=LeaseInspector{inner:&native,lease:&lease};
                network_coordinator::perform_retirement_retained(self.identity,self.global,budget,request,&inspector,manager)
            })?;Ok(true)
    }
    #[cfg(test)]
    pub(super) fn poll_fixture(&self,manager:&impl retirement::Manager,inspector:&impl network_coordinator::Inspector,
        external:&dyn Fn()->Result<()>,authorize:&dyn Fn(&Channel,Instant)->Result<()>)->Result<bool>{
        let stream=match self.accept(external)?{None=>return Ok(false),Some(value)=>value};
        self.serve(Channel::fixture(stream)?,external,authorize,&|_,request,budget|{
            let lease=||self.check(external);let inspector=LeaseInspector{inner:inspector,lease:&lease};
            network_coordinator::perform_retirement_retained(self.identity,self.global,budget,request,&inspector,manager)
        })?;Ok(true)
    }
    pub(super) fn close(self,external:&dyn Fn()->Result<()>)->Result<()>{
        let checked=self.check(external);let closed=self.endpoint.close().and(self.current.close());
        checked.and(closed).and(self.identity.check()).and(self.budget.check()).and(external())
    }
}

fn exchange(root:&RootDirectory,request:&Request,pins:&Pins,budget:BootstrapBudget,
    channel:impl FnOnce(UnixStream,Instant)->Result<Channel>,authorize:&dyn Fn(&Channel,Instant)->Result<()>,
    origin:&dyn Fn(&Channel,Instant)->Result<()>)->Result<Option<Delivery>>{
    budget.check()?;root.check()?;pins.validate()?;request.bytes()?;
    let located=match Located::capture(root)?{None=>return Ok(None),Some(value)=>value};
    // A present endpoint always selects this path, including for a refused
    // action. Failure must not fall back to a new worker or delete its evidence.
    if !network_coordinator::retained_kind(request.kind()){return Err(refused());}
    let continuous=crate::proxy::clock::capture()?;let wall=SystemTime::now();let started=Instant::now();
    let deadline=crate::proxy::transport::IoDeadline::from_instant(budget.deadline).map_err(|_|refused())?;
    let mut channel=channel(located.connect(deadline)?,budget.deadline)?;
    let lease=||{budget.check()?;located.check()};
    let result=(||->Result<Delivery>{
        lease()?;authorize(&channel,budget.deadline)?;
        channel.send(&request.bytes()?,&lease)?;lease()?;origin(&channel,budget.deadline)?;
        let bytes=channel.receive(&lease)?;lease()?;origin(&channel,budget.deadline)?;
        let reply=Reply::parse(&bytes,request)?;
        if &reply.pins!=pins{return Err(refused());}
        let delivery=reply.delivery(started,wall,continuous)?;lease()?;delivery.check()?;Ok(delivery)
    })();
    let closed=channel.close();closed?;lease()?;result.map(Some)
}
#[cfg(target_os="macos")]
pub(super) fn installed_exchange(request:&Request,pins:&Pins)->Result<Option<Delivery>>{
    let budget=BootstrapBudget::capture(Duration::from_secs(5))?;
    if unsafe{libc::getuid()}!=0||unsafe{libc::geteuid()}!=0{return Err(refused());}
    let path=std::path::Path::new("/Library/Application Support/Milvago").join(crate::extension_update::EDITION).join("installation");
    let root=RootDirectory::open(&path,true)?;let policy=pins.agent_policy()?;
    let result=exchange(&root,request,pins,budget,|stream,deadline|Channel::retirement_relay(stream,&policy,deadline),
        &|channel,deadline|channel.inspect_retirement_root(&policy,deadline).map(|_|()),
        &|channel,deadline|channel.check_retirement_origin(&policy,deadline));
    let closed=root.close();closed?;budget.check()?;result
}
#[cfg(test)]
pub(super) fn fixture_exchange(root:&RootDirectory,request:&Request,pins:&Pins,budget:BootstrapBudget,
    authorize:&dyn Fn(&Channel,Instant)->Result<()>)->Result<Option<Delivery>>{
    exchange(root,request,pins,budget,|stream,_|Channel::fixture(stream),authorize,authorize)
}
#[cfg(test)]
pub(super) fn fixture_exchange_with_origin(root:&RootDirectory,request:&Request,pins:&Pins,budget:BootstrapBudget,
    authorize:&dyn Fn(&Channel,Instant)->Result<()>,origin:&dyn Fn(&Channel,Instant)->Result<()>)->Result<Option<Delivery>>{
    exchange(root,request,pins,budget,|stream,_|Channel::fixture(stream),authorize,origin)
}
