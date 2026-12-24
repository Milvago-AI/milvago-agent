//! Installed service custody for actual kernel HELLOs. The XPC call selects an
//! existing affine offer; its numbers/nonce never create OS or flow authority.
use super::{Correlation,Error,FlowKey,Table,Ticket,Quota,PanicClose,LIMIT};
use crate::proxy::{mach::native::flow::{self,Hello,Inbox,PendingChannel,bounded_deadline as bounded},
    owner::{self,Owner,Lease},runtime::{self,Role},root_pins::Names,transport::{IoDeadline,SessionSlot},worker::Verifier};
use milvago_macos_flow_ipc::{Call,Handler,Server};
use std::{collections::VecDeque,sync::{Arc,Mutex,OnceLock,atomic::{AtomicBool,Ordering}},time::{Duration,Instant,SystemTime}};

struct Admitted<T>{value:T,_slot:SessionSlot,lease:Lease}
impl<T> Admitted<T>{fn map<R>(self,operation:impl FnOnce(T)->Result<R,Error>)->Result<Admitted<R>,Error>{
    let Self{value,_slot,lease}=self;let value=operation(value)?;Ok(Admitted{value,_slot,lease})
}}
struct State{inbox:Inbox,pending:Table<Option<Admitted<Hello>>,FlowKey>,ready:VecDeque<Ticket<Admitted<PendingChannel>>>}
fn key(values:(u32,u32,u32))->Result<FlowKey,Error>{
    let(pid,session,id)=values;let key=FlowKey{pid,session,id};if !key.valid(){return Err(Error::Packet);}Ok(key)
}
fn current(owner:&Owner,lease:&Lease)->bool{owner.with_current(lease,|_,_|Ok::<_,Error>(())).is_ok()}
impl State{
    fn prune(&mut self,owner:&Owner){
        self.pending.prune_with(|pending|pending.as_ref().is_some_and(|admitted|admitted.value.valid()&&current(owner,&admitted.lease)));
        self.ready.retain(|ticket|ticket.reservation.check().is_ok()&&ticket.value.value.valid()&&current(owner,&ticket.value.lease));
    }
    fn receive(&mut self,owner:&Owner,original:IoDeadline)->Result<bool,Error>{
        let(slot,lease)=owner.reserve().map_err(|_|Error::Closed)?;
        // Only the short header receive is inside this fence. Signature worker
        // waits must never keep a registry mutex or a policy read fence held.
        owner.with_current(&lease,|inputs,policy_cap|{
            let(deadline,wait)=super::ingress_plan(policy_cap,original)?;
            let policy=inputs.continuous_cap().map_err(|_|Error::Closed)?;
            let hello=match self.inbox.poll(deadline,wait,policy){
                Ok(Some(hello))=>hello,Ok(None)=>return Ok(false),
                Err(error)if super::rejected_message(&error)=>return Ok(true),Err(error)=>return Err(error),
            };
            let key=match hello.key().and_then(key){Ok(key)=>key,Err(Error::Peer(_))=>return Ok(true),Err(error)=>return Err(error)};
            let reservation=self.pending.prepare(hello.deadline())?;
            self.pending.insert(key,reservation,Some(Admitted{value:hello,_slot:slot,lease:lease.clone()}))?;
            Ok(true)
        }).map_err(|_|Error::Closed)
    }
    fn stop(&mut self){self.pending.stop();self.ready.clear();}
}
struct Context{state:Mutex<State>,closed:Arc<AtomicBool>,owner:&'static Owner,verifier:Arc<Verifier>}
static INSTALLED:OnceLock<std::sync::Weak<Context>>=OnceLock::new();
pub(in crate::proxy) fn stop_installed(){if let Some(context)=INSTALLED.get().and_then(std::sync::Weak::upgrade){context.stop();}}
impl Context{
    fn dispatch(&self,call:&Call)->Result<(),Error>{
        let _panic=PanicClose(self.closed.clone());
        if self.closed.load(Ordering::Acquire){return Err(Error::Closed);}
        let key=key(flow::call_key(call)?)?;
        let utc=SystemTime::now().checked_add(Duration::from_secs(30)).ok_or(Error::Expired)?;
        let original=IoDeadline::new(Instant::now()+Duration::from_secs(30),utc).map_err(|_|Error::Expired)?;
        let deadline=flow::call_deadline(call,original)?;
        let claimed={
            let mut state=self.state.try_lock().map_err(|_|Error::Capacity)?;state.prune(self.owner);
            if self.closed.load(Ordering::Acquire){return Err(Error::Closed);}
            // The header was sent before XPC, but the service poll may not have
            // run yet. Bounded draining preserves unrelated pending offers.
            for _ in 0..LIMIT{
                flow::call_deadline(call,original)?;
                if state.pending.controls.contains_key(&key){break;}
                if !state.receive(self.owner,deadline)?{break;}
            }
            state.pending.dispatch(key,|value|Ok(value.take()))?.ok_or(Error::Packet)?
        };
        let ready=claimed.map(|admitted|{
            if !current(self.owner,&admitted.lease){return Err(Error::Closed);}
            admitted.map(|hello|hello.deliver(call,self.verifier.clone()))
        })?;
        let lease=ready.value.lease.clone();
        self.owner.with_current(&lease,|_,_|{
            ready.reservation.check()?;
            if !ready.value.value.valid()||self.closed.load(Ordering::Acquire){return Err(Error::Closed);}
            let mut state=self.state.try_lock().map_err(|_|Error::Capacity)?;
            if self.closed.load(Ordering::Acquire)||state.ready.len()>=LIMIT{return Err(Error::Closed);}
            state.ready.push_back(ready);
            if self.closed.load(Ordering::Acquire){state.ready.pop_back();return Err(Error::Closed);}Ok(())
        }).map_err(|_|Error::Closed)
    }
    fn stop(&self){
        // Close in-flight reservations even when a callback currently owns the
        // mutex. A racing queued ticket is invalid after this store, even if
        // its queue insertion had already passed the previous check.
        self.closed.store(true,Ordering::Release);
        if let Ok(mut state)=self.state.try_lock(){state.stop();}
    }
}
impl Handler for Context{fn allow(&self,call:&Call)->bool{self.dispatch(call).is_ok()}}

/// Startup-thread owner (!Send through Server). This starts no NE provider and
/// advertises no enforcement capability. The runtime must supply its protected
/// verifier and retain accepted channels through their next policy/flow fences.
pub(in crate::proxy) struct FlowBroker{server:Server,context:Arc<Context>}
impl FlowBroker{
    pub(in crate::proxy) fn start(verifier:Arc<Verifier>,deadline:IoDeadline)->Result<Self,Error>{
        static STARTED:AtomicBool=AtomicBool::new(false);
        let deadline=bounded(deadline)?;let owner=owner::for_flow().map_err(|_|Error::Closed)?;
        let pins=runtime::installed().map_err(|_|Error::Closed)?;
        let names=Names::for_agent(pins.policy(Role::Agent)).map_err(|_|Error::Closed)?;
        if STARTED.swap(true,Ordering::AcqRel){return Err(Error::Closed);}
        let inbox=Inbox::check_in(deadline)?;
        static QUOTA:OnceLock<Arc<Quota>>=OnceLock::new();
        let pending=Table::new(QUOTA.get_or_init(Quota::new).clone());let closed=pending.gate.clone();
        let context=Arc::new(Context{state:Mutex::new(State{inbox,pending,ready:VecDeque::new()}),closed,owner,verifier});
        let server=Server::start(names.authentication(),&pins.policy(Role::Flow).message_requirement(),context.clone()).map_err(|_|Error::Closed)?;
        if INSTALLED.set(Arc::downgrade(&context)).is_err(){return Err(Error::Closed);}
        Ok(Self{server,context})
    }
    pub(in crate::proxy) fn consumer(&self)->Consumer{Consumer(self.context.clone())}
    pub(in crate::proxy) fn poll(&self,deadline:IoDeadline)->Result<Option<AcceptedChannel>,Error>{
        let _panic=PanicClose(self.context.closed.clone());
        if self.context.closed.load(Ordering::Acquire){return Err(Error::Closed);}
        let mut state=self.context.state.try_lock().map_err(|_|Error::Capacity)?;state.prune(self.context.owner);
        if let Some(ready)=state.ready.pop_front(){return Ok(Some(AcceptedChannel(ready)));}
        state.receive(self.context.owner,deadline)?;Ok(None)
    }
    pub(in crate::proxy) fn stop(&mut self){self.context.stop();self.server.stop();}
}
impl Drop for FlowBroker{fn drop(&mut self){self.stop();}}
/// Opaque affine custody. A protocol/NE adapter still must bind the retained
/// Root flow and application facts; no stream or SessionSlot extraction exists.
pub(in crate::proxy) struct AcceptedChannel(Ticket<Admitted<PendingChannel>>);
#[derive(Clone)]
pub(in crate::proxy) struct Consumer(Arc<Context>);
impl Consumer{
    pub(in crate::proxy) fn run(self){
        let _panic=PanicClose(self.0.closed.clone());
        while !self.0.closed.load(Ordering::Acquire){
            if crate::proxy::service::requested(){self.0.owner.stop();self.0.stop();break;}
            let channel=match self.0.state.try_lock(){
                Ok(mut state)=>{state.prune(self.0.owner);state.ready.pop_front().map(AcceptedChannel)},
                Err(std::sync::TryLockError::WouldBlock)=>None,
                Err(std::sync::TryLockError::Poisoned(_))=>{self.0.owner.stop();self.0.stop();break;},
            };
            match channel{
                Some(channel)=>{let _=channel.serve(&self.0);},
                None=>std::thread::sleep(Duration::from_millis(10)),
            }
        }
    }
}
impl AcceptedChannel{
    fn serve(self,context:&Context)->Result<(),Error>{
        let Ticket{value:Admitted{value,_slot,lease},reservation}=self.0;
        let _panic=PanicClose(reservation.gate.clone());
        let checks=Arc::new(crate::proxy::agent_stream::Checks{owner:context.owner,lease:lease.clone(),flow:reservation.flow.clone(),gate:reservation.gate.clone(),service:context.closed.clone(),reply_retained:reservation.reply_retained.clone(),request:reservation.deadline});
        // Keep both quotas and the exact Owner lease until the owned socket and
        // all protocol work have been destroyed, including error/unwind paths.
        let result=value.serve_control(&context.verifier,checks);
        drop(lease);drop(_slot);drop(reservation);result
    }
}
