//! Bounded custody for pending offers and their delivered decisions.
//! IDs select an existing offer only; native message authentication stays in it.
use super::{mach::Error,transport::IoDeadline};
use std::{collections::BTreeMap,sync::{Arc,Weak,atomic::{AtomicBool,AtomicUsize,Ordering}}};

const LIMIT:usize=16;
trait Correlation:Copy+Ord{fn valid(self)->bool;}
impl Correlation for u32{fn valid(self)->bool{(1..=i32::MAX as u32).contains(&self)}}
/// Routing only. The native offer must still authenticate its captured full
/// kernel sender; no combination of these numbers creates identity authority.
#[derive(Clone,Copy,PartialEq,Eq,PartialOrd,Ord)]
struct FlowKey{pid:u32,session:u32,id:u32}
impl Correlation for FlowKey{fn valid(self)->bool{(1..=i32::MAX as u32).contains(&self.pid)&&self.id.valid()}}
const POLL:std::time::Duration=std::time::Duration::from_millis(50);
fn ingress_plan(policy:IoDeadline,waiting:IoDeadline)->Result<(IoDeadline,std::time::Duration),Error>{
    use std::time::{Duration,Instant,SystemTime};
    let wall=SystemTime::now().checked_add(Duration::from_secs(30)).ok_or(Error::Expired)?;
    let local=IoDeadline::new(Instant::now()+Duration::from_secs(30),wall).map_err(|_|Error::Expired)?;
    // Waiting for A may dequeue B. Only policy/local clocks govern custody of
    // that header; A's clocks restrict the wait slice, never B's lifetime.
    let custody=policy.capped(local);let left=custody.remaining().map_err(|_|Error::Expired)?;
    let wait=waiting.remaining().map_err(|_|Error::Expired)?.min(left).min(Duration::from_millis(1));
    Ok((custody,wait))
}
fn poll_wait(original:IoDeadline)->Result<std::time::Duration,Error>{
    original.remaining().map(|left|left.min(POLL)).map_err(|_|Error::Expired)
}

struct Quota(AtomicUsize);
impl Quota{
    fn new()->Arc<Self>{Arc::new(Self(AtomicUsize::new(0)))}
    fn reserve(self:&Arc<Self>)->Result<Slot,Error>{
        self.0.try_update(Ordering::AcqRel,Ordering::Acquire,|n|(n<LIMIT).then_some(n+1)).map_err(|_|Error::Capacity)?;
        Ok(Slot(self.clone()))
    }
}
struct Slot(Arc<Quota>);
impl Drop for Slot{fn drop(&mut self){self.0.0.fetch_sub(1,Ordering::Release);}}
// Release the per-ID cancellation owner before making its quota reusable.
struct Reservation{flow:Arc<AtomicBool>,gate:Arc<AtomicBool>,reply_retained:Arc<AtomicBool>,deadline:IoDeadline,review_user:Option<Arc<()>>,slot:Slot}
impl Reservation{
    fn check(&self)->Result<(),Error>{
        if self.gate.load(Ordering::Acquire)||self.flow.load(Ordering::Acquire){return Err(Error::Closed);}
        self.deadline.remaining().map(|_|()).map_err(|_|Error::Expired)
    }
}
struct PanicClose(Arc<AtomicBool>);
impl Drop for PanicClose{fn drop(&mut self){if std::thread::panicking(){self.0.store(true,Ordering::Release);}}}

/// A delivered value retains the same process-wide quota and cancellation scope.
/// No public value/slot extraction can bypass the final check before publication.
struct Ticket<T>{value:T,reservation:Reservation}
impl<T> Ticket<T>{
    fn map<R>(self,operation:impl FnOnce(T)->Result<R,Error>)->Result<Ticket<R>,Error>{
        let Self{value,reservation}=self;let _panic=PanicClose(reservation.gate.clone());
        if let Err(error)=reservation.check(){drop(value);drop(operation);return Err(error);}
        let result=operation(value);
        if let Err(error)=reservation.check(){drop(result);return Err(error);}
        Ok(Ticket{value:result?,reservation})
    }
    fn run<R>(self,operation:impl FnOnce(T)->Result<R,Error>)->Result<R,Error>{
        let Self{value,reservation}=self;let _panic=PanicClose(reservation.gate.clone());
        if let Err(error)=reservation.check(){drop(value);drop(operation);return Err(error);}
        let result=operation(value);
        // Keep the slot until a late produced value (including ReadySession) has
        // actually been dropped. An operation error never enables a retry.
        if let Err(error)=reservation.check(){drop(result);return Err(error);}
        result
    }
}
struct Control{flow:Weak<AtomicBool>,reply_retained:Arc<AtomicBool>,deadline:IoDeadline}
struct Table<T,K:Correlation=u32>{controls:BTreeMap<K,Control>,entries:BTreeMap<K,Ticket<T>>,quota:Arc<Quota>,gate:Arc<AtomicBool>}
impl<T,K:Correlation> Table<T,K>{
    fn new(quota:Arc<Quota>)->Self{Self{controls:BTreeMap::new(),entries:BTreeMap::new(),quota,gate:Arc::new(AtomicBool::new(false))}}
    fn prepare(&mut self,deadline:IoDeadline)->Result<Reservation,Error>{
        self.prune();
        if self.gate.load(Ordering::Acquire){return Err(Error::Closed);}
        deadline.remaining().map_err(|_|Error::Expired)?;
        Ok(Reservation{slot:self.quota.reserve()?,flow:Arc::new(AtomicBool::new(false)),gate:self.gate.clone(),reply_retained:Arc::new(AtomicBool::new(false)),deadline,review_user:None})
    }
    fn insert(&mut self,id:K,reservation:Reservation,value:T)->Result<(),Error>{
        let _panic=PanicClose(self.gate.clone());
        if !id.valid()||!Arc::ptr_eq(&reservation.gate,&self.gate)||!Arc::ptr_eq(&reservation.slot.0,&self.quota){return Err(Error::Packet);}
        reservation.check()?;
        // A delivered ticket may have ended since prepare() last pruned. Keep
        // weak metadata strictly bounded too, before allocating a new control.
        self.controls.retain(|_,control|control.flow.strong_count()!=0);
        if self.controls.len()>=LIMIT{return Err(Error::Capacity);}
        // Never replace a live offer or its reservation on ID collision.
        if self.controls.contains_key(&id){return Err(Error::Packet);}
        self.controls.insert(id,Control{flow:Arc::downgrade(&reservation.flow),reply_retained:reservation.reply_retained.clone(),deadline:reservation.deadline});
        self.entries.insert(id,Ticket{value,reservation});Ok(())
    }
    fn dispatch<R>(&mut self,id:K,operation:impl FnOnce(&mut T)->Result<Option<R>,Error>)->Result<Option<Ticket<R>>,Error>{
        let _panic=PanicClose(self.gate.clone());self.prune();
        if self.gate.load(Ordering::Acquire){return Err(Error::Closed);}
        let Some(ticket)=self.entries.get_mut(&id) else{return Ok(None);};
        let result=ticket.reservation.check().and_then(|_|operation(&mut ticket.value));
        let result=match result{Ok(value)=>ticket.reservation.check().map(|_|value),Err(error)=>Err(error)};
        match result{
            Ok(None)=>Ok(None),
            Ok(Some(value))=>{
                let old=self.entries.remove(&id).ok_or(Error::Closed)?;
                let Ticket{value:old,reservation}=old;drop(old);
                Ok(Some(Ticket{value,reservation}))
            },
            Err(error)=>{self.entries.remove(&id);Err(error)},
        }
    }
    fn prune(&mut self){
        if self.gate.load(Ordering::Acquire){self.entries.clear();self.controls.clear();return;}
        self.controls.retain(|_,control|{
            if let Some(flow)=control.flow.upgrade(){
                if !control.reply_retained.load(Ordering::Acquire)&&control.deadline.remaining().is_err(){flow.store(true,Ordering::Release);}true
            }else{false}
        });
        self.entries.retain(|_,ticket|ticket.reservation.check().is_ok());
        self.controls.retain(|_,control|control.flow.strong_count()!=0);
    }
    fn prune_with(&mut self,mut valid:impl FnMut(&T)->bool){
        self.prune();self.entries.retain(|_,ticket|valid(&ticket.value));
    }
    fn cancel(&mut self,id:K){
        if let Some(control)=self.controls.get(&id){if let Some(flow)=control.flow.upgrade(){flow.store(true,Ordering::Release);}}
        self.entries.remove(&id);self.controls.retain(|_,control|control.flow.strong_count()!=0);
    }
    fn stop(&mut self){self.gate.store(true,Ordering::Release);self.entries.clear();self.controls.clear();}
}
impl<T,K:Correlation> Drop for Table<T,K>{fn drop(&mut self){self.stop();}}

#[cfg(any(target_os="macos",test))]
mod waiting;
#[cfg(any(target_os="macos",test))]
mod review_routes;
#[cfg(any(target_os="macos",test))]
mod review_auth;
#[cfg(any(target_os="macos",test))]
mod review_phase;
#[cfg(target_os="macos")]
pub(in crate::proxy) mod reviews;

#[cfg(target_os="macos")]
pub(in crate::proxy) mod flows;
#[cfg(target_os="macos")]
#[cfg_attr(target_os = "macos", allow(unused_imports))]
pub(in crate::proxy) use flows::{FlowBroker,AcceptedChannel};

fn rejected_message(error:&Error)->bool{
    matches!(error,Error::Packet|Error::Kernel(0x10004004|0x10004005)) // RCV_TOO_LARGE / INTERRUPTED
}

#[cfg(target_os="macos")]
mod native{
    use super::*;
    use crate::proxy::{custody::Authority,mach::native::handoff::{Inbox,Offer,Delivered},private_ipc::ReviewConnection,transport::{JsonSession,ReadySession,ReplySession,UpstreamTrust,Upstream}};
    fn quota()->Arc<Quota>{
        super::waiting::quota()
    }
    struct Pending{offer:Offer,authority:Arc<Authority>}
    /// One owned inbox and at most sixteen pending/delivered reviews process-wide.
    /// The OS adapter supplies the exact session, peer/account and per-flow authority.
    pub(in crate::proxy) struct Broker{inbox:Inbox,table:Table<Pending>}
    impl Broker{
        pub(in crate::proxy) fn new(inbox:Inbox)->Self{Self{inbox,table:Table::new(quota())}}
        fn prune(&mut self){self.table.prune_with(|pending|pending.offer.valid(&pending.authority));}
        pub(in crate::proxy) fn enqueue(&mut self,session:JsonSession,authority:Arc<Authority>,connection:ReviewConnection)->Result<u32,Error>{
            self.prune();let deadline=session.io_deadline().capped(connection.deadline());
            let reservation=self.table.prepare(deadline)?;
            let mut offer=Offer::begin(session,&authority,connection)?;let id=offer.id();
            offer.publish()?;
            self.table.insert(id,reservation,Pending{offer,authority})?;Ok(id)
        }
        pub(in crate::proxy) fn poll(&mut self,deadline:IoDeadline)->Result<Option<DecisionWait>,Error>{
            self.prune();if self.table.gate.load(Ordering::Acquire){return Err(Error::Closed);}
            let wait=match poll_wait(deadline){Ok(wait)=>wait,Err(Error::Expired)=>return Ok(None),Err(error)=>return Err(error)};
            let hello=match self.inbox.receive_poll(deadline,wait){Ok(Some(hello))=>hello,Ok(None)|Err(Error::Expired)=>{self.prune();return Ok(None);},Err(error)if rejected_message(&error)=>return Ok(None),Err(error)=>{self.table.stop();return Err(error);}};
            self.table.dispatch(hello.id(),|pending|{
                if !pending.offer.valid(&pending.authority){return Err(Error::Closed);}
                Ok(pending.offer.try_deliver(hello)?.map(|delivered|(delivered,pending.authority.clone())))
            }).map(|ticket|ticket.map(DecisionWait))
        }
        /// Revoke pending and delivered reviews still owned here. Once wait()
        /// returns Reviewed, its runtime/Authority fence governs any egress.
        /// Trusted lifecycle only; never expose this as a wire ID RPC.
        pub(in crate::proxy) fn cancel(&mut self,id:u32){self.table.cancel(id);}
        pub(in crate::proxy) fn stop(&mut self){self.table.stop();}
    }
    /// No thread is spawned here. The runtime must retain this value in its
    /// bounded worker pool; a stopped/expired scope drops any late ReadySession.
    pub(in crate::proxy) struct DecisionWait(Ticket<(Delivered,Arc<Authority>)>);
    impl DecisionWait{
        pub(in crate::proxy) fn wait(self)->Result<Reviewed,Error>{self.0.run(|(delivered,authority)|{
            let ready=delivered.wait(&authority)?;Ok(Reviewed{ready,authority})
        })}
    }
    /// Keep the exact per-flow authority alive through the final send fence.
    /// The OS runtime must also hold its current Owner fence over these calls.
    pub(in crate::proxy) struct Reviewed{ready:ReadySession,authority:Arc<Authority>}
    impl Reviewed{
        pub(in crate::proxy) fn send(self,route:crate::proxy::custody::ResolvedRoute,trust:&UpstreamTrust,response:IoDeadline)->Result<ReplySession,Error>{
            self.ready.send_bounded(&self.authority,route,trust,response).map_err(Error::Session)
        }
        pub(in crate::proxy) fn send_via(self,connect:impl FnOnce(IoDeadline)->Result<Upstream,crate::proxy::transport::Error>,response:IoDeadline)->Result<ReplySession,Error>{
            self.ready.send_via_bounded(&self.authority,connect,response).map_err(Error::Session)
        }
        pub(in crate::proxy) fn send_via_budget(self,connect:impl FnOnce(&crate::proxy::transport::ConnectBudget)->Result<Upstream,crate::proxy::transport::Error>,response:IoDeadline)->Result<ReplySession,Error>{
            self.ready.send_via_budget(&self.authority,connect,response).map_err(Error::Session)
        }
    }
}

#[cfg(target_os="macos")]
#[cfg_attr(target_os = "macos", allow(unused_imports))]
pub(in crate::proxy) use native::{Broker,DecisionWait,Reviewed};

#[cfg(test)]
mod tests{
    use super::*;
    use std::time::{Duration,Instant,SystemTime};
    fn clock()->IoDeadline{IoDeadline::from_instant(Instant::now()+Duration::from_secs(5)).unwrap()}
    fn short()->IoDeadline{IoDeadline::new(Instant::now()+Duration::from_secs(5),SystemTime::now()+Duration::from_millis(30)).unwrap()}
    fn expire(deadline:IoDeadline){while deadline.wall()>SystemTime::now(){std::thread::sleep(Duration::from_millis(1));}}
    fn table<T>()->Table<T>{Table::new(Quota::new())}
    fn insert<T>(table:&mut Table<T>,id:u32,value:T){let reservation=table.prepare(clock()).unwrap();table.insert(id,reservation,value).unwrap();}
    fn count<T>(table:&Table<T>)->usize{table.quota.0.load(Ordering::Acquire)}
    struct Owned{dropped:Arc<AtomicUsize>,quota:Option<Arc<Quota>>}
    impl Drop for Owned{fn drop(&mut self){if let Some(quota)=&self.quota{assert!(quota.0.load(Ordering::Acquire)>0);}self.dropped.fetch_add(1,Ordering::SeqCst);}}
    fn owned(dropped:&Arc<AtomicUsize>)->Owned{Owned{dropped:dropped.clone(),quota:None}}
    fn flow_key(pid:u32,session:u32,id:u32)->FlowKey{FlowKey{pid,session,id}}
    #[test]
    fn proxy_broker_short_query_wait_does_not_shorten_a_foreign_hellos_custody(){
        let policy=clock();let query_a=short();let(custody_b,wait)=ingress_plan(policy,query_a).unwrap();
        assert_eq!(custody_b,policy);assert!(wait<=Duration::from_millis(1));
        expire(query_a);assert!(query_a.remaining().is_err());assert!(custody_b.remaining().is_ok());
        let(custody_b_later,_)=ingress_plan(policy,clock()).unwrap();assert_eq!(custody_b_later,policy);
    }
    #[test]
    fn proxy_broker_flow_correlation_routes_only_the_exact_process_session_and_id(){
        let mut table:Table<u32,FlowKey>=Table::new(Quota::new());
        let keys=[flow_key(11,0,1),flow_key(12,0,1),flow_key(11,1,1),flow_key(11,0,2)];
        for(index,key)in keys.into_iter().enumerate(){let reservation=table.prepare(clock()).unwrap();table.insert(key,reservation,index as u32).unwrap();}
        for foreign in [flow_key(13,0,1),flow_key(11,2,1),flow_key(11,0,3)]{
            assert!(table.dispatch(foreign,|_|->Result<Option<()>,Error>{panic!("foreign routing key reached an offer")}).unwrap().is_none());
        }
        for(index,key)in keys.into_iter().enumerate(){let ticket=table.dispatch(key,|value|Ok(Some(*value))).unwrap().unwrap();assert_eq!(ticket.run(Ok).unwrap(),index as u32);}
        assert!(table.entries.is_empty());assert_eq!(table.quota.0.load(Ordering::Acquire),0);
    }
    #[test]
    fn proxy_broker_flow_correlation_rejects_invalid_processes_and_nonpositive_message_ids(){
        let mut table:Table<(),FlowKey>=Table::new(Quota::new());
        for key in [flow_key(0,0,1),flow_key(u32::MAX,0,1),flow_key(1,0,0),flow_key(1,0,u32::MAX)]{
            let reservation=table.prepare(clock()).unwrap();assert_eq!(table.insert(key,reservation,()),Err(Error::Packet));
            assert!(table.entries.is_empty());assert_eq!(table.quota.0.load(Ordering::Acquire),0);
        }
    }
    #[test]
    fn proxy_broker_mapped_flow_ticket_preserves_its_active_key_and_quota(){
        let mut table:Table<u32,FlowKey>=Table::new(Quota::new());let key=flow_key(11,0,1);
        let reservation=table.prepare(clock()).unwrap();table.insert(key,reservation,7).unwrap();
        let claimed=table.dispatch(key,|value|Ok(Some(*value))).unwrap().unwrap();let mapped=claimed.map(|value|Ok(value+1)).unwrap();
        let reservation=table.prepare(clock()).unwrap();assert_eq!(table.insert(key,reservation,9),Err(Error::Packet));
        assert_eq!(table.quota.0.load(Ordering::Acquire),1);assert_eq!(mapped.run(Ok).unwrap(),8);
        assert_eq!(table.quota.0.load(Ordering::Acquire),0);
    }
    #[test]
    fn proxy_broker_mapping_keeps_quota_until_both_old_and_new_resources_are_destroyed(){
        let mut table=table();let dropped=Arc::new(AtomicUsize::new(0));let quota=table.quota.clone();
        let reservation=table.prepare(clock()).unwrap();table.insert(1,reservation,Some(Owned{dropped:dropped.clone(),quota:Some(quota.clone())})).unwrap();
        let claimed=table.dispatch(1,|value|Ok(value.take())).unwrap().unwrap();
        let mapped=claimed.map(|old|{drop(old);Ok(Owned{dropped:dropped.clone(),quota:Some(quota.clone())})}).unwrap();
        assert_eq!(dropped.load(Ordering::Acquire),1);assert_eq!(count(&table),1);drop(mapped);
        assert_eq!(dropped.load(Ordering::Acquire),2);assert_eq!(count(&table),0);
    }
    #[test]
    fn proxy_broker_stop_during_mapping_discards_the_value_before_refunding_capacity(){
        let mut table=table();let dropped=Arc::new(AtomicUsize::new(0));let quota=table.quota.clone();
        let reservation=table.prepare(clock()).unwrap();table.insert(1,reservation,Some(Owned{dropped:dropped.clone(),quota:Some(quota)})).unwrap();
        let claimed=table.dispatch(1,|value|Ok(value.take())).unwrap().unwrap();
        assert!(matches!(claimed.map(|value|{table.stop();Ok(value)}),Err(Error::Closed)));
        assert_eq!(dropped.load(Ordering::Acquire),1);assert_eq!(count(&table),0);
    }
    #[test]
    fn proxy_broker_expiry_during_mapping_discards_the_value_without_a_new_window(){
        let mut table=table();let dropped=Arc::new(AtomicUsize::new(0));let quota=table.quota.clone();let deadline=short();
        let reservation=table.prepare(deadline).unwrap();table.insert(1,reservation,Some(Owned{dropped:dropped.clone(),quota:Some(quota)})).unwrap();
        let claimed=table.dispatch(1,|value|Ok(value.take())).unwrap().unwrap();
        assert!(matches!(claimed.map(|value|{expire(deadline);Ok(value)}),Err(Error::Expired)));
        assert_eq!(dropped.load(Ordering::Acquire),1);assert_eq!(count(&table),0);
    }
    #[test]
    fn proxy_broker_panicking_mapping_closes_the_original_scope_and_refunds_after_drop(){
        let mut table=table();let dropped=Arc::new(AtomicUsize::new(0));let quota=table.quota.clone();
        let reservation=table.prepare(clock()).unwrap();table.insert(1,reservation,Some(Owned{dropped:dropped.clone(),quota:Some(quota)})).unwrap();
        let claimed=table.dispatch(1,|value|Ok(value.take())).unwrap().unwrap();
        assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(||claimed.map(|_value|->Result<(),Error>{panic!("synthetic mapped offer")}))).is_err());
        assert_eq!(dropped.load(Ordering::Acquire),1);assert_eq!(count(&table),0);assert!(matches!(table.prepare(clock()),Err(Error::Closed)));
    }
    #[test]
    fn proxy_broker_counts_reservations_pending_and_delivered_against_one_limit(){
        let mut table=table();let reservation=table.prepare(clock()).unwrap();assert_eq!(count(&table),1);drop(reservation);assert_eq!(count(&table),0);
        for id in 1..=LIMIT as u32{insert(&mut table,id,id);}
        let delivered=table.dispatch(1,|value|Ok(Some(*value))).unwrap().unwrap();assert_eq!(table.entries.len(),LIMIT-1);assert_eq!(count(&table),LIMIT);
        assert!(matches!(table.prepare(clock()),Err(Error::Capacity)));drop(delivered);assert_eq!(count(&table),LIMIT-1);
        let _reservation=table.prepare(clock()).unwrap();assert_eq!(count(&table),LIMIT);
    }
    #[test]
    fn proxy_broker_quota_survives_a_stopped_table_and_recreation(){
        let quota=Quota::new();let mut first=Table::new(quota.clone());let mut tickets=Vec::new();
        for id in 1..=LIMIT as u32{insert(&mut first,id,id);tickets.push(first.dispatch(id,|value|Ok(Some(*value))).unwrap().unwrap());}
        first.stop();drop(first);let mut next=Table::<u32>::new(quota.clone());assert!(matches!(next.prepare(clock()),Err(Error::Capacity)));
        drop(tickets.pop());assert!(next.prepare(clock()).is_ok());drop(tickets);assert_eq!(quota.0.load(Ordering::Acquire),0);
    }
    #[test]
    fn proxy_broker_refuses_duplicate_ids_without_replacing_the_existing_offer(){
        let mut table=table();let old=Arc::new(AtomicUsize::new(0));let replacement=Arc::new(AtomicUsize::new(0));insert(&mut table,7,owned(&old));
        let reservation=table.prepare(clock()).unwrap();assert_eq!(table.insert(7,reservation,owned(&replacement)),Err(Error::Packet));
        assert_eq!(old.load(Ordering::Acquire),0);assert_eq!(replacement.load(Ordering::Acquire),1);assert_eq!(count(&table),1);
        table.stop();assert_eq!(old.load(Ordering::Acquire),1);
    }
    #[test]
    fn proxy_broker_reservations_cannot_cross_cancellation_scopes_or_quotas(){
        let quota=Quota::new();let mut first=Table::<u32>::new(quota.clone());let mut second=Table::new(quota.clone());
        let reservation=first.prepare(clock()).unwrap();assert_eq!(second.insert(7,reservation,7),Err(Error::Packet));assert_eq!(quota.0.load(Ordering::Acquire),0);
        let mut third=Table::new(Quota::new());let reservation=first.prepare(clock()).unwrap();assert_eq!(third.insert(7,reservation,7),Err(Error::Packet));
        assert_eq!(count(&first),0);assert!(first.entries.is_empty());assert!(second.entries.is_empty());assert!(third.entries.is_empty());
    }
    #[test]
    fn proxy_broker_refuses_invalid_ids_and_releases_only_the_new_value(){
        let mut table=table();let dropped=Arc::new(AtomicUsize::new(0));
        for id in [0,i32::MAX as u32+1,u32::MAX]{let reservation=table.prepare(clock()).unwrap();assert_eq!(table.insert(id,reservation,owned(&dropped)),Err(Error::Packet));}
        assert_eq!(dropped.load(Ordering::Acquire),3);assert_eq!(count(&table),0);insert(&mut table,i32::MAX as u32,owned(&dropped));assert_eq!(count(&table),1);
    }
    #[test]
    fn proxy_broker_unknown_dispatch_never_calls_an_offer_or_consumes_its_slot(){
        let mut table=table();insert(&mut table,7,42);let mut called=false;
        assert!(table.dispatch::<()>(8,|_|{called=true;Ok(None)}).unwrap().is_none());assert!(!called);assert_eq!(count(&table),1);assert_eq!(table.entries[&7].value,42);
    }
    #[test]
    fn proxy_broker_foreign_message_keeps_the_exact_offer_and_original_deadline(){
        let mut table=table();let deadline=clock();let reservation=table.prepare(deadline).unwrap();table.insert(7,reservation,42).unwrap();
        for _ in 0..4{assert!(table.dispatch::<()>(7,|_|Ok(None)).unwrap().is_none());assert_eq!(table.entries[&7].value,42);assert_eq!(table.entries[&7].reservation.deadline,deadline);assert_eq!(count(&table),1);}
    }
    #[test]
    fn proxy_broker_dispatch_error_drops_only_its_own_offer_and_cannot_reopen_it(){
        let mut table=table();let first=Arc::new(AtomicUsize::new(0));let other=Arc::new(AtomicUsize::new(0));insert(&mut table,7,owned(&first));insert(&mut table,8,owned(&other));
        assert!(matches!(table.dispatch::<()>(7,|_|Err(Error::Expired)),Err(Error::Expired)));assert_eq!(first.load(Ordering::Acquire),1);assert_eq!(other.load(Ordering::Acquire),0);
        let mut called=false;assert!(table.dispatch::<()>(7,|_|{called=true;Ok(None)}).unwrap().is_none());assert!(!called);assert_eq!(count(&table),1);
    }
    #[test]
    fn proxy_broker_utc_pruning_retires_offers_while_the_monotonic_clock_is_still_live(){
        let mut table=table();let deadline=short();let dropped=Arc::new(AtomicUsize::new(0));let reservation=table.prepare(deadline).unwrap();table.insert(7,reservation,owned(&dropped)).unwrap();
        expire(deadline);assert!(deadline.monotonic()>Instant::now());table.prune();assert!(table.entries.is_empty());assert_eq!(dropped.load(Ordering::Acquire),1);assert_eq!(count(&table),0);
        // No expired entry remains for a subsequent clock observation to revive.
        assert!(table.dispatch::<()>(7,|_|panic!("expired entry called")).unwrap().is_none());
    }
    #[test]
    fn proxy_broker_expired_reservations_never_install_an_offer(){
        let mut table=table();let deadline=short();let reservation=table.prepare(deadline).unwrap();expire(deadline);
        let dropped=Arc::new(AtomicUsize::new(0));assert_eq!(table.insert(7,reservation,owned(&dropped)),Err(Error::Expired));assert_eq!(dropped.load(Ordering::Acquire),1);assert_eq!(count(&table),0);
    }
    #[test]
    fn proxy_broker_late_delivery_drops_the_produced_value_before_releasing_quota(){
        let mut table=table();let deadline=short();let reservation=table.prepare(deadline).unwrap();table.insert(7,reservation,42).unwrap();let dropped=Arc::new(AtomicUsize::new(0));let quota=table.quota.clone();
        assert!(matches!(table.dispatch(7,|_|{expire(deadline);Ok(Some(Owned{dropped:dropped.clone(),quota:Some(quota)}))}),Err(Error::Expired)));
        assert_eq!(dropped.load(Ordering::Acquire),1);assert_eq!(count(&table),0);assert!(table.entries.is_empty());
    }
    #[test]
    fn proxy_broker_stopped_delivered_ticket_drops_resources_before_refunding_its_slot(){
        let mut table=table();let dropped=Arc::new(AtomicUsize::new(0));insert(&mut table,7,42);let quota=table.quota.clone();
        let ticket=table.dispatch(7,|_|Ok(Some(Owned{dropped:dropped.clone(),quota:Some(quota)}))).unwrap().unwrap();table.stop();let mut called=false;
        assert!(matches!(ticket.run(|_|{called=true;Ok(())}),Err(Error::Closed)));assert!(!called);assert_eq!(dropped.load(Ordering::Acquire),1);assert_eq!(count(&table),0);
    }
    #[test]
    fn proxy_broker_flow_cancel_retires_a_delivered_ticket_before_it_can_produce_ready(){
        let mut table=table();insert(&mut table,7,42);let ticket=table.dispatch(7,|value|Ok(Some(*value))).unwrap().unwrap();
        table.cancel(7);let mut called=false;assert!(matches!(ticket.run(|value|{called=true;Ok(value)}),Err(Error::Closed)));
        assert!(!called);assert_eq!(count(&table),0);
    }
    #[test]
    fn proxy_broker_flow_cancel_during_wait_discards_only_its_late_ready_result(){
        use std::sync::mpsc;
        let mut table=table();insert(&mut table,7,42);insert(&mut table,8,43);let ticket=table.dispatch(7,|value|Ok(Some(*value))).unwrap().unwrap();
        let dropped=Arc::new(AtomicUsize::new(0));let probe=dropped.clone();let quota=table.quota.clone();
        let(started,waiting)=mpsc::sync_channel(0);let(release,blocked)=mpsc::sync_channel(0);
        let waiter=std::thread::spawn(move||ticket.run(|_|{started.send(()).unwrap();blocked.recv_timeout(Duration::from_secs(2)).unwrap();Ok(Owned{dropped:probe,quota:Some(quota)})}));
        waiting.recv_timeout(Duration::from_secs(1)).unwrap();table.cancel(7);release.send(()).unwrap();assert!(matches!(waiter.join().unwrap(),Err(Error::Closed)));
        assert_eq!(dropped.load(Ordering::Acquire),1);assert_eq!(count(&table),1);assert_eq!(table.entries[&8].value,43);table.prune();assert_eq!(table.controls.len(),1);
    }
    #[test]
    fn proxy_broker_observed_expiry_cannot_reopen_a_delivered_ticket(){
        let mut table=table();let deadline=short();let reservation=table.prepare(deadline).unwrap();table.insert(7,reservation,42).unwrap();let mut ticket=table.dispatch(7,|value|Ok(Some(*value))).unwrap().unwrap();
        expire(deadline);table.prune();
        // Simulate a later clock observation that would otherwise look live;
        // never mutate the host clock or give production a renewal operation.
        ticket.reservation.deadline=clock();let mut called=false;assert!(matches!(ticket.run(|_|{called=true;Ok(())}),Err(Error::Closed)));assert!(!called);assert_eq!(count(&table),0);
    }
    #[test]
    fn proxy_broker_delivered_ids_remain_reserved_until_their_ticket_is_destroyed(){
        let mut table=table();insert(&mut table,7,42);let ticket=table.dispatch(7,|value|Ok(Some(*value))).unwrap().unwrap();
        let reservation=table.prepare(clock()).unwrap();assert_eq!(table.insert(7,reservation,43),Err(Error::Packet));assert_eq!(count(&table),1);
        drop(ticket);table.prune();assert!(table.controls.is_empty());assert_eq!(count(&table),0);
    }
    #[test]
    fn proxy_broker_cancellation_registry_stays_bounded_during_repeated_completed_deliveries(){
        let mut table=table();
        for id in 1..=128{
            insert(&mut table,id,id);let ticket=table.dispatch(id,|value|Ok(Some(*value))).unwrap().unwrap();assert!(table.controls.len()<=LIMIT);assert_eq!(ticket.run(Ok),Ok(id));
            table.prune();assert!(table.controls.is_empty());assert_eq!(count(&table),0);
        }
    }
    #[test]
    fn proxy_broker_stop_during_wait_discards_a_late_ready_value_before_return(){
        let mut table=table();insert(&mut table,7,42);let ticket=table.dispatch(7,|value|Ok(Some(*value))).unwrap().unwrap();let dropped=Arc::new(AtomicUsize::new(0));let quota=table.quota.clone();
        assert!(matches!(ticket.run(|_|{table.stop();Ok(Owned{dropped:dropped.clone(),quota:Some(quota)})}),Err(Error::Closed)));
        assert_eq!(dropped.load(Ordering::Acquire),1);assert_eq!(count(&table),0);
    }
    #[test]
    fn proxy_broker_ticket_expiry_discards_a_late_result_and_keeps_original_clocks(){
        let mut table=table();let deadline=short();let reservation=table.prepare(deadline).unwrap();table.insert(7,reservation,42).unwrap();let ticket=table.dispatch(7,|v|Ok(Some(*v))).unwrap().unwrap();
        assert_eq!(ticket.reservation.deadline,deadline);let dropped=Arc::new(AtomicUsize::new(0));let quota=table.quota.clone();
        assert!(matches!(ticket.run(|_|{expire(deadline);Ok(Owned{dropped:dropped.clone(),quota:Some(quota)})}),Err(Error::Expired)));assert_eq!(dropped.load(Ordering::Acquire),1);assert_eq!(count(&table),0);
    }
    #[test]
    fn proxy_broker_cancel_and_authority_pruning_do_not_touch_another_live_offer(){
        let mut table=table();for id in [7,8,9]{insert(&mut table,id,id);}
        table.cancel(7);table.cancel(42);assert_eq!(count(&table),2);table.prune_with(|value|*value!=8);assert_eq!(count(&table),1);assert_eq!(table.entries[&9].value,9);
    }
    #[test]
    fn proxy_broker_stop_is_terminal_and_drop_invalidates_outstanding_tickets(){
        let quota=Quota::new();let mut table=Table::new(quota.clone());insert(&mut table,7,42);let ticket=table.dispatch(7,|v|Ok(Some(*v))).unwrap().unwrap();table.stop();
        assert!(matches!(table.prepare(clock()),Err(Error::Closed)));assert!(matches!(table.dispatch::<()>(7,|_|Ok(None)),Err(Error::Closed)));drop(table);
        assert!(matches!(ticket.run(|_|Ok(())),Err(Error::Closed)));assert_eq!(quota.0.load(Ordering::Acquire),0);
    }
    #[test]
    fn proxy_broker_panicking_dispatch_closes_the_scope_until_drop(){
        let mut table=table();insert(&mut table,7,42);
        assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(||{let _=table.dispatch::<()>(7,|_|panic!("dummy dispatch"));})).is_err());
        assert!(matches!(table.prepare(clock()),Err(Error::Closed)));assert!(table.entries.is_empty());assert_eq!(count(&table),0);
    }
    #[test]
    fn proxy_broker_poll_pulse_caps_only_inbox_wait_and_preserves_the_offer_clocks(){
        let original=clock();let wait=poll_wait(original).unwrap();assert!(wait<=POLL);assert!(wait<=original.remaining().unwrap());
        let mut table=table();let reservation=table.prepare(original).unwrap();table.insert(7,reservation,42).unwrap();let _=poll_wait(original).unwrap();assert_eq!(table.entries[&7].reservation.deadline,original);
    }
    #[test]
    fn proxy_broker_poll_pulse_never_renews_an_expired_original_wall_cap(){
        let original=short();expire(original);assert!(original.monotonic()>Instant::now());assert_eq!(poll_wait(original),Err(Error::Expired));
    }

    #[test]fn proxy_reply_broker_retention_keeps_quota_without_renewing_request_authority(){
        let mut table=table();let deadline=short();let reservation=table.prepare(deadline).unwrap();table.insert(1,reservation,42).unwrap();
        let ticket=table.dispatch(1,|value|Ok(Some(*value))).unwrap().unwrap();ticket.reservation.reply_retained.store(true,Ordering::Release);expire(deadline);table.prune();
        assert!(!ticket.reservation.flow.load(Ordering::Acquire));assert!(matches!(ticket.reservation.check(),Err(Error::Expired)));assert_eq!(count(&table),1);
        table.cancel(1);assert!(ticket.reservation.flow.load(Ordering::Acquire));assert_eq!(count(&table),1);drop(ticket);table.prune();assert_eq!(count(&table),0);
    }
    #[test]fn proxy_reply_broker_retention_cannot_keep_an_expired_pending_offer_or_ignore_stop(){
        let mut table=table();let deadline=short();let reservation=table.prepare(deadline).unwrap();reservation.reply_retained.store(true,Ordering::Release);table.insert(1,reservation,42).unwrap();expire(deadline);table.prune();assert!(table.entries.is_empty());assert_eq!(count(&table),0);
        let reservation=table.prepare(clock()).unwrap();table.insert(2,reservation,42).unwrap();let ticket=table.dispatch(2,|value|Ok(Some(*value))).unwrap().unwrap();ticket.reservation.reply_retained.store(true,Ordering::Release);table.stop();assert!(matches!(ticket.reservation.check(),Err(Error::Closed)));drop(ticket);assert_eq!(count(&table),0);
    }
    #[test]
    fn proxy_broker_insert_prunes_dead_weak_metadata_after_a_reservation_was_prepared(){
        let mut table=table();let reservation=table.prepare(clock()).unwrap();
        // Model tickets ending after prepare() and before insert(), without
        // changing the real quota or inventing active cancellation owners.
        for id in 1..=LIMIT as u32{table.controls.insert(id,Control{flow:Weak::new(),reply_retained:Arc::new(AtomicBool::new(false)),deadline:clock()});}
        table.insert(17,reservation,42).unwrap();assert_eq!(table.controls.len(),1);assert_eq!(count(&table),1);
    }
    #[test]
    fn proxy_broker_rejected_kernel_messages_are_not_component_stop_requests(){
        for error in [Error::Packet,Error::Kernel(0x10004004),Error::Kernel(0x10004005)]{assert!(rejected_message(&error));}
        for error in [Error::Closed,Error::Kernel(0x10004002),Error::Kernel(0x10004009),Error::OwnershipAmbiguous(1)]{assert!(!rejected_message(&error));}
    }
    #[test]
    fn proxy_broker_rejected_callbacks_release_their_resources_before_the_slot(){
        struct Capture{quota:Arc<Quota>,observed:Arc<AtomicUsize>}
        impl Drop for Capture{fn drop(&mut self){self.observed.store(self.quota.0.load(Ordering::Acquire),Ordering::Release);}}
        for map in [false,true]{
            let mut table=table();insert(&mut table,7,42);let ticket=table.dispatch(7,|value|Ok(Some(*value))).unwrap().unwrap();
            let observed=Arc::new(AtomicUsize::new(0));let capture=Capture{quota:table.quota.clone(),observed:observed.clone()};
            table.stop();let operation=move |_|{drop(capture);Ok(())};
            if map{assert!(ticket.map(operation).is_err());}else{assert!(ticket.run(operation).is_err());}
            assert_eq!(observed.load(Ordering::Acquire),1);assert_eq!(count(&table),0);
        }
    }
}
