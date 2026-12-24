//! Custody before a signed per-user helper connects. This does not authenticate
//! users or approve anything; the native socket adapter must supply its OS UID.
use super::{Correlation,Error,Quota,Table,Ticket};
use crate::proxy::transport::IoDeadline;
use std::{collections::BTreeMap,sync::{Arc,Mutex,OnceLock,Weak,atomic::AtomicBool}};

#[derive(Clone,Copy,PartialEq,Eq,PartialOrd,Ord)]
struct User(u32);
impl Correlation for User{fn valid(self)->bool{!matches!(self.0,0|u32::MAX)}}

struct Shared{quota:Arc<Quota>,users:Mutex<BTreeMap<User,Weak<()>>>}
impl Shared{
    fn reserve(&self,uid:User)->Result<Arc<()>,Error>{
        let mut users=self.users.lock().map_err(|_|Error::Closed)?;
        users.retain(|_,slot|slot.strong_count()!=0);
        if users.contains_key(&uid)||users.len()>=super::LIMIT{return Err(Error::Capacity);}
        let slot=Arc::new(());users.insert(uid,Arc::downgrade(&slot));Ok(slot)
    }
}
fn shared()->Arc<Shared>{
    static SHARED:OnceLock<Arc<Shared>>=OnceLock::new();
    SHARED.get_or_init(||Arc::new(Shared{quota:Quota::new(),users:Mutex::new(BTreeMap::new())})).clone()
}
pub(super) fn quota()->Arc<Quota>{shared().quota.clone()}

#[derive(Clone)]
pub(super) struct Cancellation{uid:u32,id:u64,gate:Arc<AtomicBool>}
pub(super) struct Job<T>{pub(super) id:u64,pub(super) uid:u32,pub(super) value:T}
pub(super) struct Assignment<T>{ticket:Ticket<Job<T>>}
impl<T> Assignment<T>{
    pub(super) fn id(&self)->u64{self.ticket.value.id}
    pub(super) fn uid(&self)->u32{self.ticket.value.uid}
    pub(super) fn deadline(&self)->IoDeadline{self.ticket.reservation.deadline}
    pub(super) fn flags(&self)->(Arc<AtomicBool>,Arc<AtomicBool>){
        (self.ticket.reservation.flow.clone(),self.ticket.reservation.gate.clone())
    }
    pub(super) fn map<U>(self,operation:impl FnOnce(T)->Result<U,Error>)->Result<Assignment<U>,Error>{
        let ticket=self.ticket.map(|job|{
            let Job{id,uid,value}=job;
            Ok(Job{id,uid,value:operation(value)?})
        })?;
        Ok(Assignment{ticket})
    }
    pub(super) fn into_ticket(self)->Ticket<Job<T>>{self.ticket}
}

/// One outstanding session per OS user. Claimed sessions still occupy that user
/// and the same quota until their actual resources leave custody.
pub(super) struct Waiting<T>{
    table:Table<Option<Job<T>>,User>,generations:BTreeMap<User,u64>,service_uid:u32,next:u64,shared:Arc<Shared>,
}
impl<T> Waiting<T>{
    pub(super) fn new(service_uid:u32)->Result<Self,Error>{Self::with_shared(service_uid,shared())}
    fn with_shared(service_uid:u32,shared:Arc<Shared>)->Result<Self,Error>{
        if !User(service_uid).valid(){return Err(Error::Packet);}
        Ok(Self{table:Table::new(shared.quota.clone()),generations:BTreeMap::new(),service_uid,next:1,shared})
    }
    fn prune(&mut self){
        self.table.prune();
        self.generations.retain(|uid,_|self.table.controls.contains_key(uid));
    }
    pub(super) fn submit(&mut self,uid:u32,value:T,deadline:IoDeadline)->Result<Cancellation,Error>{
        self.prune();let user=User(uid);
        if !user.valid()||uid==self.service_uid{return Err(Error::Packet);}
        if self.table.controls.contains_key(&user){return Err(Error::Capacity);}
        let claim=self.shared.reserve(user)?;
        let id=self.next;self.next=self.next.checked_add(1).ok_or(Error::Capacity)?;
        let mut reservation=self.table.prepare(deadline)?;reservation.review_user=Some(claim);
        self.table.insert(user,reservation,Some(Job{id,uid,value}))?;
        self.generations.insert(user,id);Ok(Cancellation{uid,id,gate:self.table.gate.clone()})
    }
    /// A cheap precheck before native signature verification. It conveys no
    /// reservation: the authenticated claim must repeat the lookup afterwards.
    pub(super) fn has_waiting(&mut self,uid:u32)->bool{
        self.prune();self.table.entries.get(&User(uid)).is_some_and(|ticket|ticket.value.is_some())
    }
    pub(super) fn claim(&mut self,uid:u32)->Result<Option<Assignment<T>>,Error>{
        self.prune();
        self.table.dispatch(User(uid),|job|Ok(job.take())).map(|ticket|ticket.map(|ticket|Assignment{ticket}))
    }
    /// An old caller may cancel only its own generation, including while a
    /// helper owns it. A later session for the same user is unaffected.
    pub(super) fn cancel(&mut self,token:&Cancellation)->bool{
        if !Arc::ptr_eq(&token.gate,&self.table.gate){return false;}
        self.prune();let user=User(token.uid);
        if self.generations.get(&user)!=Some(&token.id){return false;}
        self.table.cancel(user);self.prune();true
    }
    pub(super) fn stop(&mut self){self.table.stop();self.generations.clear();}
    /// The decision stage uses the same gate and quota. Moving an Assignment
    /// there must not allocate a second reservation or restart its deadline.
    pub(super) fn linked<U>(&self)->Table<U>{
        Table{controls:BTreeMap::new(),entries:BTreeMap::new(),quota:self.table.quota.clone(),gate:self.table.gate.clone()}
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    use std::{sync::atomic::{AtomicUsize,Ordering},time::{Duration,Instant,SystemTime}};
    fn deadline()->IoDeadline{IoDeadline::new(Instant::now()+Duration::from_secs(3),SystemTime::now()+Duration::from_secs(3)).unwrap()}
    fn count(quota:&Quota)->usize{quota.0.load(Ordering::Acquire)}
    fn scope()->Arc<Shared>{Arc::new(Shared{quota:Quota::new(),users:Mutex::new(BTreeMap::new())})}
    fn queue<T>()->(Waiting<T>,Arc<Quota>){let scope=scope();let quota=scope.quota.clone();(Waiting::with_shared(500,scope).unwrap(),quota)}
    struct Owned(Arc<AtomicUsize>);
    impl Drop for Owned{fn drop(&mut self){self.0.fetch_add(1,Ordering::SeqCst);}}

    #[test]
    fn proxy_waiting_rejects_root_service_and_invalid_accounts(){
        for uid in [0,u32::MAX]{assert!(Waiting::<()>::with_shared(uid,scope()).is_err());}
        let(mut queue,quota)=queue();for uid in [0,500,u32::MAX]{assert!(queue.submit(uid,(),deadline()).is_err());}
        assert_eq!(count(&quota),0);assert!(queue.submit(1000,(),deadline()).is_ok());
    }
    #[test]
    fn proxy_waiting_claims_only_the_existing_user_and_never_twice(){
        let(mut queue,quota)=queue();let cap=deadline();let id=queue.submit(1000,"one",cap).unwrap();
        assert!(!queue.has_waiting(1001));assert!(queue.claim(1001).unwrap().is_none());assert_eq!(count(&quota),1);
        let claimed=queue.claim(1000).unwrap().unwrap();assert_eq!(claimed.uid(),1000);assert_eq!(claimed.id(),id.id);assert_eq!(claimed.deadline(),cap);
        assert!(queue.claim(1000).unwrap().is_none());assert!(!queue.has_waiting(1000));assert!(queue.submit(1000,"two",deadline()).is_err());
        drop(claimed);assert!(queue.submit(1000,"two",deadline()).is_ok());assert_eq!(count(&quota),1);
    }
    #[test]
    fn proxy_waiting_reserves_before_helper_and_retains_global_capacity(){
        let(mut queue,quota)=queue();for user in 1000..1016{queue.submit(user,(),deadline()).unwrap();}
        assert_eq!(count(&quota),16);assert!(queue.submit(2000,(),deadline()).is_err());
        let claimed=queue.claim(1000).unwrap().unwrap();assert_eq!(count(&quota),16);assert!(queue.submit(2000,(),deadline()).is_err());
        drop(claimed);assert!(queue.submit(2000,(),deadline()).is_ok());assert_eq!(count(&quota),16);
    }
    #[test]
    fn proxy_waiting_old_cancellation_cannot_touch_a_new_session(){
        let(mut queue,_)=queue();let first=queue.submit(1000,1,deadline()).unwrap();assert!(queue.cancel(&first));
        let second=queue.submit(1000,2,deadline()).unwrap();assert_ne!(first.id,second.id);assert!(!queue.cancel(&first));
        let claimed=queue.claim(1000).unwrap().unwrap();assert_eq!(claimed.id(),second.id);assert!(queue.cancel(&second));
        assert!(claimed.map(|_|Ok(())).is_err());
    }
    #[test]
    fn proxy_waiting_expiry_drops_resources_without_extending_the_deadline(){
        let(mut queue,quota)=queue();let dropped=Arc::new(AtomicUsize::new(0));
        let cap=IoDeadline::new(Instant::now()+Duration::from_secs(3),SystemTime::now()+Duration::from_millis(10)).unwrap();
        queue.submit(1000,Owned(dropped.clone()),cap).unwrap();std::thread::sleep(Duration::from_millis(20));
        assert!(!queue.has_waiting(1000));assert_eq!(dropped.load(Ordering::SeqCst),1);assert_eq!(count(&quota),0);
        assert!(queue.submit(1000,Owned(dropped.clone()),cap).is_err());assert_eq!(count(&quota),0);
    }
    #[test]
    fn proxy_waiting_stop_rejects_late_mapping_and_keeps_custody_until_drop(){
        let(mut queue,quota)=queue();let dropped=Arc::new(AtomicUsize::new(0));queue.submit(1000,Owned(dropped.clone()),deadline()).unwrap();
        let claimed=queue.claim(1000).unwrap().unwrap();queue.stop();assert_eq!(count(&quota),1);assert_eq!(dropped.load(Ordering::SeqCst),0);
        assert!(claimed.map(|_|Ok(())).is_err());assert_eq!(dropped.load(Ordering::SeqCst),1);assert_eq!(count(&quota),0);
        assert!(queue.submit(1001,Owned(dropped),deadline()).is_err());
    }
    #[test]
    fn proxy_waiting_decision_handoff_uses_the_original_reservation(){
        let(mut queue,quota)=queue();let cap=deadline();queue.submit(1000,7,cap).unwrap();let claimed=queue.claim(1000).unwrap().unwrap();
        let mapped=claimed.map(|value|Ok(value+1)).unwrap();assert_eq!(mapped.deadline(),cap);assert_eq!(count(&quota),1);
        let mut decision=queue.linked();let Ticket{value,reservation}=mapped.into_ticket();decision.insert(9,reservation,value).unwrap();
        assert_eq!(count(&quota),1);assert!(!queue.has_waiting(1000));assert!(queue.submit(1000,8,deadline()).is_err());
        let ticket=decision.dispatch(9,|job|Ok(Some(job.value))).unwrap().unwrap();assert_eq!(ticket.value,8);assert_eq!(ticket.reservation.deadline,cap);
        drop(ticket);assert_eq!(count(&quota),0);assert!(queue.submit(1000,9,deadline()).is_ok());
    }
    #[test]
    fn proxy_waiting_counter_exhaustion_and_shared_stop_never_reopen(){
        let(mut queue,quota)=queue();queue.next=u64::MAX;assert!(queue.submit(1000,(),deadline()).is_err());assert_eq!(count(&quota),0);
        queue.next=1;queue.submit(1000,(),deadline()).unwrap();let decision:Table<()>=queue.linked();drop(decision);
        assert!(queue.claim(1000).is_err());assert!(queue.submit(1001,(),deadline()).is_err());
    }
    #[test]
    fn proxy_waiting_old_cancellation_cannot_cross_a_recreated_queue(){
        let shared=scope();let mut first=Waiting::with_shared(500,shared.clone()).unwrap();
        let old=first.submit(1000,(),deadline()).unwrap();drop(first);
        let mut second=Waiting::with_shared(500,shared).unwrap();let current=second.submit(1000,(),deadline()).unwrap();
        assert_eq!(old.id,current.id);assert!(!second.cancel(&old));assert!(second.has_waiting(1000));assert!(second.cancel(&current));
    }
    #[test]
    fn proxy_waiting_recreation_keeps_claimed_user_occupied_until_actual_drop(){
        let shared=scope();let mut first=Waiting::with_shared(500,shared.clone()).unwrap();
        first.submit(1000,(),deadline()).unwrap();let claimed=first.claim(1000).unwrap().unwrap();drop(first);
        let mut second=Waiting::with_shared(500,shared.clone()).unwrap();assert_eq!(count(&shared.quota),1);
        assert!(second.submit(1000,(),deadline()).is_err());assert!(second.submit(1001,(),deadline()).is_ok());
        drop(claimed);assert!(second.submit(1000,(),deadline()).is_ok());
    }
    #[test]
    fn proxy_waiting_cancellation_survives_transfer_to_decision_custody(){
        let(mut queue,quota)=queue();let cancellation=queue.submit(1000,7,deadline()).unwrap();
        let mut decision=queue.linked();let Ticket{value,reservation}=queue.claim(1000).unwrap().unwrap().into_ticket();
        decision.insert(9,reservation,value).unwrap();assert_eq!(count(&quota),1);assert!(queue.cancel(&cancellation));
        let mut called=false;assert!(decision.dispatch(9,|_|{called=true;Ok(Some(()))}).unwrap().is_none());
        assert!(!called);assert_eq!(count(&quota),0);assert!(queue.submit(1000,8,deadline()).is_ok());
    }
    #[test]
    fn proxy_waiting_completed_mailbox_keeps_capacity_and_user_until_consumed(){
        let(mut queue,quota)=queue();queue.submit(1000,7,deadline()).unwrap();
        let completed=queue.claim(1000).unwrap().unwrap().map(|value|Ok(value+1)).unwrap();
        let(send,receive)=std::sync::mpsc::sync_channel(1);assert!(send.try_send(completed).is_ok());
        assert_eq!(count(&quota),1);assert!(queue.submit(1000,9,deadline()).is_err());
        let completed=receive.recv().unwrap();assert_eq!(count(&quota),1);
        assert_eq!(completed.into_ticket().run(|job|Ok(job.value)).unwrap(),8);
        assert_eq!(count(&quota),0);assert!(queue.submit(1000,9,deadline()).is_ok());
    }
    #[test]
    fn proxy_waiting_abandoned_result_drops_payload_before_releasing_capacity(){
        struct Payload{quota:Arc<Quota>,observed:Arc<AtomicUsize>}
        impl Drop for Payload{fn drop(&mut self){self.observed.store(count(&self.quota),Ordering::SeqCst);}}
        let(mut queue,quota)=queue();let observed=Arc::new(AtomicUsize::new(0));
        queue.submit(1000,Payload{quota:quota.clone(),observed:observed.clone()},deadline()).unwrap();
        let completed=queue.claim(1000).unwrap().unwrap();let(send,receive)=std::sync::mpsc::sync_channel(1);
        assert!(send.try_send(completed).is_ok());drop(receive);
        assert_eq!(observed.load(Ordering::SeqCst),1);assert_eq!(count(&quota),0);
        assert!(queue.submit(1000,Payload{quota:quota.clone(),observed},deadline()).is_ok());
    }
    #[test]
    fn proxy_waiting_cancelled_completed_mailbox_cannot_activate(){
        let(mut queue,quota)=queue();let token=queue.submit(1000,7,deadline()).unwrap();
        let completed=queue.claim(1000).unwrap().unwrap().map(|value|Ok(value+1)).unwrap();
        let(send,receive)=std::sync::mpsc::sync_channel(1);assert!(send.try_send(completed).is_ok());
        assert!(queue.cancel(&token));assert_eq!(count(&quota),1);let mut called=false;
        assert!(receive.recv().unwrap().into_ticket().run(|_|{called=true;Ok(())}).is_err());
        assert!(!called);assert_eq!(count(&quota),0);assert!(queue.submit(1000,9,deadline()).is_ok());
    }
}
