//! Bounded routing for kernel messages. A mailbox never authenticates a peer
//! or grants a decision; its owner rechecks the actual message and live session.
use super::{Error,LIMIT};
use crate::proxy::transport::IoDeadline;
use std::{collections::BTreeMap,sync::{Arc,atomic::{AtomicBool,Ordering},mpsc::{self,Receiver,SyncSender}}};

pub(super) struct Registration{id:u32,closed:Arc<AtomicBool>}
struct Route<M,P>{peer:P,send:SyncSender<M>,closed:Arc<AtomicBool>,deadline:IoDeadline}
pub(super) struct Destination<M>{send:SyncSender<M>,closed:Arc<AtomicBool>,deadline:IoDeadline}
impl<M> Destination<M>{
    /// Success means queued locally, never delivered or approved. On rejection
    /// the caller retains ownership so kernel rights can be dropped outside locks.
    pub(super) fn send(self,message:M)->Result<(),M>{
        if self.closed.load(Ordering::Acquire)||self.deadline.remaining().is_err(){return Err(message);}
        self.send.try_send(message).map_err(|error|match error{mpsc::TrySendError::Full(message)|mpsc::TrySendError::Disconnected(message)=>message})
    }
}
pub(super) struct Registry<M,P>{routes:BTreeMap<u32,Route<M,P>>,closed:bool}
impl<M,P> Registry<M,P>{
    pub(super) fn new()->Self{Self{routes:BTreeMap::new(),closed:false}}
    fn prune(&mut self){
        self.routes.retain(|_,route|{
            let keep=!route.closed.load(Ordering::Acquire)&&route.deadline.remaining().is_ok();
            if !keep{route.closed.store(true,Ordering::Release);}keep
        });
    }
    pub(super) fn register(&mut self,id:u32,peer:P,deadline:IoDeadline)->Result<(Registration,Receiver<M>),Error>{
        self.prune();
        if self.closed{return Err(Error::Closed);}
        if !(1..=i32::MAX as u32).contains(&id)||self.routes.contains_key(&id){return Err(Error::Packet);}
        if self.routes.len()>=LIMIT{return Err(Error::Capacity);}
        deadline.remaining().map_err(|_|Error::Expired)?;
        let(send,receive)=mpsc::sync_channel(1);let closed=Arc::new(AtomicBool::new(false));
        self.routes.insert(id,Route{peer,send,closed:closed.clone(),deadline});
        Ok((Registration{id,closed},receive))
    }
    pub(super) fn target(&mut self,id:u32,message:&M,matches:impl FnOnce(&P,&M)->bool)->Option<Destination<M>>{
        self.prune();if self.closed{return None;}
        let route=self.routes.get(&id)?;
        if !matches(&route.peer,message){return None;}
        Some(Destination{send:route.send.clone(),closed:route.closed.clone(),deadline:route.deadline})
    }
    pub(super) fn remove(&mut self,registration:&Registration){
        registration.closed.store(true,Ordering::Release);
        if self.routes.get(&registration.id).is_some_and(|route|Arc::ptr_eq(&route.closed,&registration.closed)){
            self.routes.remove(&registration.id);
        }
    }
    pub(super) fn stop(&mut self){
        self.closed=true;for route in self.routes.values(){route.closed.store(true,Ordering::Release);}self.routes.clear();
    }
}
impl<M,P> Drop for Registry<M,P>{fn drop(&mut self){self.stop();}}

#[cfg(test)]
mod tests{
    use super::*;
    use std::time::{Duration,Instant,SystemTime};
    fn deadline()->IoDeadline{IoDeadline::new(Instant::now()+Duration::from_secs(3),SystemTime::now()+Duration::from_secs(3)).unwrap()}
    #[test]
    fn proxy_review_routes_foreign_message_cannot_crowd_the_matching_peer(){
        let mut routes=Registry::new();let(_registration,receive)=routes.register(1,42,deadline()).unwrap();
        assert!(routes.target(1,&9,|peer,message|peer==message).is_none());
        assert!(routes.target(1,&42,|peer,message|peer==message).unwrap().send(42).is_ok());assert_eq!(receive.try_recv().unwrap(),42);
    }
    #[test]
    fn proxy_review_routes_one_pending_message_and_no_cross_identifier_delivery(){
        let mut routes=Registry::new();let(_,one)=routes.register(1,42,deadline()).unwrap();let(_,two)=routes.register(2,43,deadline()).unwrap();
        assert!(routes.target(1,&43,|a,b|a==b).is_none());
        assert!(routes.target(1,&42,|a,b|a==b).unwrap().send(42).is_ok());
        assert_eq!(routes.target(1,&42,|a,b|a==b).unwrap().send(42),Err(42));
        assert!(two.try_recv().is_err());assert_eq!(one.try_recv().unwrap(),42);
    }
    #[test]
    fn proxy_review_routes_late_removal_cannot_remove_a_replacement_registration(){
        let mut routes=Registry::new();let(old,_)=routes.register(1,42,deadline()).unwrap();routes.remove(&old);
        let(new,receive)=routes.register(1,43,deadline()).unwrap();routes.remove(&old);
        assert!(routes.target(1,&43,|a,b|a==b).unwrap().send(43).is_ok());assert_eq!(receive.try_recv().unwrap(),43);routes.remove(&new);
    }
    #[test]
    fn proxy_review_routes_stop_closes_already_captured_destinations(){
        let mut routes=Registry::new();let(_,receive)=routes.register(1,42,deadline()).unwrap();let held=routes.target(1,&42,|a,b|a==b).unwrap();
        routes.stop();assert_eq!(held.send(42),Err(42));assert!(receive.try_recv().is_err());assert!(routes.register(2,43,deadline()).is_err());
    }
    #[test]
    fn proxy_review_routes_expiry_after_lookup_cannot_queue_new_data(){
        let mut routes=Registry::new();let cap=IoDeadline::new(Instant::now()+Duration::from_secs(3),SystemTime::now()+Duration::from_millis(10)).unwrap();
        let(_,receive)=routes.register(1,42,cap).unwrap();let held=routes.target(1,&42,|a,b|a==b).unwrap();std::thread::sleep(Duration::from_millis(20));
        assert_eq!(held.send(42),Err(42));assert!(receive.try_recv().is_err());assert!(routes.target(1,&42,|a,b|a==b).is_none());
    }
    #[test]
    fn proxy_review_routes_capacity_and_duplicates_never_replace_existing_routes(){
        let mut routes=Registry::new();let(_,receive)=routes.register(1,42,deadline()).unwrap();assert!(routes.register(1,43,deadline()).is_err());
        for id in 2..=LIMIT as u32{routes.register(id,42,deadline()).unwrap();}
        assert!(routes.register(LIMIT as u32+1,42,deadline()).is_err());assert!(routes.register(0,42,deadline()).is_err());
        assert!(routes.register(u32::MAX,42,deadline()).is_err());assert!(routes.target(1,&42,|a,b|a==b).unwrap().send(42).is_ok());assert_eq!(receive.try_recv().unwrap(),42);
    }
}
