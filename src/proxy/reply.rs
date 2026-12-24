//! Continuity for an already admitted, read-only reply. It cannot create a
//! Context, a request permit, a route, a connector or another reply window.
use super::{Lease,Error};
use crate::proxy::{policy::{InstalledInputs,OnlineContinuity}};
use crate::proxy_state::AuthorityFloor;
use std::{sync::{Arc,Mutex,atomic::{AtomicBool,AtomicU64,Ordering}},time::{Duration,Instant}};
use milvago_browser_agent::Timestamp;

struct Stamp{epoch:u64,source:[u8;32],authority:[u8;32],identity:[u8;32],generation:u64,decision:[u8;32],floor:AuthorityFloor,observation:Arc<crate::proxy::policy::Observation>,policy:Arc<crate::proxy::policy::PolicyReceipt>,catalogue:Arc<crate::proxy::policy::CatalogueReceipt>}
impl Stamp{
    fn installed(input:&InstalledInputs,epoch:u64)->Result<Self,Error>{
        let v=input.verified();let(policy,catalogue)=v.receipts();Ok(Self{epoch,source:input.source_digest(),authority:v.authority_digest(),identity:v.refusal_identity(),generation:v.authorization_generation(),decision:v.reply_decision_digest(),floor:AuthorityFloor::new(input),observation:v.observation().map_err(|_|Error::Expired)?,policy,catalogue})
    }
    fn same(&self,next:&Self)->bool{self.source==next.source&&self.authority==next.authority&&self.identity==next.identity&&self.generation==next.generation&&self.decision==next.decision}
}
pub(super) struct Control{epoch:AtomicU64,faulted:AtomicBool,stamp:Mutex<Option<Stamp>>}
impl Control{
    pub(super) fn new()->Self{Self{epoch:AtomicU64::new(1),faulted:AtomicBool::new(false),stamp:Mutex::new(None)}}
    pub(super) fn close(&self){
        if self.epoch.fetch_update(Ordering::AcqRel,Ordering::Acquire,|n|n.checked_add(1)).is_err(){self.faulted.store(true,Ordering::Release);}
    }
    fn live(&self,epoch:u64)->bool{!self.faulted.load(Ordering::Acquire)&&!self.stamp.is_poisoned()&&self.epoch.load(Ordering::Acquire)==epoch}
    #[cfg(test)]
    pub(super) fn fixture_with_publication_lock<T>(&self,operation:impl FnOnce()->T)->T{
        let _lock=self.stamp.lock().unwrap();operation()
    }
    #[cfg(test)]
    pub(super) fn fixture_publication_is_locked(&self)->bool{
        matches!(self.stamp.try_lock(),Err(std::sync::TryLockError::WouldBlock))
    }
    pub(super) fn installed(&self,input:&InstalledInputs)->Result<(),Error>{
        self.installed_checked(input,||Ok(()))
    }
    pub(super) fn installed_checked(&self,input:&InstalledInputs,check:impl Fn()->Result<(),Error>)->Result<(),Error>{
        self.publish(input,check,None,false)
    }
    pub(super) fn installed_historical(&self,input:&InstalledInputs,check:impl Fn()->Result<(),Error>)->Result<(),Error>{
        self.publish(input,check,None,true)
    }
    pub(super) fn installed_renewed(&self,input:&InstalledInputs,renewal:crate::proxy::policy::ObservationRenewal<'_>,check:impl Fn()->Result<(),Error>)->Result<(),Error>{
        self.publish(input,check,Some(renewal),true)
    }
    fn publish(&self,input:&InstalledInputs,check:impl Fn()->Result<(),Error>,renewal:Option<crate::proxy::policy::ObservationRenewal<'_>>,require_live:bool)->Result<(),Error>{
        let result=(||{
            if self.faulted.load(Ordering::Acquire){return Err(Error::Unavailable);}
            // The final source check may perform bounded protected-file reads.
            // It must not acquire a Store, signature worker, network IO or
            // Lifecycle lock while this publication mutex is held.
            let mut current=self.stamp.lock().map_err(|_|Error::Unavailable)?;
            let epoch=self.epoch.load(Ordering::Acquire);let mut next=Stamp::installed(input,epoch)?;
            if let Some(renewal)=&renewal{renewal.check().map_err(|_|Error::Expired)?;}
            check()?;
            let compatible=if let Some(old)=current.as_ref(){
                // An online post-save observation may be ahead of the last
                // installed poll. Its verified floor cannot be forgotten even
                // when continuity was closed in the meantime.
                old.floor.admits(&next.floor).map_err(Error::from)?;
                old.epoch==epoch&&old.same(&next)
            }else{false};
            if let Some(renewal)=&renewal{renewal.check().map_err(|_|Error::Expired)?;}
            check()?;
            let old_live=current.as_ref().is_some_and(|old|old.observation.remaining(Instant::now(),Timestamp::now()).is_ok());
            if require_live&&!old_live{return Err(Error::Expired);}
            if !compatible||!old_live{self.close();next.epoch=self.epoch.load(Ordering::Acquire);}
            if self.faulted.load(Ordering::Acquire){return Err(Error::Unavailable);}
            if let Some(renewal)=renewal{renewal.commit();}
            *current=Some(next);Ok(())
        })();if result.is_err(){self.close();}result
    }
    pub(super) fn online(&self,proof:&OnlineContinuity)->Result<(),Error>{
        let result=(||{
            let mut current=self.stamp.lock().map_err(|_|Error::Unavailable)?;
            let old=current.as_mut().ok_or(Error::Unavailable)?;
            if old.observation.remaining(Instant::now(),Timestamp::now()).is_err()||!proof.live_current(&old.policy,&old.catalogue)||proof.identity!=old.identity||proof.generation!=old.generation{return Err(Error::Stale);}
            let next=proof.floor(&old.floor).map_err(Error::from)?;
            let keep=self.live(old.epoch)&&proof.decision==old.decision;
            // Only metadata floors advance. No ticket's clocks, source entry
            // or expiry are changed. A restrictive verified minimum survives
            // even when this notice cannot preserve an existing reply.
            old.floor=next;if !keep||!self.live(old.epoch){return Err(Error::Stale);}Ok(())
        })();if result.is_err(){self.close();}result
    }
    pub(super) fn watch(self:&Arc<Self>,lease:&Lease)->Result<Watch,Error>{
        let current=self.stamp.lock().map_err(|_|Error::Unavailable)?;
        let old=current.as_ref().ok_or(Error::Unavailable)?;let next=Stamp::installed(&lease.entry.inputs,old.epoch)?;
        if !self.live(old.epoch)||!old.same(&next){return Err(Error::Stale);}
        let watch=Watch{control:self.clone(),lease:lease.clone(),epoch:old.epoch,lapsed:AtomicBool::new(false)};
        drop(current);
        watch.remaining()?;Ok(watch)
    }
}
/// Exact original entry custody plus a separate, sticky continuity epoch.
/// Construction is private to Lifecycle's authenticated send fence.
pub(crate) struct Watch{control:Arc<Control>,lease:Lease,epoch:u64,lapsed:AtomicBool}
impl Watch{
    pub(super) fn belongs_to(&self,control:&Arc<Control>,lease:&Lease)->bool{
        Arc::ptr_eq(&self.control,control)&&self.lease.owner==lease.owner&&Arc::ptr_eq(&self.lease.entry,&lease.entry)
    }
    pub(crate) fn remaining(&self)->Result<Duration,Error>{
        if self.lapsed.load(Ordering::Acquire){return Err(Error::Expired);}
        let result=(||{
            if crate::proxy::owner::service_stopped()||!self.control.live(self.epoch){return Err(Error::Stale);}
            // Continuity consults the current local observation. The actual
            // ResponseGuard180 and Root relay210 retain the flow's own clocks.
            let current=self.control.stamp.lock().map_err(|_|Error::Unavailable)?;
            let stamp=current.as_ref().ok_or(Error::Unavailable)?;
            if stamp.epoch!=self.epoch{return Err(Error::Stale);}
            let left=stamp.observation.remaining(Instant::now(),Timestamp::now()).map_err(|_|Error::Expired)?;
            if crate::proxy::owner::service_stopped()||!self.control.live(self.epoch){return Err(Error::Stale);}Ok(left)
        })();if result.is_err(){self.lapsed.store(true,Ordering::Release);}result
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    use crate::proxy::{lifecycle::Lifecycle,policy::tests::installed};
    #[test]
    fn proxy_reply_compatible_memory_contention_does_not_close_a_watch(){
        let gate=Lifecycle::new().unwrap();let lease=gate.fixture_observe(||Ok(installed(|_,_|{}))).unwrap();
        let watch=gate.with_current(&lease,|_,_|gate.prepare_reply_under_fence(&lease)).unwrap();
        std::thread::scope(|scope|{
            let held=gate.replies.stamp.lock().unwrap();let(started,ready)=std::sync::mpsc::channel();
            let(finished,done)=std::sync::mpsc::channel();let reference=&watch;
            let reader=scope.spawn(move||{started.send(()).unwrap();finished.send(reference.remaining().is_ok()).unwrap();});
            ready.recv_timeout(Duration::from_secs(1)).unwrap();
            assert!(matches!(done.recv_timeout(Duration::from_millis(30)),Err(std::sync::mpsc::RecvTimeoutError::Timeout)));
            drop(held);assert!(done.recv_timeout(Duration::from_secs(1)).unwrap());reader.join().unwrap();
        });assert!(watch.remaining().is_ok());
    }
    #[test]
    fn proxy_reply_failed_final_admission_never_publishes_a_provisional_observation(){
        let gate=Lifecycle::new().unwrap();let(input,clock)=crate::proxy::policy::tests::with_continuous(installed(|_,_|{}),1,Duration::from_secs(90));
        let lease=gate.fixture_observe(||Ok(input)).unwrap();let watch=gate.with_current(&lease,|_,_|gate.prepare_reply_under_fence(&lease)).unwrap();
        let before=gate.replies.stamp.lock().unwrap().as_ref().unwrap().observation.clone();let next=installed(|_,_|{});
        assert!(gate.replies.installed_checked(&next,||{clock.set(90_000_000_001);Err(Error::Expired)}).is_err());
        let after=gate.replies.stamp.lock().unwrap().as_ref().unwrap().observation.clone();assert!(Arc::ptr_eq(&before,&after));
        assert!(watch.remaining().is_err());clock.set(1);assert!(watch.remaining().is_err());
    }
    #[test]
    fn proxy_reply_fresh_publication_rechecks_the_old_lifetime_after_final_validation(){
        let gate=Lifecycle::new().unwrap();let(input,clock)=crate::proxy::policy::tests::with_continuous(installed(|_,_|{}),1,Duration::from_secs(90));
        let lease=gate.fixture_observe(||Ok(input)).unwrap();let watch=gate.with_current(&lease,|_,_|gate.prepare_reply_under_fence(&lease)).unwrap();
        let next=installed(|_,_|{});let calls=std::cell::Cell::new(0);
        gate.replies.installed_checked(&next,||{calls.set(calls.get()+1);if calls.get()==2{clock.set(90_000_000_001);}Ok(())}).unwrap();
        assert!(watch.remaining().is_err());clock.set(1);assert!(watch.remaining().is_err());
    }
}
