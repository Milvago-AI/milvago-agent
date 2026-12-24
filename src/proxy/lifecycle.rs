//! Publication of installed configuration, separate from process/document proof.
//! Runtime adapters must hold this fence through the final bounded write/flush.
//! Installed Mac commits persist floors before publication; the matching Store
//! lock remains held through that publication. This module starts no watcher or
//! listener; the runtime still has to notify it of cross-process revocations.
use super::policy::{InstalledInputs,VerifiedInputs,digest};
use milvago_browser_agent::Timestamp;
use std::{sync::{Arc,Mutex,RwLock,TryLockError,atomic::{AtomicBool,AtomicU64,AtomicUsize,Ordering}},time::Instant};

static NEXT_ID:AtomicU64=AtomicU64::new(1);
#[path="reply.rs"]
mod reply;
pub(crate) use reply::Watch as ReplyWatch;

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) enum Error{Source,Busy,Unavailable,Expired,IdentityChanged,Rollback,Equivocation,Exhausted,Stale}
impl std::fmt::Display for Error{fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{write!(f,"proxy lifecycle: {self:?}")}}
impl std::error::Error for Error{}
#[derive(Debug,PartialEq,Eq)]
pub(crate) enum Fenced<E>{Authority(Error),Operation(E)}

struct Entry{inputs:InstalledInputs,epoch:u64,revocation:u64}
/// Captured only from this Lifecycle's CURRENT entry. Retaining it never makes
/// it current again; installed reads and publication must check it separately.
#[derive(Clone)]
pub(super) struct CurrentCandidate{owner:u64,entry:Arc<Entry>,revocation:u64,observation:Arc<super::policy::Observation>}
impl CurrentCandidate{
    pub(super) fn inputs(&self)->&InstalledInputs{&self.entry.inputs}
    pub(super) fn check(&self)->Result<(),Error>{self.observation.remaining(Instant::now(),Timestamp::now()).map(|_|()).map_err(|_|Error::Expired)}
}
pub(super) struct LoadedInstalled{pub(super) inputs:InstalledInputs,pub(super) historical:Option<CurrentCandidate>}
impl LoadedInstalled{fn fresh(inputs:InstalledInputs)->Self{Self{inputs,historical:None}}}
use crate::proxy_state::{AuthorityFloor as Floors,Error as FloorError};
impl From<FloorError> for Error{
    fn from(error:FloorError)->Self{match error{FloorError::Format=>Self::Source,FloorError::IdentityChanged=>Self::IdentityChanged,FloorError::Rollback=>Self::Rollback,FloorError::Equivocation=>Self::Equivocation}}
}
struct State{epoch:u64,current:Option<Arc<Entry>>,floors:Option<Floors>,revoked_generation:Option<u64>}

/// A lease alone permits no transfer. Its gate must still admit the callback,
/// and OS attribution, service/model/DLP decisions and custody remain mandatory.
#[derive(Clone)]
pub(crate) struct Lease{owner:u64,entry:Arc<Entry>}
impl Lease{
    pub(crate) fn inputs(&self)->&VerifiedInputs{self.entry.inputs.verified()}
    pub(crate) fn deadline(&self)->Instant{self.inputs().deadline()}
    pub(crate) fn wall_deadline(&self)->Timestamp{self.inputs().wall_deadline()}
    pub(crate) fn io_deadline(&self)->Result<super::transport::IoDeadline,Error>{
        // Capture before reading UTC/continuous time: converting a shorter
        // remaining cap may shorten the original Instant, never renew it.
        let captured=Instant::now();let mono=self.inputs().io_monotonic_cap(captured).map_err(|_|Error::Expired)?;
        super::transport::IoDeadline::new(mono,self.wall_deadline().into()).map_err(|_|Error::Expired)
    }
    pub(crate) fn refusal_token(&self)->super::policy::RefusalToken{self.entry.inputs.refusal_token()}
    pub(crate) fn authority_digest(&self)->[u8;32]{digest(b"milvago.proxy.publication.v1",&[
        &self.owner.to_be_bytes(),&self.entry.epoch.to_be_bytes(),&self.entry.revocation.to_be_bytes(),
        &self.entry.inputs.source_digest(),&self.inputs().authority_digest(),
    ])}
}

struct Publishing<'a>{writers:&'a AtomicUsize,faulted:&'a AtomicBool,replies:&'a reply::Control,admission:&'a AtomicU64}
impl Drop for Publishing<'_>{fn drop(&mut self){
    // This guard drops before the refresh mutex becomes poisoned. Close the
    // small unwind window before making the publication counter readable again.
    if std::thread::panicking(){self.replies.close();self.admission.store(0,Ordering::Release);self.faulted.store(true,Ordering::Release);}
    self.writers.fetch_sub(1,Ordering::AcqRel);
}}

pub(crate) struct Lifecycle{
    id:u64,refresh:Mutex<()>,writers:AtomicUsize,revocation:AtomicU64,faulted:AtomicBool,state:RwLock<State>,
    admission:AtomicU64,replies:Arc<reply::Control>,
}
impl Lifecycle{
    pub(crate) fn new()->Result<Self,Error>{
        let id=NEXT_ID.fetch_update(Ordering::Relaxed,Ordering::Relaxed,|id|id.checked_add(1)).map_err(|_|Error::Exhausted)?;
        Ok(Self{id,refresh:Mutex::new(()),writers:AtomicUsize::new(0),revocation:AtomicU64::new(0),faulted:AtomicBool::new(false),admission:AtomicU64::new(0),replies:Arc::new(reply::Control::new()),
            state:RwLock::new(State{epoch:0,current:None,floors:None,revoked_generation:None})})
    }
    fn publishing(&self)->Result<Publishing<'_>,Error>{
        self.writers.fetch_update(Ordering::AcqRel,Ordering::Acquire,|n|n.checked_add(1)).map_err(|_|{self.replies.close();self.admission.store(0,Ordering::Release);self.faulted.store(true,Ordering::Release);Error::Exhausted})?;
        Ok(Publishing{writers:&self.writers,faulted:&self.faulted,replies:&self.replies,admission:&self.admission})
    }
    fn available(&self)->bool{!self.faulted.load(Ordering::Acquire)&&!self.refresh.is_poisoned()&&self.writers.load(Ordering::Acquire)==0}

    #[cfg(target_os="macos")]
    pub(crate) fn refresh_macos(&self)->Result<Lease,Error>{
        self.refresh_loaded(|current|super::policy::installed::commit_installed(current).map_err(|_|Error::Source),false)
    }

    #[cfg(any(windows,target_os="macos",target_os="linux"))]
    pub(crate) fn observe_installed(&self)->Result<Lease,Error>{
        self.refresh_loaded(|current|super::policy::installed::commit_installed(current).map_err(|_|Error::Source),true)
    }
    #[cfg(test)]
    pub(crate) fn fixture_observe(&self,read:impl FnOnce()->Result<InstalledInputs,Error>)->Result<Lease,Error>{self.refresh_mode(read,true)}
    #[cfg(test)]
    pub(super) fn fixture_with_reply_lock<T>(&self,operation:impl FnOnce()->T)->T{self.replies.fixture_with_publication_lock(operation)}
    #[cfg(test)]
    pub(super) fn fixture_reply_is_locked(&self)->bool{self.replies.fixture_publication_is_locked()}

    // Static OS adapters may renew an unchanged local observation before lapse.
    // This is separate from every already captured flow deadline.
    fn refresh_using(&self,read:impl FnOnce()->Result<InstalledInputs,Error>)->Result<Lease,Error>{self.refresh_mode(read,false)}
    fn refresh_mode(&self,read:impl FnOnce()->Result<InstalledInputs,Error>,reuse:bool)->Result<Lease,Error>{
        self.refresh_loaded(|_|read().map(LoadedInstalled::fresh),reuse)
    }
    pub(super) fn candidate(&self)->Result<CurrentCandidate,Error>{
        if !self.available(){return Err(Error::Unavailable);}
        let state=self.state.try_read().map_err(|_|Error::Busy)?;
        let entry=state.current.as_ref().ok_or(Error::Unavailable)?;
        let observation=entry.inputs.verified().observation().map_err(|_|Error::Expired)?;
        let value=CurrentCandidate{owner:self.id,entry:entry.clone(),revocation:self.revocation.load(Ordering::Acquire),observation};
        if entry.revocation!=value.revocation{return Err(Error::Stale);}value.check()?;Ok(value)
    }
    pub(super) fn with_source_candidate<T,E>(&self,candidate:&CurrentCandidate,operation:impl FnOnce()->Result<T,E>)->Result<T,Fenced<E>>{
        if !self.available(){return Err(Fenced::Authority(Error::Unavailable));}
        let state=self.state.try_read().map_err(|_|Fenced::Authority(Error::Busy))?;
        let entry=state.current.as_ref().ok_or(Fenced::Authority(Error::Unavailable))?;
        let observation=entry.inputs.verified().observation().map_err(|_|Fenced::Authority(Error::Expired))?;
        if candidate.owner!=self.id||candidate.revocation!=self.revocation.load(Ordering::Acquire)||!Arc::ptr_eq(entry,&candidate.entry)
            ||!Arc::ptr_eq(&observation,&candidate.observation){return Err(Fenced::Authority(Error::Stale));}
        candidate.check().map_err(Fenced::Authority)?;
        let result=operation();
        let guarded=candidate.check();
        if !self.available()||candidate.revocation!=self.revocation.load(Ordering::Acquire){return Err(Fenced::Authority(Error::Stale));}
        let value=result.map_err(Fenced::Operation)?;guarded.map_err(Fenced::Authority)?;Ok(value)
    }
    fn refresh_loaded(&self,read:impl FnOnce(Option<&CurrentCandidate>)->Result<LoadedInstalled,Error>,reuse:bool)->Result<Lease,Error>{
        if self.faulted.load(Ordering::Acquire){return Err(Error::Unavailable);}
        let _refresh=match self.refresh.try_lock(){Ok(lock)=>lock,Err(TryLockError::WouldBlock)=>return Err(Error::Busy),Err(_)=>{self.replies.close();self.admission.store(0,Ordering::Release);return Err(Error::Unavailable)}};
        let stamp=self.revocation.load(Ordering::Acquire);
        // Drop the read guard before opening Store. The disk guard is retained
        // through the later write fence, preserving Store -> Lifecycle order.
        let candidate=match self.candidate(){Ok(value)=>Some(value),Err(_)=>{self.replies.close();None}};
        let _publishing=self.publishing()?;
        let input=read(candidate.as_ref());
        if input.is_err(){self.replies.close();self.admission.store(0,Ordering::Release);}
        let mut state=self.state.write().map_err(|_|{self.replies.close();self.admission.store(0,Ordering::Release);Error::Unavailable})?;
        let result=(||{
            if self.faulted.load(Ordering::Acquire)||self.revocation.load(Ordering::Acquire)!=stamp{return Err(Error::Stale);}
            let LoadedInstalled{inputs:mut input,historical}=input?;
            input.check_publication().map_err(|_|Error::Source)?;
            if let Some(previous)=historical.as_ref(){
                if previous.owner!=self.id||previous.revocation!=stamp||state.current.as_ref().is_none_or(|entry|!Arc::ptr_eq(entry,&previous.entry))
                    ||!Arc::ptr_eq(&previous.observation,&previous.entry.inputs.verified().observation().map_err(|_|Error::Expired)?){return Err(Error::Stale);}
                previous.check()?;
            }
            input.verified().remaining_at(Instant::now(),Timestamp::now()).map_err(|_|Error::Expired)?;
            let floors=Floors::new(&input);
            if state.revoked_generation.is_some_and(|generation|floors.generation()<=generation){return Err(Error::Rollback);}
            if let Some(old)=&state.floors{old.admits(&floors).map_err(Error::from)?;}
            if reuse{
                if let Some(old)=state.current.as_ref(){
                    let previous=old.inputs.verified();let fresh=input.verified();
                    let enough=previous.remaining_at(Instant::now(),Timestamp::now()).is_ok();
                    if old.revocation==stamp&&enough
                        &&old.inputs.source_digest()==input.source_digest()
                        &&previous.authority_digest()==fresh.authority_digest()
                        &&previous.policy_digest()==fresh.policy_digest()&&previous.catalog_digest()==fresh.catalog_digest(){
                        let renewal=previous.prepare_observation(fresh).map_err(|_|Error::Expired)?;
                        self.replies.installed_renewed(&input,renewal,||{
                            input.check_publication().map_err(|_|Error::Source)?;
                            if let Some(previous)=&historical{previous.check()?;}Ok(())
                        })?;
                        return Ok(Lease{owner:self.id,entry:old.clone()});
                    }
                }
            }
            let epoch=state.epoch.checked_add(1).ok_or(Error::Exhausted)?;
            let publication_lock=input.take_publication_lock();
            if let Some(lock)=&publication_lock{lock.check().map_err(|_|Error::Source)?;}
            if let Some(previous)=&historical{self.replies.installed_historical(&input,||{
                if let Some(lock)=&publication_lock{lock.check().map_err(|_|Error::Source)?;}previous.check()
            })?;}
            else{self.replies.installed_checked(&input,||{
                if let Some(lock)=&publication_lock{lock.check().map_err(|_|Error::Source)?;}Ok(())
            })?;}
            if let Some(lock)=&publication_lock{lock.check().map_err(|_|Error::Source)?;}
            // Consume the proof before constructing the Entry; no chain of
            // previous entries is retained by a newly published observation.
            drop(historical);
            let entry=Arc::new(Entry{inputs:input,epoch,revocation:stamp});
            self.admission.store(epoch,Ordering::Release);
            state.epoch=epoch;state.floors=Some(floors);state.current=Some(entry.clone());
            drop(publication_lock);Ok(Lease{owner:self.id,entry})
        })();
        if result.is_err(){
            self.replies.close();self.admission.store(0,Ordering::Release);
            state.current=None;
            if let Some(epoch)=state.epoch.checked_add(1){state.epoch=epoch;}else{self.faulted.store(true,Ordering::Release);}
        }
        result
    }

    /// Authenticated revocation is sticky at the held authorization generation.
    /// An in-flight older load cannot restore it. Wait for admitted callbacks;
    /// bytes already written by one cannot be retracted. Without a known floor,
    /// close this instance permanently; do not guess which generation to burn.
    pub(crate) fn revoke(&self)->Result<(),Error>{
        self.replies.close();self.admission.store(0,Ordering::Release);
        let _publishing=self.publishing()?;
        self.revocation.fetch_update(Ordering::AcqRel,Ordering::Acquire,|n|n.checked_add(1)).map_err(|_|{self.faulted.store(true,Ordering::Release);Error::Exhausted})?;
        let mut state=self.state.write().map_err(|_|Error::Unavailable)?;
        state.current=None;state.epoch=state.epoch.checked_add(1).ok_or(Error::Exhausted)?;
        if let Some(generation)=state.floors.as_ref().map(|floor|floor.generation()){
            state.revoked_generation=Some(state.revoked_generation.map_or(generation,|old|old.max(generation)));
        }else{self.faulted.store(true,Ordering::Release);}
        Ok(())
    }

    pub(super) fn close_replies(&self){self.replies.close();}
    pub(super) fn online_continuity(&self,proof:&super::policy::OnlineContinuity)->Result<(),Error>{self.replies.online(proof)}
    /// Called only inside Owner's current send fence. It prepares continuity,
    /// not a response lifetime; the transport activates that phase after flush.
    pub(super) fn prepare_reply_under_fence(&self,lease:&Lease)->Result<ReplyWatch,Error>{
        self.admitted_remaining(lease)?;self.replies.watch(lease)
    }
    /// Existing ingress may finish buffering during an unchanged observation.
    /// This check cannot replace with_current at connect/send/final flush.
    pub(super) fn admitted_remaining(&self,lease:&Lease)->Result<std::time::Duration,Error>{
        if self.faulted.load(Ordering::Acquire)||self.refresh.is_poisoned()||self.state.is_poisoned()||lease.owner!=self.id
            ||self.admission.load(Ordering::Acquire)!=lease.entry.epoch||self.revocation.load(Ordering::Acquire)!=lease.entry.revocation{return Err(Error::Stale);}
        let left=lease.inputs().remaining_at(Instant::now(),Timestamp::now()).map_err(|_|Error::Expired)?;
        if self.admission.load(Ordering::Acquire)!=lease.entry.epoch||self.revocation.load(Ordering::Acquire)!=lease.entry.revocation{return Err(Error::Stale);}Ok(left)
    }

    /// A read-only recording fence for the exact original reply. Date-only
    /// compatible renewal may replace the current entry; withdrawal cannot
    /// restore a closed watch. No request deadline/Context/Permit is supplied.
    /// Acquire Store.lock before entering, never from inside this callback.
    /// Do not connect/send or recursively refresh/revoke from the callback.
    pub(super) fn with_reply_observation<T,E>(&self,lease:&Lease,watch:&ReplyWatch,operation:impl FnOnce()->Result<T,E>)->Result<T,Fenced<E>>{
        if !self.available(){return Err(Fenced::Authority(Error::Unavailable));}
        let state=self.state.try_read().map_err(|_|Fenced::Authority(Error::Unavailable))?;
        if !self.available()||lease.owner!=self.id||!watch.belongs_to(&self.replies,lease){return Err(Fenced::Authority(Error::Stale));}
        let entry=state.current.as_ref().ok_or(Fenced::Authority(Error::Unavailable))?;
        let old=lease.inputs();let current=entry.inputs.verified();
        if entry.revocation!=lease.entry.revocation||entry.revocation!=self.revocation.load(Ordering::Acquire)
            ||entry.inputs.source_digest()!=lease.entry.inputs.source_digest()
            ||old.authority_digest()!=current.authority_digest()||old.reply_decision_digest()!=current.reply_decision_digest(){return Err(Fenced::Authority(Error::Stale));}
        let before=Floors::new(&lease.entry.inputs);let after=Floors::new(&entry.inputs);
        before.admits(&after).map_err(|e|Fenced::Authority(Error::from(e)))?;
        watch.remaining().map_err(Fenced::Authority)?;
        let result=operation();let guarded=watch.remaining();
        let value=result.map_err(Fenced::Operation)?;guarded.map_err(Fenced::Authority)?;Ok(value)
    }

    pub(crate) fn current(&self)->Result<Lease,Error>{
        self.current_with_clock(Timestamp::now)
    }
    fn current_with_clock(&self,wall_now:impl FnOnce()->Timestamp)->Result<Lease,Error>{
        if !self.available(){return Err(Error::Unavailable);}
        let state=self.state.try_read().map_err(|_|Error::Unavailable)?;
        if !self.available(){return Err(Error::Unavailable);}
        let entry=state.current.as_ref().ok_or(Error::Unavailable)?;
        if entry.revocation!=self.revocation.load(Ordering::Acquire){return Err(Error::Stale);}
        entry.inputs.verified().remaining_at(Instant::now(),wall_now()).map_err(|_|Error::Expired)?;
        Ok(Lease{owner:self.id,entry:entry.clone()})
    }

    /// Lock order: configuration read fence, then transfer Authority fence.
    /// Never wait for Store.lock from this callback: refresh holds that disk
    /// lock while acquiring the configuration write fence. Never refresh/revoke
    /// recursively. Every IO timeout must fit this absolute
    /// deadline and the current local observation, including before each write
    /// and flush after a suspension. Hold through final TLS flush, release before
    /// response streaming. The entry check alone cannot police a custom callback.
    pub(crate) fn with_current<T,E>(&self,lease:&Lease,operation:impl FnOnce(&VerifiedInputs,Instant)->Result<T,E>)->Result<T,Fenced<E>>{
        self.with_current_clock(lease,Timestamp::now,operation)
    }
    fn with_current_clock<T,E>(&self,lease:&Lease,wall_now:impl FnOnce()->Timestamp,operation:impl FnOnce(&VerifiedInputs,Instant)->Result<T,E>)->Result<T,Fenced<E>>{
        if !self.available(){return Err(Fenced::Authority(Error::Unavailable));}
        let state=self.state.try_read().map_err(|_|Fenced::Authority(Error::Unavailable))?;
        if !self.available(){return Err(Fenced::Authority(Error::Unavailable));}
        let entry=state.current.as_ref().ok_or(Fenced::Authority(Error::Unavailable))?;
        if lease.owner!=self.id||!Arc::ptr_eq(&lease.entry,entry)||entry.revocation!=self.revocation.load(Ordering::Acquire){return Err(Fenced::Authority(Error::Stale));}
        let deadline=lease.deadline();
        lease.inputs().remaining_at(Instant::now(),wall_now()).map_err(|_|Fenced::Authority(Error::Expired))?;
        operation(lease.inputs(),deadline).map_err(Fenced::Operation)
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    use super::super::policy::tests::{installed,decoded,signed,expired,wall_expired};
    use std::{sync::mpsc,time::Duration};
    use serde_json::json;

    #[cfg(unix)]
    fn short_store()->(tempfile::TempDir,crate::State,crate::browser_cache::Pin){
        let(root,mut state,pin)=super::super::policy::installed::tests::fixture();let now=Timestamp::now();
        for envelope in [&mut state.shadow_policy,&mut state.detection.envelope]{
            let mut value=decoded(envelope.as_ref().unwrap());value["issued_at"]=json!(now-time::Duration::seconds(1));
            value["expires_at"]=json!(now+time::Duration::seconds(2));*envelope=Some(signed(&value));
        }
        crate::Store::open(&root.path().join("state")).unwrap().save(&state).unwrap();(root,state,pin)
    }
    #[cfg(unix)]
    fn observe_store(gate:&Lifecycle,root:&std::path::Path)->Result<Lease,Error>{
        gate.refresh_loaded(|candidate|super::super::policy::installed::fixture_load(root,candidate).map_err(|_|Error::Source),true)
    }
    #[cfg(unix)]
    #[test]
    fn proxy_lifecycle_installed_current_survives_real_network_expiry_but_not_retirement(){
        let(root,state,pin)=short_store();let gate=Lifecycle::new().unwrap();let old=observe_store(&gate,root.path()).unwrap();
        let verified_at=super::super::policy::tests::receipt_verified_at(old.inputs());
        std::thread::sleep(Duration::from_millis(2100));
        assert!(VerifiedInputs::authenticate(&state,&pin).is_err(),"new admission must observe real expiry");
        let next=observe_store(&gate,root.path()).unwrap();assert_eq!(old.authority_digest(),next.authority_digest());
        assert!(super::super::policy::tests::same_receipt(old.inputs(),next.inputs()));
        assert_eq!(super::super::policy::tests::receipt_verified_at(next.inputs()),verified_at);
        assert!(gate.with_current(&old,|_,_|Ok::<_,()>(())).is_ok());
        let mut newer=crate::Store::open(&root.path().join("state")).unwrap().load().unwrap();
        revise(&mut newer,true,|value|{value["issued_at"]=json!(Timestamp::now());value["expires_at"]=json!(Timestamp::now()+time::Duration::minutes(10));});
        crate::Store::open(&root.path().join("state")).unwrap().save(&newer).unwrap();
        let partial=observe_store(&gate,root.path()).unwrap();
        assert!(super::super::policy::tests::same_catalogue_receipt(next.inputs(),partial.inputs()));
        assert_eq!(super::super::policy::tests::receipt_verified_at(partial.inputs()),verified_at);
        gate.revoke().unwrap();
        assert!(observe_store(&gate,root.path()).is_err());
        assert!(observe_store(&Lifecycle::new().unwrap(),root.path()).is_err(),"restart cannot reconstruct an expired receipt");
    }
    #[cfg(unix)]
    #[test]
    fn proxy_lifecycle_installed_historical_signature_and_floor_tampering_are_refused(){
        let(root,_,_)=short_store();let gate=Lifecycle::new().unwrap();observe_store(&gate,root.path()).unwrap();
        let candidate=gate.candidate().unwrap();let original=crate::Store::open(&root.path().join("state")).unwrap().load().unwrap();
        std::thread::sleep(Duration::from_millis(2100));
        for mode in 0..4{
            let mut changed:crate::State=serde_json::from_value(serde_json::to_value(&original).unwrap()).unwrap();
            match mode{0=>changed.shadow_policy.as_mut().unwrap().signature.clear(),1=>changed.detection.envelope.as_mut().unwrap().signature.clear(),
                2=>changed.proxy_authority_floor=None,_=>changed.authorization_generation+=1}
            crate::Store::open(&root.path().join("state")).unwrap().save(&changed).unwrap();
            assert!(super::super::policy::installed::fixture_load(root.path(),Some(&candidate)).is_err());
        }
        assert!(observe_store(&gate,root.path()).is_err());
        crate::Store::open(&root.path().join("state")).unwrap().save(&original).unwrap();
        assert!(observe_store(&gate,root.path()).is_err(),"withdrawn receipt cannot return through restored bytes");
    }
    #[cfg(unix)]
    #[test]
    fn proxy_lifecycle_installed_historical_load_cannot_hide_an_expired_old_observation(){
        let(root,_,_)=super::super::policy::installed::tests::fixture();let gate=Lifecycle::new().unwrap();
        let loaded=super::super::policy::installed::fixture_load(root.path(),None).unwrap();
        let(input,clock)=super::super::policy::tests::with_continuous(loaded.inputs,1,Duration::from_secs(90));
        gate.fixture_observe(||Ok(input)).unwrap();
        assert!(gate.refresh_loaded(|candidate|{
            let loaded=super::super::policy::installed::fixture_load(root.path(),candidate).map_err(|_|Error::Source)?;
            assert!(loaded.historical.is_some());clock.set(90_000_000_001);Ok(loaded)
        },true).is_err());assert!(gate.current().is_err());
    }
    #[cfg(unix)]
    #[test]
    fn proxy_lifecycle_installed_historical_candidate_must_still_be_current_at_publication(){
        let(root,_,_)=super::super::policy::installed::tests::fixture();let gate=Lifecycle::new().unwrap();observe_store(&gate,root.path()).unwrap();
        let previous=gate.candidate().unwrap();
        // A fresh, identical republication is a different Entry. A retained
        // candidate cannot select its own publication just by retaining bytes.
        gate.refresh_loaded(|_|super::super::policy::installed::fixture_load(root.path(),None).map_err(|_|Error::Source),false).unwrap();
        assert!(gate.with_source_candidate(&previous,||Ok::<_,()>(())).is_err());
        assert!(gate.refresh_loaded(|_|super::super::policy::installed::fixture_load(root.path(),Some(&previous)).map_err(|_|Error::Source),true).is_err());
        assert!(gate.current().is_err());
    }
    #[cfg(unix)]
    #[test]
    fn proxy_lifecycle_installed_observation_refresh_does_not_retain_old_entries(){
        let(root,_,_)=super::super::policy::installed::tests::fixture();let gate=Lifecycle::new().unwrap();
        let lease=observe_store(&gate,root.path()).unwrap();let previous=Arc::downgrade(&lease.entry);drop(lease);
        for _ in 0..8{observe_store(&gate,root.path()).unwrap();}
        gate.revoke().unwrap();assert!(previous.upgrade().is_none());
    }
    #[test]
    fn proxy_lifecycle_local_lapse_before_an_unobserved_watch_closes_the_old_epoch(){
        for failure in [false,true]{
            let(state,pin,gate,_,watch,clock)=reply_fixture();if failure{clock.fail(true);}else{clock.set(90_000_000_001);}
            let next=gate.fixture_observe(||super::super::policy::tests::installed_from(&state,&pin).map_err(|_|Error::Source)).unwrap();
            assert!(watch.remaining().is_err());
            let new_watch=gate.with_current(&next,|_,_|gate.prepare_reply_under_fence(&next)).unwrap();assert!(new_watch.remaining().is_ok());
            clock.fail(false);clock.set(1);assert!(watch.remaining().is_err());
        }
    }
    #[test]
    fn proxy_lifecycle_compatible_observation_contention_does_not_close_ingress(){
        let gate=Lifecycle::new().unwrap();let lease=gate.fixture_observe(||Ok(fresh())).unwrap();
        std::thread::scope(|scope|{
            let held=super::super::policy::tests::hold_observation(lease.inputs());let(started,ready)=mpsc::channel();let(finished,done)=mpsc::channel();
            let reference=&lease;let owner=&gate;
            let reader=scope.spawn(move||{started.send(()).unwrap();finished.send(owner.admitted_remaining(reference).is_ok()).unwrap();});
            ready.recv_timeout(Duration::from_secs(1)).unwrap();
            assert!(matches!(done.recv_timeout(Duration::from_millis(30)),Err(mpsc::RecvTimeoutError::Timeout)));
            drop(held);assert!(done.recv_timeout(Duration::from_secs(1)).unwrap());reader.join().unwrap();
        });assert!(gate.admitted_remaining(&lease).is_ok());
    }

    fn fresh()->InstalledInputs{installed(|_,_|{})}
    fn reply_fixture()->(crate::State,crate::browser_cache::Pin,Lifecycle,Lease,ReplyWatch,super::super::clock::FixtureClock){
        let(state,pin,_,_)=super::super::policy::tests::fixture();let gate=Lifecycle::new().unwrap();
        let(input,clock)=super::super::policy::tests::with_continuous(super::super::policy::tests::installed_from(&state,&pin).unwrap(),1,Duration::from_secs(210));
        let lease=gate.fixture_observe(||Ok(input)).unwrap();let watch=gate.with_current(&lease,|_,_|gate.prepare_reply_under_fence(&lease)).unwrap();
        (state,pin,gate,lease,watch,clock)
    }
    #[test]fn proxy_reply_unchanged_observation_preserves_existing_ingress_and_reply(){
        let(state,pin,gate,lease,watch,_)=reply_fixture();
        let next=gate.fixture_observe(||{
            assert!(gate.current().is_err());assert!(gate.admitted_remaining(&lease).is_ok());assert!(watch.remaining().is_ok());
            super::super::policy::tests::installed_from(&state,&pin).map_err(|_|Error::Source)
        }).unwrap();
        assert_eq!(lease.authority_digest(),next.authority_digest());assert!(watch.remaining().is_ok());
    }
    #[test]fn proxy_reply_modeled_root_windows_stay_separate_from_local_observation(){
        let(state,pin,gate,lease,watch,mut clock)=reply_fixture();
        let(capture,root_clock)=super::super::clock::Capture::fixture(1).unwrap();let(request,relay)=capture.root_flow().unwrap();
        let(second,second_clock)=super::super::clock::Capture::fixture(60_000_000_001).unwrap();let(_,second_relay)=second.root_flow().unwrap();
        for seconds in [60u64,120,180]{
            clock.set(seconds*1_000_000_000+1);root_clock.set(seconds*1_000_000_000+1);second_clock.set(seconds*1_000_000_000+1);
            let(input,next_clock)=super::super::policy::tests::with_continuous(super::super::policy::tests::installed_from(&state,&pin).unwrap(),seconds*1_000_000_000+1,Duration::from_secs(90));
            let next=gate.fixture_observe(||Ok(input)).unwrap();clock=next_clock;
            assert_eq!(lease.authority_digest(),next.authority_digest());assert!(watch.remaining().is_ok());
            assert!(request.remaining().is_err());assert_eq!(relay.remaining().unwrap(),Duration::from_secs(210-seconds));
        }
        clock.set(210_000_000_001);root_clock.set(210_000_000_001);second_clock.set(210_000_000_001);
        assert!(watch.remaining().is_ok(),"local observations still current");assert!(relay.remaining().is_err());
        assert_eq!(second_relay.remaining().unwrap(),Duration::from_secs(60));
        root_clock.set(1);assert!(relay.remaining().is_err(),"local renewal never reopens the original flow");
    }
    #[test]fn proxy_reply_online_metadata_does_not_extend_local_or_root_clocks(){
        let(mut state,pin,gate,_,watch,clock)=reply_fixture();clock.set(60_000_000_001);
        let(input,next_clock)=super::super::policy::tests::with_continuous(super::super::policy::tests::installed_from(&state,&pin).unwrap(),60_000_000_001,Duration::from_secs(90));
        gate.fixture_observe(||Ok(input)).unwrap();next_clock.set(100_000_000_001);let before=watch.remaining().unwrap();
        let(capture,root_clock)=super::super::clock::Capture::fixture(1).unwrap();let(_,relay)=capture.root_flow().unwrap();root_clock.set(100_000_000_001);
        for policy in [true,false]{revise(&mut state,policy,|v|{let issued:Timestamp=serde_json::from_value(v["issued_at"].clone()).unwrap();let expires:Timestamp=serde_json::from_value(v["expires_at"].clone()).unwrap();v["issued_at"]=json!(issued+time::Duration::seconds(1));v["expires_at"]=json!(expires+time::Duration::minutes(1));});}
        let proof=super::super::policy::online_continuity(&state).unwrap();gate.online_continuity(&proof).unwrap();assert_eq!(watch.remaining().unwrap(),before);
        assert_eq!(relay.remaining().unwrap(),Duration::from_secs(110));
        gate.fixture_observe(||super::super::policy::tests::installed_from(&state,&pin).map_err(|_|Error::Source)).unwrap();
        assert!(watch.remaining().is_ok());assert_eq!(relay.remaining().unwrap(),Duration::from_secs(110));
        root_clock.set(210_000_000_001);assert!(relay.remaining().is_err());root_clock.set(40_000_000_001);assert!(relay.remaining().is_err());
    }
    #[test]fn proxy_reply_fresh_shorter_refresh_preserves_continuity_but_old_issue_or_replay_does_not(){
        for policy in [true,false]{for mode in 0..3{
            let(mut state,pin,gate,_,watch,_)=reply_fixture();
            revise(&mut state,policy,|value|{
                let issued:Timestamp=serde_json::from_value(value["issued_at"].clone()).unwrap();
                let expires:Timestamp=serde_json::from_value(value["expires_at"].clone()).unwrap();
                value["issued_at"]=json!(issued+time::Duration::seconds(match mode{0=>1,1=>-1,_=>0}));
                value["expires_at"]=json!(expires-time::Duration::minutes(1));
            });
            let proof=super::super::policy::online_continuity(&state).unwrap();let observed=gate.online_continuity(&proof);
            if mode==0{
                observed.unwrap();assert!(watch.remaining().is_ok());
                gate.fixture_observe(||super::super::policy::tests::installed_from(&state,&pin).map_err(|_|Error::Source)).unwrap();
                assert!(watch.remaining().is_ok());
            }else{
                assert!(observed.is_err());assert!(watch.remaining().is_err());
                assert!(gate.fixture_observe(||super::super::policy::tests::installed_from(&state,&pin).map_err(|_|Error::Source)).is_err());
            }
        }}
    }
    #[test]fn proxy_reply_verified_decision_or_identity_change_cannot_preserve_a_reply(){
        for mode in 0..3{
            let(mut state,_,gate,_,watch,_)=reply_fixture();
            match mode{0=>revise(&mut state,true,|v|v["config"]["synthetic_change"]=serde_json::json!(true)),1=>state.credential.push_str("-changed"),_=>state.authorization_generation+=1}
            let proof=super::super::policy::online_continuity(&state).unwrap();assert!(gate.online_continuity(&proof).is_err());assert!(watch.remaining().is_err());
        }
    }

    #[test]fn proxy_reply_installed_poll_cannot_lower_a_newer_verified_online_floor(){
        let(mut state,pin,gate,_,watch,_)=reply_fixture();let old_policy=state.shadow_policy.clone();
        revise(&mut state,true,|v|{let issued:Timestamp=serde_json::from_value(v["issued_at"].clone()).unwrap();v["issued_at"]=serde_json::json!(issued+time::Duration::seconds(1));});
        let proof=super::super::policy::online_continuity(&state).unwrap();gate.online_continuity(&proof).unwrap();assert!(watch.remaining().is_ok());
        state.shadow_policy=old_policy;assert!(matches!(gate.fixture_observe(||super::super::policy::tests::installed_from(&state,&pin).map_err(|_|Error::Source)),Err(Error::Rollback)));
        assert!(gate.current().is_err());assert!(watch.remaining().is_err());
    }

    #[test]fn proxy_reply_source_failure_closes_before_waiting_for_an_existing_send_fence(){
        let(_,_,gate,lease,watch,_)=reply_fixture();
        std::thread::scope(|scope|{
            let(release,held)=mpsc::channel();let(entered,wait)=mpsc::channel();
            let gate_ref=&gate;let lease_ref=&lease;let sender=scope.spawn(move||gate_ref.with_current(lease_ref,|_,_|{entered.send(()).unwrap();held.recv_timeout(Duration::from_secs(3)).unwrap();Ok::<_,()>(())}));
            wait.recv_timeout(Duration::from_secs(2)).unwrap();
            let(read,observed)=mpsc::channel();let reader=scope.spawn(move||gate_ref.fixture_observe(||{read.send(()).unwrap();Err(Error::Source)}));
            observed.recv_timeout(Duration::from_secs(2)).unwrap();
            let until=Instant::now()+Duration::from_millis(300);while watch.remaining().is_ok()&&Instant::now()<until{std::thread::sleep(Duration::from_millis(1));}
            let closed_before_release=watch.remaining().is_err()&&gate.admitted_remaining(&lease).is_err();
            release.send(()).unwrap();sender.join().unwrap().unwrap();assert!(matches!(reader.join().unwrap(),Err(Error::Source)));assert!(closed_before_release);
        });
    }
    #[test]fn proxy_reply_source_error_or_panic_closes_before_future_publication(){
        for panic in [false,true]{let(state,pin,gate,_,watch,_)=reply_fixture();
            if panic{let result=std::panic::catch_unwind(std::panic::AssertUnwindSafe(||gate.fixture_observe(||panic!("synthetic source failure"))));assert!(result.is_err());}
            else{assert!(matches!(gate.fixture_observe(||Err(Error::Source)),Err(Error::Source)));}
            assert!(watch.remaining().is_err());let _=gate.fixture_observe(||super::super::policy::tests::installed_from(&state,&pin).map_err(|_|Error::Source));assert!(watch.remaining().is_err());
        }
    }

    #[test]
    fn proxy_lifecycle_continuous_expiry_before_publication_refuses_the_input(){
        let(input,clock)=super::super::policy::tests::with_continuous(fresh(),1_000_000_000,Duration::from_secs(30));
        clock.set(32_000_000_000);let gate=Lifecycle::new().unwrap();
        assert!(matches!(gate.refresh_using(||Ok(input)),Err(Error::Expired)));assert!(gate.current().is_err());
    }
    #[test]
    fn proxy_lifecycle_continuous_expiry_closes_current_and_old_fences_despite_utc_rollback(){
        let(input,clock)=super::super::policy::tests::with_continuous(fresh(),1_000_000_000,Duration::from_secs(30));
        let gate=Lifecycle::new().unwrap();let lease=gate.refresh_using(||Ok(input)).unwrap();clock.set(32_000_000_000);
        assert!(matches!(gate.current_with_clock(||Timestamp::now()-time::Duration::seconds(10)),Err(Error::Expired)));
        clock.set(1_000_000_001);let mut called=false;
        assert!(matches!(gate.with_current_clock(&lease,||Timestamp::now()-time::Duration::seconds(10),|_,_|{called=true;Ok::<_,()>(())}),Err(Fenced::Authority(Error::Expired))));
        assert!(!called);
    }
    #[test]
    fn proxy_lifecycle_identical_documents_cannot_reuse_a_continuously_expired_entry(){
        let(state,pin,_,_)=super::super::policy::tests::fixture();let gate=Lifecycle::new().unwrap();
        let(input,clock)=super::super::policy::tests::with_continuous(super::super::policy::tests::installed_from(&state,&pin).unwrap(),1_000_000_000,Duration::from_secs(30));
        let old=gate.fixture_observe(||Ok(input)).unwrap();clock.set(32_000_000_000);
        let next=gate.fixture_observe(||super::super::policy::tests::installed_from(&state,&pin).map_err(|_|Error::Source)).unwrap();
        assert_ne!(old.authority_digest(),next.authority_digest());assert!(gate.with_current(&old,|_,_|Ok::<_,()>(())).is_err());
        assert!(gate.with_current(&next,|_,_|Ok::<_,()>(())).is_ok());
    }
    #[test]
    fn proxy_lifecycle_io_mapping_only_shortens_the_original_policy_clocks(){
        let(input,clock)=super::super::policy::tests::with_continuous(fresh(),1_000_000_000,Duration::from_secs(30));
        let gate=Lifecycle::new().unwrap();let lease=gate.refresh_using(||Ok(input)).unwrap();clock.set(29_000_000_000);
        let io=lease.io_deadline().unwrap();assert!(io.monotonic()<=Instant::now()+Duration::from_secs(2));
        assert!(io.monotonic()<lease.deadline()-Duration::from_secs(20));assert_eq!(io.wall(),std::time::SystemTime::from(lease.wall_deadline()));
    }
    fn publish(gate:&Lifecycle)->Lease{gate.refresh_using(||Ok(fresh())).unwrap()}
    fn revise(state:&mut crate::State,policy:bool,edit:impl FnOnce(&mut serde_json::Value)){
        let envelope=if policy{&mut state.shadow_policy}else{&mut state.detection.envelope};
        let mut value=decoded(envelope.as_ref().unwrap());edit(&mut value);*envelope=Some(signed(&value));
    }
    fn denied(gate:&Lifecycle,lease:&Lease){
        let mut called=false;assert!(gate.with_current(lease,|_,_|{called=true;Ok::<_,()>(())}).is_err());assert!(!called);
    }
    #[test]
    fn proxy_lifecycle_starts_closed_and_publishes_only_its_current_lease(){
        let gate=Lifecycle::new().unwrap();assert!(gate.current().is_err());let lease=publish(&gate);
        assert_eq!(gate.current().unwrap().authority_digest(),lease.authority_digest());
        assert!(gate.with_current(&lease,|input,end|{assert_eq!(input.policy().revision,7);assert_eq!(end,lease.deadline());Ok::<_,()>(())}).is_ok());
        let other=Lifecycle::new().unwrap();publish(&other);denied(&other,&lease);
    }
    #[test]
    fn proxy_lifecycle_renewal_has_a_distinct_epoch_without_aliasing_revisions(){
        let gate=Lifecycle::new().unwrap();let old=publish(&gate);let new=publish(&gate);
        assert_ne!(old.authority_digest(),new.authority_digest());assert_ne!(old.entry.epoch,new.entry.epoch);
        assert_eq!(old.inputs().policy_content_digest(),new.inputs().policy_content_digest());
        assert_eq!(new.inputs().authorization_generation(),5);assert_eq!(new.inputs().policy().revision,7);denied(&gate,&old);
    }
    #[test]
    fn proxy_lifecycle_refuses_rollback_of_each_independent_floor(){
        for kind in 0..3{
            let gate=Lifecycle::new().unwrap();let old=publish(&gate);
            let input=installed(|state,_|match kind{
                0=>state.authorization_generation=4,
                1=>{state.shadow_revision=6;revise(state,true,|p|p["revision"]=json!(6));},
                _=>{state.detection.revision=2;revise(state,false,|c|c["revision"]=json!(2));},
            });
            assert!(matches!(gate.refresh_using(||Ok(input)),Err(Error::Rollback)));denied(&gate,&old);assert!(gate.current().is_err());
        }
    }
    #[test]
    fn proxy_lifecycle_refuses_same_revision_equivocation(){
        for catalog in [false,true]{
            let gate=Lifecycle::new().unwrap();let old=publish(&gate);
            let input=installed(|state,_|if catalog{
                use base64::{Engine,engine::general_purpose::STANDARD};
                let mut header=decoded(state.detection.envelope.as_ref().unwrap());
                let mut content:serde_json::Value=serde_json::from_slice(&STANDARD.decode(header["content"].as_str().unwrap()).unwrap()).unwrap();
                content["providers"][0]["label"]=json!("Changed synthetic");let raw=serde_json::to_vec(&content).unwrap();
                state.detection.content_hash=crate::sha256_hex(&raw);header["content_hash"]=json!(state.detection.content_hash);
                header["content"]=json!(STANDARD.encode(raw));state.detection.envelope=Some(signed(&header));
            }else{revise(state,true,|p|p["config"]["collection"]["enabled"]=json!(true));});
            assert!(matches!(gate.refresh_using(||Ok(input)),Err(Error::Equivocation)));denied(&gate,&old);
        }
    }
    #[test]
    fn proxy_lifecycle_identity_change_never_resets_held_floors(){
        let gate=Lifecycle::new().unwrap();let old=publish(&gate);
        let input=installed(|_,pin|pin.installation="33333333-3333-4333-8333-333333333333".into());
        assert!(matches!(gate.refresh_using(||Ok(input)),Err(Error::IdentityChanged)));denied(&gate,&old);
        let older=installed(|s,_|s.authorization_generation=4);
        assert!(matches!(gate.refresh_using(||Ok(older)),Err(Error::Rollback)));
    }
    #[test]
    fn proxy_lifecycle_failed_refresh_closes_without_forgetting_floors(){
        let gate=Lifecycle::new().unwrap();let old=publish(&gate);
        assert!(matches!(gate.refresh_using(||Err(Error::Source)),Err(Error::Source)));denied(&gate,&old);
        let lower=installed(|s,_|s.authorization_generation=4);
        assert!(matches!(gate.refresh_using(||Ok(lower)),Err(Error::Rollback)));
        let current=publish(&gate);assert_ne!(old.authority_digest(),current.authority_digest());denied(&gate,&old);
    }
    #[test]
    fn proxy_lifecycle_revocation_rejects_late_load_and_same_generation(){
        let gate=Arc::new(Lifecycle::new().unwrap());let old=publish(&gate);
        let (entered_rx,entered)=mpsc::channel();let (release,release_rx)=mpsc::channel();
        let worker_gate=gate.clone();let worker=std::thread::spawn(move||worker_gate.refresh_using(||{
            entered_rx.send(()).unwrap();release_rx.recv_timeout(Duration::from_secs(2)).map_err(|_|Error::Source)?;Ok(fresh())
        }));
        entered.recv_timeout(Duration::from_secs(2)).unwrap();gate.revoke().unwrap();release.send(()).unwrap();
        assert!(matches!(worker.join().unwrap(),Err(Error::Stale)));denied(&gate,&old);
        assert!(matches!(gate.refresh_using(||Ok(fresh())),Err(Error::Rollback)));
        let newer=installed(|s,_|s.authorization_generation=6);assert!(gate.refresh_using(||Ok(newer)).is_ok());
    }
    #[test]
    fn proxy_lifecycle_waiting_publisher_stops_new_admissions(){
        let gate=Arc::new(Lifecycle::new().unwrap());let old=publish(&gate);
        let (entered_tx,entered_rx)=mpsc::channel();let (release,release_rx)=mpsc::channel();let active=gate.clone();let held=old.clone();
        let reader=std::thread::spawn(move||active.with_current(&held,|_,_|{entered_tx.send(()).unwrap();release_rx.recv_timeout(Duration::from_secs(2)).unwrap();Ok::<_,()>(())}));
        entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        let (writing_tx,writing_rx)=mpsc::channel();let writer_gate=gate.clone();
        let writer=std::thread::spawn(move||writer_gate.refresh_using(||{writing_tx.send(()).unwrap();Ok(fresh())}));
        writing_rx.recv_timeout(Duration::from_secs(2)).unwrap();denied(&gate,&old);assert!(!writer.is_finished());
        release.send(()).unwrap();assert!(reader.join().unwrap().is_ok());assert!(writer.join().unwrap().is_ok());denied(&gate,&old);
    }
    #[test]
    fn proxy_lifecycle_expiry_and_poison_cannot_leave_admission_open(){
        let gate=Lifecycle::new().unwrap();let old=publish(&gate);
        assert!(matches!(gate.refresh_using(||Ok(expired(fresh()))),Err(Error::Expired)));denied(&gate,&old);
        let lease=publish(&gate);
        let panic=std::panic::catch_unwind(std::panic::AssertUnwindSafe(||gate.refresh_using(||panic!("synthetic source panic"))));
        assert!(panic.is_err());assert!(gate.faulted.load(Ordering::Acquire));assert!(gate.current().is_err());denied(&gate,&lease);
    }
    #[test]
    fn proxy_lifecycle_fences_the_actual_custody_write(){
        use super::super::custody::{Authority,Context,Decision,Request,Scope};
        let gate=Lifecycle::new().unwrap();let old=publish(&gate);let core=Authority::new().unwrap();
        let context=|l:&Lease|Context::new(l.authority_digest(),l.inputs().policy_digest(),l.inputs().catalog_digest(),"uid:1000".into(),[4;32],[5;32],l.inputs().authorization_generation(),l.inputs().policy().revision).unwrap();
        let scope=Scope::new(["ai.example.invalid".into()]).unwrap();let wire=b"POST /send HTTP/1.1\r\nHost: ai.example.invalid\r\nContent-Length: 2\r\n\r\n{}";
        let first=core.publish(context(&old),old.deadline()).unwrap();
        let permit=first.inspect(Request::parse(&scope,"ai.example.invalid",wire.to_vec()).unwrap(),old.deadline(),|_|Ok(Decision::Allow)).unwrap().decide(first.context(),Instant::now(),false).unwrap();
        let current=publish(&gate);let mut bytes=Vec::new();
        let result=gate.with_current(&old,|_,_|core.with_permit(permit,|permit,ctx|permit.forward(ctx,Instant::now(),&mut bytes)));
        assert!(result.is_err());assert!(bytes.is_empty());
        let fresh=core.publish(context(&current),current.deadline()).unwrap();
        let permit=fresh.inspect(Request::parse(&scope,"ai.example.invalid",wire.to_vec()).unwrap(),current.deadline(),|_|Ok(Decision::Allow)).unwrap().decide(fresh.context(),Instant::now(),false).unwrap();
        assert!(gate.with_current(&current,|_,_|core.with_permit(permit,|permit,ctx|permit.forward(ctx,Instant::now(),&mut bytes))).is_ok());
        assert_eq!(bytes,wire);
    }
    #[test]
    fn proxy_lifecycle_higher_revision_never_rolls_back_signed_issue_time(){
        for catalog in [false,true]{
            let gate=Lifecycle::new().unwrap();let old=publish(&gate);
            let earlier=if catalog{old.inputs().catalog().header.issued_at}else{old.inputs().policy().issued_at}-time::Duration::seconds(1);
            let input=installed(|state,_|if catalog{
                state.detection.revision=4;revise(state,false,|c|{c["revision"]=json!(4);c["issued_at"]=json!(earlier);});
            }else{state.shadow_revision=8;revise(state,true,|p|{p["revision"]=json!(8);p["issued_at"]=json!(earlier);});});
            assert!(matches!(gate.refresh_using(||Ok(input)),Err(Error::Rollback)));denied(&gate,&old);
        }
    }
    #[test]
    fn proxy_lifecycle_revocation_before_first_publication_never_reopens(){
        let gate=Arc::new(Lifecycle::new().unwrap());
        let (entered_tx,entered_rx)=mpsc::channel();let (release,release_rx)=mpsc::channel();let worker_gate=gate.clone();
        let worker=std::thread::spawn(move||worker_gate.refresh_using(||{
            entered_tx.send(()).unwrap();release_rx.recv_timeout(Duration::from_secs(2)).map_err(|_|Error::Source)?;Ok(fresh())
        }));
        entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();gate.revoke().unwrap();release.send(()).unwrap();
        assert!(matches!(worker.join().unwrap(),Err(Error::Stale)));
        let mut called=false;assert!(gate.refresh_using(||{called=true;Ok(fresh())}).is_err());assert!(!called);
        assert!(gate.current().is_err());
    }
    #[test]
    fn proxy_lifecycle_accepts_signed_expiry_renewal_at_the_same_issue_time(){
        for catalog in [false,true]{
            let gate=Lifecycle::new().unwrap();let old=publish(&gate);
            let (issue,expiry)=if catalog{let c=&old.inputs().catalog().header;(c.issued_at,c.expires_at+time::Duration::hours(1))}
                else{let p=old.inputs().policy();(p.issued_at,p.expires_at+time::Duration::minutes(1))};
            let input=installed(|state,_|revise(state,!catalog,|value|{value["issued_at"]=json!(issue);value["expires_at"]=json!(expiry);}));
            assert_eq!(input.verified().policy_content_digest(),old.inputs().policy_content_digest());
            assert_eq!(input.verified().catalog_content_digest(),old.inputs().catalog_content_digest());
            let new=gate.refresh_using(||Ok(input)).expect("valid signed renewal must be admitted");
            assert_ne!(new.authority_digest(),old.authority_digest());denied(&gate,&old);
            let earlier_expiry=expiry-if catalog{time::Duration::hours(1)}else{time::Duration::minutes(1)};
            let rollback=installed(|state,_|revise(state,!catalog,|value|{value["issued_at"]=json!(issue);value["expires_at"]=json!(earlier_expiry);}));
            assert!(matches!(gate.refresh_using(||Ok(rollback)),Err(Error::Rollback)));denied(&gate,&new);
        }
    }
    #[test]
    fn proxy_lifecycle_wall_expiry_closes_publication_and_admission(){
        for catalog in [false,true]{
            let gate=Lifecycle::new().unwrap();let input=wall_expired(catalog);
            assert!(Instant::now()<input.verified().deadline());
            assert!(matches!(gate.refresh_using(||Ok(input)),Err(Error::Expired)));assert!(gate.current().is_err());
        }
        let gate=Lifecycle::new().unwrap();let lease=publish(&gate);let cap=lease.wall_deadline();
        assert!(cap<=Timestamp::now()+time::Duration::seconds(90));assert!(Instant::now()<lease.deadline());
        let io=lease.io_deadline().unwrap();
        #[cfg(not(target_os="macos"))]
        assert_eq!(io.monotonic(),lease.deadline());
        #[cfg(target_os="macos")]
        assert!(io.monotonic()<=lease.deadline());
        assert_eq!(io.wall(),std::time::SystemTime::from(cap));
        assert!(matches!(gate.current_with_clock(||cap),Err(Error::Expired)));
        let mut called=false;
        assert!(matches!(gate.with_current_clock(&lease,||cap,|_,_|{called=true;Ok::<_,()>(())}),Err(Fenced::Authority(Error::Expired))));
        assert!(!called);assert_eq!(lease.wall_deadline(),cap);
    }
    #[test]
    fn proxy_lifecycle_publication_keeps_the_disk_guard_out_of_the_lease(){
        let file=tempfile::NamedTempFile::new().unwrap();let lock=file.reopen().unwrap();let observer=file.reopen().unwrap();
        fs2::FileExt::try_lock_exclusive(&lock).unwrap();assert!(fs2::FileExt::try_lock_exclusive(&observer).is_err());
        let input=super::super::policy::tests::with_publication_lock(fresh(),lock);let gate=Lifecycle::new().unwrap();
        let lease=gate.refresh_using(||Ok(input)).unwrap();fs2::FileExt::try_lock_exclusive(&observer).unwrap();
        assert!(gate.with_current(&lease,|_,_|Ok::<_,()>(())).is_ok());assert_eq!(gate.current().unwrap().authority_digest(),lease.authority_digest());
    }

    #[test]
    fn proxy_lifecycle_observation_renews_local_clock_and_releases_new_disk_guard(){
        let (state,pin,_,_)=super::super::policy::tests::fixture();let gate=Lifecycle::new().unwrap();
        let read=||super::super::policy::tests::installed_from(&state,&pin).map_err(|_|Error::Source);
        let first=gate.fixture_observe(read).unwrap();let deadline=first.deadline();let wall=first.wall_deadline();let file=tempfile::NamedTempFile::new().unwrap();
        for _ in 0..3{
            let lock=file.reopen().unwrap();fs2::FileExt::try_lock_exclusive(&lock).unwrap();
            let next=gate.fixture_observe(||Ok(super::super::policy::tests::with_publication_lock(read()?,lock))).unwrap();
            assert_eq!(first.authority_digest(),next.authority_digest());assert!(next.deadline()>=deadline);assert!(next.wall_deadline()>=wall);
            let observer=file.reopen().unwrap();fs2::FileExt::try_lock_exclusive(&observer).unwrap();
        }
        assert!(gate.with_current(&first,|_,_|Ok::<_,()>(())).is_ok());
    }
    #[test]
    fn proxy_lifecycle_observation_renews_near_expiry_but_replaces_changed_documents(){
        for short in [false,true]{
            let (mut state,pin,_,_)=super::super::policy::tests::fixture();let gate=Lifecycle::new().unwrap();
            let first=gate.fixture_observe(||{let input=super::super::policy::tests::installed_from(&state,&pin).unwrap();Ok(if short{super::super::policy::tests::near_expiry(input)}else{input})}).unwrap();
            if !short{revise(&mut state,true,|value|{let end=Timestamp::parse_rfc3339(value["expires_at"].as_str().unwrap()).unwrap()+time::Duration::seconds(1);value["expires_at"]=json!(end.to_rfc3339());});}
            let next=gate.fixture_observe(||super::super::policy::tests::installed_from(&state,&pin).map_err(|_|Error::Source)).unwrap();
            if short{assert_eq!(next.authority_digest(),first.authority_digest());assert!(gate.with_current(&first,|_,_|Ok::<_,()>(())).is_ok());}
            else{assert_ne!(next.authority_digest(),first.authority_digest());denied(&gate,&first);}
            assert!(gate.with_current(&next,|_,_|Ok::<_,()>(())).is_ok());
        }
    }
    #[test]
    fn proxy_lifecycle_failed_observation_closes_without_forgetting_the_held_floor(){
        let (mut state,pin,_,_)=super::super::policy::tests::fixture();let gate=Lifecycle::new().unwrap();
        let first=gate.fixture_observe(||super::super::policy::tests::installed_from(&state,&pin).map_err(|_|Error::Source)).unwrap();
        assert!(matches!(gate.fixture_observe(||Err(Error::Source)),Err(Error::Source)));denied(&gate,&first);
        state.authorization_generation-=1;assert!(matches!(gate.fixture_observe(||super::super::policy::tests::installed_from(&state,&pin).map_err(|_|Error::Source)),Err(Error::Rollback)));
    }


    #[test]fn proxy_reply_observation_uses_the_original_watch_after_request_expiry(){
        let(state,pin,gate,lease,watch,clock)=reply_fixture();clock.set(32_000_000_001);
        let(capture,root_clock)=super::super::clock::Capture::fixture(1).unwrap();let(request,relay)=capture.root_flow().unwrap();root_clock.set(32_000_000_001);
        assert!(request.remaining().is_err());assert!(relay.remaining().is_ok());
        assert!(gate.with_current(&lease,|_,_|Ok::<_,()>(())).is_ok(),"configuration alone is not a new request permit");
        gate.with_reply_observation(&lease,&watch,||Ok::<_,()>(())).unwrap();
        gate.fixture_observe(||super::super::policy::tests::installed_from(&state,&pin).map_err(|_|Error::Source)).unwrap();
        gate.with_reply_observation(&lease,&watch,||Ok::<_,()>(())).unwrap();gate.revoke().unwrap();
        assert!(gate.with_reply_observation(&lease,&watch,||Ok::<_,()>(())).is_err());
    }
    #[test]fn proxy_reply_observation_rejects_foreign_watch_and_withdrawal_regrant(){
        let(state,pin,gate,lease,watch,_)=reply_fixture();let(_,_,other,foreign,other_watch,_)=reply_fixture();
        assert!(gate.with_reply_observation(&lease,&other_watch,||Ok::<_,()>(())).is_err());
        assert!(other.with_reply_observation(&foreign,&watch,||Ok::<_,()>(())).is_err());
        gate.revoke().unwrap();let mut next=state;next.authorization_generation+=1;
        gate.fixture_observe(||super::super::policy::tests::installed_from(&next,&pin).map_err(|_|Error::Source)).unwrap();
        assert!(gate.with_reply_observation(&lease,&watch,||Ok::<_,()>(())).is_err());
    }
    #[test]fn proxy_reply_observation_discards_a_value_that_expires_during_callback(){
        let(_,_,gate,lease,watch,clock)=reply_fixture();let called=std::cell::Cell::new(false);
        assert!(gate.with_reply_observation(&lease,&watch,||{called.set(true);clock.set(210_000_000_001);Ok::<_,()>(())}).is_err());assert!(called.get());
    }


    #[test]fn proxy_reply_observation_failed_callback_still_latches_expiry_before_rollback(){
        let(_,_,gate,lease,watch,clock)=reply_fixture();
        assert!(gate.with_reply_observation(&lease,&watch,||{clock.set(210_000_000_001);Err::<(),_>("sink error")}).is_err());
        clock.set(2);let called=std::cell::Cell::new(false);
        assert!(gate.with_reply_observation(&lease,&watch,||{called.set(true);Ok::<_,()>(())}).is_err());assert!(!called.get());
    }

}
