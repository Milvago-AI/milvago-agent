//! One installed configuration owner. Configuration alone is never OS/flow proof.
//! No listener, transfer Context or enforcement capability is created here.
use super::{lifecycle::{self,Lifecycle},policy::{self,VerifiedInputs,RefusalToken,RefusalOutcome},
    transport::{IoDeadline,SessionBudget,SessionSlot}};
use std::sync::{Mutex,TryLockError,atomic::{AtomicBool,AtomicU64,AtomicUsize,Ordering},mpsc::{self,SyncSender,Receiver,TryRecvError}};
use std::sync::{Arc,OnceLock};

const NOTICE_LIMIT:usize=16;
const IDENTITY_LIMIT:usize=16;
struct ServiceStop{flag:OnceLock<Arc<AtomicBool>>,stopped:AtomicBool}
impl ServiceStop{
    const fn new()->Self{Self{flag:OnceLock::new(),stopped:AtomicBool::new(false)}}
    fn bind(&self,flag:Arc<AtomicBool>)->Result<(),Error>{
        if self.requested(){return Err(Error::Closed);}
        if let Err(flag)=self.flag.set(flag){
            if self.flag.get().is_none_or(|old|!Arc::ptr_eq(old,&flag)){return Err(Error::Source);}
        }
        if self.requested(){return Err(Error::Closed);}Ok(())
    }
    fn requested(&self)->bool{
        if self.flag.get().is_some_and(|flag|flag.load(Ordering::Acquire)){self.stopped.store(true,Ordering::Release);}
        self.stopped.load(Ordering::Acquire)
    }
    fn ready(&self)->Result<(),Error>{
        if self.flag.get().is_none(){return Err(Error::Source);}
        if self.requested(){return Err(Error::Closed);}Ok(())
    }
    fn stop(&self){self.stopped.store(true,Ordering::Release);if let Some(flag)=self.flag.get(){flag.store(true,Ordering::Release);}}
}
static SERVICE_STOP:ServiceStop=ServiceStop::new();
pub(super) fn service_stopped()->bool{
    if SERVICE_STOP.requested(){return true;}
    #[cfg(any(target_os="macos",all(test,unix)))]
    {super::service::requested()}
    #[cfg(not(any(target_os="macos",all(test,unix))))]
    {false}
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) enum Error{Busy,Closed,Stale,Exhausted,Source,Capacity,AwaitingOnline,Refused,Gate(lifecycle::Error)}
impl std::fmt::Display for Error{fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{write!(f,"proxy configuration owner: {self:?}")}}
impl std::error::Error for Error{}
#[derive(Debug,PartialEq,Eq)]
pub(crate) enum Fenced<E>{Owner(Error),Operation(E)}

#[derive(Clone,Copy,PartialEq,Eq)]
struct Identity{digest:[u8;32],generation:u64}
impl Identity{
    fn state(state:&crate::State)->Self{Self{digest:policy::notice_identity(state),generation:state.authorization_generation}}
    fn lease(lease:&lifecycle::Lease)->Self{Self{digest:lease.inputs().refusal_identity(),generation:lease.inputs().authorization_generation()}}
}
#[derive(Clone,Copy)]
enum Notice{Online(Identity),Refused(Identity)}
struct Operations{
    receiver:Receiver<Notice>,online:Option<Identity>,refused:Vec<Identity>,
    last:Option<lifecycle::Lease>,pending:Option<RefusalToken>,
}
impl Operations{
    fn refused(&self,identity:Identity)->bool{self.refused.iter().any(|old|old.digest==identity.digest&&old.generation>=identity.generation)}
    fn record_refusal(&mut self,identity:Identity)->Result<(),Error>{
        if let Some(old)=self.refused.iter_mut().find(|old|old.digest==identity.digest){old.generation=old.generation.max(identity.generation);}
        else{if self.refused.len()==IDENTITY_LIMIT{return Err(Error::Exhausted);}self.refused.push(identity);}
        Ok(())
    }
}
/// The epoch invalidates old handles; the low bit temporarily closes admissions.
/// Routine unchanged observations close that bit without changing the epoch.
pub(crate) struct Owner{
    gate:Lifecycle,budget:SessionBudget,state:AtomicU64,faulted:AtomicBool,notifying:AtomicUsize,
    sender:SyncSender<Notice>,operations:Mutex<Operations>,
}
#[derive(Clone)]
pub(crate) struct Lease{configuration:lifecycle::Lease,epoch:u64}
impl Lease{
    pub(crate) fn inputs(&self)->&VerifiedInputs{self.configuration.inputs()}
    pub(crate) fn authority_digest(&self)->[u8;32]{policy::digest(b"milvago.proxy.owner-publication.v1",&[
        &self.configuration.authority_digest(),&self.epoch.to_be_bytes(),
    ])}
}
struct PanicClose<'a>(&'a Owner);
impl Drop for PanicClose<'_>{fn drop(&mut self){if std::thread::panicking(){self.0.fault();}}}
struct Notifying<'a>(&'a Owner);
impl Drop for Notifying<'_>{fn drop(&mut self){
    if std::thread::panicking(){self.0.fault();}
    self.0.notifying.fetch_sub(1,Ordering::Release);
}}

impl Owner{
    fn new(limit:usize)->Result<Self,Error>{
        let (sender,receiver)=mpsc::sync_channel(NOTICE_LIMIT);
        Ok(Self{gate:Lifecycle::new().map_err(Error::Gate)?,budget:SessionBudget::new(limit).map_err(|_|Error::Capacity)?,
            state:AtomicU64::new(1),faulted:AtomicBool::new(false),notifying:AtomicUsize::new(0),sender,
            operations:Mutex::new(Operations{receiver,online:None,refused:Vec::new(),last:None,pending:None})})
    }
    fn fault(&self){self.gate.close_replies();self.faulted.store(true,Ordering::Release);self.state.fetch_or(1,Ordering::AcqRel);}
    fn invalidate(&self){
        if self.state.fetch_update(Ordering::AcqRel,Ordering::Acquire,|old|old.checked_add(2).map(|n|n|1)).is_err(){self.fault();}
    }
    /// Called under existing Store locks too: no owner/configuration lock wait.
    /// Mark notification in progress before enqueue, then invalidate before
    /// releasing it. A suspended producer cannot leave an observer reopened.
    fn notify(&self,notice:Notice){self.notify_queued(notice,||{});}
    fn notify_queued(&self,notice:Notice,after_queue:impl FnOnce()){
        if self.notifying.fetch_update(Ordering::AcqRel,Ordering::Acquire,|n|n.checked_add(1)).is_err(){self.fault();return;}
        let _notifying=Notifying(self);
        // An unclassified notice never preserves a response. The actual
        // post-save production path below supplies verified continuity.
        self.gate.close_replies();
        if self.sender.try_send(notice).is_err(){self.fault();}
        after_queue();self.invalidate();
    }
    fn notify_verified_online(&self,state:&crate::State){
        if self.notifying.fetch_update(Ordering::AcqRel,Ordering::Acquire,|n|n.checked_add(1)).is_err(){self.fault();return;}
        let _notifying=Notifying(self);
        let continuity=(||->crate::Result<()>{
            let current=self.gate.candidate()?;
            let proof=policy::online_continuity_current(state,current.inputs().verified())?;
            self.gate.with_source_candidate(&current,||self.gate.online_continuity(&proof)).map_err(|_|"proxy online source changed")?;
            Ok(())
        })();
        if continuity.is_err(){self.gate.close_replies();}
        if self.sender.try_send(Notice::Online(Identity::state(state))).is_err(){self.fault();}
        self.invalidate();
    }
    fn available(&self)->Result<u64,Error>{
        if service_stopped()||self.faulted.load(Ordering::Acquire)||self.operations.is_poisoned()||self.notifying.load(Ordering::Acquire)!=0{return Err(Error::Closed);}
        let state=self.state.load(Ordering::Acquire);
        if state&1!=0{return Err(Error::Closed);}Ok(state)
    }
    pub(crate) fn current(&self)->Result<Lease,Error>{
        let epoch=self.available()?;let configuration=self.gate.current().map_err(Error::Gate)?;
        if self.available()?!=epoch{return Err(Error::Stale);}Ok(Lease{configuration,epoch})
    }
    pub(crate) fn reserve(&self)->Result<(SessionSlot,Lease),Error>{
        self.available()?;let slot=self.budget.reserve().map_err(|_|Error::Capacity)?;
        let lease=self.current()?;Ok((slot,lease))
    }
    /// Covers only the bounded send phase. Never acquire Store.lock in this
    /// callback; release this fence before ReplySession::relay().
    pub(crate) fn with_current<T,E>(&self,lease:&Lease,operation:impl FnOnce(&VerifiedInputs,IoDeadline)->Result<T,E>)->Result<T,Fenced<E>>{
        if self.available().map_err(Fenced::Owner)?!=lease.epoch{return Err(Fenced::Owner(Error::Stale));}
        let io=lease.configuration.io_deadline().map_err(|e|Fenced::Owner(Error::Gate(e)))?;
        self.gate.with_current(&lease.configuration,|input,_|{
            if self.available().map_err(Fenced::Owner)?!=lease.epoch{return Err(Fenced::Owner(Error::Stale));}
            operation(input,io).map_err(Fenced::Operation)
        }).map_err(|error|match error{lifecycle::Fenced::Authority(e)=>Fenced::Owner(Error::Gate(e)),lifecycle::Fenced::Operation(e)=>e})
    }
    pub(super) fn admitted_remaining(&self,lease:&Lease)->Result<std::time::Duration,Error>{
        let valid=||!service_stopped()&&!self.faulted.load(Ordering::Acquire)&&!self.operations.is_poisoned()
            &&self.notifying.load(Ordering::Acquire)==0&&(self.state.load(Ordering::Acquire)&!1)==lease.epoch;
        if !valid(){return Err(Error::Stale);}
        let left=self.gate.admitted_remaining(&lease.configuration).map_err(Error::Gate)?;
        if !valid(){return Err(Error::Stale);}Ok(left)
    }
    pub(super) fn with_reply_current<T,E>(&self,lease:&Lease,operation:impl FnOnce(&VerifiedInputs,IoDeadline,lifecycle::ReplyWatch)->Result<T,E>)->Result<T,Fenced<E>>{
        self.with_current(lease,|inputs,deadline|{
            let reply=self.gate.prepare_reply_under_fence(&lease.configuration).map_err(|e|Fenced::Owner(Error::Gate(e)))?;
            operation(inputs,deadline,reply).map_err(Fenced::Operation)
        }).map_err(|e|match e{Fenced::Owner(e)=>Fenced::Owner(e),Fenced::Operation(e)=>e})
    }
    // Recording acquires Op before Store and configuration/transfer fences.
    // Unlike admission, a reply need not keep the old request epoch or TTL30.
    fn recording_status(&self)->crate::Result<()>{
        if service_stopped()||self.faulted.load(Ordering::Acquire)||self.operations.is_poisoned()||self.notifying.load(Ordering::Acquire)!=0{
            return Err("proxy recording owner unavailable".into());
        }Ok(())
    }
    fn recording_source<S,T>(&self,lease:&Lease,check:impl Fn()->crate::Result<()>,open:impl FnOnce()->crate::Result<S>,operation:impl FnOnce(S)->crate::Result<T>)->crate::Result<T>{
        self.recording_status()?;check()?;
        let _op=match self.operations.try_lock(){Ok(op)=>op,Err(_)=>return Err("proxy recording operation busy".into())};
        if _op.refused(Identity::lease(&lease.configuration)){return Err("proxy recording generation refused".into());}
        let _panic=PanicClose(self);
        self.recording_status()?;check()?;let source=open()?;
        self.recording_status()?;check()?;
        let result=operation(source);
        // Even a failed sink must observe/latch a concurrent original expiry.
        let guarded=check();let status=self.recording_status();
        let value=result?;guarded?;status?;Ok(value)
    }
    #[cfg(any(windows,target_os="macos",target_os="linux"))]
    pub(super) fn record_request(&self,lease:&Lease,authority:&super::custody::Authority,context:&super::custody::Context,
        check:impl Fn()->crate::Result<()>,update:impl FnOnce(&VerifiedInputs,&mut crate::State)->crate::Result<()>)->crate::Result<()>{
        self.recording_source(lease,&check,||{
            let current=self.gate.candidate()?;
            policy::installed::ObservationStore::installed(&lease.configuration.refusal_token(),lease.inputs(),current)
        },|store|{
            let current=store.candidate()?.clone();
            self.gate.with_source_candidate(&current,||->crate::Result<()>{self.with_current(lease,|_,_|{
                let result:crate::Result<()>=authority.with_observation(context,||store.update(update,||{self.recording_status()?;check()}))
                    .map_err(|_|"proxy request recording authority changed".into());result
            }).map_err(|_|"proxy request recording publication changed".into())}).map_err(|_|"proxy request recording source changed".into())
        })
    }
    #[cfg(any(windows,target_os="macos",target_os="linux"))]
    pub(super) fn record_response(&self,lease:&Lease,watch:&lifecycle::ReplyWatch,authority:&super::custody::Authority,context:&super::custody::Context,
        check:impl Fn()->crate::Result<()>,update:impl FnOnce(&VerifiedInputs,&mut crate::State)->crate::Result<()>)->crate::Result<()>{
        self.recording_source(lease,&check,||{
            let current=self.gate.candidate()?;
            policy::installed::ObservationStore::installed(&lease.configuration.refusal_token(),lease.inputs(),current)
        },|store|{
            let current=store.candidate()?.clone();
            self.gate.with_source_candidate(&current,||->crate::Result<()>{self.gate.with_reply_observation(&lease.configuration,watch,||{
                let result:crate::Result<()>=authority.with_observation(context,||store.update(update,||{self.recording_status()?;check()}))
                    .map_err(|_|"proxy response recording authority changed".into());result
            }).map_err(|_|"proxy response recording continuity changed".into())}).map_err(|_|"proxy response recording source changed".into())
        })
    }

    pub(crate) fn stop(&self){self.fault();self.invalidate();}

    #[cfg(any(windows,target_os="macos",target_os="linux"))]
    fn poll_installed(&self)->Result<Lease,Error>{
        self.poll_with(|gate|gate.observe_installed(),|token|policy::installed::refuse_installed(token).map_err(|_|Error::Source))
    }
    // Production callers above have static installed sources only. Fixture
    // callbacks are private to this module, not an RPC/source injection API.
    fn poll_with(&self,load:impl FnOnce(&Lifecycle)->Result<lifecycle::Lease,lifecycle::Error>,
        mut persist:impl FnMut(&RefusalToken)->Result<RefusalOutcome,Error>)->Result<Lease,Error>{
        if service_stopped()||self.faulted.load(Ordering::Acquire){return Err(Error::Closed);}
        let mut op=match self.operations.try_lock(){
            Ok(op)=>op,Err(TryLockError::WouldBlock)=>return Err(Error::Busy),Err(_)=>{self.fault();return Err(Error::Closed);}
        };
        let ticket=self.state.fetch_or(1,Ordering::AcqRel)|1;
        let _panic=PanicClose(self);
        for _ in 0..NOTICE_LIMIT{
            match op.receiver.try_recv(){
                Ok(Notice::Online(identity))=>{
                    if !op.refused(identity)&&op.online.is_none_or(|old|old.digest!=identity.digest||old.generation<=identity.generation){op.online=Some(identity);}
                },
                Ok(Notice::Refused(identity))=>{if let Err(error)=op.record_refusal(identity){self.fault();return Err(error);}},
                Err(TryRecvError::Empty)=>break,
                Err(TryRecvError::Disconnected)=>{self.fault();return Err(Error::Closed);}
            }
        }
        if op.pending.is_none(){
            if let Some(last)=op.last.as_ref(){if op.refused(Identity::lease(last)){op.pending=Some(last.refusal_token());}}
        }
        if let Some(token)=op.pending.as_ref(){
            let outcome=persist(token)?;
            if outcome==RefusalOutcome::Persisted{self.gate.revoke().map_err(Error::Gate)?;op.last=None;}
            op.pending=None;
        }
        let configuration=load(&self.gate).map_err(Error::Gate)?;
        let identity=Identity::lease(&configuration);
        if op.refused(identity){
            op.pending=Some(configuration.refusal_token());
            let outcome=persist(op.pending.as_ref().unwrap())?;
            if outcome==RefusalOutcome::Persisted{self.gate.revoke().map_err(Error::Gate)?;op.last=None;}
            op.pending=None;return Err(Error::Refused);
        }
        op.last=Some(configuration.clone());
        // A stored shadow_online flag or a cached signed document is not a
        // success observed by this process for this credential/generation.
        if op.online!=Some(identity){return Err(Error::AwaitingOnline);}
        if service_stopped()||self.faulted.load(Ordering::Acquire){return Err(Error::Closed);}
        if self.notifying.load(Ordering::Acquire)!=0{return Err(Error::Stale);}
        self.state.compare_exchange(ticket,ticket&!1,Ordering::AcqRel,Ordering::Acquire).map_err(|_|Error::Stale)?;
        Ok(Lease{configuration,epoch:ticket&!1})
    }
}

#[cfg(any(windows,target_os="macos",target_os="linux"))]
static INSTALLED:OnceLock<Result<Owner,Error>>=OnceLock::new();
#[cfg(any(windows,target_os="macos",target_os="linux"))]
fn installed()->Result<&'static Owner,Error>{
    SERVICE_STOP.ready()?;
    if service_stopped(){return Err(Error::Closed);}
    INSTALLED.get_or_init(||Owner::new(16)).as_ref().map_err(|e|*e)
}

#[cfg(target_os="macos")]
pub(super) fn for_flow()->Result<&'static Owner,Error>{
    super::runtime::installed().map_err(|_|Error::Source)?;
    crate::child_process::initialize().map_err(|_|Error::Source)?;installed()
}

#[cfg(any(windows,target_os="macos",target_os="linux"))]
pub fn initialize_for_service(stop:Arc<AtomicBool>)->crate::Result<()>{
    SERVICE_STOP.bind(stop)?;
    #[cfg(target_os="macos")]
    {super::runtime::installed()?;crate::child_process::initialize()?;}
    installed()?;Ok(())
}
#[cfg(any(windows,target_os="macos",target_os="linux"))]
pub fn refresh_for_service()->crate::Result<()>{
    let refreshed=installed().and_then(|owner|owner.poll_installed()).map(|_|());
    #[cfg(target_os="macos")]
    return finish_macos_refresh(refreshed,policy::installed::publish_tls_policy);
    #[cfg(not(target_os="macos"))]
    Ok(refreshed?)
}

// A live service can still relay signed documents while proxy admission
// is pending. A stopped service must not reopen the source for publication.
#[cfg(target_os="macos")]
pub(super) fn require_tls_publisher()->crate::Result<()>{
    SERVICE_STOP.ready()?;
    if service_stopped(){return Err(Error::Closed.into());}
    Ok(())
}

#[cfg(target_os="macos")]
fn finish_macos_refresh(refreshed:Result<(),Error>,publish:impl FnOnce()->crate::Result<()>)->crate::Result<()>{
    require_tls_publisher()?;
    let published=publish();
    refreshed?;
    published
}

#[cfg(all(test,target_os="macos"))]
pub(super) fn bind_monitor_fixture(stop:Arc<AtomicBool>)->crate::Result<()>{
    SERVICE_STOP.bind(stop)?;
    installed()?;
    Ok(())
}
#[cfg(any(windows,target_os="macos",target_os="linux"))]
pub fn stop_for_service(){
    SERVICE_STOP.stop();
    if let Some(Ok(owner))=INSTALLED.get(){owner.stop();}
    #[cfg(target_os="macos")]
    super::broker::flows::stop_installed();
}
#[cfg(any(windows,target_os="macos",target_os="linux"))]
pub(crate) fn note_refusal(state:&crate::State){if let Some(Ok(owner))=INSTALLED.get(){owner.notify(Notice::Refused(Identity::state(state)));}}
#[cfg(any(windows,target_os="macos",target_os="linux"))]
pub(crate) fn note_online_policy(proof:crate::shadow::ProxyOnlineCommit<'_>){if let Some(Ok(owner))=INSTALLED.get(){owner.notify_verified_online(proof.state());}}

#[cfg(all(test,unix))]
pub(super) fn service_signal_fixture(signal:i32){tests::signal_fixture(signal);}
#[cfg(all(test,unix))]
pub(super) fn reply_signal_fixture(signal:i32){tests::reply_signal_fixture(signal);}

#[cfg(test)]
mod tests{
    use super::*;
    use std::cell::{RefCell,Cell};
    #[test]
    #[cfg(target_os="macos")]
    #[ignore="process-owned shutdown state, isolated child only"]
    fn macos_tls_relay_fixture(){
        let flag=Arc::new(AtomicBool::new(false));
        let calls=Cell::new(0);
        let publish=||{calls.set(calls.get()+1);Ok(())};
        assert!(finish_macos_refresh(Ok(()),publish).is_err());
        assert_eq!(calls.get(),0);
        bind_monitor_fixture(flag.clone()).unwrap();
        finish_macos_refresh(Ok(()),publish).unwrap();
        let pending=finish_macos_refresh(Err(Error::AwaitingOnline),publish).unwrap_err();
        assert_eq!(pending.downcast_ref::<Error>(),Some(&Error::AwaitingOnline));
        assert_eq!(calls.get(),2);
        assert!(finish_macos_refresh(Ok(()),||Err("relay failed".into())).is_err());
        flag.store(true,Ordering::Release);
        for result in [Ok(()),Err(Error::Closed),Err(Error::Busy)]{
            let error=finish_macos_refresh(result,publish).unwrap_err();
            assert_eq!(error.downcast_ref::<Error>(),Some(&Error::Closed));
            flag.store(false,Ordering::Release);
        }
        assert_eq!(calls.get(),2);
        println!("TLS_RELAY_STOP_OK");
    }

    #[cfg(target_os="macos")]
    #[test]
    fn macos_tls_relay_stops_before_reading_after_shutdown(){
        let result=std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--ignored","--exact","proxy::owner::tests::macos_tls_relay_fixture","--nocapture"])
            .env_clear().stdin(std::process::Stdio::null()).output().unwrap();
        assert!(result.status.success() && String::from_utf8_lossy(&result.stdout).contains("TLS_RELAY_STOP_OK"));
    }

    #[test]
    fn proxy_owner_service_stop_latches_the_real_service_flag(){
        let stop=ServiceStop::new();let flag=Arc::new(AtomicBool::new(false));
        stop.bind(flag.clone()).unwrap();assert!(!stop.requested());
        flag.store(true,Ordering::Release);assert!(stop.requested());
        flag.store(false,Ordering::Release);assert!(stop.requested());
        assert_eq!(stop.bind(flag),Err(Error::Closed));
    }
    #[test]
    fn proxy_owner_service_stop_cannot_bind_another_service_or_restart(){
        let stop=ServiceStop::new();let first=Arc::new(AtomicBool::new(false));
        assert_eq!(stop.ready(),Err(Error::Source));
        stop.bind(first.clone()).unwrap();stop.bind(first.clone()).unwrap();
        assert_eq!(stop.ready(),Ok(()));
        assert_eq!(stop.bind(Arc::new(AtomicBool::new(false))),Err(Error::Source));
        stop.stop();assert!(first.load(Ordering::Acquire));assert!(stop.requested());
        assert_eq!(stop.ready(),Err(Error::Closed));
        let early=ServiceStop::new();early.stop();assert_eq!(early.bind(Arc::new(AtomicBool::new(false))),Err(Error::Closed));
    }
    struct Fixture{state:RefCell<crate::State>,pin:crate::browser_cache::Pin}
    fn continuous_ready(fixture:&Fixture,owner:&Owner)->(Lease,super::super::clock::FixtureClock){
        owner.notify(Notice::Online(fixture.identity()));let mut clock=None;
        let lease=owner.poll_with(|gate|{
            let input=policy::tests::installed_from(&fixture.state.borrow(),&fixture.pin).map_err(|_|lifecycle::Error::Source)?;
            let(input,source)=policy::tests::with_continuous(input,1_000_000_000,std::time::Duration::from_secs(30));clock=Some(source);
            gate.fixture_observe(||Ok(input))
        },|_|panic!("unexpected refusal write")).unwrap();(lease,clock.unwrap())
    }
    #[test]
    fn proxy_owner_continuous_expiry_refuses_reservation_and_the_old_final_fence(){
        let fixture=Fixture::new();let owner=Owner::new(1).unwrap();let(lease,clock)=continuous_ready(&fixture,&owner);
        clock.set(32_000_000_000);assert!(owner.current().is_err());assert!(owner.reserve().is_err());
        clock.set(1_000_000_001);let called=Cell::new(false);
        assert!(owner.with_current(&lease,|_,_|{called.set(true);Ok::<_,()>(())}).is_err());assert!(!called.get());
    }
    #[test]
    fn proxy_owner_new_publication_after_continuous_expiry_keeps_the_held_session_budget(){
        let fixture=Fixture::new();let owner=Owner::new(1).unwrap();let(old,clock)=continuous_ready(&fixture,&owner);
        let(slot,_)=owner.reserve().unwrap();clock.set(32_000_000_000);
        let next=fixture.poll(&owner).unwrap();assert_ne!(old.authority_digest(),next.authority_digest());
        assert!(owner.with_current(&old,|_,_|Ok::<_,()>(())).is_err());assert!(matches!(owner.reserve(),Err(Error::Capacity)));
        drop(slot);assert!(owner.reserve().is_ok());assert!(owner.with_current(&next,|_,_|Ok::<_,()>(())).is_ok());
    }

    #[test]fn proxy_reply_owner_preserves_continuity_during_unchanged_poll_and_verified_online(){
        let fixture=Fixture::new();let owner=Owner::new(1).unwrap();let lease=fixture.ready(&owner);
        let watch=owner.with_reply_current(&lease,|_,_,watch|Ok::<_,()>(watch)).unwrap();
        owner.poll_with(|gate|{
            assert!(owner.current().is_err());assert!(owner.admitted_remaining(&lease).is_ok());assert!(watch.remaining().is_ok());fixture.load(gate)
        },|_|panic!("unexpected refusal")).unwrap();
        owner.notify_verified_online(&fixture.state.borrow());assert!(owner.current().is_err());assert!(owner.admitted_remaining(&lease).is_err());assert!(watch.remaining().is_ok());
        fixture.poll(&owner).unwrap();assert!(watch.remaining().is_ok());owner.stop();assert!(watch.remaining().is_err());
    }
    #[test]
    fn proxy_reply_owner_online_retains_only_current_expired_receipts_without_renewing_time(){
        for both in [true,false]{
            let fixture=Fixture::new();let now=milvago_browser_agent::Timestamp::now();
            {let mut state=fixture.state.borrow_mut();
                for policy in [true,false]{if policy&&!both{continue;}
                    let envelope=if policy{&mut state.shadow_policy}else{&mut state.detection.envelope};
                    let mut value=policy::tests::decoded(envelope.as_ref().unwrap());value["expires_at"]=serde_json::json!(now+time::Duration::seconds(2));
                    *envelope=Some(policy::tests::signed(&value));
                }
            }
            let owner=Owner::new(1).unwrap();let lease=fixture.ready(&owner);
            let watch=owner.with_reply_current(&lease,|_,_,watch|Ok::<_,()>(watch)).unwrap();
            std::thread::sleep(std::time::Duration::from_millis(2100));
            if !both{let mut state=fixture.state.borrow_mut();let mut value=policy::tests::decoded(state.shadow_policy.as_ref().unwrap());
                value["issued_at"]=serde_json::json!(milvago_browser_agent::Timestamp::now());value["expires_at"]=serde_json::json!(milvago_browser_agent::Timestamp::now()+time::Duration::minutes(10));state.shadow_policy=Some(policy::tests::signed(&value));}
            assert!(policy::online_continuity(&fixture.state.borrow()).is_err());let before=watch.remaining().unwrap();
            owner.notify_verified_online(&fixture.state.borrow());let after=watch.remaining().unwrap();
            assert!(after<=before,"network notification must not renew local90");
            owner.stop();owner.notify_verified_online(&fixture.state.borrow());assert!(watch.remaining().is_err());
        }
    }
    #[test]
    fn proxy_reply_owner_verified_decision_notice_keeps_its_minimum_after_closing(){
        for mode in 0..3{
            let fixture=Fixture::new();let owner=Owner::new(1).unwrap();let lease=fixture.ready(&owner);
            let watch=owner.with_reply_current(&lease,|_,_,watch|Ok::<_,()>(watch)).unwrap();
            let old:crate::State=serde_json::from_value(serde_json::to_value(&*fixture.state.borrow()).unwrap()).unwrap();
            let directory=tempfile::tempdir().unwrap();let mut previous=None;
            for revision in if mode==1{vec![8,9]}else{vec![8]}{
                if revision==9{previous=Some(serde_json::from_value::<crate::State>(serde_json::to_value(&*fixture.state.borrow()).unwrap()).unwrap());}
                {let mut state=fixture.state.borrow_mut();let mut value=policy::tests::decoded(state.shadow_policy.as_ref().unwrap());
                    value["revision"]=serde_json::json!(revision);value["issued_at"]=serde_json::json!(milvago_browser_agent::Timestamp::now());
                    if mode==2{value["expires_at"]=serde_json::json!(milvago_browser_agent::Timestamp::now()+time::Duration::minutes(5));}
                    state.shadow_revision=revision;state.shadow_policy=Some(policy::tests::signed(&value));
                }
                // Exercise the private notification only after actual fixture
                // persistence, matching the production post-save call order.
                crate::Store::open(directory.path()).unwrap().save(&fixture.state.borrow()).unwrap();
                owner.notify_verified_online(&fixture.state.borrow());assert!(watch.remaining().is_err());
            }
            let latest:crate::State=serde_json::from_value(serde_json::to_value(&*fixture.state.borrow()).unwrap()).unwrap();
            *fixture.state.borrow_mut()=previous.unwrap_or(old);assert!(fixture.poll(&owner).is_err(),"verified higher minimum must survive response withdrawal");
            *fixture.state.borrow_mut()=latest;assert!(fixture.poll(&owner).is_ok());assert!(watch.remaining().is_err());
        }
    }
    #[test]
    fn proxy_reply_owner_rejected_notice_never_advances_the_verified_minimum(){
        for mode in 0..3{
            let fixture=Fixture::new();let owner=Owner::new(1).unwrap();let lease=fixture.ready(&owner);
            let old:crate::State=serde_json::from_value(serde_json::to_value(&*fixture.state.borrow()).unwrap()).unwrap();
            {let mut state=fixture.state.borrow_mut();let mut value=policy::tests::decoded(state.shadow_policy.as_ref().unwrap());
                match mode{
                    0=>{value["revision"]=serde_json::json!(8);state.shadow_revision=8;state.shadow_policy=Some(policy::tests::signed(&value));state.shadow_policy.as_mut().unwrap().signature.clear();},
                    1=>{value["revision"]=serde_json::json!(8);state.shadow_revision=8;state.shadow_policy=Some(policy::tests::signed(&value));state.credential.push_str("-other");},
                    _=>{value["config"]["synthetic_equivocation"]=serde_json::json!(true);state.shadow_policy=Some(policy::tests::signed(&value));},
                }
            }
            owner.notify_verified_online(&fixture.state.borrow());*fixture.state.borrow_mut()=old;
            owner.notify_verified_online(&fixture.state.borrow());assert!(fixture.poll(&owner).is_ok());
            assert_eq!(owner.current().unwrap().inputs().policy().revision,7);
            assert!(owner.with_current(&lease,|_,_|Ok::<_,()>(())).is_err(),"old handles remain retired after a refused notice");
        }
    }
    #[test]fn proxy_reply_owner_changed_or_invalid_online_documents_close_the_old_watch(){
        for mode in 0..7{
            let fixture=Fixture::new();let owner=Owner::new(1).unwrap();let lease=fixture.ready(&owner);let watch=owner.with_reply_current(&lease,|_,_,watch|Ok::<_,()>(watch)).unwrap();
            {let mut state=fixture.state.borrow_mut();match mode{
                0=>state.shadow_policy.as_mut().unwrap().signature="x".repeat(88),
                1=>state.credential.push_str("-changed"),2=>state.authorization_generation+=1,
                3=>{let mut v=policy::tests::decoded(state.shadow_policy.as_ref().unwrap());v["config"]["synthetic_change"]=serde_json::json!(true);state.shadow_policy=Some(policy::tests::signed(&v));},
                4=>{let mut v=policy::tests::decoded(state.detection.envelope.as_ref().unwrap());v["min_engine"]["bridge"]=serde_json::json!("99.0.0");state.detection.envelope=Some(policy::tests::signed(&v));},
                5=>state.public_key="A".repeat(44),
                _=>{state.shadow_policy=None;},
            }}
            owner.notify_verified_online(&fixture.state.borrow());assert!(watch.remaining().is_err());let _=fixture.poll(&owner);assert!(watch.remaining().is_err());
        }
    }
    impl Fixture{
        fn new()->Self{let (state,pin,_,_)=policy::tests::fixture();Self{state:RefCell::new(state),pin}}
        fn identity(&self)->Identity{Identity::state(&self.state.borrow())}
        fn load(&self,gate:&Lifecycle)->Result<lifecycle::Lease,lifecycle::Error>{
            gate.fixture_observe(||policy::tests::installed_from(&self.state.borrow(),&self.pin).map_err(|_|lifecycle::Error::Source))
        }
        fn poll(&self,owner:&Owner)->Result<Lease,Error>{owner.poll_with(|gate|self.load(gate),|_|panic!("unexpected refusal write"))}
        fn ready(&self,owner:&Owner)->Lease{owner.notify(Notice::Online(self.identity()));self.poll(owner).unwrap()}
        fn revoke(&self)->Result<RefusalOutcome,Error>{crate::shadow::revoke_authorization(&mut self.state.borrow_mut());Ok(RefusalOutcome::Persisted)}
        fn restore_policy(&self,policy:Option<crate::Envelope>){self.state.borrow_mut().shadow_policy=policy;}
    }
    #[cfg(unix)]
    pub(super) fn reply_signal_fixture(signal:i32){
        let _signals=super::super::service::ServiceSignals::install().unwrap();let fixture=Fixture::new();let owner=Owner::new(1).unwrap();let lease=fixture.ready(&owner);
        let watch=owner.with_reply_current(&lease,|_,_,watch|Ok::<_,()>(watch)).unwrap();assert!(watch.remaining().is_ok());
        assert_eq!(unsafe{libc::raise(signal)},0);
        // No Owner.stop, Context.stop or free consumer is needed for this check.
        assert!(watch.remaining().is_err());assert!(watch.remaining().is_err());
    }
    #[cfg(unix)]
    pub(super) fn signal_fixture(signal:i32){
        let guard=super::super::service::ServiceSignals::install().unwrap();
        let fixture=Fixture::new();let owner=Owner::new(1).unwrap();let first=fixture.ready(&owner);
        assert!(owner.reserve().is_ok());assert!(owner.with_current(&first,|_,_|Ok::<_,()>(())).is_ok());
        let result=owner.poll_with(|gate|{
            assert_eq!(unsafe{libc::raise(signal)},0);
            fixture.load(gate)
        },|_|panic!("unexpected refusal"));
        assert!(matches!(result,Err(Error::Closed)));assert!(owner.current().is_err());assert!(owner.reserve().is_err());
        let called=Cell::new(false);
        assert!(owner.with_current(&first,|_,_|{called.set(true);Ok::<_,()>(())}).is_err());assert!(!called.get());
        assert!(matches!(fixture.poll(&owner),Err(Error::Closed)));
        let stop=AtomicBool::new(false);assert!(super::super::service::stopping(&stop));assert!(stop.load(Ordering::Acquire));
        drop(guard);assert!(matches!(fixture.poll(&owner),Err(Error::Closed)));
    }
    #[test]
    fn proxy_owner_starts_closed_and_requires_a_fresh_matching_online_outcome(){
        let fixture=Fixture::new();let owner=Owner::new(1).unwrap();assert!(owner.current().is_err());assert!(owner.reserve().is_err());
        assert!(matches!(fixture.poll(&owner),Err(Error::AwaitingOnline)));assert!(owner.current().is_err());
        let lease=fixture.ready(&owner);let mut bytes=Vec::new();
        owner.with_current(&lease,|input,io|{assert_eq!(input.device_id(),fixture.state.borrow().device_id);
            #[cfg(not(target_os="macos"))]
            assert_eq!(io.monotonic(),lease.configuration.deadline());
            #[cfg(target_os="macos")]
            assert!(io.monotonic()<=lease.configuration.deadline());
            assert_eq!(io.wall(),std::time::SystemTime::from(lease.configuration.wall_deadline()));
            bytes.extend_from_slice(b"admitted");Ok::<_,()>(())}).unwrap();
        assert_eq!(bytes,b"admitted");
    }
    #[test]
    fn proxy_owner_unchanged_ticks_keep_deadlines_handles_and_one_session_budget(){
        let fixture=Fixture::new();let owner=Owner::new(1).unwrap();let first=fixture.ready(&owner);let (slot,_)=owner.reserve().unwrap();
        for _ in 0..3{let next=fixture.poll(&owner).unwrap();assert_eq!(first.authority_digest(),next.authority_digest());assert_eq!(first.configuration.deadline(),next.configuration.deadline());}
        assert!(matches!(owner.reserve(),Err(Error::Capacity)));assert!(owner.with_current(&first,|_,_|Ok::<_,()>(())).is_ok());
        drop(slot);assert!(owner.reserve().is_ok());
    }
    #[test]
    fn proxy_owner_refusal_closes_before_poll_and_recovery_keeps_held_slots(){
        let fixture=Fixture::new();let owner=Owner::new(1).unwrap();let first=fixture.ready(&owner);let (slot,_)=owner.reserve().unwrap();
        let policy=fixture.state.borrow().shadow_policy.clone();owner.notify(Notice::Refused(fixture.identity()));
        let called=Cell::new(false);assert!(owner.with_current(&first,|_,_|{called.set(true);Ok::<_,()>(())}).is_err());assert!(!called.get());assert!(owner.current().is_err());
        assert!(owner.poll_with(|gate|fixture.load(gate),|_|fixture.revoke()).is_err());assert!(owner.current().is_err());
        fixture.restore_policy(policy);owner.notify(Notice::Online(fixture.identity()));let next=fixture.poll(&owner).unwrap();
        assert_ne!(first.authority_digest(),next.authority_digest());assert!(owner.with_current(&first,|_,_|Ok::<_,()>(())).is_err());
        assert!(matches!(owner.reserve(),Err(Error::Capacity)));drop(slot);assert!(owner.reserve().is_ok());
    }
    #[test]
    fn proxy_owner_failed_refusal_persistence_never_reads_or_reopens_old_authority(){
        let fixture=Fixture::new();let owner=Owner::new(1).unwrap();let first=fixture.ready(&owner);owner.notify(Notice::Refused(fixture.identity()));
        assert!(matches!(owner.poll_with(|_|panic!("pending refusal reached source"),|_|Err(Error::Source)),Err(Error::Source)));
        assert!(matches!(owner.poll_with(|_|panic!("uncommitted refusal reached source"),|_|Err(Error::Source)),Err(Error::Source)));
        assert!(owner.current().is_err());assert!(owner.with_current(&first,|_,_|Ok::<_,()>(())).is_err());
    }
    #[test]
    fn proxy_owner_stale_refusal_cannot_burn_a_newer_generation(){
        let fixture=Fixture::new();let owner=Owner::new(1).unwrap();fixture.ready(&owner);let stale=fixture.identity();
        fixture.state.borrow_mut().authorization_generation+=1;fixture.ready(&owner);
        owner.notify(Notice::Refused(stale));let next=fixture.poll(&owner).unwrap();
        assert_eq!(next.inputs().authorization_generation(),stale.generation+1);assert!(owner.current().is_ok());
    }
    #[test]
    fn proxy_owner_reordered_success_cannot_undo_a_refusal_before_first_publication(){
        let fixture=Fixture::new();let owner=Owner::new(1).unwrap();let identity=fixture.identity();
        owner.notify(Notice::Refused(identity));owner.notify(Notice::Online(identity));
        assert!(matches!(owner.poll_with(|gate|fixture.load(gate),|_|fixture.revoke()),Err(Error::Refused)));assert!(owner.current().is_err());
    }
    #[test]
    fn proxy_owner_notice_during_source_load_cannot_be_overwritten_by_reopen(){
        let fixture=Fixture::new();let owner=Owner::new(1).unwrap();let first=fixture.ready(&owner);
        let result=owner.poll_with(|gate|{let lease=fixture.load(gate)?;owner.notify(Notice::Refused(fixture.identity()));Ok(lease)},|_|panic!("notice not yet drained"));
        assert!(matches!(result,Err(Error::Stale)));assert!(owner.current().is_err());assert!(owner.with_current(&first,|_,_|Ok::<_,()>(())).is_err());
        assert!(matches!(owner.poll_with(|_|panic!("notice must persist first"),|_|Err(Error::Source)),Err(Error::Source)));
    }
    #[test]
    fn proxy_owner_online_outcome_for_another_credential_never_admits_the_source(){
        let fixture=Fixture::new();let owner=Owner::new(1).unwrap();let old=fixture.identity();
        fixture.state.borrow_mut().credential="different-synthetic-credential".into();owner.notify(Notice::Online(old));
        assert!(matches!(fixture.poll(&owner),Err(Error::AwaitingOnline)));assert!(owner.current().is_err());
        fixture.ready(&owner);assert!(owner.current().is_ok());
    }
    #[test]
    fn proxy_owner_old_online_outcome_does_not_replace_a_newer_proof(){
        let fixture=Fixture::new();let owner=Owner::new(1).unwrap();fixture.ready(&owner);let old=fixture.identity();
        fixture.state.borrow_mut().authorization_generation+=1;fixture.ready(&owner);owner.notify(Notice::Online(old));
        assert!(fixture.poll(&owner).is_ok());assert!(owner.current().is_ok());
    }
    #[test]
    fn proxy_owner_bounded_notice_overflow_and_epoch_exhaustion_stay_closed(){
        for overflow in 0..3{
            let fixture=Fixture::new();let owner=Owner::new(1).unwrap();let first=fixture.ready(&owner);
            if overflow==1{for _ in 0..=NOTICE_LIMIT{owner.notify(Notice::Online(fixture.identity()));}}
            else if overflow==0{owner.state.store(u64::MAX-1,Ordering::Release);owner.notify(Notice::Refused(fixture.identity()));}
            else{owner.notifying.store(usize::MAX,Ordering::Release);owner.notify(Notice::Refused(fixture.identity()));}
            assert!(matches!(owner.poll_with(|_|panic!("faulted owner loaded source"),|_|panic!("faulted owner wrote source")),Err(Error::Closed)));
            assert!(owner.current().is_err());assert!(owner.with_current(&first,|_,_|Ok::<_,()>(())).is_err());
        }
    }
    #[test]
    fn proxy_owner_poison_and_stop_prevent_all_further_source_and_admission_work(){
        for stop in 0..3{
            let fixture=Fixture::new();let owner=Owner::new(1).unwrap();let first=fixture.ready(&owner);
            if stop==1{owner.stop();}else if stop==0{
                let result=std::panic::catch_unwind(std::panic::AssertUnwindSafe(||owner.poll_with(|_|panic!("synthetic source panic"),|_|panic!("unexpected persistence"))));assert!(result.is_err());
            }else{
                let result=std::panic::catch_unwind(std::panic::AssertUnwindSafe(||owner.notify_queued(Notice::Refused(fixture.identity()),||panic!("synthetic notifier panic"))));assert!(result.is_err());assert_eq!(owner.notifying.load(Ordering::Acquire),0);
            }
            assert!(owner.current().is_err());assert!(owner.with_current(&first,|_,_|Ok::<_,()>(())).is_err());
            assert!(matches!(owner.poll_with(|_|panic!("closed owner loaded source"),|_|panic!("closed owner wrote source")),Err(Error::Closed)));
        }
    }
    #[test]
    fn proxy_owner_foreign_instance_handles_never_authorize_an_operation(){
        let fixture=Fixture::new();let first=Owner::new(1).unwrap();let second=Owner::new(1).unwrap();let lease=fixture.ready(&first);fixture.ready(&second);
        let called=Cell::new(false);assert!(second.with_current(&lease,|_,_|{called.set(true);Ok::<_,()>(())}).is_err());assert!(!called.get());
    }
    #[test]
    fn proxy_owner_in_progress_notification_prevents_reopen_before_epoch_invalidation(){
        use std::{sync::{Arc,mpsc},time::Duration,thread};
        let fixture=Fixture::new();let owner=Arc::new(Owner::new(1).unwrap());fixture.ready(&owner);
        let identity=fixture.identity();let (entered,waiting)=mpsc::channel();let (release,resume)=mpsc::channel();let mut worker=None;
        let result=owner.poll_with(|gate|{
            let lease=fixture.load(gate)?;let notifier=owner.clone();
            worker=Some(thread::spawn(move||notifier.notify_queued(Notice::Refused(identity),||{
                entered.send(()).unwrap();resume.recv_timeout(Duration::from_secs(2)).unwrap();
            })));
            waiting.recv_timeout(Duration::from_secs(2)).unwrap();Ok(lease)
        },|_|panic!("notice was enqueued after the drain"));
        let mut bytes=Vec::new();
        if let Ok(lease)=&result{let _=owner.with_current(lease,|_,_|{bytes.extend_from_slice(b"must not leave");Ok::<_,()>(())});}
        release.send(()).unwrap();worker.unwrap().join().unwrap();
        assert!(result.is_err(),"owner reopened while refusal notification was suspended");assert!(bytes.is_empty());
    }

    #[test]
    fn proxy_owner_refusal_history_is_bounded_without_forgetting_denials(){
        let fixture=Fixture::new();let owner=Owner::new(1).unwrap();fixture.ready(&owner);let base=fixture.identity();
        for index in 1..=IDENTITY_LIMIT{
            let mut identity=base;identity.digest[0]^=index as u8;owner.notify(Notice::Refused(identity));assert!(fixture.poll(&owner).is_ok());
        }
        let mut identity=base;identity.digest[0]^=(IDENTITY_LIMIT+1) as u8;owner.notify(Notice::Refused(identity));
        assert!(matches!(owner.poll_with(|_|panic!("history overflow loaded source"),|_|panic!("history overflow persisted")),Err(Error::Exhausted)));assert!(owner.current().is_err());
    }


    #[test]fn proxy_owner_recording_op_precedes_source_and_refuses_contention(){
        let fixture=Fixture::new();let owner=Owner::new(1).unwrap();let lease=fixture.ready(&owner);let order=RefCell::new(Vec::new());
        owner.recording_source(&lease,||Ok(()),||{assert!(owner.operations.try_lock().is_err());order.borrow_mut().push("source");Ok(7)},|source|{assert_eq!(source,7);assert!(owner.operations.try_lock().is_err());order.borrow_mut().push("sink");Ok(())}).unwrap();
        assert_eq!(*order.borrow(),vec!["source","sink"]);
        let held=owner.operations.lock().unwrap();let opened=Cell::new(false);
        assert!(owner.recording_source(&lease,||Ok(()),||{opened.set(true);Ok(())},|_|Ok(())).is_err());assert!(!opened.get());drop(held);
    }
    #[test]fn proxy_owner_recording_guard_or_stop_refuses_before_opening_source(){
        let fixture=Fixture::new();let owner=Owner::new(1).unwrap();let lease=fixture.ready(&owner);let opened=Cell::new(false);
        assert!(owner.recording_source(&lease,||Err("original guard expired".into()),||{opened.set(true);Ok(())},|_|Ok(())).is_err());assert!(!opened.get());
        owner.stop();assert!(owner.recording_source(&lease,||Ok(()),||{opened.set(true);Ok(())},|_|Ok(())).is_err());assert!(!opened.get());
    }
    #[test]fn proxy_owner_recording_failed_sink_still_checks_original_guard(){
        let fixture=Fixture::new();let owner=Owner::new(1).unwrap();let lease=fixture.ready(&owner);let sink=Cell::new(false);let after=Cell::new(false);
        let result=owner.recording_source(&lease,||{if sink.get(){after.set(true);}Ok(())},||Ok(()),|_|{sink.set(true);Err::<(),_>("sink failed".into())});
        assert_eq!(result.unwrap_err().to_string(),"sink failed");assert!(after.get());
    }

}
