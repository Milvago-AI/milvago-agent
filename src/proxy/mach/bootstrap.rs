//! Supervise a synchronous bootstrap RPC without claiming to cancel it.
//! One persistent worker is never joined or replaced on the calling path.
//! Native callers capture only a fixed operation, never a session or plaintext.
use super::Error;
use crate::proxy::transport::IoDeadline;
use std::{sync::{Arc,Mutex,mpsc,atomic::{AtomicBool,Ordering}},thread::{self,JoinHandle},time::{Duration,Instant,SystemTime}};

const MAX_TIME:Duration=Duration::from_secs(30);
const POLL:Duration=Duration::from_millis(50);

pub(super) fn service_name(edition:&str)->Result<&'static[u8],Error>{match edition{
    "community"=>Ok(b"ai.milvago.community.review-rendezvous\0"),
    "commercial"=>Ok(b"ai.milvago.commercial.review-rendezvous\0"),
    _=>Err(Error::Packet),
}}

pub(super) fn bounded(deadline:IoDeadline)->Result<IoDeadline,Error>{
    let wall=SystemTime::now().checked_add(MAX_TIME).ok_or(Error::Expired)?;
    let cap=IoDeadline::new(Instant::now()+MAX_TIME,wall).map_err(|_|Error::Expired)?;
    let deadline=deadline.capped(cap);remaining(deadline)?;Ok(deadline)
}
fn remaining(deadline:IoDeadline)->Result<Duration,Error>{deadline.remaining().map_err(|_|Error::Expired)}

type Job=Box<dyn FnOnce()+Send>;
struct Worker{sender:mpsc::SyncSender<Job>,active:Arc<AtomicBool>,_handle:JoinHandle<()>}
struct Reservation(Arc<AtomicBool>);
impl Drop for Reservation{fn drop(&mut self){self.0.store(false,Ordering::Release);}}
pub(super) struct RpcGate{worker:Mutex<Option<Worker>>}
impl RpcGate{
    pub(super) const fn new()->Self{Self{worker:Mutex::new(None)}}
    pub(super) fn call<T:Send+'static>(&self,deadline:IoDeadline,operation:impl FnOnce()->Result<T,Error>+Send+'static)->Result<T,Error>{
        let deadline=bounded(deadline)?;
        let receiver={
            let mut slot=self.worker.try_lock().map_err(|_|Error::Capacity)?;
            remaining(deadline)?;
            if slot.is_none(){
                let(sender,receiver)=mpsc::sync_channel::<Job>(1);
                let handle=thread::Builder::new().name("milvago-bootstrap".into()).stack_size(256*1024).spawn(move||{
                    while let Ok(job)=receiver.recv(){job();}
                }).map_err(|_|Error::Capacity)?;
                *slot=Some(Worker{sender,active:Arc::new(AtomicBool::new(false)),_handle:handle});
            }
            let worker=slot.as_ref().ok_or(Error::Closed)?;
            if worker.active.compare_exchange(false,true,Ordering::AcqRel,Ordering::Acquire).is_err(){return Err(Error::Capacity);}
            let reservation=Reservation(worker.active.clone());
            let(sender,receiver)=mpsc::sync_channel(0);
            let job:Job=Box::new(move||{
                let _reservation=reservation;
                let result=remaining(deadline).and_then(|_|operation()).and_then(|value|{remaining(deadline)?;Ok(value)});
                // A rendezvous channel retains no late result. Its failed send
                // drops owned rights before the in-flight reservation is freed.
                let _=sender.send(result);
            });
            match worker.sender.try_send(job){
                Ok(())=>{},
                Err(mpsc::TrySendError::Full(_))=>return Err(Error::Capacity),
                Err(mpsc::TrySendError::Disconnected(_))=>return Err(Error::Closed),
            }
            receiver
        };
        loop{
            let wait=remaining(deadline)?.min(POLL);
            match receiver.recv_timeout(wait){
                Ok(result)=>{remaining(deadline)?;return result;},
                Err(mpsc::RecvTimeoutError::Timeout)=>{},
                Err(mpsc::RecvTimeoutError::Disconnected)=>return Err(Error::Closed),
            }
        }
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    use std::sync::{Arc,atomic::{AtomicBool,AtomicUsize,Ordering}};
    fn clock(time:Duration)->IoDeadline{IoDeadline::from_instant(Instant::now()+time).unwrap()}
    fn settle(gate:&RpcGate){
        let until=Instant::now()+Duration::from_secs(2);
        loop{
            let worker=gate.worker.lock().unwrap();
            if worker.as_ref().is_none_or(|worker|!worker.active.load(Ordering::Acquire)){break;}
            drop(worker);assert!(Instant::now()<until);thread::sleep(Duration::from_millis(1));
        }
    }
    struct Owned(Arc<AtomicUsize>);
    impl Drop for Owned{fn drop(&mut self){self.0.fetch_add(1,Ordering::SeqCst);}}
    #[test]
    fn proxy_bootstrap_fixed_names_match_the_real_compiled_edition(){
        let community=service_name("community").unwrap();let commercial=service_name("commercial").unwrap();assert_ne!(community,commercial);
        for name in [community,commercial]{assert!(name.len()<=128);assert_eq!(name.last(),Some(&0));assert!(!name[..name.len()-1].contains(&0));}
        let actual=service_name(crate::extension_update::EDITION).unwrap();
        assert_eq!(actual,if cfg!(feature="enterprise-extension"){commercial}else{community});
        for bad in ["", "enterprise", "Community", "community\0", "community.review", "commercial/other"]{assert_eq!(service_name(bad),Err(Error::Packet));}
    }
    #[test]
    fn proxy_bootstrap_returns_the_owned_result_without_renewing_clocks(){
        let gate=RpcGate::new();let drops=Arc::new(AtomicUsize::new(0));let owned=drops.clone();
        let value=gate.call(clock(Duration::from_secs(2)),move||Ok(Owned(owned))).unwrap();
        assert_eq!(drops.load(Ordering::SeqCst),0);drop(value);assert_eq!(drops.load(Ordering::SeqCst),1);settle(&gate);
    }
    #[test]
    fn proxy_bootstrap_rejects_expiry_before_starting_the_operation(){
        let gate=RpcGate::new();let deadline=clock(Duration::from_millis(1));thread::sleep(Duration::from_millis(5));
        let called=Arc::new(AtomicBool::new(false));let probe=called.clone();
        assert_eq!(gate.call(deadline,move||{probe.store(true,Ordering::SeqCst);Ok(7)}),Err(Error::Expired));
        assert!(!called.load(Ordering::SeqCst));assert!(gate.worker.lock().unwrap().is_none());
    }
    #[test]
    fn proxy_bootstrap_keeps_the_original_utc_cap_and_bounds_a_longer_caller(){
        let wall=SystemTime::now()+Duration::from_secs(3);let mono=Instant::now()+Duration::from_secs(10);
        let deadline=IoDeadline::new(mono,wall).unwrap();assert_eq!(bounded(deadline).unwrap(),deadline);
        let long=clock(Duration::from_secs(120));let start=Instant::now();let limited=bounded(long).unwrap();
        assert!(limited.monotonic()<=start+MAX_TIME+Duration::from_millis(50));assert!(limited.wall()<long.wall());
    }
    #[test]
    fn proxy_bootstrap_utc_expiry_during_rpc_discards_the_late_right(){
        let gate=RpcGate::new();let drops=Arc::new(AtomicUsize::new(0));let owned=drops.clone();
        let deadline=IoDeadline::new(Instant::now()+Duration::from_secs(5),SystemTime::now()+Duration::from_millis(80)).unwrap();
        let(started,wait)=mpsc::sync_channel(0);let(release,blocked)=mpsc::sync_channel(0);
        let gate=Arc::new(gate);let caller=gate.clone();
        let waiter=thread::spawn(move||caller.call(deadline,move||{started.send(()).unwrap();blocked.recv().unwrap();Ok(Owned(owned))}));
        wait.recv_timeout(Duration::from_secs(1)).unwrap();assert!(matches!(waiter.join().unwrap(),Err(Error::Expired)));
        assert!(gate.worker.lock().unwrap().as_ref().is_some_and(|worker|worker.active.load(Ordering::Acquire)));
        release.send(()).unwrap();settle(&gate);assert_eq!(drops.load(Ordering::SeqCst),1);
    }
    #[test]
    fn proxy_bootstrap_timed_out_rpc_keeps_its_only_worker_until_real_completion(){
        let gate=Arc::new(RpcGate::new());let(started,wait)=mpsc::sync_channel(0);let(release,blocked)=mpsc::sync_channel(0);
        let caller=gate.clone();let waiter=thread::spawn(move||caller.call(clock(Duration::from_millis(100)),move||{started.send(()).unwrap();blocked.recv().unwrap();Ok(7)}));
        wait.recv_timeout(Duration::from_secs(1)).unwrap();assert_eq!(waiter.join().unwrap(),Err(Error::Expired));
        for _ in 0..16{assert_eq!(gate.call(clock(Duration::from_secs(1)),||Ok(8)),Err(Error::Capacity));}
        release.send(()).unwrap();settle(&gate);assert_eq!(gate.call(clock(Duration::from_secs(1)),||Ok(9)),Ok(9));settle(&gate);
    }
    #[test]
    fn proxy_bootstrap_expired_flow_lookup_keeps_its_session_quota_until_late_cleanup(){
        let gate=Arc::new(RpcGate::new());let budget=crate::proxy::transport::SessionBudget::new(1).unwrap();
        let slot=budget.reserve().unwrap();let(started,wait)=mpsc::sync_channel(0);let(release,blocked)=mpsc::sync_channel(1);
        let caller=gate.clone();let waiter=thread::spawn(move||caller.call(clock(Duration::from_millis(100)),move||{
            started.send(()).unwrap();blocked.recv().unwrap();Ok(slot)
        }));
        let observed=wait.recv_timeout(Duration::from_secs(1));
        // Always release before an assertion can unwind, so even a regressed
        // start cannot strand the fixture's synchronous worker indefinitely.
        let(result,held)=if observed.is_ok(){
            let result=waiter.join().unwrap();let held=budget.reserve().is_err();let _=release.send(());(Some(result),held)
        }else{let _=release.send(());let _=waiter.join();(None,false)};
        settle(&gate);assert!(observed.is_ok());assert!(matches!(result,Some(Err(Error::Expired))));
        assert!(held);assert!(budget.reserve().is_ok());
    }
    #[test]
    fn proxy_bootstrap_late_resource_cleanup_keeps_the_worker_reserved(){
        struct SlowDrop{started:mpsc::SyncSender<()>,release:mpsc::Receiver<()>}
        impl Drop for SlowDrop{fn drop(&mut self){self.started.send(()).unwrap();self.release.recv().unwrap();}}
        let gate=Arc::new(RpcGate::new());let(started,wait)=mpsc::sync_channel(0);let(release,blocked)=mpsc::sync_channel(0);
        let(dropping,drop_wait)=mpsc::sync_channel(0);let(cleanup,cleanup_wait)=mpsc::sync_channel(0);
        let caller=gate.clone();let waiter=thread::spawn(move||caller.call(clock(Duration::from_millis(100)),move||{
            started.send(()).unwrap();blocked.recv().unwrap();Ok(SlowDrop{started:dropping,release:cleanup_wait})
        }));
        wait.recv_timeout(Duration::from_secs(1)).unwrap();assert!(matches!(waiter.join().unwrap(),Err(Error::Expired)));
        release.send(()).unwrap();drop_wait.recv_timeout(Duration::from_secs(1)).unwrap();
        assert_eq!(gate.call(clock(Duration::from_secs(1)),||Ok(15)),Err(Error::Capacity));
        cleanup.send(()).unwrap();settle(&gate);assert_eq!(gate.call(clock(Duration::from_secs(1)),||Ok(16)),Ok(16));settle(&gate);
    }
    #[test]
    fn proxy_bootstrap_preserves_kernel_errors_and_reuses_the_same_worker(){
        let gate=RpcGate::new();let first=gate.call(clock(Duration::from_secs(1)),||Ok(thread::current().id())).unwrap();settle(&gate);
        assert_eq!(gate.call(clock(Duration::from_secs(1)),||Err::<(),_>(Error::Kernel(1102))),Err(Error::Kernel(1102)));settle(&gate);
        assert_eq!(gate.call(clock(Duration::from_secs(1)),||Ok(thread::current().id())),Ok(first));settle(&gate);
    }
    #[test]
    fn proxy_bootstrap_worker_panic_closes_waiter_without_releasing_a_running_slot(){
        let gate=RpcGate::new();assert_eq!(gate.call(clock(Duration::from_secs(1)),||->Result<(),Error>{panic!("dummy RPC fixture")}),Err(Error::Closed));settle(&gate);
        assert_eq!(gate.call(clock(Duration::from_secs(1)),||Ok(13)),Err(Error::Closed));settle(&gate);
    }
    #[test]
    fn proxy_bootstrap_never_joins_or_replaces_a_worker_in_tls_cleanup(){
        struct TlsDrop{started:mpsc::SyncSender<()>,release:mpsc::Receiver<()>}
        impl Drop for TlsDrop{fn drop(&mut self){self.started.send(()).unwrap();self.release.recv().unwrap();}}
        thread_local!{static TLS:std::cell::RefCell<Option<TlsDrop>>=const{std::cell::RefCell::new(None)};}
        let gate=Arc::new(RpcGate::new());let(started,waiting)=mpsc::sync_channel(0);let(release,blocked)=mpsc::sync_channel(0);
        let result=gate.call(clock(Duration::from_secs(1)),move||->Result<(),Error>{
            TLS.with(|slot|*slot.borrow_mut()=Some(TlsDrop{started,release:blocked}));panic!("dummy TLS fixture");
        });
        assert_eq!(result,Err(Error::Closed));waiting.recv_timeout(Duration::from_secs(1)).unwrap();
        let original=gate.worker.lock().unwrap().as_ref().unwrap()._handle.thread().id();
        let caller=gate.clone();let(answer,response)=mpsc::sync_channel(1);
        let retry=thread::spawn(move||{let _=answer.send(caller.call(clock(Duration::from_secs(1)),||Ok(17)));});
        let observed=response.recv_timeout(Duration::from_millis(250));
        // Release before joining/asserting, including when an old blocking join
        // regresses: the test itself must not strand the TLS fixture forever.
        release.send(()).unwrap();retry.join().unwrap();assert_eq!(observed,Ok(Err(Error::Closed)));
        assert_eq!(gate.worker.lock().unwrap().as_ref().unwrap()._handle.thread().id(),original);
    }
    #[test]
    fn proxy_bootstrap_mutex_contention_refuses_without_starting_a_thread(){
        let gate=RpcGate::new();let _held=gate.worker.lock().unwrap();
        assert_eq!(gate.call(clock(Duration::from_secs(1)),||Ok(14)),Err(Error::Capacity));
    }
}
