//! Installed per-user review coordinator. Wakeups carry no content or authority.
//! The original session and reservation survive through the native decision.
use super::{Error,LIMIT,review_auth::Admission,review_phase::Phase,review_routes::{Registry,Registration},waiting::{Assignment,Cancellation,Waiting}};
use crate::proxy::{custody::Authority,mach::native::handoff::{Hello,Inbox,Offer},macos::ConnectedPeer,
    owner::Owner,private_ipc::{ReviewConnection,Server},transport::{DeadlineGuard,IoDeadline,JsonSession,ReadySession},worker::Verifier};
use std::{ffi::CString,io,panic::{AssertUnwindSafe,catch_unwind},
    sync::{Arc,Mutex,OnceLock,Weak,atomic::{AtomicBool,Ordering},mpsc::{self,Receiver,SyncSender,RecvTimeoutError}},
    thread::JoinHandle,time::{Duration,Instant,SystemTime}};

const PULSE:Duration=Duration::from_millis(50);
static STARTED:AtomicBool=AtomicBool::new(false);
static INSTALLED:OnceLock<Weak<Context>>=OnceLock::new();

pub(in crate::proxy) fn available()->bool{
    INSTALLED.get().and_then(Weak::upgrade).is_some_and(|context|context.live()&&context.phase.ready())
}


struct ApprovedCore{ready:ReadySession,authority:Arc<Authority>}
pub(in crate::proxy) struct Approved{assignment:Assignment<ApprovedCore>}
impl Approved{
    pub(in crate::proxy) fn into_ready(self,expected:&Arc<Authority>)->Result<ReadySession,Error>{
        self.assignment.into_ticket().run(|job|{
            let ApprovedCore{ready,authority}=job.value;
            if !Arc::ptr_eq(&authority,expected){return Err(Error::Closed);}Ok(ready)
        })
    }
}
struct Job{session:JsonSession,authority:Arc<Authority>,guard:Arc<dyn DeadlineGuard>,complete:SyncSender<Approved>}
// A rejected task closes its socket before releasing the user's reservation.
struct Task{connection:ReviewConnection,assignment:Assignment<Job>}
struct Context{
    waiting:Mutex<Waiting<Job>>,routes:Mutex<Registry<Hello,Arc<ConnectedPeer>>>,admission:Admission,server:Arc<Server>,verifier:Arc<Verifier>,
    owner:&'static Owner,phase:Arc<Phase>,tasks:SyncSender<Task>,
}
impl Context{
    fn live(&self)->bool{self.phase.live()&&!crate::proxy::owner::service_stopped()}
    fn close(&self){
        if self.phase.stop(){self.owner.stop();}
        self.admission.stop();self.server.close();
        self.waiting.lock().unwrap_or_else(std::sync::PoisonError::into_inner).stop();
        self.routes.lock().unwrap_or_else(std::sync::PoisonError::into_inner).stop();
    }
    fn cancel(&self,token:&Cancellation){
        if let Ok(mut waiting)=self.waiting.lock(){waiting.cancel(token);}
    }
    fn accept(self:Arc<Self>){
        while self.live(){
            let deadline=match local_window(){Ok(value)=>value,Err(_)=>{self.close();break;}};
            let candidate=match self.server.accept_candidate(deadline){
                Ok(value)=>value,
                Err(_)=>{if !self.server.available(){self.close();break;}continue;},
            };
            let uid=candidate.user_id();
            let pending=match self.waiting.lock(){Ok(mut waiting)=>waiting.has_waiting(uid),Err(error)=>{drop(error.into_inner());self.close();break;}};
            if !pending||!self.live(){continue;}
            let permit=match self.admission.acquire(uid,Instant::now()){Ok(value)=>value,Err(_)=>continue};
            let connection=match candidate.authenticate(self.verifier.clone()){Ok(value)=>value,Err(_)=>continue};
            permit.authenticated();
            if !self.live()||connection.user_id()!=uid{continue;}
            let assignment=match self.waiting.lock(){
                Ok(mut waiting)=>match waiting.claim(uid){Ok(Some(value))=>value,Ok(None)|Err(_)=>continue},
                Err(error)=>{drop(error.into_inner());self.close();break;},
            };
            // try_send either transfers all custody or drops the exact rejected
            // task here. A full worker queue never allocates another slot.
            let _=self.tasks.try_send(Task{connection,assignment});
        }
    }
    fn route(self:Arc<Self>,inbox:Inbox){
        while self.live(){
            let deadline=match local_window(){Ok(value)=>value,Err(_)=>{self.close();break;}};
            let hello=match inbox.receive_poll(deadline,PULSE){
                Ok(Some(value))=>value,Ok(None)|Err(Error::Expired)=>continue,
                Err(error)if super::rejected_message(&error)=>continue,
                Err(_)=>{self.close();break;},
            };
            let destination={
                let mut routes=match self.routes.lock(){Ok(value)=>value,Err(error)=>{drop(error.into_inner());self.close();break;}};
                // This is only a cheap kernel-sender filter before queueing.
                // Offer verifies that same sender's code again on delivery.
                routes.target(hello.id(),&hello,|peer,message|message.matches_peer(peer))
            };
            if let Some(destination)=destination{let _=destination.send(hello);}
        }
    }
    fn worker(self:Arc<Self>,tasks:Arc<Mutex<Receiver<Task>>>){
        while self.live(){
            let next=match tasks.lock(){
                Ok(tasks)=>tasks.recv_timeout(PULSE),Err(error)=>{drop(error.into_inner());self.close();break;},
            };
            let task=match next{Ok(value)=>value,Err(RecvTimeoutError::Timeout)=>continue,Err(RecvTimeoutError::Disconnected)=>break};
            if !self.live(){break;}
            if catch_unwind(AssertUnwindSafe(||self.decide(task))).is_err(){self.close();break;}
        }
    }
    fn decide(self:&Arc<Self>,task:Task){
        let Task{mut connection,assignment}=task;
        if assignment.uid()!=connection.user_id(){drop(connection);drop(assignment);return;}
        let deadline=assignment.deadline();let(cancelled,gate)=assignment.flags();
        let phase=self.phase.clone();let mut completion=None;
        let result=assignment.map(|job|{
            let Job{session,authority,guard,complete}=job;
            completion=Some(complete);
            let guard=Arc::new(ReviewGuard{original:guard,cancelled,gate,phase});
            connection.bind_guard(guard.clone()).map_err(|_|Error::Closed)?;
            let peer=Arc::new(connection.peer().retained());
            let mut offer=Offer::begin(session,&authority,connection)?;
            let(registration,receive)={
                let mut routes=self.routes.lock().map_err(|_|Error::Closed)?;
                if !self.live(){return Err(Error::Closed);}
                routes.register(offer.id(),peer,deadline)?
            };
            let _route=RouteLease{context:self.clone(),registration};
            // Register before the view can wake the UI's HELLO. No global map
            // lock is held while publishing text or waiting for the person.
            offer.publish()?;
            let delivered=loop{
                let left=guard.remaining().map_err(|_|Error::Closed)?;
                if left.is_zero(){return Err(Error::Expired);}
                if !offer.valid(&authority){return Err(Error::Closed);}
                match receive.recv_timeout(left.min(PULSE)){
                    Ok(hello)=>if let Some(delivered)=offer.try_deliver(hello)?{break delivered},
                    Err(RecvTimeoutError::Timeout)=>{},Err(RecvTimeoutError::Disconnected)=>return Err(Error::Closed),
                }
            };
            guard.remaining().map_err(|_|Error::Closed)?;
            let ready=delivered.wait(&authority)?;guard.remaining().map_err(|_|Error::Closed)?;
            Ok(ApprovedCore{ready,authority})
        });
        if let Ok(result)=result{
            if let Some(complete)=completion{let _=complete.try_send(Approved{assignment:result});}
        }
    }
}
struct RouteLease{context:Arc<Context>,registration:Registration}
impl Drop for RouteLease{
    fn drop(&mut self){
        if let Ok(mut routes)=self.context.routes.lock(){
            routes.remove(&self.registration);
        }
    }
}
struct ReviewGuard{original:Arc<dyn DeadlineGuard>,cancelled:Arc<AtomicBool>,gate:Arc<AtomicBool>,phase:Arc<Phase>}
impl DeadlineGuard for ReviewGuard{
    fn remaining(&self)->io::Result<Duration>{
        if self.cancelled.load(Ordering::Acquire)||self.gate.load(Ordering::Acquire)||!self.phase.ready(){return Err(io::ErrorKind::PermissionDenied.into());}
        self.original.remaining()
    }
}
fn local_window()->Result<IoDeadline,Error>{
    let wall=SystemTime::now().checked_add(Duration::from_secs(30)).ok_or(Error::Expired)?;
    IoDeadline::new(Instant::now()+Duration::from_secs(30),wall).map_err(|_|Error::Expired)
}
fn wake(uid:u32)->Result<(),Error>{
    unsafe extern "C"{fn notify_post(name:*const libc::c_char)->u32;}
    let name=CString::new(format!("ai.milvago.{}.review-wake.{uid}",crate::extension_update::EDITION)).map_err(|_|Error::Packet)?;
    if unsafe{notify_post(name.as_ptr())}!=0{return Err(Error::Closed);}Ok(())
}
struct CancelOnDrop{context:Arc<Context>,token:Cancellation,armed:bool}
impl Drop for CancelOnDrop{fn drop(&mut self){if self.armed{self.context.cancel(&self.token);}}}
pub(in crate::proxy) fn request(session:JsonSession,authority:Arc<Authority>,uid:u32,guard:Arc<dyn DeadlineGuard>)->Result<Approved,Error>{
    let context=INSTALLED.get().and_then(Weak::upgrade).ok_or(Error::Closed)?;
    if !context.live()||!context.phase.ready(){return Err(Error::Closed);}
    guard.remaining().map_err(|_|Error::Closed)?;
    let deadline=session.io_deadline();let(send,receive)=mpsc::sync_channel(1);
    let token=context.waiting.lock().map_err(|_|Error::Closed)?.submit(uid,Job{session,authority,guard:guard.clone(),complete:send},deadline)?;
    let mut pending=CancelOnDrop{context:context.clone(),token,armed:true};wake(uid)?;
    let mut next_wake=Instant::now()+Duration::from_secs(1);
    loop{
        if !context.live(){return Err(Error::Closed);}
        let left=guard.remaining().map_err(|_|Error::Closed)?.min(deadline.remaining().map_err(|_|Error::Expired)?);
        if left.is_zero(){return Err(Error::Expired);}
        // Notifications may be coalesced or arrive while the previous outcome
        // window exits. Repeat only the wakeup, never the request or its clock.
        if Instant::now()>=next_wake{wake(uid)?;next_wake=Instant::now()+Duration::from_secs(1);}
        match receive.recv_timeout(left.min(PULSE)){
            Ok(approved)=>{guard.remaining().map_err(|_|Error::Closed)?;if !context.live(){return Err(Error::Closed);}pending.armed=false;return Ok(approved)},
            Err(RecvTimeoutError::Timeout)=>{},Err(RecvTimeoutError::Disconnected)=>return Err(Error::Closed),
        }
    }
}
pub(in crate::proxy) struct ReviewService{context:Arc<Context>,workers:Vec<JoinHandle<()>>}
impl ReviewService{
    pub(in crate::proxy) fn start(owner:&'static Owner,verifier:Arc<Verifier>,deadline:IoDeadline)->Result<Self,Error>{
        if STARTED.swap(true,Ordering::AcqRel){return Err(Error::Closed);}
        let inbox=Inbox::check_in(deadline)?;let server=Arc::new(Server::installed().map_err(|_|Error::Closed)?);
        let(send,receive)=mpsc::sync_channel(LIMIT);let tasks=Arc::new(Mutex::new(receive));
        let context=Arc::new(Context{waiting:Mutex::new(Waiting::new(unsafe{libc::geteuid()})?),routes:Mutex::new(Registry::new()),admission:Admission::new(),
            server,verifier,owner,phase:Arc::new(Phase::new()),tasks:send});
        let mut service=Self{context,workers:Vec::with_capacity(LIMIT+3)};
        if INSTALLED.set(Arc::downgrade(&service.context)).is_err(){return Err(Error::Closed);}
        service.spawn("milvago-review-route",move|context|context.route(inbox))?;
        for _ in 0..2{service.spawn("milvago-review-accept",|context|context.accept())?;}
        for _ in 0..LIMIT{let tasks=tasks.clone();service.spawn("milvago-review-decision",move|context|context.worker(tasks))?;}
        if !service.context.live()||!service.context.phase.arm(){return Err(Error::Closed);}
        Ok(service)
    }
    fn spawn(&mut self,name:&str,operation:impl FnOnce(Arc<Context>)+Send+'static)->Result<(),Error>{
        let context=self.context.clone();let fault=context.clone();
        let worker=std::thread::Builder::new().name(name.into()).stack_size(512*1024).spawn(move||{
            if catch_unwind(AssertUnwindSafe(||operation(context))).is_err(){fault.close();}
        }).map_err(|_|Error::Closed)?;
        self.workers.push(worker);Ok(())
    }
    pub(in crate::proxy) fn stop(&mut self){self.context.close();}
}
impl Drop for ReviewService{
    fn drop(&mut self){self.context.close();for worker in self.workers.drain(..){let _=worker.join();}}
}
