//! Dedicated bounded metadata pump. Every receive is still header + audit only.
use super::{Error,ReceiveRight,fresh_io,SEND_STATE};
use super::handoff::{Destination,Inbox,Hello};
use crate::proxy::{discovery_service as wire,install_operation,lifecycle_service::{Pins,Request as PeerRequest},macos,service_health,transport::IoDeadline};
use std::{sync::{Arc,atomic::{AtomicBool,Ordering}},time::{Duration,Instant}};
static LOOKUP:crate::proxy::mach::bootstrap::RpcGate=crate::proxy::mach::bootstrap::RpcGate::new();
static IDS:crate::proxy::mach::IdSequence=crate::proxy::mach::IdSequence::new();
static GATE:wire::Gate=wire::Gate::new();
pub(super) struct Priority(wire::Priority<'static>);
impl Priority{
    pub(super) fn enter()->Self{Self(GATE.priority())}
    pub(super) fn wait(&self,deadline:Instant)->crate::Result<()>{self.0.wait(deadline)}
}
pub(super) struct Server{stop:Arc<AtomicBool>,failed:Arc<AtomicBool>,worker:Option<std::thread::JoinHandle<()>>}
impl Server{
    pub(super) fn start(inbox:Inbox,pins:Pins)->crate::Result<Self>{
        let stop=Arc::new(AtomicBool::new(false));let closing=stop.clone();let failed=Arc::new(AtomicBool::new(false));let fault=failed.clone();
        let worker=std::thread::Builder::new().name("milvago-host-metadata".into()).spawn(move||{
            let result=std::panic::catch_unwind(std::panic::AssertUnwindSafe(||pump(inbox,&pins,&closing)));
            if !matches!(result,Ok(Ok(()))){fault.store(true,Ordering::Release);}
        })?;Ok(Self{stop,failed,worker:Some(worker)})
    }
    pub(super) fn check(&self)->crate::Result<()>{if self.failed.load(Ordering::Acquire)||GATE.failed(){Err("metadata pump stopped".into())}else{Ok(())}}
}
impl Drop for Server{fn drop(&mut self){self.stop.store(true,Ordering::Release);if let Some(worker)=self.worker.take(){let _=worker.join();}}}
fn pump(inbox:Inbox,pins:&Pins,stop:&AtomicBool)->crate::Result<()>{
    while !stop.load(Ordering::Acquire){
        let io=IoDeadline::from_instant(Instant::now()+Duration::from_secs(1)).map_err(|_|"metadata poll expired")?;
        let hello=match inbox.receive_poll(io,Duration::from_millis(50)){
            Ok(Some(value))=>value,Ok(None)|Err(Error::Expired|Error::Packet|Error::Kernel(0x10004004))=>continue,
            Err(_)=>return Err("metadata receive failed".into()),
        };
        if GATE.priority_pending(){continue;}
        if serve(hello,pins,stop).is_err(){
            if !SEND_STATE.available()||GATE.failed(){return Err("metadata right ownership lost".into());}
            std::thread::sleep(Duration::from_millis(100));
        }
    }Ok(())
}
fn check(deadline:&wire::Deadline,stop:&AtomicBool)->crate::Result<()>{
    deadline.check()?;if stop.load(Ordering::Acquire)||GATE.priority_pending(){return Err("metadata yield required".into());}Ok(())
}
fn word(inbox:&Inbox,sender:[u32;8],io:IoDeadline,guard:&impl Fn()->crate::Result<()>)->crate::Result<u32>{
    let value=inbox.0.receive_buffer_checked(io,&||guard().map_err(|_|Error::Expired)).map_err(|_|"metadata word unavailable")?;
    Ok(service_health::digest_word(&value.words,inbox.0.0,sender).map_err(|_|"metadata sender changed")?)
}
fn receive(inbox:&Inbox,sender:[u32;8],io:IoDeadline,limit:usize,guard:&impl Fn()->crate::Result<()>)->crate::Result<zeroize::Zeroizing<Vec<u8>>>{
    let length=word(inbox,sender,io,guard)? as usize;
    if length==0||length>limit{return Err("metadata frame limit".into());}
    let mut bytes=zeroize::Zeroizing::new(Vec::with_capacity(length));
    while bytes.len()<length{
        guard()?;let chunk=word(inbox,sender,io,guard)?.to_le_bytes();let count=(length-bytes.len()).min(4);
        if chunk[count..].iter().any(|v|*v!=0){return Err("metadata frame padding".into());}bytes.extend_from_slice(&chunk[..count]);
    }guard()?;Ok(bytes)
}
fn send(destination:&Destination,bytes:&[u8],io:IoDeadline,guard:&impl Fn()->crate::Result<()>)->crate::Result<()>{
    if bytes.is_empty()||bytes.len()>wire::RESPONSE_LIMIT{return Err("metadata frame limit".into());}
    guard()?;destination.copy().and_then(|d|d.send_word(bytes.len()as u32,io)).map_err(|_|"metadata length send failed")?;
    for chunk in bytes.chunks(4){guard()?;let mut word=[0;4];word[..chunk.len()].copy_from_slice(chunk);
        destination.copy().and_then(|d|d.send_word(u32::from_le_bytes(word),io)).map_err(|_|"metadata word send failed")?;}
    guard()
}
fn serve(hello:Hello,pins:&Pins,stop:&AtomicBool)->crate::Result<()>{
    let deadline=wire::Deadline::capture()?;let io=deadline.io()?;let guard=||check(&deadline,stop);
    let sender=hello.kernel_sender();let peer=PeerRequest::service_authenticate(&sender);
    let work=GATE.begin()?;
    let authenticated=install_operation::lifecycle_exchange_capped(&peer,io.monotonic(),&guard);
    if matches!(authenticated,Err(install_operation::Error::Cleanup)){return Err("metadata authenticator ownership lost".into());}
    work.complete();let authenticated=authenticated.map_err(|_|"metadata authentication refused")?;
    if authenticated.pins()!=pins{return Err("metadata installation changed".into());}authenticated.check()?;guard()?;
    let audit=hello.audit();let id=hello.id();let inbox=hello.private_endpoint(io).map_err(|_|"metadata private endpoint failed")?;
    let mut callback=inbox.0.receive_buffer_checked(io,&||guard().map_err(|_|Error::Expired)).map_err(|_|"metadata callback missing")?;
    let right=service_health::discovery_callback(&callback.words,inbox.0.0,id,audit).map_err(|_|"metadata callback refused")?;
    let output=Destination(right);callback.words[2]=0;callback.words[0]&=!0x1f;drop(callback);
    let bytes=receive(&inbox,audit,io,wire::REQUEST_LIMIT,&guard)?;let request=wire::Request::parse(&bytes)?;
    let commit=inbox.receive(io).map_err(|_|"metadata commit missing")?;
    if commit.id()!=id||commit.audit()!=audit{return Err("metadata commit sender changed".into());}guard()?;
    let input=wire::RootRequest::new(deadline.origin.clone(),request,&peer)?;
    guard()?;let work=GATE.begin()?;
    // Priority closes new admissions and waits for this owned child to reap.
    // It does not interrupt a durable quota write already in progress.
    let running=||->crate::Result<()>{deadline.check()?;if stop.load(Ordering::Acquire){return Err("metadata stopping".into());}Ok(())};
    let response=install_operation::discovery::exchange(&input,&deadline,&running);
    if matches!(response,Err(install_operation::Error::Cleanup)){return Err("metadata worker ownership lost".into());}
    work.complete();let response=response.map_err(|_|"metadata worker refused")?;
    let checked=||->crate::Result<()>{guard()?;response.check(&deadline)};
    let bytes=zeroize::Zeroizing::new(response.bytes(&input.request)?);checked()?;
    send(&output,&bytes,io,&checked)?;commit.acknowledge(io).map_err(|_|"metadata acknowledgement failed")?;checked()
}

unsafe extern "C"{
    fn task_get_special_port(task:u32,which:i32,port:*mut u32)->i32;
    fn bootstrap_look_up(bootstrap:u32,name:*const libc::c_char,port:*mut u32)->i32;
    fn mach_port_type(task:u32,name:u32,kind:*mut u32)->i32;
}
fn destination(name:std::ffi::CString)->Result<Destination,Error>{
    if !SEND_STATE.available(){return Err(Error::Closed);}let mut port=0;
    let status=unsafe{task_get_special_port(super::task(),4,&mut port)};if status!=0{return Err(Error::Kernel(status));}
    let bootstrap=Destination(port);if matches!(port,0|u32::MAX){return Err(Error::Packet);}let mut kind=0;
    if unsafe{mach_port_type(super::task(),port,&mut kind)}!=0||kind&(1<<16)==0||kind&((1<<18)|(1<<19)|(1<<20))!=0{return Err(Error::Packet);}
    let mut port=0;let status=unsafe{bootstrap_look_up(bootstrap.0,name.as_ptr(),&mut port)};if status!=0{return Err(Error::Kernel(status));}
    let destination=Destination(port);if matches!(port,0|u32::MAX){return Err(Error::Packet);}
    if unsafe{mach_port_type(super::task(),port,&mut kind)}!=0||kind&(1<<16)==0||kind&((1<<18)|(1<<19)|(1<<20))!=0{return Err(Error::Packet);}Ok(destination)
}
pub(in crate::proxy) fn client(authorization:crate::Envelope,collect:bool,sequence:u64,host_cursor:usize)->crate::Result<wire::Response>{
    let deadline=wire::Deadline::capture()?;let io=deadline.io()?;
    let pins=crate::proxy::runtime::installed_for_client()?;
    if unsafe{libc::getuid()}!=pins.service_uid()||unsafe{libc::geteuid()}!=pins.service_uid(){return Err("metadata service account required".into());}
    let(team,_,_)=pins.agent().worker_parts();let name=std::ffi::CString::new(format!("{team}.ai.milvago.{}.host-discovery",crate::extension_update::EDITION))?;
    let request=wire::Request::new(pins.digest(),authorization,collect,sequence,host_cursor)?;
    let bytes=zeroize::Zeroizing::new(request.bytes()?);deadline.check()?;
    let destination=LOOKUP.call(io,move||destination(name)).map_err(|_|"metadata service unavailable")?;
    let id=IDS.next().map_err(|_|"metadata request ids exhausted")?;
    let reply:ReceiveRight=destination.request_header(id,io).map_err(|_|"metadata HELLO failed")?;
    let mut grant=reply.receive_buffer_bounded(io).map_err(|_|"metadata private grant missing")?;
    let(right,audit)=service_health::private_grant(&grant.words,reply.0,id).map_err(|_|"metadata private grant refused")?;
    let destination=Destination(right);grant.words[2]=0;grant.words[0]&=!0x1f;drop(grant);
    let peer=macos::inspect_discovery_root(audit,pins.agent(),pins.service_uid(),io.monotonic()).map_err(|_|"metadata Root identity refused")?;
    let guard=||->crate::Result<()>{deadline.check()?;fresh_io(io).map_err(|_|"metadata expired")?;Ok(())};
    guard()?;let(output,callback)=Inbox::private().map_err(|_|"metadata reply inbox failed")?;
    destination.copy().and_then(|d|d.discovery_callback(callback,id,io)).map_err(|_|"metadata callback delivery failed")?;
    send(&destination,&bytes,io,&guard)?;let commit=destination.request_header(id,io).map_err(|_|"metadata commit send failed")?;
    let bytes=receive(&output,audit,io,wire::RESPONSE_LIMIT,&guard)?;
    let acknowledgement=commit.receive_buffer_bounded(io).map_err(|_|"metadata completion missing")?;
    if service_health::acknowledgement(&acknowledgement.words,commit.0,id).map_err(|_|"metadata completion refused")?!=audit{return Err("metadata completion sender changed".into());}
    let current=macos::inspect_discovery_root(audit,pins.agent(),pins.service_uid(),io.monotonic()).map_err(|_|"metadata Root identity changed")?;
    if peer.process_digest()!=current.process_digest()||peer.kernel_audit()!=current.kernel_audit(){return Err("metadata Root process changed".into());}
    let response=wire::Delivery::parse(&bytes,&request)?;response.check(&deadline)?;guard()?;Ok(response.response)
}
