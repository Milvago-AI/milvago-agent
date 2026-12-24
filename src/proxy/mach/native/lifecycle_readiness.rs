//! A separate Root-only observational channel, never an App lifecycle action.
use super::{exchange,Pins,Request};
use crate::proxy::{lifecycle_service,install_operation,macos,service_health,transport::IoDeadline};
use super::super::{Error,ReceiveRight,task,fresh_io,SEND_STATE};
use super::super::handoff::{Destination,Inbox,Hello};
use std::time::{Duration,Instant};
static LOOKUP:crate::proxy::mach::bootstrap::RpcGate=crate::proxy::mach::bootstrap::RpcGate::new();
static IDS:crate::proxy::mach::IdSequence=crate::proxy::mach::IdSequence::new();
unsafe extern "C"{
    fn task_get_special_port(task:u32,which:i32,port:*mut u32)->i32;
    fn bootstrap_look_up(bootstrap:u32,name:*const libc::c_char,port:*mut u32)->i32;
    fn mach_port_type(task:u32,name:u32,kind:*mut u32)->i32;
}
fn destination(name:std::ffi::CString)->Result<Destination,Error>{
    if !SEND_STATE.available(){return Err(Error::Closed);}
    let mut bootstrap=0;
    let status=unsafe{task_get_special_port(task(),4,&mut bootstrap)};
    if status!=0{return Err(Error::Kernel(status));}
    if matches!(bootstrap,0|u32::MAX){return Err(Error::Packet);}
    let bootstrap=Destination(bootstrap);let mut kind=0;
    let status=unsafe{mach_port_type(task(),bootstrap.0,&mut kind)};
    if status!=0{return Err(Error::Kernel(status));}
    if kind&(1<<16)==0||kind&((1<<18)|(1<<19)|(1<<20))!=0{return Err(Error::Packet);}
    let mut port=0;
    let status=unsafe{bootstrap_look_up(bootstrap.0,name.as_ptr(),&mut port)};
    if status!=0{return Err(Error::Kernel(status));}
    if matches!(port,0|u32::MAX){return Err(Error::Packet);}
    let port=Destination(port);let mut kind=0;
    let status=unsafe{mach_port_type(task(),port.0,&mut kind)};
    if status!=0{return Err(Error::Kernel(status));}
    if kind&(1<<16)==0||kind&((1<<18)|(1<<19)|(1<<20))!=0||!SEND_STATE.available(){return Err(Error::Packet);}
    Ok(port)
}
pub(in crate::proxy) struct SystemEndpoint(Destination);
impl SystemEndpoint {
    pub(in crate::proxy) fn matches(&self, pins: &Pins, deadline: Instant) -> crate::Result<bool> {
        Ok(self.0.0 == system_readiness_endpoint(pins, deadline)?.0.0)
    }
}

/// A repair launched from a login session must resolve the same send right
/// as the root bootstrap namespace. Hold it across the predecessor's exchange.
pub(in crate::proxy) fn system_readiness_endpoint(pins: &Pins, deadline: Instant) -> crate::Result<SystemEndpoint> {
    unsafe extern "C" { fn bootstrap_parent(bootstrap: u32, parent: *mut u32) -> i32; }
    fn right(status: i32, name: u32) -> Result<Destination, Error> {
        if status != 0 { return Err(Error::Kernel(status)); }
        if matches!(name, 0 | u32::MAX) { return Err(Error::Packet); }
        Ok(Destination(name))
    }
    let name = std::ffi::CString::new(pins.readiness_name()?)?;
    let limit = IoDeadline::from_instant(deadline).map_err(|_| "enrolled readiness expired")?;
    LOOKUP.call(limit, move || {
        let local = destination(name.clone())?;
        let mut port = 0;
        let mut current = right(unsafe { task_get_special_port(task(), 4, &mut port) }, port)?;
        for _ in 0..16 {
            fresh_io(limit)?;
            let mut parent = 0;
            let parent = right(unsafe { bootstrap_parent(current.0, &mut parent) }, parent)?;
            if current.0 == parent.0 {
                let mut system = 0;
                let system = right(unsafe { bootstrap_look_up(parent.0, name.as_ptr(), &mut system) }, system)?;
                if system.0 != local.0 { return Err(Error::Packet); }
                return Ok(SystemEndpoint(system));
            }
            current = parent;
        }
        Err(Error::Packet)
    }).map_err(|_| "enrolled readiness system endpoint unavailable".into())
}

fn facts(inbox:&Inbox,sender:[u32;8],id:u32,deadline:IoDeadline)->Result<([u8;32],Hello),Error>{
    let mut facts=[0;32];
    for chunk in facts.chunks_exact_mut(4){
        let message=inbox.0.receive_buffer_bounded(deadline)?;
        let word=service_health::digest_word(&message.words,inbox.0.0,sender)?;
        chunk.copy_from_slice(&word.to_le_bytes());
    }
    let commit=inbox.receive(deadline)?;
    if commit.id()!=id||commit.audit()!=sender{return Err(Error::Packet);}
    fresh_io(deadline)?;Ok((facts,commit))
}
pub(super) fn serve(hello:Hello,pins:&Pins)->crate::Result<()>{
    let deadline=IoDeadline::from_instant(Instant::now()+Duration::from_secs(5)).map_err(|_|"Root readiness deadline unavailable")?;
    let sender=hello.kernel_sender();
    match exchange(&Request::root_authenticate(&sender),pins){
        Ok(_)=>{},Err(install_operation::Error::Operation|install_operation::Error::Expired)=>return Ok(()),
        Err(_)=>return Err("Root readiness authenticator custody changed".into()),
    }
    let audit=hello.audit();let id=hello.id();
    let inbox=match hello.private_endpoint(deadline){
        Ok(value)=>value,Err(Error::OwnershipAmbiguous(_)|Error::Closed)=>return Err("Root readiness right ownership lost".into()),Err(_)=>return Ok(()),
    };
    let(facts,commit)=match facts(&inbox,audit,id,deadline){
        Ok(value)=>value,Err(Error::OwnershipAmbiguous(_)|Error::Closed)=>return Err("Root readiness request ownership lost".into()),Err(_)=>return Ok(()),
    };
    let reply=match exchange(&Request::root_readiness(&sender,facts),pins){
        Ok(value)=>value,Err(install_operation::Error::Operation|install_operation::Error::Expired)=>return Ok(()),
        Err(_)=>return Err("Root readiness backend custody changed".into()),
    };
    let boot=reply.readiness_boot()?;
    if facts!=lifecycle_service::readiness_facts(pins,boot)?{return Err("Root readiness context changed".into());}
    let deadline=match reply.readiness_response_deadline(deadline){Some(value)=>value,None=>return Ok(())};
    match commit.acknowledge(deadline){
        Ok(())=>{},Err(Error::OwnershipAmbiguous(_)|Error::Closed)=>return Err("Root readiness response ownership lost".into()),Err(_)=>{},
    }
    // A queued acknowledgement cannot be recalled. The receiver retains its
    // own original cap; expiry alone does not terminate the daemon.
    if reply.check().is_err(){return Ok(());}Ok(())
}
pub(super) fn probe(pins:&Pins,boot:uuid::Uuid,deadline:Instant)->crate::Result<[u8;32]>{
    probe_peer(pins,boot,deadline).map(|peer|peer.process_digest())
}
pub(super) fn probe_peer(pins:&Pins,boot:uuid::Uuid,deadline:Instant)->crate::Result<macos::ConnectedPeer>{
    if unsafe{libc::getuid()}!=0||unsafe{libc::geteuid()}!=0{return Err("Root readiness probe requires Root".into());}
    let capture=crate::proxy::clock::capture()?;
    let limit=IoDeadline::from_instant(deadline.min(Instant::now()+Duration::from_secs(5))).map_err(|_|"Root readiness expired")?;
    let continuous=capture.map(|value|value.cap(Duration::from_secs(5))).transpose()?;
    let check=||->crate::Result<()>{
        fresh_io(limit).map_err(|_|"Root readiness expired")?;
        if let Some(cap)=&continuous{cap.remaining()?;}Ok(())
    };
    let facts=lifecycle_service::readiness_facts(pins,boot)?;
    let policy=pins.agent_policy()?;
    let name=std::ffi::CString::new(pins.readiness_name()?)?;
    check()?;
    let destination=LOOKUP.call(limit,move||destination(name)).map_err(|_|"Root readiness lookup unavailable")?;
    check()?;
    let id=IDS.next().map_err(|_|"Root readiness correlation exhausted")?;
    let reply:ReceiveRight=destination.request_header(id,limit).map_err(|_|"Root readiness HELLO failed")?;
    let mut message=reply.receive_buffer_bounded(limit).map_err(|_|"Root readiness endpoint unavailable")?;
    let(right,audit)=service_health::private_grant(&message.words,reply.0,id).map_err(|_|"Root readiness grant refused")?;
    let destination=Destination(right);message.words[2]=0;message.words[0]&=!0x1f;
    check()?;
    let peer=macos::inspect_lifecycle_root(audit,&policy,limit.monotonic()).map_err(|_|"Root readiness signing identity refused")?;
    check()?;
    for chunk in facts.chunks_exact(4){
        check()?;
        let word=u32::from_le_bytes(chunk.try_into().map_err(|_|"Root readiness word refused")?);
        destination.copy().and_then(|copy|copy.send_word(word,limit)).map_err(|_|"Root readiness challenge send failed")?;
    }
    check()?;
    let reply=destination.request_header(id,limit).map_err(|_|"Root readiness commit failed")?;
    let message=reply.receive_buffer_bounded(limit).map_err(|_|"Root readiness acknowledgement unavailable")?;
    let confirmed=service_health::acknowledgement(&message.words,reply.0,id).map_err(|_|"Root readiness envelope refused")?;
    if confirmed!=audit{return Err("Root readiness responder changed".into());}
    check()?;
    let current=macos::inspect_lifecycle_root(confirmed,&policy,limit.monotonic()).map_err(|_|"Root readiness signing identity changed")?;
    if peer.process_digest()!=current.process_digest(){return Err("Root readiness process changed".into());}
    check()?;Ok(current)
}
