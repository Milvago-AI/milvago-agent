//! Direct launchd-owned Root ingress. No listener or rights are owned by workers.
use super::{Error,ReceiveRight,task,fresh_io};
use super::handoff::{Destination,Inbox,Hello};
use crate::proxy::{install_operation,lifecycle_service::{AppAction,Pins,Request},transport::IoDeadline};
use std::{sync::atomic::{AtomicBool,Ordering},time::{Duration,Instant}};
static CHECKED_IN:AtomicBool=AtomicBool::new(false);
static BOOTSTRAP:super::super::bootstrap::RpcGate=super::super::bootstrap::RpcGate::new();
#[path="lifecycle_readiness.rs"]
mod readiness;
unsafe extern "C"{
    fn task_get_special_port(task:u32,which:i32,port:*mut u32)->i32;
    fn bootstrap_check_in(bootstrap:u32,name:*const libc::c_char,port:*mut u32)->i32;
    fn mach_port_type(task:u32,name:u32,kind:*mut u32)->i32;
}
fn resolve(name:std::ffi::CString)->Result<Inbox,Error>{
    let mut bootstrap=0;
    let status=unsafe{task_get_special_port(task(),4,&mut bootstrap)};
    if status!=0{return Err(Error::Kernel(status));}
    if matches!(bootstrap,0|u32::MAX){return Err(Error::Packet);}
    let bootstrap=Destination(bootstrap);let mut bootstrap_kind=0;
    let status=unsafe{mach_port_type(task(),bootstrap.0,&mut bootstrap_kind)};
    if status!=0{return Err(Error::Kernel(status));}
    if bootstrap_kind&(1<<16)==0||bootstrap_kind&((1<<18)|(1<<19)|(1<<20))!=0{return Err(Error::Packet);}
    let mut port=0;
    let status=unsafe{bootstrap_check_in(bootstrap.0,name.as_ptr(),&mut port)};
    if status!=0{return Err(Error::Kernel(status));}
    if matches!(port,0|u32::MAX){return Err(Error::Packet);}
    let port=ReceiveRight(port);let mut kind=0;
    let status=unsafe{mach_port_type(task(),port.0,&mut kind)};
    if status!=0{return Err(Error::Kernel(status));}
    if kind&(1<<17)==0||kind&((1<<18)|(1<<19)|(1<<20))!=0{return Err(Error::Packet);}
    Ok(Inbox(port.limit()?))
}
fn check_in(pins:&Pins)->crate::Result<(Inbox,Inbox,Inbox)>{
    if unsafe{libc::getuid()}!=0||unsafe{libc::geteuid()}!=0||CHECKED_IN.swap(true,Ordering::AcqRel){return Err("Root lifecycle check-in refused".into());}
    let name=std::ffi::CString::new(pins.service_name()?)?;
    let deadline=IoDeadline::from_instant(Instant::now()+Duration::from_secs(5)).map_err(|_|"lifecycle check-in expired")?;
    let app=BOOTSTRAP.call(deadline,move||resolve(name)).map_err(|_|"launchd lifecycle service unavailable")?;
    let name=std::ffi::CString::new(pins.readiness_name()?)?;
    let root=BOOTSTRAP.call(deadline,move||resolve(name)).map_err(|_|"launchd Root readiness service unavailable")?;
    let name=std::ffi::CString::new(pins.discovery_name()?)?;
    let metadata=BOOTSTRAP.call(deadline,move||resolve(name)).map_err(|_|"launchd metadata service unavailable")?;
    Ok((app,root,metadata))
}
fn request(inbox:&Inbox,sender:[u32;8],id:u32,deadline:IoDeadline)->Result<(AppAction,Hello),Error>{
    let mut words=[0;8];
    for word in &mut words{
        let message=inbox.0.receive_buffer_bounded(deadline)?;
        *word=crate::proxy::service_health::digest_word(&message.words,inbox.0.0,sender)?;
    }
    let commit=inbox.receive(deadline)?;
    if commit.id()!=id||commit.audit()!=sender{return Err(Error::Packet);}
    let action=AppAction::decode(words).map_err(|_|Error::Packet)?;fresh_io(deadline)?;Ok((action,commit))
}
fn exchange(request:&Request,pins:&Pins)->Result<crate::proxy::lifecycle_service::Delivery,install_operation::Error>{
    let reply=match crate::proxy::policy::installation::retained_lifecycle_exchange(request,pins).map_err(|_|install_operation::Error::Operation)?{
        Some(reply)=>reply,None=>install_operation::lifecycle_exchange(request)?,
    };
    if reply.pins()!=pins{return Err(install_operation::Error::Preparation);}Ok(reply)
}
pub(in crate::proxy) fn run()->crate::Result<()>{
    if unsafe{libc::getuid()}!=0||unsafe{libc::geteuid()}!=0{return Err("network coordinator requires Root".into());}
    let(pins,inbox,root,metadata)=crate::proxy::policy::installation::admit_coordinator_startup(|lease|{
        lease()?;let describe=Request::describe();
        let reply=install_operation::lifecycle_exchange(&describe).map_err(|_|"lifecycle identity unavailable")?;
        let pins=reply.pins().clone();lease()?;
        let(inbox,root,metadata)=check_in(&pins)?;lease()?;Ok((pins,inbox,root,metadata))
    })?;
    let metadata=super::discovery::Server::start(metadata,pins.clone())?;
    loop{
        metadata.check()?;
        let deadline=IoDeadline::from_instant(Instant::now()+Duration::from_secs(1)).map_err(|_|"readiness poll expired")?;
        match root.receive_poll(deadline,Duration::from_millis(50)){
            Ok(Some(hello))=>{let priority=super::discovery::Priority::enter();if priority.wait(Instant::now()+Duration::from_secs(5)).is_ok(){readiness::serve(hello,&pins)?;}},
            Ok(None)|Err(Error::Expired|Error::Packet)=>{},
            Err(_)=>return Err("Root readiness receive unavailable".into()),
        }
        let deadline=IoDeadline::from_instant(Instant::now()+Duration::from_secs(1)).map_err(|_|"lifecycle poll expired")?;
        let hello=match inbox.receive_poll(deadline,Duration::from_millis(50)){
            Ok(Some(value))=>value,Ok(None)|Err(Error::Expired|Error::Packet)=>continue,
            Err(_)=>return Err("lifecycle receive unavailable".into()),
        };
        let priority=super::discovery::Priority::enter();
        if priority.wait(Instant::now()+Duration::from_secs(5)).is_err(){continue;}
        let sender=hello.kernel_sender();
        let authenticated=exchange(&Request::authenticate(&sender),&pins);
        match authenticated{
            Ok(_)=>{},Err(install_operation::Error::Operation|install_operation::Error::Expired)=>continue,
            Err(_)=>return Err("lifecycle worker ownership or identity changed".into()),
        }
        let audit=hello.audit();let id=hello.id();
        let deadline=IoDeadline::from_instant(Instant::now()+Duration::from_secs(5)).map_err(|_|"lifecycle handshake expired")?;
        let private=match hello.private_endpoint(deadline){Ok(value)=>value,Err(Error::OwnershipAmbiguous(_)|Error::Closed)=>return Err("lifecycle send ownership lost".into()),Err(_)=>continue};
        let(action,commit)=match request(&private,audit,id,deadline){Ok(value)=>value,Err(Error::OwnershipAmbiguous(_)|Error::Closed)=>return Err("lifecycle request ownership lost".into()),Err(_)=>continue};
        let reply=match exchange(&Request::received(&sender,action),&pins){
            Ok(value)=>value,Err(install_operation::Error::Operation|install_operation::Error::Expired)=>continue,
            Err(_)=>return Err("lifecycle worker ownership or identity changed".into()),
        };
        let local=IoDeadline::from_instant(Instant::now()+Duration::from_secs(5)).map_err(|_|"lifecycle response expired")?;
        let deadline=match reply.response_deadline(local){Ok(value)=>value,Err(_)=>continue};
        let body=match reply.wire(){Ok(value)=>value,Err(_)=>continue};
        match commit.lifecycle_reply(body,deadline){
            Ok(())=>{},Err(Error::OwnershipAmbiguous(_)|Error::Closed)=>return Err("lifecycle response ownership lost".into()),Err(_)=>{},
        }
        // A queued message cannot be recalled; the App must retain the same
        // response expiry/TTL rather than opening a new permission window.
        if reply.check().is_err(){continue;}
    }
}

pub(in crate::proxy) use readiness::system_readiness_endpoint;
pub(in crate::proxy) fn probe(pins:&Pins,boot:uuid::Uuid,deadline:Instant)->crate::Result<[u8;32]>{
    readiness::probe(pins,boot,deadline)
}
pub(in crate::proxy) fn probe_peer(pins:&Pins,boot:uuid::Uuid,deadline:Instant)->crate::Result<crate::proxy::macos::ConnectedPeer>{readiness::probe_peer(pins,boot,deadline)}
