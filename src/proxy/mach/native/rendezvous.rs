//! Public SDK bootstrap APIs carry kernel rights, never numeric wire names.
//! A lookup is routing only; the exact signed Agent from the private data
//! channel must still authenticate the grant. Nothing calls these factories yet.
use super::{ReceiveRight,task,Error,SEND_STATE};
use super::handoff::{Destination,Inbox};
use crate::proxy::{mach::bootstrap::{RpcGate,bounded,service_name},transport::{IoDeadline,SessionSlot}};
use crate::proxy::root_pins::Names;
use std::sync::atomic::{AtomicBool,Ordering};

static RPC:RpcGate=RpcGate::new();
static CHECKED_IN:AtomicBool=AtomicBool::new(false);
static FLOW_RPC:RpcGate=RpcGate::new();
static FLOW_CHECKED_IN:AtomicBool=AtomicBool::new(false);
static HEALTH_RPC: RpcGate = RpcGate::new();
static HEALTH_CHECKED_IN: AtomicBool = AtomicBool::new(false);
unsafe extern "C"{
    fn task_get_special_port(task:u32,which:i32,port:*mut u32)->i32;
    fn bootstrap_check_in(bootstrap:u32,name:*const libc::c_char,port:*mut u32)->i32;
    fn bootstrap_look_up(bootstrap:u32,name:*const libc::c_char,port:*mut u32)->i32;
    fn mach_port_type(task:u32,name:u32,kind:*mut u32)->i32;
}
fn valid(name:u32)->Result<u32,Error>{if name==0||name==u32::MAX{Err(Error::Packet)}else{Ok(name)}}
fn kind(name:u32,receive:bool)->Result<(),Error>{
    let mut kind=0;let result=unsafe{mach_port_type(task(),name,&mut kind)};
    if result!=0{return Err(Error::Kernel(result));}
    let required=if receive{1<<17}else{1<<16};
    if kind&required==0||kind&((1<<18)|(1<<19)|(1<<20))!=0{return Err(Error::Packet);}Ok(())
}
#[derive(Clone,Copy)]
enum Operation{CheckIn,Lookup}
enum Service{Review,Flow,Health(Names)}
enum Right{Inbox(Inbox),FlowInbox(super::flow::Inbox),Destination(Destination)}
fn resolve(operation:Operation,service:Service)->Result<Right,Error>{
    if !SEND_STATE.available(){return Err(Error::Closed);}
    let mut bootstrap=0;
    let result=unsafe{task_get_special_port(task(),4,&mut bootstrap)}; // TASK_BOOTSTRAP_PORT
    if result!=0{return Err(Error::Kernel(result));}
    let bootstrap=Destination(valid(bootstrap)?);kind(bootstrap.0,false)?;
    let name=match service{
        Service::Review=>std::ffi::CString::from_vec_with_nul(service_name(crate::extension_update::EDITION)?.to_vec()).map_err(|_|Error::Packet)?,
        Service::Flow=>{
            let name=match operation{
                Operation::CheckIn=>{
                    let pins=crate::proxy::runtime::installed().map_err(|_|Error::Closed)?;
                    crate::proxy::root_pins::Names::for_agent(pins.policy(crate::proxy::runtime::Role::Agent)).map_err(|_|Error::Closed)?.rendezvous().to_owned()
                },
                Operation::Lookup=>crate::proxy::root_pins::installed().map_err(|_|Error::Closed)?.names().rendezvous().to_owned(),
            };
            std::ffi::CString::new(name).map_err(|_|Error::Packet)?
        },
        Service::Health(ref names) => std::ffi::CString::new(names.installation_health()).map_err(|_| Error::Packet)?,
    };
    let mut port=0;
    let result=unsafe{match operation{
        Operation::CheckIn=>bootstrap_check_in(bootstrap.0,name.as_ptr(),&mut port),
        Operation::Lookup=>bootstrap_look_up(bootstrap.0,name.as_ptr(),&mut port),
    }};
    if result!=0{return Err(Error::Kernel(result));}
    let port=valid(port)?;
    // Acquire an owner immediately after successful translation, including all
    // later validation failures and a result abandoned by an expired caller.
    let right=match operation{
        Operation::CheckIn=>{let port=ReceiveRight(port);kind(port.0,true)?;let port=port.limit()?;match service{
            Service::Review|Service::Health(_)=>Right::Inbox(Inbox(port)),Service::Flow=>Right::FlowInbox(super::flow::Inbox(port)),
        }},
        Operation::Lookup=>{let port=Destination(port);kind(port.0,false)?;Right::Destination(port)},
    };
    if !SEND_STATE.available(){return Err(Error::Closed);}Ok(right)
}
impl Inbox{
    /// Call once during installed service startup, before admitting any session.
    /// The job must already declare this edition's fixed MachServices name.
    /// No register/create fallback and no retry, even after a late failed check-in.
    pub fn check_in(deadline:IoDeadline)->Result<Self,Error>{
        let deadline=bounded(deadline)?;
        crate::child_process::initialize().map_err(|_|Error::Closed)?;
        crate::proxy::runtime::installed().map_err(|_|Error::Closed)?;
        if CHECKED_IN.swap(true,Ordering::AcqRel){return Err(Error::Closed);}
        match RPC.call(deadline,||resolve(Operation::CheckIn,Service::Review))?{Right::Inbox(inbox)=>Ok(inbox),_=>Err(Error::Packet)}
    }
}
impl Destination{
    /// Perform before opening the private review connection/holding a transfer
    /// slot. A shadowed namespace can only route an empty HELLO elsewhere; it
    /// cannot replace the kernel sender/signature required on the actual grant.
    pub fn lookup(deadline:IoDeadline)->Result<Self,Error>{
        let deadline=bounded(deadline)?;
        crate::child_process::initialize().map_err(|_|Error::Closed)?;
        crate::proxy::runtime::installed_for_client().map_err(|_|Error::Closed)?;
        match RPC.call(deadline,||resolve(Operation::Lookup,Service::Review))?{Right::Destination(destination)=>Ok(destination),_=>Err(Error::Packet)}
    }
}
impl super::flow::Inbox{
    pub(in crate::proxy) fn check_in(deadline:IoDeadline)->Result<Self,Error>{
        let deadline=bounded(deadline)?;
        crate::child_process::initialize().map_err(|_|Error::Closed)?;
        crate::proxy::runtime::installed().map_err(|_|Error::Closed)?;
        if FLOW_CHECKED_IN.swap(true,Ordering::AcqRel){return Err(Error::Closed);}
        match FLOW_RPC.call(deadline,||resolve(Operation::CheckIn,Service::Flow))?{Right::FlowInbox(inbox)=>Ok(inbox),_=>Err(Error::Packet)}
    }
}
/// Root does not spawn a verifier/child or read the service's private runtime
/// manifest. The sole worker retains the quota even after its caller expires.
pub(super) fn lookup_flow(deadline:IoDeadline,slot:SessionSlot)->Result<(Destination,SessionSlot),Error>{
    let deadline=bounded(deadline)?;
    crate::proxy::root_pins::installed().map_err(|_|Error::Closed)?;
    FLOW_RPC.call(deadline,move||match resolve(Operation::Lookup,Service::Flow)?{
        Right::Destination(destination)=>Ok((destination,slot)),_=>Err(Error::Packet),
    })
}

pub(super) fn health_check_in(deadline: IoDeadline) -> Result<Inbox, Error> {
    let deadline = bounded(deadline)?;
    crate::child_process::initialize().map_err(|_| Error::Closed)?;
    let runtime = crate::proxy::runtime::installed().map_err(|_| Error::Closed)?;
    let names = Names::for_agent(runtime.policy(crate::proxy::runtime::Role::Agent)).map_err(|_| Error::Closed)?;
    if HEALTH_CHECKED_IN.swap(true, Ordering::AcqRel) { return Err(Error::Closed); }
    match HEALTH_RPC.call(deadline, move || resolve(Operation::CheckIn, Service::Health(names)))? {
        Right::Inbox(inbox) => Ok(inbox),
        _ => Err(Error::Packet),
    }
}

pub(super) fn health_lookup(names: Names, deadline: IoDeadline) -> Result<Destination, Error> {
    if unsafe { libc::getuid() } != 0 || unsafe { libc::geteuid() } != 0 { return Err(Error::Closed); }
    let deadline = bounded(deadline)?;
    match HEALTH_RPC.call(deadline, move || resolve(Operation::Lookup, Service::Health(names)))? {
        Right::Destination(destination) => Ok(destination),
        _ => Err(Error::Packet),
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn macos_mach_receive_drop_preserves_other_owners_of_the_coalesced_name(){
        unsafe extern "C"{fn mach_port_get_refs(task:u32,name:u32,right:u32,refs:*mut u32)->i32;}
        let(inbox,destination)=Inbox::private().unwrap();let name=destination.0;assert_eq!(inbox.0.0,name);
        let(mut copy,mut kind)=(0,0);
        assert_eq!(unsafe{super::super::mach_port_extract_right(task(),name,19,&mut copy,&mut kind)},0); // COPY_SEND
        let duplicate=Destination(copy);assert_eq!(kind,17);assert_eq!(copy,name);
        drop(inbox);let mut refs=0;
        assert_eq!(unsafe{mach_port_get_refs(task(),name,4,&mut refs)},0);assert_eq!(refs,2); // DEAD_NAME
        drop(destination);assert_eq!(unsafe{mach_port_get_refs(task(),name,4,&mut refs)},0);assert_eq!(refs,1);
        drop(duplicate);
    }
    #[test]
    fn macos_mach_rendezvous_checks_actual_right_kinds_before_adoption(){
        let port=ReceiveRight::allocate().unwrap();kind(port.0,true).unwrap();assert!(kind(port.0,false).is_err());
        let(_receive,once)=ReceiveRight::new().unwrap();assert!(kind(once.0,true).is_err());assert!(kind(once.0,false).is_err());
        let(inbox,destination)=Inbox::private().unwrap();kind(destination.0,false).unwrap();kind(inbox.0.0,true).unwrap();
        assert!(valid(0).is_err());assert!(valid(u32::MAX).is_err());assert!(kind(0,false).is_err());
    }
}
