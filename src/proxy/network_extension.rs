//! Root system-extension entry. Routing is deny-only; it grants no TLS or
//! plaintext authority. Every actual flow obtains a fresh authenticated decision.
use super::mach::{Error,native::flow::{ConnectStep,RootWindow,RootChannel,RootFlowWindow}};
use super::flow_protocol::{Metadata,RoutingReply,RoutingEntry};
use milvago_macos_flow_ipc::provider::{self,QUALIFICATION_REQUIRED,UNAVAILABLE,STOPPED,DENY_READY};
use std::{collections::BTreeMap,sync::{Arc,Mutex,OnceLock,atomic::{AtomicBool,AtomicU64,Ordering}}};
static STOP:AtomicBool=AtomicBool::new(false);
static QUERYING:AtomicBool=AtomicBool::new(false);
static WINDOW:Mutex<Option<Arc<RootWindow>>>=Mutex::new(None);
static ROUTING:Mutex<Option<Arc<Vec<RoutingEntry>>>>=Mutex::new(None);
struct NativeFlow{window:RootFlowWindow,_slot:crate::proxy::transport::SessionSlot}
static FLOWS:OnceLock<Mutex<BTreeMap<u64,Arc<NativeFlow>>>>=OnceLock::new();
static FLOW_BUDGET:OnceLock<Result<crate::proxy::transport::SessionBudget,crate::proxy::transport::SessionError>>=OnceLock::new();
static NEXT:AtomicU64=AtomicU64::new(1);

extern "C" fn stop(){
    STOP.store(true,Ordering::Release);
    if let Some(window)=WINDOW.lock().unwrap_or_else(std::sync::PoisonError::into_inner).as_ref(){window.cancel();}
    if let Some(flows)=FLOWS.get(){let pending:Vec<_>=flows.lock().unwrap_or_else(std::sync::PoisonError::into_inner).values().cloned().collect();for flow in pending{flow.window.cancel();}}
}
fn prepare()->Result<(),Error>{
    if STOP.load(Ordering::Acquire)||QUERYING.swap(true,Ordering::AcqRel){return Err(Error::Closed);}
    let result=(||{
        let window=Arc::new(RootWindow::begin_request()?);
        let mut slot=WINDOW.try_lock().map_err(|_|Error::Capacity)?;
        if STOP.load(Ordering::Acquire)||slot.is_some(){window.cancel();return Err(Error::Closed);}
        *slot=Some(window);Ok(())
    })();
    if result.is_err(){QUERYING.store(false,Ordering::Release);}result
}
extern "C" fn begin()->u32{
    match std::panic::catch_unwind(prepare){Ok(Ok(()))=>0,Ok(Err(_))if STOP.load(Ordering::Acquire)=>STOPPED,
        Ok(Err(_))=>UNAVAILABLE,Err(_)=>{stop();UNAVAILABLE}}
}
// These private callback values are failures only. The native bridge
// converts them back to UNAVAILABLE before returning an NSError to macOS.
enum QueryFailure { Unavailable, Connect(ConnectStep), Routing }
impl QueryFailure {
    fn status(self)->u32 {
        match self {
            Self::Unavailable=>UNAVAILABLE,
            Self::Routing=>18,
            Self::Connect(step)=>match step {
                ConnectStep::Window=>10, ConnectStep::Pins=>11, ConnectStep::Capacity=>12,
                ConnectStep::Lookup=>13, ConnectStep::Hello=>14, ConnectStep::Identity=>15,
                ConnectStep::Reply=>16, ConnectStep::Sockets=>17,
            },
        }
    }
}
fn query()->Result<bool,QueryFailure>{
    struct Query;
    impl Drop for Query{fn drop(&mut self){
        if let Some(window)=WINDOW.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take(){window.cancel();}
        QUERYING.store(false,Ordering::Release);
    }}
    let _query=Query;
    if STOP.load(Ordering::Acquire){return Err(QueryFailure::Unavailable);}
    let window=WINDOW.lock().map_err(|_|QueryFailure::Unavailable)?.as_ref().cloned().ok_or(QueryFailure::Unavailable)?;
    let channel=RootChannel::connect(&window).map_err(|(step,_)|QueryFailure::Connect(step))?;
    match channel.query_routing().map_err(|_|QueryFailure::Routing)?{
        RoutingReply::Unavailable=>Ok(false),
        RoutingReply::DenyOnly(entries)=>{
            if STOP.load(Ordering::Acquire){return Err(QueryFailure::Unavailable);}
            *ROUTING.lock().map_err(|_|QueryFailure::Unavailable)?=Some(Arc::new(entries));
            if STOP.load(Ordering::Acquire){return Err(QueryFailure::Unavailable);}Ok(true)
        },
    }
}
extern "C" fn scope()->u32{
    let result=std::panic::catch_unwind(query);
    if STOP.load(Ordering::Acquire){return STOPPED;}
    match result{Ok(Ok(true))=>DENY_READY,Ok(Ok(false))=>QUALIFICATION_REQUIRED,Ok(Err(failure))=>failure.status(),Err(_)=>{stop();UNAVAILABLE}}
}
#[cfg(test)]
#[test]
fn routing_connection_diagnostics_are_distinct_from_provider_decisions(){
    use ConnectStep::*;
    assert_eq!([Window,Pins,Capacity,Lookup,Hello,Identity,Reply,Sockets].map(|s|QueryFailure::Connect(s).status()),
               [10,11,12,13,14,15,16,17]);
    assert_eq!(QueryFailure::Routing.status(),18);
    assert_eq!(QueryFailure::Unavailable.status(),UNAVAILABLE);
}
extern "C" fn routing_count()->u32{
    if STOP.load(Ordering::Acquire){return u32::MAX;}
    let count=ROUTING.lock().ok().and_then(|rows|rows.as_ref().map(|rows|rows.len()));
    super::flow_protocol::native_routing_count(STOP.load(Ordering::Acquire),count)
}
unsafe extern "C" fn routing_at(index:u32,hash:*mut u8,host:*mut u8,capacity:usize)->usize{
    if STOP.load(Ordering::Acquire)||hash.is_null()||host.is_null()||capacity<254{return 0;}
    let Ok(rows)=ROUTING.lock()else{return 0;};let Some(row)=rows.as_ref().and_then(|rows|rows.get(index as usize))else{return 0;};
    if row.host.is_empty()||row.host.len()>253{return 0;}
    // Synchronous copies into native-owned buffers; no borrowed Rust pointer is
    // retained by a settings completion or asynchronous flow callback.
    unsafe{std::ptr::copy_nonoverlapping(row.hash.as_ptr(),hash,20);std::ptr::copy_nonoverlapping(row.host.as_ptr(),host,row.host.len());host.add(row.host.len()).write(0);}
    row.host.len()
}
fn prepare_flow()->Result<u64,Error>{
    if STOP.load(Ordering::Acquire){return Err(Error::Closed);}
    // Called on the NE callback before metadata reads or queueing.
    let window=RootFlowWindow::begin()?;
    let budget=FLOW_BUDGET.get_or_init(||crate::proxy::transport::SessionBudget::new(16)).as_ref().map_err(|_|Error::Closed)?;
    let slot=budget.reserve().map_err(|_|Error::Capacity)?;
    let window=Arc::new(NativeFlow{window,_slot:slot});
    let mut flows=FLOWS.get_or_init(||Mutex::new(BTreeMap::new())).try_lock().map_err(|_|Error::Capacity)?;
    if STOP.load(Ordering::Acquire){window.window.cancel();return Err(Error::Closed);}
    if flows.len()>=16{return Err(Error::Capacity);}
    let id=NEXT.fetch_update(Ordering::AcqRel,Ordering::Acquire,|old|old.checked_add(1)).map_err(|_|Error::Closed)?;
    flows.insert(id,window);Ok(id)
}
extern "C" fn begin_flow()->u64{
    match std::panic::catch_unwind(prepare_flow){Ok(Ok(id))=>id,Ok(Err(Error::Capacity))=>0,_=>{stop();0}}
}
unsafe extern "C" fn decide_flow(id:u64,bytes:*const u8,length:usize,transport:u32)->u32{
    let result=std::panic::catch_unwind(||{
        if STOP.load(Ordering::Acquire)||bytes.is_null()||!(72..=325).contains(&length){return Err(Error::Closed);}
        let tcp=super::flow_protocol::tcp_entry(transport).ok_or(Error::Packet)?;
        let window=FLOWS.get().ok_or(Error::Closed)?.lock().map_err(|_|Error::Closed)?.get(&id).cloned().ok_or(Error::Closed)?;
        let metadata=Metadata::from_native_bytes(unsafe{std::slice::from_raw_parts(bytes,length)}).map_err(|_|Error::Packet)?;
        let matched=metadata.hostname().is_some_and(|host|ROUTING.lock().ok().is_some_and(|rows|rows.as_ref().is_some_and(|rows|rows.iter().any(|row|row.hash==metadata.cdhash()&&row.host==host))));
        if !matched{return Err(Error::Declined);}
        window.window.decide(&metadata,tcp)
    });
    if STOP.load(Ordering::Acquire){return STOPPED;}
    match result{Ok(Ok(false))=>1,Ok(Ok(true))=>4,Ok(Err(_))=>UNAVAILABLE,Err(_)=>{stop();UNAVAILABLE}}
}
extern "C" fn release_flow(id:u64){
    if id==0{return;}
    if let Some(flows)=FLOWS.get(){let window=flows.lock().unwrap_or_else(std::sync::PoisonError::into_inner).remove(&id);if let Some(window)=window{window.window.cancel();}}
}
fn get_flow(id:u64)->Result<Arc<NativeFlow>,Error>{
    if id==0||STOP.load(Ordering::Acquire){return Err(Error::Closed);}
    FLOWS.get().ok_or(Error::Closed)?.lock().map_err(|_|Error::Closed)?.get(&id).cloned().ok_or(Error::Closed)
}
extern "C" fn flow_alive(id:u64)->u32{
    match std::panic::catch_unwind(||get_flow(id).is_ok_and(|flow|flow.window.alive())){Ok(true)=>1,Ok(false)=>0,Err(_)=>{stop();0}}
}
extern "C" fn cancel_flow(id:u64){
    if let Some(flows)=FLOWS.get(){let flow=flows.lock().unwrap_or_else(std::sync::PoisonError::into_inner).get(&id).cloned();if let Some(flow)=flow{flow.window.cancel();}}
}
unsafe extern "C" fn read_flow(id:u64,bytes:*mut u8,length:usize)->isize{
    let result=std::panic::catch_unwind(||{
        if bytes.is_null()||!(1..=16*1024).contains(&length){return Err(Error::Packet);}
        let flow=get_flow(id)?;flow.window.read(unsafe{std::slice::from_raw_parts_mut(bytes,length)})
    });match result{Ok(Ok(count))=>count as isize,Ok(Err(_))=>-1,Err(_)=>{stop();-1}}
}
unsafe extern "C" fn write_flow(id:u64,bytes:*const u8,length:usize)->u32{
    let result=std::panic::catch_unwind(||{
        if bytes.is_null()||!(1..=64*1024).contains(&length){return Err(Error::Packet);}
        let flow=get_flow(id)?;flow.window.write(unsafe{std::slice::from_raw_parts(bytes,length)})
    });match result{Ok(Ok(()))=>0,Ok(Err(_))=>UNAVAILABLE,Err(_)=>{stop();UNAVAILABLE}}
}
extern "C" fn finish_input(id:u64)->u32{
    match std::panic::catch_unwind(||get_flow(id)?.window.finish_input()){Ok(Ok(()))=>0,Ok(Err(_))=>UNAVAILABLE,Err(_)=>{stop();UNAVAILABLE}}
}
unsafe extern "C" fn upstream_next(id:u64,bytes:*mut u8,capacity:usize,length:*mut usize)->u32{
    let result=std::panic::catch_unwind(||{
        if bytes.is_null()||length.is_null()||capacity!=super::upstream_wire::CHUNK{return Err(Error::Packet);}
        let next=get_flow(id)?.window.upstream_next(unsafe{std::slice::from_raw_parts_mut(bytes,capacity)})?;
        if let Some((kind,size))=next{unsafe{length.write(size);}Ok(kind as u32)}else{unsafe{length.write(0);}Ok(0)}
    });match result{Ok(Ok(kind))=>kind,Ok(Err(_))=>255,Err(_)=>{stop();255}}
}
unsafe extern "C" fn upstream_complete(id:u64,bytes:*const u8,length:usize)->u32{
    let result=std::panic::catch_unwind(||{
        if bytes.is_null()||length>super::upstream_wire::CHUNK{return Err(Error::Packet);}
        get_flow(id)?.window.upstream_complete(unsafe{std::slice::from_raw_parts(bytes,length)})
    });match result{Ok(Ok(()))=>0,Ok(Err(_))=>UNAVAILABLE,Err(_)=>{stop();UNAVAILABLE}}
}
extern "C" fn upstream_alive(id:u64,kind:u32)->u32{
    match std::panic::catch_unwind(||u8::try_from(kind).ok().is_some_and(|kind|get_flow(id).is_ok_and(|flow|flow.window.upstream_alive(kind)))){Ok(true)=>1,Ok(false)=>0,Err(_)=>{stop();0}}
}
pub fn run()->crate::Result<()>{
    if unsafe{libc::getuid()}!=0||unsafe{libc::geteuid()}!=0{return Err("network provider requires its installed service identity".into());}
    provider::run(provider::Callbacks{prepare:begin,query:scope,stop,routing_count,routing_at,begin_flow,decide_flow,release_flow,flow_alive,cancel_flow,read_flow,write_flow,finish_input,upstream_next,upstream_complete,upstream_alive}).map_err(|_|"network provider unavailable".into())
}
