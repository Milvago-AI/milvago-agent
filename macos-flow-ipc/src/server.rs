//! The native server owns its callback context through all accepted endpoints.
//! A callback must match the pending kernel-observed Mach sender and nonce;
//! these XPC metadata fields alone never authorize a flow or application text.
use crate::{Error,validate_inputs};
use std::{marker::PhantomData,rc::Rc,sync::{Arc,atomic::{AtomicBool,Ordering}}};

pub struct Call{nonce:[u8;32],uid:u32,pid:i32,session:u32}
impl Call{
    pub fn nonce(&self)->&[u8;32]{&self.nonce}
    pub fn uid(&self)->u32{self.uid}
    pub fn pid(&self)->i32{self.pid}
    pub fn audit_session(&self)->u32{self.session}
}
pub trait Handler:Send+Sync+'static{
    /// Consume the exact pending nonce once, check its original deadline and
    /// revalidate its captured full kernel sender. PID alone is never a match.
    fn allow(&self,call:&Call)->bool;
}
impl<F:Fn(&Call)->bool+Send+Sync+'static> Handler for F{fn allow(&self,call:&Call)->bool{self(call)}}
struct State{closed:AtomicBool,handler:Arc<dyn Handler>}
impl State{
    fn close(&self){self.closed.store(true,Ordering::Release);}
    #[cfg(any(target_os="macos",test))]
    fn dispatch(&self,nonce:[u8;32],uid:u32,pid:i32,session:u32)->bool{
        if self.closed.load(Ordering::Acquire)||nonce==[0;32]||uid!=0||pid<=0{return false;}
        let call=Call{nonce,uid,pid,session};
        let result=std::panic::catch_unwind(std::panic::AssertUnwindSafe(||self.handler.allow(&call)));
        match result{
            Ok(allowed)=>allowed&&!self.closed.load(Ordering::Acquire),
            Err(_)=>{self.close();false},
        }
    }
}

/// Explicit startup only. The adapter supplies the installed Flow requirement
/// and fixed App Group service name. No import starts a listener. Stop closes
/// callbacks immediately; native ownership retains their context until quiescent.
pub struct Server{
    state:Arc<State>,
    #[cfg(target_os="macos")]
    handle:Option<std::ptr::NonNull<std::ffi::c_void>>,
    // The listener owner stays on its startup thread; callbacks use Arc<State>.
    _thread:PhantomData<Rc<()>>,
}
impl Server{
    pub fn start(service:&str,requirement:&str,handler:Arc<dyn Handler>)->Result<Self,Error>{
        validate_inputs(service,requirement)?;
        #[cfg(target_os="macos")]{
            use std::ffi::{CString,c_void};
            let service=CString::new(service).map_err(|_|Error::Configuration)?;
            let rule=CString::new(requirement).map_err(|_|Error::Configuration)?;
            let state=Arc::new(State{closed:AtomicBool::new(false),handler});
            // C takes this Box on every path, including refused startup. Its
            // owner's dealloc releases it only after its exported objects die.
            let context=Box::into_raw(Box::new(state.clone())).cast::<c_void>();
            unsafe extern "C"{
                fn mlv_flow_listener_start(service:*const std::ffi::c_char,rule:*const std::ffi::c_char,context:*mut c_void,
                    authorize:extern "C" fn(*const c_void,*const u8,u32,i32,u32)->i32,release:extern "C" fn(*mut c_void))->*mut c_void;
            }
            extern "C" fn authorize(context:*const c_void,nonce:*const u8,uid:u32,pid:i32,session:u32)->i32{
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(||{
                    if context.is_null()||nonce.is_null(){return 0;}
                    let state=unsafe{&*context.cast::<Arc<State>>()};let mut owned=[0;32];
                    unsafe{std::ptr::copy_nonoverlapping(nonce,owned.as_mut_ptr(),32);}
                    i32::from(state.dispatch(owned,uid,pid,session))
                })).unwrap_or(0)
            }
            extern "C" fn release(context:*mut c_void){
                let _=std::panic::catch_unwind(std::panic::AssertUnwindSafe(||{
                    if !context.is_null(){drop(unsafe{Box::from_raw(context.cast::<Arc<State>>())});}
                }));
            }
            let raw=unsafe{mlv_flow_listener_start(service.as_ptr(),rule.as_ptr(),context,authorize,release)};
            let handle=std::ptr::NonNull::new(raw).ok_or(Error::Unavailable)?;
            Ok(Self{state,handle:Some(handle),_thread:PhantomData})
        }
        #[cfg(not(target_os="macos"))]{let _=handler;Err(Error::Unavailable)}
    }
    pub fn stop(&mut self){
        self.state.close();
        #[cfg(target_os="macos")]
        if let Some(handle)=self.handle.take(){
            unsafe extern "C"{fn mlv_flow_listener_stop(handle:*mut std::ffi::c_void);}
            unsafe{mlv_flow_listener_stop(handle.as_ptr());}
        }
    }
}
impl Drop for Server{fn drop(&mut self){self.stop();}}

#[cfg(test)]
mod tests{
    use super::*;
    use std::sync::{Mutex,atomic::AtomicUsize};
    #[cfg(all(target_os="macos",feature="native-tests"))]
    #[test]fn flow_auth_server_native_exception_cleanup_releases_endpoint_and_context(){
        unsafe extern "C"{fn mlv_flow_native_exception_cleanup()->i32;}
        assert_eq!(unsafe{mlv_flow_native_exception_cleanup()},0);
    }
    #[test]fn flow_auth_server_invalid_native_call_never_reaches_handler(){
        let calls=Arc::new(AtomicUsize::new(0));let held=calls.clone();
        let state=State{closed:AtomicBool::new(false),handler:Arc::new(move|_:&Call|{held.fetch_add(1,Ordering::AcqRel);true})};
        for(nonce,uid,pid) in [([0;32],0,123),([1;32],501,123),([1;32],u32::MAX,123),([1;32],0,0),([1;32],0,-1)]{assert!(!state.dispatch(nonce,uid,pid,0));}
        assert_eq!(calls.load(Ordering::Acquire),0);
    }
    #[test]fn flow_auth_server_callback_preserves_nonce_and_native_metadata(){
        let state=State{closed:AtomicBool::new(false),handler:Arc::new(|call:&Call|{
            *call.nonce()==[7;32]&&call.uid()==0&&call.pid()==123&&call.audit_session()==456
        })};
        assert!(state.dispatch([7;32],0,123,456));assert!(!state.dispatch([8;32],0,123,456));
    }
    #[test]fn flow_auth_server_stop_prevents_further_dispatch(){
        let calls=Arc::new(AtomicUsize::new(0));let held=calls.clone();
        let state=State{closed:AtomicBool::new(false),handler:Arc::new(move|_:&Call|{held.fetch_add(1,Ordering::AcqRel);true})};
        state.close();state.close();assert!(!state.dispatch([1;32],0,123,0));assert_eq!(calls.load(Ordering::Acquire),0);
    }
    #[test]fn flow_auth_server_stop_during_callback_discards_a_late_success(){
        let target=Arc::new(Mutex::new(std::sync::Weak::<State>::new()));let held=target.clone();
        let state=Arc::new(State{closed:AtomicBool::new(false),handler:Arc::new(move|_:&Call|{
            held.lock().unwrap().upgrade().unwrap().close();true
        })});
        *target.lock().unwrap()=Arc::downgrade(&state);
        assert!(!state.dispatch([1;32],0,123,0));assert!(state.closed.load(Ordering::Acquire));
    }
    #[test]fn flow_auth_server_handler_panic_closes_future_calls(){
        let calls=Arc::new(AtomicUsize::new(0));let held=calls.clone();
        let state=State{closed:AtomicBool::new(false),handler:Arc::new(move|_:&Call|{held.fetch_add(1,Ordering::AcqRel);panic!("synthetic handler failure")})};
        assert!(!state.dispatch([1;32],0,123,0));assert!(!state.dispatch([1;32],0,123,0));assert_eq!(calls.load(Ordering::Acquire),1);
    }
    #[cfg(not(target_os="macos"))]
    #[test]fn flow_auth_server_other_platforms_never_start_a_listener(){
        assert!(matches!(Server::start("test.synthetic.flow","true",Arc::new(|_:&Call|true)),Err(Error::Unavailable)));
        assert!(matches!(Server::start("bad/name","true",Arc::new(|_:&Call|true)),Err(Error::Configuration)));
    }
}
