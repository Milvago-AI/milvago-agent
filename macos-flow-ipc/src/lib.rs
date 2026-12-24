//! Native XPC transport for a private-data-free socket authentication challenge.
//! Requirements and expected socket identity MUST come from a protected platform
//! adapter. This library does not issue flow, process or document authority.
use std::{sync::atomic::{AtomicBool,Ordering},time::{Duration,Instant,SystemTime}};
mod server;
mod process_snapshot;
pub mod discovery;
mod registry;
pub use process_snapshot::{PROCESS_SNAPSHOT_LIMIT,process_snapshot};
pub use registry::system_extension_absent;
pub use server::{Call,Handler,Server};
#[cfg(feature="network-provider")]
pub mod provider;

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Error{Configuration,Unavailable,Expired,Refused}

/// All limits retain the caller's original clocks; this creates no new window.
pub struct Deadline{monotonic:Instant,wall:SystemTime,expired:AtomicBool,raw_cap:Option<u64>}
impl Deadline{
    pub fn new(monotonic:Instant,wall:SystemTime)->Result<Self,Error>{
        let value=Self{monotonic,wall,expired:AtomicBool::new(false),raw_cap:None};value.remaining()?;Ok(value)
    }
    /// Additional same-kernel continuous clock cap for a native flow. It can
    /// only shorten the original clocks, including suspension plus UTC reversal.
    pub fn new_continuous(monotonic:Instant,wall:SystemTime,raw_cap:u64)->Result<Self,Error>{
        if raw_cap==0{return Err(Error::Configuration);}
        #[cfg(target_os="macos")]{let mut value=Self::new(monotonic,wall)?;value.raw_cap=Some(raw_cap);value.remaining()?;Ok(value)}
        #[cfg(not(target_os="macos"))]{let _=(monotonic,wall);Err(Error::Unavailable)}
    }
    fn remaining(&self)->Result<Duration,Error>{
        let left=self.remaining_at(Instant::now(),SystemTime::now())?;
        if self.raw_cap.is_none(){return Ok(left);}
        #[cfg(target_os="macos")]{
            unsafe extern "C"{fn mlv_flow_continuous_ns()->u64;}
            self.cap_raw(left,unsafe{mlv_flow_continuous_ns()})
        }
        #[cfg(not(target_os="macos"))]{self.cap_raw(left,0)}
    }
    fn cap_raw(&self,left:Duration,now:u64)->Result<Duration,Error>{
        let result=match self.raw_cap{
            Some(end) if now!=0=>end.checked_sub(now).filter(|n|*n!=0).map(|n|left.min(Duration::from_nanos(n))).ok_or(Error::Expired),
            _=>Err(Error::Unavailable),
        };
        if result.is_err(){self.expired.store(true,Ordering::Release);}result
    }
    fn remaining_at(&self,now:Instant,utc_now:SystemTime)->Result<Duration,Error>{
        if self.expired.load(Ordering::Acquire){return Err(Error::Expired);}
        let result=(||{
            let mono=self.monotonic.checked_duration_since(now).ok_or(Error::Expired)?;
            let utc=self.wall.duration_since(utc_now).map_err(|_|Error::Expired)?;
            if mono.is_zero()||utc.is_zero(){return Err(Error::Expired);}
            if mono>Duration::from_secs(30)||utc>Duration::from_secs(30){return Err(Error::Configuration);}
            Ok(mono.min(utc))
        })();
        if result.is_err(){self.expired.store(true,Ordering::Release);}result
    }
}

/// A routing challenge contains only a fresh nonce. Never put request text,
/// credentials, flow metadata, file descriptors or Mach rights in this channel.
pub struct Challenge{nonce:[u8;32],socket_peer:[u32;8],service_uid:u32}
impl Challenge{
    pub fn new(nonce:[u8;32],socket_peer:[u32;8],service_uid:u32)->Result<Self,Error>{
        if nonce==[0;32]||socket_peer==[0;8]||socket_peer==[u32::MAX;8]||service_uid==0||service_uid==u32::MAX{return Err(Error::Configuration);}
        Ok(Self{nonce,socket_peer,service_uid})
    }
}

/// An identity receipt under the supplied XPC signing requirement. The full
/// audit token is the signed service's self-report, NOT a kernel receive trailer.
/// A platform adapter must compare it to the actual Mach sender before exposing
/// descriptors. This is not flow/process/document authority or a wire constructor.
pub struct ReplyIdentity{audit:[u32;8],uid:u32,pid:i32,nonce:[u8;32]}
impl ReplyIdentity{
    pub fn audit(&self)->&[u32;8]{&self.audit}
    pub fn nonce(&self)->&[u8;32]{&self.nonce}
    pub fn uid(&self)->u32{self.uid}
    pub fn pid(&self)->i32{self.pid}
    fn matches(&self,challenge:&Challenge)->bool{self.uid==challenge.service_uid&&self.audit==challenge.socket_peer&&self.nonce==challenge.nonce}
}
fn validate_inputs(service:&str,requirement:&str)->Result<(),Error>{
    if service.is_empty()||service.len()>127||!service.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'.'|b'-'))
        ||requirement.is_empty()||requirement.len()>1024||!requirement.is_ascii()||requirement.bytes().any(|b|b<32||b==127){return Err(Error::Configuration);}
    Ok(())
}
/// Sends only the public nonce. Perform before receiving a complex Mach reply:
/// the installed handler must have matched that nonce to its actual kernel HELLO.
/// No async native block borrows the output or original Rust deadline context.
pub fn query_identity(service:&str,requirement:&str,nonce:[u8;32],deadline:&Deadline)->Result<ReplyIdentity,Error>{
    deadline.remaining()?;validate_inputs(service,requirement)?;
    if nonce==[0;32]{return Err(Error::Configuration);}
    #[cfg(target_os="macos")]{
        use std::ffi::{CString,c_void};
        #[repr(C)]struct NativeIdentity{audit:[u32;8],uid:u32,pid:i32}
        let service=CString::new(service).map_err(|_|Error::Configuration)?;
        let requirement=CString::new(requirement).map_err(|_|Error::Configuration)?;
        unsafe extern "C"{fn mlv_flow_query(service:*const std::ffi::c_char,requirement:*const std::ffi::c_char,nonce:*const u8,
            identity:*mut NativeIdentity,context:*const c_void,fresh:extern "C" fn(*const c_void)->u64)->i32;}
        extern "C" fn fresh(context:*const c_void)->u64{
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(||{
                if context.is_null(){return 0;}
                // Only the synchronous C stack borrows this context.
                let deadline=unsafe{&*context.cast::<Deadline>()};
                deadline.remaining().ok().map_or(0,|duration|duration.as_nanos() as u64)
            })).unwrap_or(0)
        }
        let mut identity=NativeIdentity{audit:[0;8],uid:0,pid:0};
        let result=unsafe{mlv_flow_query(service.as_ptr(),requirement.as_ptr(),nonce.as_ptr(),
            &mut identity,(deadline as *const Deadline).cast(),fresh)};
        deadline.remaining()?;
        match result{
            0=>Ok(ReplyIdentity{audit:identity.audit,uid:identity.uid,pid:identity.pid,nonce}),
            2=>Err(Error::Expired),_=>Err(Error::Refused),
        }
    }
    #[cfg(not(target_os="macos"))]{Err(Error::Unavailable)}
}
// Known-socket clients retain their original exact audit/UID constraint.
pub fn authenticate(service:&str,requirement:&str,challenge:&Challenge,deadline:&Deadline)->Result<(),Error>{
    let identity=query_identity(service,requirement,challenge.nonce,deadline)?;
    if identity.matches(challenge){Ok(())}else{Err(Error::Refused)}
}

#[cfg(test)]
mod tests{
    use super::*;
    fn deadline()->Deadline{Deadline::new(Instant::now()+Duration::from_secs(2),SystemTime::now()+Duration::from_secs(2)).unwrap()}
    fn challenge()->Challenge{Challenge::new([1;32],[7;8],501).unwrap()}
    #[test]fn flow_auth_query_rejects_zero_nonce_without_native_dispatch(){
        assert!(matches!(query_identity("test.synthetic.flow","true",[0;32],&deadline()),Err(Error::Configuration)));
    }
    #[test]fn flow_auth_known_peer_requires_every_audit_word_and_the_expected_account(){
        let expected=challenge();let mut reply=ReplyIdentity{audit:[7;8],uid:501,pid:123,nonce:[1;32]};
        assert!(reply.matches(&expected));assert_eq!(*reply.audit(),[7;8]);assert_eq!(reply.uid(),501);assert_eq!(reply.pid(),123);
        for index in 0..8{reply.audit[index]^=1;assert!(!reply.matches(&expected));reply.audit[index]^=1;}
        reply.uid=502;assert!(!reply.matches(&expected));reply.uid=501;
        reply.nonce[0]^=1;assert!(!reply.matches(&expected));
    }
    #[cfg(not(target_os="macos"))]
    #[test]fn flow_auth_query_other_platforms_cannot_mint_an_identity_receipt(){
        assert!(matches!(query_identity("test.synthetic.flow","true",[1;32],&deadline()),Err(Error::Unavailable)));
    }
    #[test]fn flow_auth_deadline_rejects_expired_or_renewable_clock_windows(){
        for(mono,wall) in [(Instant::now()-Duration::from_secs(1),SystemTime::now()+Duration::from_secs(1)),
            (Instant::now()+Duration::from_secs(1),SystemTime::now()-Duration::from_secs(1)),
            (Instant::now()+Duration::from_secs(31),SystemTime::now()+Duration::from_secs(1)),
            (Instant::now()+Duration::from_secs(1),SystemTime::now()+Duration::from_secs(31))]{assert!(Deadline::new(mono,wall).is_err());}
    }
    #[test]fn flow_auth_uses_the_shorter_original_clock_without_renewal(){
        let mono=Instant::now()+Duration::from_secs(1);let wall=SystemTime::now()+Duration::from_secs(2);
        let value=Deadline::new(mono,wall).unwrap();assert!(value.remaining().unwrap()<=Duration::from_secs(1));
        assert_eq!(value.monotonic,mono);assert_eq!(value.wall,wall);
        let value=Deadline::new(Instant::now()+Duration::from_secs(2),SystemTime::now()+Duration::from_secs(1)).unwrap();
        assert!(value.remaining().unwrap()<=Duration::from_secs(1));
    }
    #[test]fn flow_auth_rejects_empty_challenges_placeholder_peers_and_service_root(){
        for(nonce,peer,uid) in [([0;32],[7;8],501),([1;32],[0;8],501),([1;32],[u32::MAX;8],501),([1;32],[7;8],0),([1;32],[7;8],u32::MAX)]{assert!(Challenge::new(nonce,peer,uid).is_err());}
        assert!(Challenge::new([1;32],[7;8],501).is_ok());
    }
    #[test]fn flow_auth_rejects_controls_injection_and_oversized_native_inputs(){
        let deadline=deadline();let challenge=challenge();
        for name in ["", "bad/name", "bad name", "bad\0name", "bad\nname", "é", &"a".repeat(128)]{
            assert_eq!(authenticate(name,"true",&challenge,&deadline),Err(Error::Configuration));
        }
        for rule in ["", "bad\0rule", "bad\nrule", "é", &"a".repeat(1025)]{
            assert_eq!(authenticate("test.synthetic.flow",rule,&challenge,&deadline),Err(Error::Configuration));
        }
    }
    #[test]fn flow_auth_expiry_precedes_native_routing_and_input_handling(){
        let expired=Deadline{monotonic:Instant::now()-Duration::from_secs(1),wall:SystemTime::now()+Duration::from_secs(1),expired:AtomicBool::new(false),raw_cap:None};
        assert_eq!(authenticate("test.synthetic.flow","true",&challenge(),&expired),Err(Error::Expired));
    }
    #[test]fn flow_auth_continuous_cap_closes_after_suspend_even_when_original_clocks_appear_live(){
        let mut value=deadline();value.raw_cap=Some(100);
        assert_eq!(value.cap_raw(Duration::from_secs(1),99).unwrap(),Duration::from_nanos(1));
        assert_eq!(value.cap_raw(Duration::from_secs(1),101),Err(Error::Expired));
        assert_eq!(value.remaining_at(Instant::now(),SystemTime::now()),Err(Error::Expired));
        let mut value=deadline();value.raw_cap=Some(100);assert_eq!(value.cap_raw(Duration::from_secs(1),0),Err(Error::Unavailable));
        assert_eq!(value.remaining_at(Instant::now(),SystemTime::now()),Err(Error::Expired));
    }
    #[cfg(not(target_os="macos"))]
    #[test]fn flow_auth_other_platforms_cannot_substitute_a_continuous_clock_domain(){
        assert!(matches!(Deadline::new_continuous(Instant::now()+Duration::from_secs(1),SystemTime::now()+Duration::from_secs(1),100),Err(Error::Unavailable)));
    }
    #[test]fn flow_auth_observed_expiry_cannot_reopen_after_wall_clock_reversal(){
        let mono=Instant::now();let wall=SystemTime::now();
        let value=Deadline::new(mono+Duration::from_secs(2),wall+Duration::from_secs(2)).unwrap();
        assert_eq!(value.remaining_at(mono,wall+Duration::from_secs(3)),Err(Error::Expired));
        assert_eq!(value.remaining_at(mono,wall),Err(Error::Expired));
        let value=Deadline::new(mono+Duration::from_secs(2),wall+Duration::from_secs(2)).unwrap();
        assert_eq!(value.remaining_at(mono,wall-Duration::from_secs(31)),Err(Error::Configuration));
        assert_eq!(value.remaining_at(mono,wall),Err(Error::Expired));
    }
    #[cfg(not(target_os="macos"))]
    #[test]fn flow_auth_other_platforms_never_synthesize_an_authenticated_result(){
        assert_eq!(authenticate("test.synthetic.flow","true",&challenge(),&deadline()),Err(Error::Unavailable));
    }
}
