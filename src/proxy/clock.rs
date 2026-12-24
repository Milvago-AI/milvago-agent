//! Local continuous caps, never serialized clock or policy authority. On macOS
//! the only production sample is the same kernel's CLOCK_MONOTONIC_RAW.
use std::{sync::atomic::{AtomicBool,Ordering},time::Duration};
const MAX_CAP:Duration=Duration::from_secs(180);
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(super) enum Error{Unavailable,Expired,Range}
impl std::fmt::Display for Error{fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{write!(f,"proxy continuous clock: {self:?}")}}
impl std::error::Error for Error{}
fn nanos(seconds:i64,subsecond:i64)->Result<u64,Error>{
    if seconds<0||!(0..1_000_000_000).contains(&subsecond){return Err(Error::Unavailable);}
    (seconds as u64).checked_mul(1_000_000_000).and_then(|value|value.checked_add(subsecond as u64))
        .filter(|value|*value!=0).ok_or(Error::Unavailable)
}
pub(super) fn now()->Result<u64,Error>{
    #[cfg(target_os="macos")]{
        let mut value=libc::timespec{tv_sec:0,tv_nsec:0};
        if unsafe{libc::clock_gettime(libc::CLOCK_MONOTONIC_RAW,&mut value)}!=0{return Err(Error::Unavailable);}
        nanos(value.tv_sec,value.tv_nsec)
    }
    #[cfg(not(target_os="macos"))]{Err(Error::Unavailable)}
}
#[derive(Clone)]
enum Source{Native,#[cfg(test)]Fixture(std::sync::Arc<FixtureState>)}
impl Source{fn read(&self)->Result<u64,Error>{match self{
    Self::Native=>now(),
    #[cfg(test)]Self::Fixture(state)=>if state.fail.load(Ordering::Acquire){Err(Error::Unavailable)}else{Ok(state.raw.load(Ordering::Acquire))},
}}}
/// Capture BEFORE Instant/UTC/signature work. Building a cap later still uses
/// this original sample, so scheduling or verification cannot renew the window.
pub(super) struct Capture{start:u64,source:Source}
pub(super) fn capture()->Result<Option<Capture>,Error>{
    #[cfg(target_os="macos")]{Ok(Some(Capture{start:now()?,source:Source::Native}))}
    #[cfg(not(target_os="macos"))]{Ok(None)}
}
impl Capture{
    pub(super) fn root_reply(self,requested_end:u64,outer:&RootRelayCap)->Result<RootReplyCap,Error>{
        let outer_end=outer.0.end()?;
        let ceiling=self.start.checked_add(180_000_000_000).ok_or(Error::Range)?;
        let end=requested_end.min(ceiling).min(outer_end);
        if self.start==0||requested_end==0||end<=self.start{return Err(Error::Expired);}
        let cap=RootReplyCap(Cap{start:self.start,end,closed:AtomicBool::new(false),source:self.source});cap.remaining()?;Ok(cap)
    }
    pub(super) fn cap(self,duration:Duration)->Result<Cap,Error>{
        if self.start==0||duration.is_zero()||duration>MAX_CAP{return Err(Error::Range);}
        let end=self.start.checked_add(u64::try_from(duration.as_nanos()).map_err(|_|Error::Range)?).ok_or(Error::Range)?;
        Ok(Cap{start:self.start,end,closed:AtomicBool::new(false),source:self.source})
    }
    // A Root carrier has an outer ciphertext lifetime of request30+response180.
    // This sealed constructor does not widen ordinary request/policy caps.
    pub(super) fn root_flow(self)->Result<(Cap,RootRelayCap),Error>{
        if self.start==0{return Err(Error::Range);}
        let request_end=self.start.checked_add(30_000_000_000).ok_or(Error::Range)?;
        let relay_end=self.start.checked_add(210_000_000_000).ok_or(Error::Range)?;
        let request=Cap{start:self.start,end:request_end,closed:AtomicBool::new(false),source:self.source.clone()};
        let relay=RootRelayCap(Cap{start:self.start,end:relay_end,closed:AtomicBool::new(false),source:self.source});
        Ok((request,relay))
    }
    #[cfg(test)]
    pub(super) fn fixture(start:u64)->Result<(Self,FixtureClock),Error>{
        if start==0{return Err(Error::Range);}
        let state=std::sync::Arc::new(FixtureState{raw:std::sync::atomic::AtomicU64::new(start),fail:AtomicBool::new(false)});
        Ok((Self{start,source:Source::Fixture(state.clone())},FixtureClock(state)))
    }
}
/// No Clone or wire constructor. Copies of a numeric end cannot reset this
/// terminal observation state; adapters keep the original policy lease alive.
pub(super) struct Cap{start:u64,end:u64,closed:AtomicBool,source:Source}
impl Cap{
    pub(super) fn close(&self){self.closed.store(true,Ordering::Release);}
    pub(super) fn remaining(&self)->Result<Duration,Error>{
        if self.closed.load(Ordering::Acquire){return Err(Error::Expired);}
        let result=self.source.read().and_then(|now|{
            if now==0||now<self.start{return Err(Error::Unavailable);}
            self.end.checked_sub(now).filter(|value|*value!=0).map(Duration::from_nanos).ok_or(Error::Expired)
        });
        if result.is_err(){self.close();}
        if self.closed.load(Ordering::Acquire){return Err(result.err().unwrap_or(Error::Expired));}result
    }
    pub(super) fn end(&self)->Result<u64,Error>{self.remaining()?;Ok(self.end)}
}
// No constructor, Clone or wire import. Request expiry and explicit flow
// cancellation are separate; the adapter retains its own shared cancellation.
pub(super) struct RootRelayCap(Cap);
impl RootRelayCap{
    pub(super) fn remaining(&self)->Result<Duration,Error>{self.0.remaining()}
    pub(super) fn close(&self){self.0.close();}
}
pub(super) struct RootReplyCap(Cap);
impl RootReplyCap{pub(super) fn remaining(&self)->Result<Duration,Error>{self.0.remaining()}}
#[cfg(test)]
struct FixtureState{raw:std::sync::atomic::AtomicU64,fail:AtomicBool}
#[cfg(test)]
#[derive(Clone)]
pub(super) struct FixtureClock(std::sync::Arc<FixtureState>);
#[cfg(test)]
impl FixtureClock{
    pub(super) fn set(&self,raw:u64){self.0.raw.store(raw,Ordering::Release);}
    pub(super) fn fail(&self,fail:bool){self.0.fail.store(fail,Ordering::Release);}
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn proxy_reply_clock_root_phase_never_exceeds_the_original_outer_ceiling(){
        let(capture,clock)=Capture::fixture(1).unwrap();let(_,outer)=capture.root_flow().unwrap();clock.set(100_000_000_001);
        let sample=Capture{start:100_000_000_001,source:Source::Fixture(clock.0.clone())};let reply=sample.root_reply(u64::MAX,&outer).unwrap();
        assert_eq!(reply.remaining(),Ok(Duration::from_secs(110)));clock.set(210_000_000_001);assert!(reply.remaining().is_err());clock.set(110_000_000_001);assert!(reply.remaining().is_err());
    }
    #[test]fn proxy_reply_clock_root_phase_preserves_the_remote_shorter_end_and_capture(){
        let(capture,clock)=Capture::fixture(1).unwrap();let(_,outer)=capture.root_flow().unwrap();clock.set(10_000_000_001);
        let sample=Capture{start:10_000_000_001,source:Source::Fixture(clock.0.clone())};clock.set(12_000_000_001);let reply=sample.root_reply(15_000_000_001,&outer).unwrap();assert_eq!(reply.remaining(),Ok(Duration::from_secs(3)));
        let sample=Capture{start:12_000_000_001,source:Source::Fixture(clock.0.clone())};assert!(sample.root_reply(0,&outer).is_err());
        clock.fail(true);assert!(reply.remaining().is_err());clock.fail(false);assert!(reply.remaining().is_err());
    }
    #[test]fn proxy_reply_clock_root_window_keeps_one_original_capture(){
        let(capture,clock)=Capture::fixture(1).unwrap();clock.set(5_000_000_001);let(request,reply)=capture.root_flow().unwrap();
        assert_eq!(request.remaining(),Ok(Duration::from_secs(25)));assert_eq!(reply.remaining(),Ok(Duration::from_secs(205)));
        clock.set(31_000_000_001);assert!(request.remaining().is_err());assert_eq!(reply.remaining(),Ok(Duration::from_secs(179)));
        clock.set(210_000_000_001);assert!(reply.remaining().is_err());clock.set(40_000_000_001);assert!(reply.remaining().is_err());
    }
    #[test]fn proxy_reply_clock_root_window_keeps_shorter_reply_end_and_terminal_failure(){
        let(capture,clock)=Capture::fixture(1).unwrap();let(_,outer)=capture.root_flow().unwrap();
        let sample=Capture{start:1,source:Source::Fixture(clock.0.clone())};
        let reply=sample.root_reply(2_000_000_001,&outer).unwrap();
        clock.set(2_000_000_001);assert!(reply.remaining().is_err());clock.set(1);assert!(reply.remaining().is_err());
        let(capture,clock)=Capture::fixture(1).unwrap();let(_,reply)=capture.root_flow().unwrap();clock.fail(true);assert!(reply.remaining().is_err());clock.fail(false);assert!(reply.remaining().is_err());
        assert!(Capture::fixture(u64::MAX-1).unwrap().0.root_flow().is_err());
    }
    #[test]fn proxy_clock_delayed_cap_construction_keeps_the_original_capture(){
        let(capture,clock)=Capture::fixture(100).unwrap();clock.set(105);let cap=capture.cap(Duration::from_nanos(10)).unwrap();
        assert_eq!(cap.remaining(),Ok(Duration::from_nanos(5)));assert_eq!(cap.end(),Ok(110));
    }
    #[test]fn proxy_clock_native_sample_rejects_zero_negative_subsecond_and_overflow(){
        for(s,n)in [(0,0),(-1,1),(1,-1),(1,1_000_000_000),(i64::MAX,0)]{assert_eq!(nanos(s,n),Err(Error::Unavailable));}
        assert_eq!(nanos(1,999_999_999),Ok(1_999_999_999));
    }
    #[test]fn proxy_clock_cap_rejects_zero_overlong_and_overflowing_windows(){
        assert!(Capture::fixture(0).is_err());
        for duration in [Duration::ZERO,MAX_CAP+Duration::from_nanos(1)]{assert!(Capture::fixture(100).unwrap().0.cap(duration).is_err());}
        assert!(Capture::fixture(u64::MAX-1).unwrap().0.cap(Duration::from_nanos(2)).is_err());
    }
    #[test]fn proxy_clock_observed_expiry_cannot_reopen_after_a_reversed_sample(){
        let(capture,clock)=Capture::fixture(100).unwrap();let cap=capture.cap(Duration::from_nanos(10)).unwrap();
        clock.set(110);assert_eq!(cap.remaining(),Err(Error::Expired));clock.set(101);assert_eq!(cap.remaining(),Err(Error::Expired));assert_eq!(cap.end(),Err(Error::Expired));
    }
    #[test]fn proxy_clock_failed_or_reversed_source_closes_the_original_cap(){
        for mode in 0..3{
            let(capture,clock)=Capture::fixture(100).unwrap();let cap=capture.cap(Duration::from_nanos(10)).unwrap();
            match mode{0=>clock.fail(true),1=>clock.set(0),_=>clock.set(99)};
            assert!(cap.remaining().is_err());clock.fail(false);clock.set(101);assert_eq!(cap.remaining(),Err(Error::Expired));
        }
    }
    #[test]fn proxy_clock_shared_terminal_state_is_retained_across_threads(){
        let(capture,_)=Capture::fixture(100).unwrap();let cap=std::sync::Arc::new(capture.cap(Duration::from_nanos(10)).unwrap());let other=cap.clone();
        std::thread::spawn(move||other.close()).join().unwrap();assert_eq!(cap.remaining(),Err(Error::Expired));
    }
    #[test]fn proxy_clock_root_carrier_captures_both_fixed_caps_before_delayed_construction(){
        let(capture,clock)=Capture::fixture(1).unwrap();clock.set(5_000_000_001);let(request,relay)=capture.root_flow().unwrap();
        assert_eq!(request.remaining(),Ok(Duration::from_secs(25)));assert_eq!(relay.remaining(),Ok(Duration::from_secs(205)));
        clock.set(35_000_000_001);assert_eq!(request.remaining(),Err(Error::Expired));assert_eq!(relay.remaining(),Ok(Duration::from_secs(175)));
        clock.set(210_000_000_001);assert_eq!(relay.remaining(),Err(Error::Expired));clock.set(40_000_000_001);assert_eq!(relay.remaining(),Err(Error::Expired));
    }
    #[test]fn proxy_clock_root_carrier_does_not_widen_ordinary_caps_or_reopen_after_failure(){
        let(capture,_)=Capture::fixture(1).unwrap();assert!(matches!(capture.cap(Duration::from_secs(210)),Err(Error::Range)));
        let(capture,clock)=Capture::fixture(1).unwrap();let(request,relay)=capture.root_flow().unwrap();request.close();assert!(relay.remaining().is_ok());
        clock.fail(true);assert!(relay.remaining().is_err());clock.fail(false);assert!(relay.remaining().is_err());
        let(capture,_)=Capture::fixture(u64::MAX-1).unwrap();assert!(matches!(capture.root_flow(),Err(Error::Range)));
    }
    #[cfg(not(target_os="macos"))]
    #[test]fn proxy_clock_other_platforms_do_not_substitute_a_different_kernel_clock(){assert!(capture().unwrap().is_none());assert_eq!(now(),Err(Error::Unavailable));}
}
