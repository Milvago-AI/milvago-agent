use crate::{Error,MAX_RESPONSE_LIFETIME};
use std::{io::{self,Read,Write},sync::{Arc,atomic::{AtomicBool,Ordering}},time::{Duration,Instant,SystemTime}};

/// Immutable clocks supplied by the authenticated adapter. Neither inspection,
/// review, connection retries nor already buffered TLS data may renew them.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct IoDeadline{monotonic:Instant,wall:SystemTime}
impl IoDeadline{
    pub fn new(monotonic:Instant,wall:SystemTime)->Result<Self,Error>{
        let value=Self{monotonic,wall};
        let mono=value.monotonic.checked_duration_since(Instant::now()).ok_or(Error::Deadline)?;
        let utc=value.wall.duration_since(SystemTime::now()).map_err(|_|Error::Deadline)?;
        if mono.is_zero()||utc.is_zero()||mono>MAX_RESPONSE_LIFETIME||utc>MAX_RESPONSE_LIFETIME{return Err(Error::Deadline);}
        Ok(value)
    }
    /// Compatibility entry: captures a wall cap now. An authenticated adapter
    /// must instead use new() with the original, already captured UTC cap.
    pub fn from_instant(monotonic:Instant)->Result<Self,Error>{
        let left=monotonic.checked_duration_since(Instant::now()).ok_or(Error::Deadline)?;
        let wall=SystemTime::now().checked_add(left).ok_or(Error::Deadline)?;Self::new(monotonic,wall)
    }
    pub fn monotonic(self)->Instant{self.monotonic}
    pub fn wall(self)->SystemTime{self.wall}
    pub fn capped(self,other:Self)->Self{Self{monotonic:self.monotonic.min(other.monotonic),wall:self.wall.min(other.wall)}}
    pub fn cap_monotonic(self,deadline:Instant)->Self{Self{monotonic:self.monotonic.min(deadline),..self}}
    pub fn remaining(self)->Result<Duration,Error>{self.remaining_at(Instant::now(),SystemTime::now()).map_err(|_|Error::Deadline)}
    fn remaining_at(self,mono:Instant,wall:SystemTime)->io::Result<Duration>{
        let left=self.monotonic.checked_duration_since(mono).filter(|d|!d.is_zero()).ok_or(io::ErrorKind::TimedOut)?;
        let utc=self.wall.duration_since(wall).ok().filter(|d|!d.is_zero()).ok_or(io::ErrorKind::TimedOut)?;
        Ok(left.min(utc))
    }
}

// A response window begins before the final governed flush. UTC is captured
// first, so suspension between the captures or during flush cannot renew it.
pub(crate) fn finish_response_window(io:&mut impl Write)->Result<IoDeadline,Error>{
    finish_response_window_with_clocks(io,Instant::now,SystemTime::now)
}
fn finish_response_window_with_clocks(io:&mut impl Write,mut monotonic:impl FnMut()->Instant,mut wall:impl FnMut()->SystemTime)->Result<IoDeadline,Error>{
    let utc=wall().checked_add(MAX_RESPONSE_LIFETIME).ok_or(Error::Deadline)?;
    let response=IoDeadline::new(monotonic()+MAX_RESPONSE_LIFETIME,utc)?;
    io.flush().map_err(crate::io_error)?;
    response.remaining_at(monotonic(),wall()).map_err(|_|Error::Deadline)?;Ok(response)
}

/// Shared by TCP and plaintext wrappers. Once expiry is observed, neither a
/// new wrapper nor a backwards wall-clock adjustment may reopen this stream.
/// Additional limits from the authenticated OS adapter. They can only shorten
/// the ordinary clocks; this interface issues no peer, flow or approval proof.
pub trait DeadlineGuard:Send+Sync{
    fn remaining(&self)->io::Result<Duration>;
    fn response_supported(&self)->bool{false}
    /// Capture the separate response cap now, BEFORE UTC/Instant and the final
    /// governed flush. The returned guard is used only after successful flush.
    /// It must retain cancellation but must not renew the consumed request.
    fn prepare_response(&self)->io::Result<Arc<dyn DeadlineGuard>>{Err(io::ErrorKind::PermissionDenied.into())}
}
#[derive(Clone,Default)]
pub(crate) struct IoState{closed:Arc<AtomicBool>,response_claimed:Arc<AtomicBool>,guard:Option<Arc<dyn DeadlineGuard>>}
pub(crate) struct PreparedResponse(IoState);
impl PreparedResponse{
    pub(crate) fn finish(self,deadline:IoDeadline)->io::Result<IoState>{self.0.check(deadline)?;Ok(self.0)}
    pub(crate) fn origin_remaining(&self)->io::Result<Duration>{
        self.0.terminal()?;
        let left=match &self.0.guard{Some(guard)=>guard.remaining()?,None=>MAX_RESPONSE_LIFETIME};
        if left.is_zero(){self.0.close();return Err(io::ErrorKind::TimedOut.into());}
        self.0.terminal()?;Ok(left.min(MAX_RESPONSE_LIFETIME))
    }
}
impl IoState{
    pub(crate) fn guarded(guard:Arc<dyn DeadlineGuard>)->Self{Self{guard:Some(guard),..Self::default()}}
    pub(crate) fn has_guard(&self)->bool{self.guard.is_some()}
    pub(crate) fn close(&self){self.closed.store(true,Ordering::Release);}
    pub(crate) fn terminal(&self)->io::Result<()>{if self.closed.load(Ordering::Acquire){Err(io::ErrorKind::TimedOut.into())}else{Ok(())}}
    pub(crate) fn same_channel(&self,other:&Self)->bool{Arc::ptr_eq(&self.closed,&other.closed)}
    pub(crate) fn bind_response(&self,response:&Self)->io::Result<Self>{
        self.terminal()?;
        if (self.has_guard()||response.has_guard())&&!self.same_channel(response){return Err(io::ErrorKind::PermissionDenied.into());}
        Ok(Self{closed:self.closed.clone(),response_claimed:response.response_claimed.clone(),guard:response.guard.clone()})
    }
    pub(crate) fn prepare_response(&self,request:IoDeadline)->io::Result<PreparedResponse>{
        self.check(request)?;
        if self.response_claimed.compare_exchange(false,true,Ordering::AcqRel,Ordering::Acquire).is_err(){self.close();return Err(io::ErrorKind::PermissionDenied.into());}
        let guard=match &self.guard{
            Some(guard)=>match guard.prepare_response(){Ok(guard)=>Some(guard),Err(error)=>{self.close();return Err(error)}},None=>None,
        };
        self.check(request)?;
        Ok(PreparedResponse(Self{closed:self.closed.clone(),response_claimed:self.response_claimed.clone(),guard}))
    }
    pub(crate) fn preflight_response(&self,request:IoDeadline)->io::Result<()>{
        self.check(request)?;
        if self.guard.as_ref().is_some_and(|guard|!guard.response_supported()){self.close();return Err(io::ErrorKind::PermissionDenied.into());}Ok(())
    }
    pub(crate) fn check(&self,deadline:IoDeadline)->io::Result<Duration>{self.check_at(deadline,Instant::now(),SystemTime::now())}
    fn check_at(&self,deadline:IoDeadline,mono:Instant,wall:SystemTime)->io::Result<Duration>{
        self.terminal()?;
        let result=deadline.remaining_at(mono,wall).and_then(|left|match &self.guard{
            Some(guard)=>guard.remaining().and_then(|extra|if extra.is_zero(){Err(io::ErrorKind::TimedOut.into())}else{Ok(left.min(extra))}),None=>Ok(left),
        });
        match result{Err(error)=>{self.close();Err(error)},Ok(left)=>{self.terminal()?;Ok(left)}}
    }
    fn observe<T>(&self,result:io::Result<T>)->io::Result<T>{
        if result.as_ref().is_err_and(|error|matches!(error.kind(),io::ErrorKind::TimedOut|io::ErrorKind::WouldBlock)){
            self.close();
        }
        result
    }
}

/// rustls can satisfy a read from its plaintext buffer without touching TCP.
/// Check above TLS too, and never copy a late read into the caller's buffer.
pub(crate) struct CheckedIo<'a,T>{inner:&'a mut T,deadline:IoDeadline,state:IoState}
impl<'a,T> CheckedIo<'a,T>{
    pub(crate) fn new(inner:&'a mut T,deadline:IoDeadline,state:IoState)->Self{Self{inner,deadline,state}}
}
impl<T:Read> CheckedIo<'_,T>{
    fn read_with_clock(&mut self,bytes:&mut[u8],mut wall_now:impl FnMut()->SystemTime)->io::Result<usize>{
        self.state.check_at(self.deadline,Instant::now(),wall_now())?;
        if bytes.is_empty(){return Ok(0);}
        let mut temporary=[0;8192];let limit=bytes.len().min(temporary.len());
        let count=self.state.observe(self.inner.read(&mut temporary[..limit]))?;
        self.state.check_at(self.deadline,Instant::now(),wall_now())?;
        if count>limit{return Err(io::ErrorKind::InvalidData.into());}
        bytes[..count].copy_from_slice(&temporary[..count]);Ok(count)
    }
}
impl<T:Read> Read for CheckedIo<'_,T>{fn read(&mut self,bytes:&mut[u8])->io::Result<usize>{self.read_with_clock(bytes,SystemTime::now)}}
impl<T:Write> CheckedIo<'_,T>{
    fn write_with_clock(&mut self,bytes:&[u8],mut wall_now:impl FnMut()->SystemTime)->io::Result<usize>{
        self.state.check_at(self.deadline,Instant::now(),wall_now())?;
        if bytes.is_empty(){return Ok(0);}
        let count=self.state.observe(self.inner.write(bytes))?;
        if count>bytes.len(){return Err(io::ErrorKind::InvalidData.into());}
        let after=self.state.check_at(self.deadline,Instant::now(),wall_now());
        // Accepted bytes cannot be retracted. Preserve Write's exact progress,
        // latch expiry, and require a successful governed flush to finish.
        if count==0{after?;}Ok(count)
    }
    fn flush_with_clock(&mut self,mut wall_now:impl FnMut()->SystemTime)->io::Result<()>{
        self.state.check_at(self.deadline,Instant::now(),wall_now())?;
        self.state.observe(self.inner.flush())?;
        self.state.check_at(self.deadline,Instant::now(),wall_now())?;Ok(())
    }
}
impl<T:Write> Write for CheckedIo<'_,T>{
    fn write(&mut self,bytes:&[u8])->io::Result<usize>{self.write_with_clock(bytes,SystemTime::now)}
    fn flush(&mut self)->io::Result<()>{self.flush_with_clock(SystemTime::now)}
}

#[cfg(test)]
mod tests{
    use super::*;
    struct Gate{closed:Arc<AtomicBool>,reply:Arc<AtomicBool>,prepared:Arc<std::sync::atomic::AtomicUsize>,supported:bool,left:Duration}
    impl DeadlineGuard for Gate{
        fn remaining(&self)->io::Result<Duration>{if self.closed.load(Ordering::Acquire){Err(io::ErrorKind::PermissionDenied.into())}else{Ok(self.left)}}
        fn response_supported(&self)->bool{self.supported}
        fn prepare_response(&self)->io::Result<Arc<dyn DeadlineGuard>>{
            self.prepared.fetch_add(1,Ordering::AcqRel);
            Ok(Arc::new(Self{closed:self.reply.clone(),reply:self.reply.clone(),prepared:self.prepared.clone(),supported:false,left:MAX_RESPONSE_LIFETIME}))
        }
    }
    fn gated(left:Duration,supported:bool)->(IoState,Arc<AtomicBool>,Arc<AtomicBool>,Arc<std::sync::atomic::AtomicUsize>){
        let closed=Arc::new(AtomicBool::new(false));let reply=Arc::new(AtomicBool::new(false));let count=Arc::new(std::sync::atomic::AtomicUsize::new(0));
        (IoState::guarded(Arc::new(Gate{closed:closed.clone(),reply:reply.clone(),prepared:count.clone(),supported,left})),closed,reply,count)
    }
    fn budget()->IoDeadline{IoDeadline::new(Instant::now()+Duration::from_secs(5),SystemTime::now()+Duration::from_secs(5)).unwrap()}
    #[test]
    fn transport_guard_can_only_shorten_the_original_clock_pair_and_refuses_zero(){
        let deadline=budget();let(state,_,_,_)=gated(Duration::from_secs(100),true);assert!(state.check(deadline).unwrap()<=Duration::from_secs(5));
        let(state,_,_,_)=gated(Duration::from_millis(1),true);assert_eq!(state.check(deadline).unwrap(),Duration::from_millis(1));
        let(state,_,_,_)=gated(Duration::ZERO,true);assert!(state.check(deadline).is_err());assert!(state.terminal().is_err());
    }
    struct Closing{closed:Arc<AtomicBool>,reads:usize,writes:usize,flushes:usize,close_on:u8}
    impl Read for Closing{fn read(&mut self,bytes:&mut[u8])->io::Result<usize>{self.reads+=1;bytes[..6].copy_from_slice(b"secret");if self.close_on==1{self.closed.store(true,Ordering::Release);}Ok(6)}}
    impl Write for Closing{
        fn write(&mut self,bytes:&[u8])->io::Result<usize>{self.writes+=1;if self.close_on==2{self.closed.store(true,Ordering::Release);}Ok(bytes.len())}
        fn flush(&mut self)->io::Result<()>{self.flushes+=1;if self.close_on==3{self.closed.store(true,Ordering::Release);}Ok(())}
    }
    #[test]
    fn transport_guard_discards_late_buffered_plaintext_and_cannot_reopen(){
        let(state,closed,_,_)=gated(Duration::from_secs(5),true);let mut io=Closing{closed:closed.clone(),reads:0,writes:0,flushes:0,close_on:1};let mut bytes=[0x42;8];
        assert!(CheckedIo::new(&mut io,budget(),state.clone()).read(&mut bytes).is_err());assert_eq!(bytes,[0x42;8]);assert_eq!(io.reads,1);
        closed.store(false,Ordering::Release);assert!(state.check(budget()).is_err());
    }
    #[test]
    fn transport_guard_preserves_accepted_write_progress_then_refuses_flush(){
        let(state,closed,_,_)=gated(Duration::from_secs(5),true);let mut io=Closing{closed,reads:0,writes:0,flushes:0,close_on:2};
        assert_eq!(CheckedIo::new(&mut io,budget(),state.clone()).write(b"secret").unwrap(),6);
        assert!(CheckedIo::new(&mut io,budget(),state).flush().is_err());assert_eq!((io.writes,io.flushes),(1,0));
    }
    #[test]
    fn transport_guard_late_flush_is_terminal_even_when_ordinary_clocks_still_live(){
        let(state,closed,_,_)=gated(Duration::from_secs(5),true);let mut io=Closing{closed:closed.clone(),reads:0,writes:0,flushes:0,close_on:3};
        assert!(CheckedIo::new(&mut io,budget(),state.clone()).flush().is_err());closed.store(false,Ordering::Release);
        assert!(state.check(budget()).is_err());assert_eq!(io.flushes,1);
    }
    #[test]
    fn transport_guard_response_preparation_is_once_and_cannot_reauthorize_a_request(){
        let(state,_,_,count)=gated(Duration::from_secs(5),true);let prepared=state.prepare_response(budget()).unwrap();let response=prepared.finish(budget()).unwrap();
        assert!(state.prepare_response(budget()).is_err());assert!(response.check(budget()).is_err());assert_eq!(count.load(Ordering::Acquire),1);
    }
    #[test]
    fn transport_guard_response_cap_captured_before_flush_refuses_a_late_commit(){
        let(state,_,reply,count)=gated(Duration::from_secs(5),true);let prepared=state.prepare_response(budget()).unwrap();
        let mut io=Closing{closed:reply,reads:0,writes:0,flushes:0,close_on:3};
        let response=finish_response_window(&mut CheckedIo::new(&mut io,budget(),state)).unwrap();
        assert!(prepared.finish(response).is_err());assert_eq!(count.load(Ordering::Acquire),1);assert_eq!(io.flushes,1);
    }
    #[test]
    fn transport_guard_unsupported_response_is_refused_before_any_write(){
        let(state,closed,_,count)=gated(Duration::from_secs(5),false);let io=Closing{closed,reads:0,writes:0,flushes:0,close_on:0};
        assert!(state.preflight_response(budget()).is_err());assert_eq!((io.writes,count.load(Ordering::Acquire)),(0,0));
    }
    #[test]
    fn transport_guard_response_cannot_replace_another_channels_original_state(){
        let(first,_,_,_)=gated(Duration::from_secs(5),true);let(second,_,_,_)=gated(Duration::from_secs(5),true);
        let response=first.prepare_response(budget()).unwrap().finish(budget()).unwrap();
        assert!(first.bind_response(&response).is_ok());assert!(second.bind_response(&response).is_err());
    }
    #[test]
    fn transport_deadline_requires_both_clocks_and_caps_without_renewing(){
        let now=Instant::now();let wall=SystemTime::now();
        let deadline=IoDeadline::new(now+Duration::from_secs(10),wall+Duration::from_secs(5)).unwrap();
        assert!(deadline.remaining_at(now,wall).unwrap()<=Duration::from_secs(5));
        assert!(deadline.remaining_at(now,wall+Duration::from_secs(5)).is_err());
        assert!(deadline.remaining_at(now+Duration::from_secs(10),wall).is_err());
        let shorter=deadline.cap_monotonic(now+Duration::from_secs(2));
        assert_eq!(shorter.wall(),deadline.wall());assert_eq!(shorter.cap_monotonic(now+Duration::from_secs(100)),shorter);
        assert!(IoDeadline::new(now,wall+Duration::from_secs(5)).is_err());
        assert!(IoDeadline::new(now+Duration::from_secs(5),wall).is_err());
        assert!(IoDeadline::new(now+Duration::from_secs(181),wall+Duration::from_secs(5)).is_err());
    }
    struct Probe{reads:usize,writes:usize,flushes:usize}
    impl Read for Probe{fn read(&mut self,bytes:&mut[u8])->io::Result<usize>{self.reads+=1;bytes[..6].copy_from_slice(b"secret");Ok(6)}}
    impl Write for Probe{
        fn write(&mut self,bytes:&[u8])->io::Result<usize>{self.writes+=1;Ok(bytes.len())}
        fn flush(&mut self)->io::Result<()>{self.flushes+=1;Ok(())}
    }
    #[test]
    fn transport_deadline_blocks_read_write_and_flush_after_wall_expiry(){
        let mut probe=Probe{reads:0,writes:0,flushes:0};
        let deadline=IoDeadline{monotonic:Instant::now()+Duration::from_secs(10),wall:SystemTime::now()-Duration::from_secs(1)};
        let mut checked=CheckedIo::new(&mut probe,deadline,IoState::default());let mut output=[0x42;16];
        assert_eq!(checked.read(&mut output).unwrap_err().kind(),io::ErrorKind::TimedOut);
        assert_eq!(checked.write(b"secret").unwrap_err().kind(),io::ErrorKind::TimedOut);
        assert_eq!(checked.flush().unwrap_err().kind(),io::ErrorKind::TimedOut);
        assert_eq!(output,[0x42;16]);assert_eq!((probe.reads,probe.writes,probe.flushes),(0,0,0));
    }
    #[test]
    fn transport_deadline_never_exposes_plaintext_after_a_late_buffered_read(){
        let now=SystemTime::now();let deadline=IoDeadline::new(Instant::now()+Duration::from_secs(10),now+Duration::from_secs(5)).unwrap();
        let mut probe=Probe{reads:0,writes:0,flushes:0};let mut output=[0x42;16];let mut calls=0;
        let result=CheckedIo::new(&mut probe,deadline,IoState::default()).read_with_clock(&mut output,||{calls+=1;if calls==1{now}else{now+Duration::from_secs(5)}});
        assert_eq!(result.unwrap_err().kind(),io::ErrorKind::TimedOut);assert_eq!(output,[0x42;16]);assert_eq!(probe.reads,1);
    }
    #[test]
    fn transport_late_write_counts_progress_and_permanently_closes_all_wrappers(){
        let wall=SystemTime::now();let deadline=IoDeadline::new(Instant::now()+Duration::from_secs(10),wall+Duration::from_secs(5)).unwrap();
        let mut probe=Probe{reads:0,writes:0,flushes:0};let state=IoState::default();let mut calls=0;
        let count=CheckedIo::new(&mut probe,deadline,state.clone()).write_with_clock(b"secret",||{calls+=1;if calls==1{wall}else{wall+Duration::from_secs(5)}}).unwrap();
        assert_eq!(count,6);assert_eq!(probe.writes,1);
        let mut reopened=CheckedIo::new(&mut probe,deadline,state.clone());let mut output=[0x42;16];
        assert_eq!(reopened.read_with_clock(&mut output,||wall).unwrap_err().kind(),io::ErrorKind::TimedOut);
        assert_eq!(reopened.write_with_clock(b"retry",||wall).unwrap_err().kind(),io::ErrorKind::TimedOut);
        assert_eq!(reopened.flush_with_clock(||wall).unwrap_err().kind(),io::ErrorKind::TimedOut);
        assert_eq!(output,[0x42;16]);assert_eq!((probe.reads,probe.writes,probe.flushes),(0,1,0));
    }
    #[test]
    fn transport_late_flush_closes_even_after_clock_rollback(){
        let wall=SystemTime::now();let deadline=IoDeadline::new(Instant::now()+Duration::from_secs(10),wall+Duration::from_secs(5)).unwrap();
        let mut probe=Probe{reads:0,writes:0,flushes:0};let state=IoState::default();let mut calls=0;
        assert_eq!(CheckedIo::new(&mut probe,deadline,state.clone()).flush_with_clock(||{calls+=1;if calls==1{wall}else{wall+Duration::from_secs(5)}}).unwrap_err().kind(),io::ErrorKind::TimedOut);
        assert!(state.check_at(deadline,Instant::now(),wall).is_err());assert_eq!(probe.flushes,1);
    }

    #[test]
    fn transport_response_window_is_captured_before_flush_and_never_renewed(){
        use std::cell::Cell;
        struct FlushClock<'a>{advanced:&'a Cell<bool>}
        impl Write for FlushClock<'_>{
            fn write(&mut self,bytes:&[u8])->io::Result<usize>{Ok(bytes.len())}
            fn flush(&mut self)->io::Result<()>{self.advanced.set(true);Ok(())}
        }
        let now=Instant::now();let wall=SystemTime::now();let advanced=Cell::new(false);
        let result=finish_response_window_with_clocks(&mut FlushClock{advanced:&advanced},||now,||wall+if advanced.get(){MAX_RESPONSE_LIFETIME}else{Duration::ZERO});
        assert_eq!(result,Err(Error::Deadline));assert!(advanced.get());
    }

    #[test]
    fn transport_zero_progress_after_expiry_is_an_error_without_fictitious_bytes(){
        struct Zero;
        impl Write for Zero{
            fn write(&mut self,_:&[u8])->io::Result<usize>{Ok(0)}
            fn flush(&mut self)->io::Result<()>{panic!("expired zero write reached flush")}
        }
        let wall=SystemTime::now();let deadline=IoDeadline::new(Instant::now()+Duration::from_secs(10),wall+Duration::from_secs(5)).unwrap();let state=IoState::default();let mut calls=0;
        let error=CheckedIo::new(&mut Zero,deadline,state.clone()).write_with_clock(b"secret",||{calls+=1;if calls==1{wall}else{wall+Duration::from_secs(5)}}).unwrap_err();
        assert_eq!(error.kind(),io::ErrorKind::TimedOut);assert!(state.check_at(deadline,Instant::now(),wall).is_err());
    }

}
