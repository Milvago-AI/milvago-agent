use crate::{Error,IoDeadline,MAX_CONNECTION_LIFETIME,io_error,deadline::{CheckedIo,IoState}};
use std::{io::{self,Read,Write},net::{Shutdown,TcpStream},time::{Duration,Instant,SystemTime}};
const MAX_HANDSHAKE_BYTES:usize=128*1024;
const PULSE:Duration=Duration::from_millis(50);

/// A trusted OS adapter's synchronous carrier. Every operation must call the
/// supplied check throughout waits and before accepting completion. A successful
/// write/flush must acknowledge the actual network operation, not an IPC queue.
/// This interface supplies neither peer authentication nor route authority.
pub trait MediatedStream: Send {
    fn read(&mut self, bytes:&mut[u8], remaining:&dyn Fn()->io::Result<Duration>)->io::Result<usize>;
    fn write(&mut self, bytes:&[u8], remaining:&dyn Fn()->io::Result<Duration>)->io::Result<usize>;
    fn flush(&mut self, remaining:&dyn Fn()->io::Result<Duration>)->io::Result<()>;
    fn shutdown(&mut self);
    /// Prepare a bounded read-only response origin before the final request
    /// flush. Preparation grants no response IO and cannot extend request IO.
    fn prepare_response(&mut self,_request:&dyn Fn()->io::Result<Duration>,_response:&dyn Fn()->io::Result<Duration>)->io::Result<()>{Ok(())}
    /// Invoked only after the governed final flush, while request authority is
    /// still held. A failure consumes the transfer without activating a reply.
    fn activate_response(&mut self,_request:&dyn Fn()->io::Result<Duration>,_response:&dyn Fn()->io::Result<Duration>)->io::Result<()>{Ok(())}
}
pub(crate) enum Socket{Tcp(TcpStream),#[cfg(unix)]Unix(std::os::unix::net::UnixStream),Mediated(Box<dyn MediatedStream>)}
impl Socket{
    fn blocking(&self)->io::Result<()>{match self{Self::Tcp(s)=>s.set_nonblocking(false),#[cfg(unix)]Self::Unix(s)=>s.set_nonblocking(false),Self::Mediated(_)=>Ok(())}}
    fn read_timeout(&self,wait:Duration)->io::Result<()>{match self{Self::Tcp(s)=>s.set_read_timeout(Some(wait)),#[cfg(unix)]Self::Unix(s)=>s.set_read_timeout(Some(wait)),Self::Mediated(_)=>Ok(())}}
    fn write_timeout(&self,wait:Duration)->io::Result<()>{match self{Self::Tcp(s)=>s.set_write_timeout(Some(wait)),#[cfg(unix)]Self::Unix(s)=>s.set_write_timeout(Some(wait)),Self::Mediated(_)=>Ok(())}}
    fn shutdown(&mut self){match self{Self::Tcp(s)=>{let _=s.shutdown(Shutdown::Both);},#[cfg(unix)]Self::Unix(s)=>{let _=s.shutdown(Shutdown::Both);},Self::Mediated(s)=>s.shutdown()}}
}
impl Read for Socket{fn read(&mut self,bytes:&mut[u8])->io::Result<usize>{match self{Self::Tcp(s)=>s.read(bytes),#[cfg(unix)]Self::Unix(s)=>s.read(bytes),Self::Mediated(_)=>Err(io::ErrorKind::Unsupported.into())}}}
impl Write for Socket{
    fn write(&mut self,bytes:&[u8])->io::Result<usize>{match self{Self::Tcp(s)=>s.write(bytes),#[cfg(unix)]Self::Unix(s)=>s.write(bytes),Self::Mediated(_)=>Err(io::ErrorKind::Unsupported.into())}}
    fn flush(&mut self)->io::Result<()>{match self{Self::Tcp(s)=>s.flush(),#[cfg(unix)]Self::Unix(s)=>s.flush(),Self::Mediated(_)=>Err(io::ErrorKind::Unsupported.into())}}
}
// A healthy pulse timeout is internal. Returning WouldBlock to CheckedIo would
// latch a false expiry, and retrying outside would renew no original clocks.
struct Waiting<'a>{socket:&'a mut Socket,state:IoState,deadline:IoDeadline}
impl Waiting<'_>{
    fn wait(&self)->io::Result<Duration>{let left=self.state.check(self.deadline)?;Ok(if self.state.has_guard(){left.min(PULSE)}else{left})}
    fn retry(&self,error:&io::Error)->io::Result<bool>{
        if error.kind()==io::ErrorKind::Interrupted{self.state.check(self.deadline)?;return Ok(true);}
        if self.state.has_guard()&&matches!(error.kind(),io::ErrorKind::TimedOut|io::ErrorKind::WouldBlock){self.state.check(self.deadline)?;return Ok(true);}Ok(false)
    }
}
impl Read for Waiting<'_>{fn read(&mut self,bytes:&mut[u8])->io::Result<usize>{loop{
    if let Socket::Mediated(stream)=&mut self.socket {let state=&self.state;let deadline=self.deadline;return stream.read(bytes,&||state.check(deadline));}
    self.socket.read_timeout(self.wait()?)?;
    match self.socket.read(bytes){Err(error)if self.retry(&error)?=>{},result=>return result}
}}}
impl Write for Waiting<'_>{
    fn write(&mut self,bytes:&[u8])->io::Result<usize>{loop{
        if let Socket::Mediated(stream)=&mut self.socket {let state=&self.state;let deadline=self.deadline;return stream.write(bytes,&||state.check(deadline));}
        self.socket.write_timeout(self.wait()?)?;
        match self.socket.write(bytes){Err(error)if self.retry(&error)?=>{},result=>return result}
    }}
    fn flush(&mut self)->io::Result<()>{loop{
        if let Socket::Mediated(stream)=&mut self.socket {let state=&self.state;let deadline=self.deadline;return stream.flush(&||state.check(deadline));}
        self.socket.write_timeout(self.wait()?)?;
        match self.socket.flush(){Err(error)if self.retry(&error)?=>{},result=>return result}
    }}
}

pub(crate) struct DeadlineSocket{
    socket:Socket,pub(crate) deadline:IoDeadline,pub(crate) state:IoState,pub(crate) handshake_budget:Option<(usize,usize)>,
}
impl DeadlineSocket{
    pub(crate) fn prepare_response(&mut self,response:&crate::deadline::PreparedResponse)->io::Result<()>{
        let state=&self.state;let deadline=self.deadline;state.check(deadline)?;
        if let Socket::Mediated(stream)=&mut self.socket{stream.prepare_response(&||state.check(deadline),&||response.origin_remaining())?;}
        state.check(deadline)?;Ok(())
    }
    pub(crate) fn activate_response(&mut self,response:&crate::deadline::PreparedResponse)->io::Result<()>{
        let state=&self.state;let deadline=self.deadline;state.check(deadline)?;
        if let Socket::Mediated(stream)=&mut self.socket{stream.activate_response(&||state.check(deadline),&||response.origin_remaining())?;}
        state.check(deadline)?;Ok(())
    }
    pub(crate) fn new(socket:Socket,deadline:IoDeadline,state:IoState)->Result<Self,Error>{
        deadline.remaining()?;
        state.check(deadline).map_err(io_error)?;
        if deadline.monotonic().saturating_duration_since(Instant::now())>MAX_CONNECTION_LIFETIME
            ||deadline.wall().duration_since(SystemTime::now()).map_err(|_|Error::Deadline)?>MAX_CONNECTION_LIFETIME{return Err(Error::Deadline);}
        socket.blocking().map_err(io_error)?;
        Ok(Self{socket,deadline,state,handshake_budget:Some((MAX_HANDSHAKE_BYTES,MAX_HANDSHAKE_BYTES))})
    }
    pub(crate) fn cap_deadline(&mut self,deadline:Instant){self.deadline=self.deadline.cap_monotonic(deadline);}
}
impl Read for DeadlineSocket{fn read(&mut self,bytes:&mut[u8])->io::Result<usize>{
    self.state.check(self.deadline)?;if bytes.is_empty(){return Ok(0);}
    let limit=self.handshake_budget.map_or(bytes.len(),|budget|bytes.len().min(budget.0));if limit==0{return Err(io::ErrorKind::InvalidData.into());}
    let state=self.state.clone();let mut waiting=Waiting{socket:&mut self.socket,state:state.clone(),deadline:self.deadline};
    let count=CheckedIo::new(&mut waiting,self.deadline,state).read(&mut bytes[..limit])?;
    if let Some(budget)=self.handshake_budget.as_mut(){budget.0-=count;}Ok(count)
}}
impl Write for DeadlineSocket{
    fn write(&mut self,bytes:&[u8])->io::Result<usize>{
        self.state.check(self.deadline)?;if bytes.is_empty(){return Ok(0);}
        let limit=self.handshake_budget.map_or(bytes.len(),|budget|bytes.len().min(budget.1));if limit==0{return Err(io::ErrorKind::InvalidData.into());}
        let state=self.state.clone();let mut waiting=Waiting{socket:&mut self.socket,state:state.clone(),deadline:self.deadline};
        let count=CheckedIo::new(&mut waiting,self.deadline,state).write(&bytes[..limit])?;
        if let Some(budget)=self.handshake_budget.as_mut(){budget.1-=count;}Ok(count)
    }
    fn flush(&mut self)->io::Result<()>{
        let state=self.state.clone();let mut waiting=Waiting{socket:&mut self.socket,state:state.clone(),deadline:self.deadline};
        CheckedIo::new(&mut waiting,self.deadline,state).flush()
    }
}
impl Drop for DeadlineSocket{fn drop(&mut self){self.socket.shutdown();}}

#[cfg(all(test,unix))]
mod tests{
    use super::*;
    use crate::DeadlineGuard;
    use std::sync::{Arc,atomic::{AtomicBool,Ordering}};
    struct Gate(Arc<AtomicBool>);
    impl DeadlineGuard for Gate{fn remaining(&self)->io::Result<Duration>{if self.0.load(Ordering::Acquire){Err(io::ErrorKind::PermissionDenied.into())}else{Ok(Duration::from_secs(2))}}}
    fn deadline()->IoDeadline{IoDeadline::new(Instant::now()+Duration::from_secs(2),SystemTime::now()+Duration::from_secs(2)).unwrap()}
    #[test]
    fn transport_unix_internal_pulse_timeouts_do_not_expire_a_healthy_read(){
        let(mut writer,reader)=std::os::unix::net::UnixStream::pair().unwrap();let state=IoState::guarded(Arc::new(Gate(Arc::new(AtomicBool::new(false)))));
        let mut reader=DeadlineSocket::new(Socket::Unix(reader),deadline(),state.clone()).unwrap();
        let task=std::thread::spawn(move||{std::thread::sleep(Duration::from_millis(120));writer.write_all(b"data").unwrap();});
        let mut bytes=[0;4];reader.read_exact(&mut bytes).unwrap();task.join().unwrap();assert_eq!(&bytes,b"data");assert!(state.terminal().is_ok());
    }
    #[test]
    fn transport_unix_waiting_read_rechecks_extra_limits_without_exposing_bytes(){
        let(_writer,reader)=std::os::unix::net::UnixStream::pair().unwrap();let closed=Arc::new(AtomicBool::new(false));
        let state=IoState::guarded(Arc::new(Gate(closed.clone())));let mut reader=DeadlineSocket::new(Socket::Unix(reader),deadline(),state.clone()).unwrap();
        let task=std::thread::spawn(move||{std::thread::sleep(Duration::from_millis(80));closed.store(true,Ordering::Release);});
        let mut bytes=[0x42;4];assert!(reader.read(&mut bytes).is_err());task.join().unwrap();assert_eq!(bytes,[0x42;4]);assert!(state.terminal().is_err());
    }
}
