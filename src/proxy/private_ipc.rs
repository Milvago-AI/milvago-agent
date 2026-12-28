//! A service-created private data endpoint, distinct from launchd activation.
//! Kernel connection credentials and signed roles precede every data frame.
//! These frames never authorize a decision: Mach retains per-message approval.
//! No endpoint is activated by importing this module.
use crate::protected_unix::{Directory,SocketIdentity,verify_socket};
use super::transport::{DeadlineGuard,IoDeadline};
use std::{fs::File,io::{self,Read,Write},os::{fd::{AsRawFd,FromRawFd,OwnedFd},unix::{ffi::OsStrExt,fs::MetadataExt,net::{UnixListener,UnixStream}}},
    path::{Path,PathBuf},sync::{Arc,atomic::{AtomicBool,AtomicUsize,Ordering}},time::{Duration,Instant,SystemTime}};

const NAME:&str="review.sock";
const LOCK:&str="review.lock";
const MAX_FRAME:usize=16*1024;
pub(super) const MAX_REVIEW_FRAME:usize=2*1024*1024;
#[derive(Clone,Copy)]
enum Frame{Control,Review}
impl Frame{fn limit(self)->usize{match self{Self::Control=>MAX_FRAME,Self::Review=>MAX_REVIEW_FRAME}}}
const MAX_FRAMES:usize=4;
const MAX_CONNECTIONS:usize=16;
const MAX_LIFETIME:Duration=Duration::from_secs(30);
fn refused()->io::Error{io::ErrorKind::PermissionDenied.into()}
fn closed()->io::Error{io::ErrorKind::ConnectionAborted.into()}
fn expired()->io::Error{io::ErrorKind::TimedOut.into()}
fn remaining(deadline:IoDeadline)->io::Result<Duration>{deadline.remaining().map_err(|_|expired())}
fn cap(deadline:IoDeadline)->io::Result<IoDeadline>{
    let wall=SystemTime::now().checked_add(MAX_LIFETIME).ok_or_else(expired)?;
    let limit=IoDeadline::new(Instant::now()+MAX_LIFETIME,wall).map_err(|_|expired())?;
    let deadline=deadline.capped(limit);remaining(deadline)?;Ok(deadline)
}

struct Slot(Arc<AtomicUsize>);
impl Slot{
    fn reserve(count:&Arc<AtomicUsize>)->io::Result<Self>{
        count.try_update(Ordering::AcqRel,Ordering::Acquire,|n|(n<MAX_CONNECTIONS).then_some(n+1)).map_err(|_|io::Error::from(io::ErrorKind::WouldBlock))?;
        Ok(Self(count.clone()))
    }
}
impl Drop for Slot{fn drop(&mut self){self.0.fetch_sub(1,Ordering::AcqRel);}}

struct Endpoint{
    listener:Option<UnixListener>,directory:Directory,path:PathBuf,node:Option<SocketIdentity>,lock:File,
    active:Arc<AtomicUsize>,fault:Arc<AtomicBool>,
    #[cfg(test)] fixture:bool,
}
impl Endpoint{
    fn open(directory:Directory,path:PathBuf,active:Arc<AtomicUsize>,#[cfg(test)] fixture:bool)->io::Result<Self>{
        if !path.is_absolute()||path.file_name()!=Some(std::ffi::OsStr::new(NAME)){return Err(refused());}
        let lock=directory.socket_lock(LOCK)?;fs2::FileExt::try_lock_exclusive(&lock)?;
        let mut result=Self{listener:None,directory,path,node:None,lock,active,fault:Arc::new(AtomicBool::new(false)),#[cfg(test)]fixture};
        result.path_current()?;
        match result.directory.socket_identity(NAME){
            Ok(node)=>{verify_socket(&result.path,unsafe{libc::geteuid()},0o666)?;result.directory.remove_socket(NAME,node)?;},
            Err(error)if error.kind()==io::ErrorKind::NotFound=>{},
            Err(error)=>return Err(error),
        }
        result.path_current()?;
        result.listener=Some(bind(&result.path)?);
        // Record the owned inode before any mode/ACL failure, so reduced umask
        // permissions cannot leave a new unrecognised entry on normal cleanup.
        let node=result.directory.socket_identity(NAME)?;result.node=Some(node);
        let listener=result.listener.as_ref().ok_or_else(closed)?;listener.set_nonblocking(true)?;
        if unsafe{libc::listen(listener.as_raw_fd(),16)}!=0{return Err(io::Error::last_os_error());}
        result.directory.socket_mode(NAME,node)?;result.validate()?;Ok(result)
    }
    fn path_current(&self)->io::Result<()>{
        let parent=self.path.parent().ok_or_else(refused)?;
        #[cfg(test)]
        let current=if self.fixture{
            if std::fs::symlink_metadata(parent)?.file_type().is_symlink(){return Err(refused());}
            Directory::fixture(parent)?
        }else{Directory::open(parent,unsafe{libc::geteuid()},false)?};
        #[cfg(not(test))]
        let current=Directory::open(parent,unsafe{libc::geteuid()},false)?;
        if !self.directory.same_directory(&current)?{return Err(refused());}
        let lock=self.directory.open_regular(LOCK,64,true)?;let a=self.lock.metadata()?;let b=lock.metadata()?;
        if a.len()!=0||a.dev()!=b.dev()||a.ino()!=b.ino(){return Err(refused());}Ok(())
    }
    fn validate(&self)->io::Result<()>{
        if self.fault.load(Ordering::Acquire){return Err(closed());}
        let result=(||{self.path_current()?;
            if self.node!=Some(self.directory.socket_identity(NAME)?){return Err(refused());}
            verify_socket(&self.path,unsafe{libc::geteuid()},0o666)?;self.path_current()})();
        if result.is_err(){self.fault.store(true,Ordering::Release);}result
    }
    fn accept(&self,deadline:IoDeadline)->io::Result<(UnixStream,Slot)>{
        let slot=Slot::reserve(&self.active)?;
        loop{
            remaining(deadline)?;self.validate()?;remaining(deadline)?;
            match self.listener.as_ref().ok_or_else(closed)?.accept(){
                Ok((stream,_))=>{crate::ipc::private_unix_socket_options(stream.as_raw_fd())?;stream.set_nonblocking(false)?;self.validate()?;remaining(deadline)?;return Ok((stream,slot));},
                Err(error)if error.kind()==io::ErrorKind::WouldBlock=>{
                    let millis=remaining(deadline)?.as_millis().clamp(1,100) as i32;
                    let mut descriptor=libc::pollfd{fd:self.listener.as_ref().ok_or_else(closed)?.as_raw_fd(),events:libc::POLLIN,revents:0};
                    let status=unsafe{libc::poll(&mut descriptor,1,millis)};
                    if status<0{return Err(io::Error::last_os_error());}
                    if status>0&&descriptor.revents&!(libc::POLLIN)!=0{return Err(closed());}
                },
                Err(error)=>return Err(error),
            }
        }
    }
}
impl Drop for Endpoint{
    fn drop(&mut self){
        self.fault.store(true,Ordering::Release);drop(self.listener.take());
        if let Some(node)=self.node{let _=self.directory.remove_socket(NAME,node);}
        // The installer-provisioned lock remains held through owned cleanup.
    }
}
fn bind(path:&Path)->io::Result<UnixListener>{
    let bytes=path.as_os_str().as_bytes();let mut address=unsafe{std::mem::zeroed::<libc::sockaddr_un>()};
    if bytes.is_empty()||bytes.len()>=address.sun_path.len()||bytes.contains(&0){return Err(refused());}
    address.sun_family=libc::AF_UNIX as _;
    for(slot,byte)in address.sun_path.iter_mut().zip(bytes){*slot=*byte as libc::c_char;}
    let length=std::mem::offset_of!(libc::sockaddr_un,sun_path)+bytes.len()+1;
    #[cfg(target_os="macos")]{address.sun_len=length as u8;}
    #[cfg(target_os="linux")]
    let kind=libc::SOCK_STREAM|libc::SOCK_CLOEXEC|libc::SOCK_NONBLOCK;
    #[cfg(not(target_os="linux"))]
    let kind=libc::SOCK_STREAM;
    let fd=unsafe{libc::socket(libc::AF_UNIX,kind,0)};if fd<0{return Err(io::Error::last_os_error());}
    let socket=unsafe{OwnedFd::from_raw_fd(fd)};
    crate::ipc::private_unix_socket_options(fd)?;
    let flags=unsafe{libc::fcntl(fd,libc::F_GETFD)};
    if flags<0||unsafe{libc::fcntl(fd,libc::F_SETFD,flags|libc::FD_CLOEXEC)}<0{return Err(io::Error::last_os_error());}
    if unsafe{libc::bind(fd,std::ptr::from_ref(&address).cast(),length as libc::socklen_t)}!=0{return Err(io::Error::last_os_error());}
    // The caller must own cleanup immediately after bind. listen/nonblocking
    // setup happens there, once it has recorded the filesystem inode.
    Ok(UnixListener::from(socket))
}

struct DataIo{stream:Option<UnixStream>,deadline:IoDeadline,frames:usize,_slot:Option<Slot>,gate:Option<Arc<AtomicBool>>,guard:Option<Arc<dyn DeadlineGuard>>,closed:AtomicBool}
impl DataIo{
    fn new(stream:UnixStream,deadline:IoDeadline,slot:Option<Slot>,gate:Option<Arc<AtomicBool>>)->io::Result<Self>{
        let deadline=cap(deadline)?;crate::ipc::private_unix_socket_options(stream.as_raw_fd())?;
        stream.set_nonblocking(false)?;
        Ok(Self{stream:Some(stream),deadline,frames:0,_slot:slot,gate,guard:None,closed:AtomicBool::new(false)})
    }
    fn socket(&self)->io::Result<&UnixStream>{
        if self.closed.load(Ordering::Acquire){return Err(closed());}
        self.stream.as_ref().ok_or_else(closed)
    }
    fn fresh(&self)->io::Result<Duration>{
        self.socket()?;
        if self.gate.as_ref().is_some_and(|gate|gate.load(Ordering::Acquire)){return Err(closed());}
        let original=self.deadline.remaining().map_err(|_|expired())?;
        let remaining=match &self.guard{Some(guard)=>original.min(guard.remaining()?),None=>original};
        if remaining.is_zero(){return Err(expired());}Ok(remaining)
    }
    fn bind_guard(&mut self,guard:Arc<dyn DeadlineGuard>)->io::Result<()>{
        if self.guard.is_some()||self.frames!=0{return self.fail(refused());}
        self.guard=Some(guard);
        match self.fresh(){Ok(_)=>Ok(()),Err(error)=>self.fail(error)}
    }
    fn fail<T>(&mut self,error:io::Error)->io::Result<T>{self.closed.store(true,Ordering::Release);self.stream.take();Err(error)}
    /// While a view awaits a choice, no incoming data is valid. Peek only: a
    /// UI timer must neither drain the future receipt nor wait for the service.
    fn pending(&self,deadline:IoDeadline)->io::Result<Duration>{
        let result=(||{
            let cap=self.deadline.capped(deadline);
            let remaining=||->io::Result<Duration>{Ok(self.fresh()?.min(cap.remaining().map_err(|_|expired())?))};
            remaining()?;let mut byte=0u8;
            let count=unsafe{libc::recv(self.socket()?.as_raw_fd(),std::ptr::from_mut(&mut byte).cast(),1,libc::MSG_PEEK|libc::MSG_DONTWAIT)};
            if count>=0{return Err(closed());}
            let error=io::Error::last_os_error();
            let code=error.raw_os_error();
            if code!=Some(libc::EAGAIN)&&code!=Some(libc::EWOULDBLOCK){return Err(error);}
            remaining()
        })();
        if result.is_err(){self.closed.store(true,Ordering::Release);}result
    }
    fn begin(&mut self)->io::Result<()>{
        self.fresh()?;
        if self.frames==MAX_FRAMES{return self.fail(refused());}self.frames+=1;Ok(())
    }
    fn read(&mut self)->io::Result<Vec<u8>>{self.read_frame(Frame::Control)}
    fn read_frame(&mut self,kind:Frame)->io::Result<Vec<u8>>{
        let result=(||{
            self.begin()?;let mut size=[0;4];self.read_exact(&mut size)?;
            let size=u32::from_be_bytes(size) as usize;
            if size==0||size>kind.limit(){return Err(refused());}
            let mut private=vec![0;size];self.read_exact(&mut private)?;self.fresh()?;Ok(private)
        })();match result{Ok(bytes)=>Ok(bytes),Err(error)=>self.fail(error)}
    }
    fn read_exact(&mut self,mut bytes:&mut[u8])->io::Result<()>{
        while !bytes.is_empty(){
            let timeout=self.fresh()?;let stream=self.stream.as_mut().ok_or_else(closed)?;
            let count=match stream.set_read_timeout(Some(timeout)){
                Ok(())=>stream.read(bytes)?,
                // Darwin rejects SO_RCVTIMEO after the peer closes, even when
                // a complete receipt is queued. Never block without a timeout.
                #[cfg(target_os="macos")]
                Err(error) if error.raw_os_error()==Some(libc::EINVAL)=>{
                    // SAFETY: stream owns the fd and bytes is writable for its full length.
                    let n=unsafe{libc::recv(stream.as_raw_fd(),bytes.as_mut_ptr().cast(),bytes.len(),libc::MSG_DONTWAIT)};
                    if n<0{return Err(io::Error::last_os_error());}
                    n as usize
                }
                Err(error)=>return Err(error),
            };
            self.fresh()?;
            if count==0{return Err(io::ErrorKind::UnexpectedEof.into());}bytes=&mut bytes[count..];
        }Ok(())
    }
    fn write(&mut self,bytes:&[u8])->io::Result<()>{self.write_frame(bytes,Frame::Control)}
    fn write_frame(&mut self,bytes:&[u8],kind:Frame)->io::Result<()>{
        let result=(||{
            self.begin()?;if bytes.is_empty()||bytes.len()>kind.limit(){return Err(refused());}
            self.write_all(&(bytes.len() as u32).to_be_bytes())?;self.write_all(bytes)?;
            let timeout=self.fresh()?;let stream=self.stream.as_mut().ok_or_else(closed)?;stream.set_write_timeout(Some(timeout))?;stream.flush()?;self.fresh()?;Ok(())
        })();match result{Ok(())=>Ok(()),Err(error)=>self.fail(error)}
    }
    fn write_all(&mut self,mut bytes:&[u8])->io::Result<()>{
        while !bytes.is_empty(){
            let timeout=self.fresh()?;let stream=self.stream.as_mut().ok_or_else(closed)?;stream.set_write_timeout(Some(timeout))?;
            let count=stream.write(bytes)?;self.fresh()?;
            if count==0{return Err(io::ErrorKind::WriteZero.into());}bytes=&bytes[count..];
        }Ok(())
    }
}

#[cfg(target_os="macos")]
mod native{
    use super::*;
    use crate::proxy::{macos::{ConnectedPeer,inspect_connection},peer::MacPeerPolicy,worker::Verifier,runtime};
    fn budget()->Arc<AtomicUsize>{
        static ACTIVE:std::sync::OnceLock<Arc<AtomicUsize>>=std::sync::OnceLock::new();
        ACTIVE.get_or_init(||Arc::new(AtomicUsize::new(0))).clone()
    }
    fn path()->PathBuf{Path::new("/Library/Application Support/Milvago").join(crate::extension_update::EDITION).join("service/run").join(NAME)}
    /// No public raw stream, wire constructor, FD export or Clone.
    struct Connection{io:DataIo,peer:ConnectedPeer,policy:&'static MacPeerPolicy,verifier:Arc<Verifier>}
    impl Connection{
        fn recheck(&mut self)->io::Result<()>{
            let result=(||{self.io.fresh()?;self.peer.recheck(self.io.socket()?,self.policy,self.io.deadline.monotonic(),&self.verifier).map_err(|_|refused())?;self.io.fresh()?;Ok(())})();
            if let Err(error)=result{return self.io.fail(error);}Ok(())
        }
        fn restrict(&mut self,deadline:IoDeadline)->io::Result<()>{self.io.deadline=self.io.deadline.capped(deadline);self.recheck()}
        fn verify_message(&mut self,audit:[u32;8])->io::Result<()>{
            let result=(||{
                self.io.fresh()?;
                if !self.peer.matches_kernel_audit(audit){return Err(refused());}
                let peer=crate::proxy::macos::inspect_kernel_audit(audit,self.policy,self.peer.uid(),self.io.deadline.monotonic(),&self.verifier).map_err(|_|refused())?;
                if peer.process_digest()!=self.peer.process_digest(){return Err(refused());}
                self.io.fresh()?;Ok(())
            })();match result{Ok(())=>Ok(()),Err(error)=>self.io.fail(error)}
        }
    }
    /// Only connect() can construct an actual, installation-pinned Agent peer.
    /// No caller-supplied policy, raw stream, FD export, Clone or wire constructor.
    pub struct AgentConnection(Connection);
    impl AgentConnection{
        pub(in crate::proxy) fn peer(&self)->&ConnectedPeer{&self.0.peer}
        pub(in crate::proxy) fn deadline(&self)->IoDeadline{self.0.io.deadline}
        pub(in crate::proxy) fn pending(&self,deadline:IoDeadline)->io::Result<Duration>{self.0.io.pending(deadline)}
        pub(in crate::proxy) fn restrict(&mut self,deadline:IoDeadline)->io::Result<()>{self.0.restrict(deadline)}
        pub(in crate::proxy) fn recheck(&mut self)->io::Result<()>{self.0.recheck()}
        pub(in crate::proxy) fn verify_message(&mut self,audit:[u32;8])->io::Result<()>{self.0.verify_message(audit)}
        pub(in crate::proxy) fn read_view(&mut self)->io::Result<Vec<u8>>{self.0.recheck()?;self.0.io.read_frame(Frame::Review)}
        pub(in crate::proxy) fn read_receipt(&mut self)->io::Result<Vec<u8>>{
            // Only Decision::respond calls this, after the exact Mach grant and
            // a live Agent recheck before Approve. The server may already have
            // closed after buffering its receipt; LOCAL_PEERTOKEN would then
            // reject valid queued bytes. This receipt conveys no authority.
            self.0.io.fresh()?;self.0.io.read()
        }
        pub(in crate::proxy) fn write_control(&mut self,bytes:&[u8])->io::Result<()>{self.0.recheck()?;self.0.io.write(bytes)}
    }
    /// Only Server::accept can construct the exact signed Review peer/account.
    pub struct ReviewConnection(Connection);
    impl ReviewConnection{
        pub(in crate::proxy) fn user_id(&self)->u32{self.0.peer.uid()}
        /// Bind the original request's live authority before any private view.
        /// A second binding is an error, not a way to replace an expired guard.
        pub(in crate::proxy) fn bind_guard(&mut self,guard:Arc<dyn DeadlineGuard>)->io::Result<()>{self.0.io.bind_guard(guard)}
        pub(in crate::proxy) fn wait_for_approval(mut self,mut pending:crate::proxy::mach::native::PendingReview,authority:&crate::proxy::custody::Authority,id:u32)->Result<crate::proxy::transport::ReadySession,crate::proxy::mach::Error>{
            // The click can precede this wait. The per-message Mach audit and
            // signature authenticate it; a live socket recheck is not a receipt.
            self.0.io.fresh().map_err(|_|crate::proxy::mach::Error::Closed)?;
            pending.cap_io_deadline(self.0.io.deadline)?;
            let ready=pending.wait_checked(authority,self.0.policy,&self.0.verifier,||{
                self.0.io.fresh().map(|_|()).map_err(|_|crate::proxy::mach::Error::Closed)
            })?;
            let bytes=crate::proxy::review::receipt(id).map_err(|_|crate::proxy::mach::Error::Closed)?;
            self.0.recheck().map_err(|_|crate::proxy::mach::Error::Closed)?;
            self.0.io.write(&bytes).map_err(|_|crate::proxy::mach::Error::Closed)?;
            // A failed receipt/gate/clock check drops Ready before any upstream
            // connector is available. A write does not prove the UI read it.
            self.0.io.fresh().map_err(|_|crate::proxy::mach::Error::Closed)?;Ok(ready)
        }
        pub(in crate::proxy) fn peer(&self)->&ConnectedPeer{&self.0.peer}
        pub(in crate::proxy) fn deadline(&self)->IoDeadline{self.0.io.deadline}
        pub(in crate::proxy) fn restrict(&mut self,deadline:IoDeadline)->io::Result<()>{self.0.restrict(deadline)}
        pub(in crate::proxy) fn verify_message(&mut self,audit:[u32;8])->io::Result<()>{self.0.verify_message(audit)}
        pub(in crate::proxy) fn write_view(&mut self,bytes:&[u8])->io::Result<()>{self.0.recheck()?;self.0.io.write_frame(bytes,Frame::Review)}
        pub(in crate::proxy) fn read_control(&mut self)->io::Result<Vec<u8>>{self.0.recheck()?;self.0.io.read()}
    }
    /// An accepted socket's kernel account only. It cannot read/write a view or
    /// supply a decision; signature verification still precedes those methods.
    pub struct ReviewCandidate{io:DataIo,uid:u32,audit:[u32;8],pins:&'static runtime::RuntimePins,endpoint:Arc<Endpoint>}
    impl ReviewCandidate{
        pub(in crate::proxy) fn user_id(&self)->u32{self.uid}
        pub(in crate::proxy) fn authenticate(self,verifier:Arc<Verifier>)->io::Result<ReviewConnection>{
            self.io.fresh()?;
            let policy=self.pins.policy(runtime::Role::Review);
            let peer=inspect_connection(self.io.socket()?,policy,self.uid,self.io.deadline.monotonic(),&verifier).map_err(|_|refused())?;
            if !peer.matches_kernel_audit(self.audit){return Err(refused());}
            self.io.fresh()?;self.endpoint.validate()?;
            Ok(ReviewConnection(Connection{io:self.io,peer,policy,verifier}))
        }
    }
    pub struct Server{endpoint:Arc<Endpoint>,pins:&'static runtime::RuntimePins}
    impl Server{
        pub fn installed()->crate::Result<Self>{
            crate::child_process::initialize()?;let pins=runtime::installed()?;let path=path();
            let directory=Directory::open(path.parent().ok_or_else(refused)?,unsafe{libc::geteuid()},false)?;
            let endpoint=Endpoint::open(directory,path,budget(),#[cfg(test)] false)?;Ok(Self{endpoint:Arc::new(endpoint),pins})
        }
        /// The expected UI account comes from the authenticated session adapter,
        /// never a claimed UID in these frames. The service account is not a UI.
        pub fn accept(&self,uid:u32,deadline:IoDeadline,verifier:Arc<Verifier>)->io::Result<ReviewConnection>{
            if uid==0||uid==u32::MAX||uid==unsafe{libc::geteuid()}{return Err(refused());}
            let candidate=self.accept_candidate(deadline)?;
            if candidate.user_id()!=uid{return Err(refused());}
            candidate.authenticate(verifier)
        }
        pub(in crate::proxy) fn accept_candidate(&self,deadline:IoDeadline)->io::Result<ReviewCandidate>{
            let deadline=cap(deadline)?;
            let(stream,slot)=self.endpoint.accept(deadline)?;let io=DataIo::new(stream,deadline,Some(slot),Some(self.endpoint.fault.clone()))?;
            let audit=crate::proxy::macos::kernel_socket_audit(io.socket()?).map_err(|_|refused())?;
            let(uid,_)=crate::proxy::macos::kernel_audit_identity(audit).map_err(|_|refused())?;
            if uid==0||uid==u32::MAX||uid==unsafe{libc::geteuid()}{return Err(refused());}
            io.fresh()?;self.endpoint.validate()?;Ok(ReviewCandidate{io,uid,audit,pins:self.pins,endpoint:self.endpoint.clone()})
        }
        pub(in crate::proxy) fn close(&self){self.endpoint.fault.store(true,Ordering::Release);}
        pub(in crate::proxy) fn available(&self)->bool{self.endpoint.validate().is_ok()}
    }
    impl Drop for Server{fn drop(&mut self){self.close();}}
    pub fn connect(deadline:IoDeadline,verifier:Arc<Verifier>)->io::Result<AgentConnection>{
        let deadline=cap(deadline)?;crate::child_process::initialize()?;
        let pins=runtime::installed_for_client().map_err(|_|refused())?;let path=path();
        let directory=Directory::open(path.parent().ok_or_else(refused)?,pins.service_uid(),false)?;
        verify_socket(&path,pins.service_uid(),0o666)?;let node=directory.socket_identity(NAME)?;
        let slot=Slot::reserve(&budget())?;let stream=crate::ipc::private_unix_connect_bounded(&path,deadline)?;let io=DataIo::new(stream,deadline,Some(slot),None)?;
        let policy=pins.agent();let peer=inspect_connection(io.socket()?,policy,pins.service_uid(),io.deadline.monotonic(),&verifier).map_err(|_|refused())?;
        let current=Directory::open(path.parent().ok_or_else(refused)?,pins.service_uid(),false)?;
        if !directory.same_directory(&current)?||directory.socket_identity(NAME)?!=node{return Err(refused());}
        verify_socket(&path,pins.service_uid(),0o666)?;io.fresh()?;Ok(AgentConnection(Connection{io,peer,policy,verifier}))
    }
}
#[cfg(target_os="macos")]
#[cfg_attr(target_os = "macos", allow(unused_imports))]
pub use native::{AgentConnection,ReviewCandidate,ReviewConnection,Server,connect};

#[cfg(test)]
mod tests{
    use super::*;
    use std::{fs,os::unix::fs::{PermissionsExt,symlink}};
    fn directory()->tempfile::TempDir{
        let root=tempfile::tempdir().unwrap();fs::set_permissions(root.path(),fs::Permissions::from_mode(0o700)).unwrap();
        lock(root.path());root
    }
    fn lock(path:&Path){fs::write(path.join(LOCK),b"").unwrap();fs::set_permissions(path.join(LOCK),fs::Permissions::from_mode(0o600)).unwrap();}
    fn endpoint(path:&Path,active:Arc<AtomicUsize>)->io::Result<Endpoint>{Endpoint::open(Directory::fixture(path)?,path.join(NAME),active,true)}
    fn budget()->Arc<AtomicUsize>{Arc::new(AtomicUsize::new(0))}
    fn clock(after:Duration)->IoDeadline{IoDeadline::from_instant(Instant::now()+after).unwrap()}
    fn pair()->(DataIo,DataIo){
        let(a,b)=UnixStream::pair().unwrap();let deadline=clock(Duration::from_secs(2));
        (DataIo::new(a,deadline,None,None).unwrap(),DataIo::new(b,deadline,None,None).unwrap())
    }
    struct RequestGuard{closed:Arc<AtomicBool>,remaining:Duration}
    impl DeadlineGuard for RequestGuard{
        fn remaining(&self)->io::Result<Duration>{
            if self.closed.load(Ordering::Acquire){Err(closed())}else{Ok(self.remaining)}
        }
    }
    fn request_guard(left:Duration)->(Arc<dyn DeadlineGuard>,Arc<AtomicBool>){
        let closed=Arc::new(AtomicBool::new(false));
        (Arc::new(RequestGuard{closed:closed.clone(),remaining:left}),closed)
    }
    #[test]
    fn proxy_private_pending_peek_is_nonblocking_and_does_not_consume_a_frame(){
        let(service,_client)=pair();service.socket().unwrap().set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let started=Instant::now();assert!(service.pending(service.deadline).is_ok());assert!(started.elapsed()<Duration::from_secs(1));
        assert_eq!(service.frames,0);assert!(service.pending(service.deadline).is_ok());
    }
    #[test]
    fn proxy_private_pending_eof_is_sticky_and_retains_quota_until_drop(){
        let count=budget();let(a,b)=UnixStream::pair().unwrap();let slot=Slot::reserve(&count).unwrap();
        let service=DataIo::new(a,clock(Duration::from_secs(2)),Some(slot),None).unwrap();drop(b);
        assert!(service.pending(service.deadline).is_err());assert!(service.pending(service.deadline).is_err());assert!(service.socket().is_err());
        assert_eq!(count.load(Ordering::Acquire),1);drop(service);assert_eq!(count.load(Ordering::Acquire),0);
    }
    #[test]
    fn proxy_private_pending_unexpected_data_is_never_drained_or_parsed(){
        let(service,client)=pair();client.socket().unwrap().write_all(b"x").unwrap();
        assert!(service.pending(service.deadline).is_err());assert!(service.socket().is_err());
        let mut byte=[0];service.stream.as_ref().unwrap().read_exact(&mut byte).unwrap();assert_eq!(byte,[b'x']);
        assert!(service.pending(service.deadline).is_err());assert_eq!(service.frames,0);
    }
    #[test]
    fn proxy_private_pending_honors_the_existing_request_guard_before_peeking(){
        let(mut service,client)=pair();let(guard,stop)=request_guard(Duration::from_secs(2));service.bind_guard(guard).unwrap();
        client.socket().unwrap().write_all(b"x").unwrap();stop.store(true,Ordering::Release);
        assert!(service.pending(service.deadline).is_err());stop.store(false,Ordering::Release);assert!(service.pending(service.deadline).is_err());
        let mut byte=[0];service.stream.as_ref().unwrap().read_exact(&mut byte).unwrap();assert_eq!(byte,[b'x']);
    }
    #[test]
    fn proxy_private_pending_after_view_detects_shutdown_without_reading_a_receipt(){
        let(mut client,mut service)=pair();service.write(b"view").unwrap();assert_eq!(client.read().unwrap(),b"view");
        assert!(client.pending(client.deadline).is_ok());let frames=client.frames;
        service.socket().unwrap().shutdown(std::net::Shutdown::Write).unwrap();
        assert!(client.pending(client.deadline).is_err());assert_eq!(client.frames,frames);
    }
    #[test]
    fn proxy_private_pending_external_cap_failure_cannot_reopen_with_more_time(){
        let(service,_client)=pair();let earlier=clock(Duration::from_millis(10));
        std::thread::sleep(Duration::from_millis(20));assert!(service.pending(earlier).is_err());
        assert!(service.pending(service.deadline).is_err());assert!(service.socket().is_err());
    }
    #[test]
    fn proxy_private_guard_revocation_closes_the_channel_without_a_retry(){
        let(mut service,mut client)=pair();let(guard,stop)=request_guard(Duration::from_secs(2));service.bind_guard(guard).unwrap();
        service.write(b"before").unwrap();assert_eq!(client.read().unwrap(),b"before");
        stop.store(true,Ordering::Release);assert!(service.write(b"after").is_err());assert!(service.socket().is_err());
        stop.store(false,Ordering::Release);assert!(service.write(b"retry").is_err());
    }
    #[test]
    fn proxy_private_guard_refuses_buffered_input_after_revocation(){
        let(mut service,mut client)=pair();let(guard,stop)=request_guard(Duration::from_secs(2));service.bind_guard(guard).unwrap();
        client.write(b"queued").unwrap();stop.store(true,Ordering::Release);
        assert!(service.read().is_err());stop.store(false,Ordering::Release);assert!(service.read().is_err());
    }
    #[test]
    fn proxy_private_guard_never_replaces_a_guard_or_extends_original_time(){
        let(mut service,_)=pair();let original=service.deadline;let(guard,_)=request_guard(Duration::from_secs(300));
        service.bind_guard(guard).unwrap();assert_eq!(service.deadline,original);
        let(replacement,_)=request_guard(Duration::from_secs(300));assert!(service.bind_guard(replacement).is_err());assert!(service.socket().is_err());
        let(a,_b)=UnixStream::pair().unwrap();let original=clock(Duration::from_millis(10));
        let mut service=DataIo::new(a,original,None,None).unwrap();let(guard,_)=request_guard(Duration::from_secs(300));service.bind_guard(guard).unwrap();
        std::thread::sleep(Duration::from_millis(20));assert!(service.write(b"late").is_err());
    }
    #[test]
    fn proxy_private_guard_zero_or_failed_binding_keeps_quota_until_cleanup(){
        for fail in [false,true]{
            let count=budget();let slot=Slot::reserve(&count).unwrap();let(a,_b)=UnixStream::pair().unwrap();
            let mut service=DataIo::new(a,clock(Duration::from_secs(2)),Some(slot),None).unwrap();
            let(guard,stop)=request_guard(Duration::ZERO);stop.store(fail,Ordering::Release);
            assert!(service.bind_guard(guard).is_err());assert!(service.socket().is_err());assert_eq!(count.load(Ordering::Acquire),1);
            drop(service);assert_eq!(count.load(Ordering::Acquire),0);
        }
    }
    #[test]
    fn proxy_private_guard_cannot_be_added_after_an_unguarded_frame(){
        let(mut service,mut client)=pair();service.write(b"already-started").unwrap();assert_eq!(client.read().unwrap(),b"already-started");
        let(guard,_)=request_guard(Duration::from_secs(2));assert!(service.bind_guard(guard).is_err());assert!(service.socket().is_err());
    }
    #[test]
    fn proxy_private_endpoint_owns_a_single_locked_socket_and_cleans_only_its_name(){
        let root=directory();let count=budget();let server=endpoint(root.path(),count.clone()).unwrap();
        server.validate().unwrap();let identity=server.directory.socket_identity(NAME).unwrap();
        assert_eq!(fs::metadata(root.path().join(NAME)).unwrap().permissions().mode()&0o7777,0o666);
        assert!(endpoint(root.path(),count.clone()).is_err());assert!(identity==server.directory.socket_identity(NAME).unwrap());
        let client=crate::ipc::private_unix_connect_until(&root.path().join(NAME),Instant::now()+Duration::from_secs(1)).unwrap();
        let(stream,slot)=server.accept(clock(Duration::from_secs(1))).unwrap();assert_eq!(count.load(Ordering::Acquire),1);
        drop((client,stream,slot));assert_eq!(count.load(Ordering::Acquire),0);
        drop(server);assert!(!root.path().join(NAME).exists());assert_eq!(fs::read(root.path().join(LOCK)).unwrap(),b"");
        endpoint(root.path(),count).unwrap();
    }
    #[test]
    fn proxy_private_endpoint_refuses_collisions_and_unprotected_lock_files(){
        for kind in 0..4{
            let root=directory();let path=root.path().join(NAME);let victim=root.path().join("victim");fs::write(&victim,b"unchanged").unwrap();
            match kind{0=>fs::write(&path,b"existing").unwrap(),1=>symlink(&victim,&path).unwrap(),2=>fs::hard_link(&victim,&path).unwrap(),
                _=>{let name=std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();assert_eq!(unsafe{libc::mkfifo(name.as_ptr(),0o600)},0);},}
            let before=fs::symlink_metadata(&path).unwrap();assert!(endpoint(root.path(),budget()).is_err());
            let after=fs::symlink_metadata(&path).unwrap();assert_eq!((before.dev(),before.ino(),before.mode()),(after.dev(),after.ino(),after.mode()));
            assert_eq!(fs::read(&victim).unwrap(),b"unchanged");
        }
        for kind in 0..5{
            let root=directory();let path=root.path().join(LOCK);
            match kind{0=>fs::remove_file(&path).unwrap(),1=>fs::write(&path,b"unexpected").unwrap(),
                2=>fs::set_permissions(&path,fs::Permissions::from_mode(0o666)).unwrap(),
                3=>{let original=root.path().join("original");fs::rename(&path,&original).unwrap();symlink(original,&path).unwrap();},
                _=>fs::hard_link(&path,root.path().join("alias")).unwrap(),}
            assert!(endpoint(root.path(),budget()).is_err());assert!(!root.path().join(NAME).exists());
        }
    }
    #[test]
    fn proxy_private_endpoint_reclaims_a_checked_stale_socket(){
        let root=directory();let path=root.path().join(NAME);let old=UnixListener::bind(&path).unwrap();
        fs::set_permissions(&path,fs::Permissions::from_mode(0o666)).unwrap();drop(old);
        let server=endpoint(root.path(),budget()).unwrap();server.validate().unwrap();
        let client=crate::ipc::private_unix_connect_until(&path,Instant::now()+Duration::from_secs(1)).unwrap();
        let accepted=server.accept(clock(Duration::from_secs(1))).unwrap();drop((accepted,client));
    }
    #[test]
    fn proxy_private_endpoint_detects_parent_and_lock_replacement(){
        let outer=directory();let path=outer.path().join("run");fs::create_dir(&path).unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o700)).unwrap();lock(&path);
        let server=endpoint(&path,budget()).unwrap();let retained=outer.path().join("retained");fs::rename(&path,&retained).unwrap();
        fs::create_dir(&path).unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o700)).unwrap();lock(&path);
        let replacement=UnixListener::bind(path.join(NAME)).unwrap();fs::set_permissions(path.join(NAME),fs::Permissions::from_mode(0o666)).unwrap();
        let before=fs::symlink_metadata(path.join(NAME)).unwrap();assert!(server.validate().is_err());drop(server);
        assert!(!retained.join(NAME).exists());assert_eq!(fs::symlink_metadata(path.join(NAME)).unwrap().ino(),before.ino());drop(replacement);
        let root=directory();let server=endpoint(root.path(),budget()).unwrap();fs::rename(root.path().join(LOCK),root.path().join("old-lock")).unwrap();lock(root.path());
        assert!(server.validate().is_err());fs::remove_file(root.path().join(LOCK)).unwrap();fs::rename(root.path().join("old-lock"),root.path().join(LOCK)).unwrap();
        assert!(server.validate().is_err());
    }
    #[test]
    fn proxy_private_endpoint_cleanup_preserves_a_replacement_entry(){
        let root=directory();let server=endpoint(root.path(),budget()).unwrap();let path=root.path().join(NAME);
        fs::remove_file(&path).unwrap();fs::write(&path,b"replacement").unwrap();assert!(server.validate().is_err());drop(server);
        assert_eq!(fs::read(path).unwrap(),b"replacement");
    }
    #[test]
    fn proxy_private_endpoint_accept_timeout_keeps_the_socket_and_releases_budget(){
        let root=directory();let count=budget();let server=endpoint(root.path(),count.clone()).unwrap();
        assert!(matches!(server.accept({let deadline=clock(Duration::from_millis(10));std::thread::sleep(Duration::from_millis(20));deadline}).err(),Some(error)if error.kind()==io::ErrorKind::TimedOut));
        assert!(matches!(server.accept(clock(Duration::from_millis(20))).err(),Some(error)if error.kind()==io::ErrorKind::TimedOut));
        assert_eq!(count.load(Ordering::Acquire),0);server.validate().unwrap();
    }
    #[test]
    fn proxy_private_frames_roundtrip_binary_data_and_enforce_the_frame_count(){
        let(mut a,mut b)=pair();let bytes=[0,255,1,128,42];
        for _ in 0..MAX_FRAMES{a.write(&bytes).unwrap();assert_eq!(b.read().unwrap(),bytes);}
        assert!(a.write(b"again").is_err());assert!(a.socket().is_err());assert!(b.read().is_err());assert!(b.socket().is_err());
    }
    #[test]
    fn proxy_private_frames_refuse_empty_oversize_partial_and_expired_transfers(){
        for bytes in [vec![],vec![0;MAX_FRAME+1]]{let(mut a,_)=pair();assert!(a.write(&bytes).is_err());assert!(a.write(b"retry").is_err());}
        for length in [0,u32::MAX,MAX_FRAME as u32+1]{
            let(a,mut b)=UnixStream::pair().unwrap();b.write_all(&length.to_be_bytes()).unwrap();
            let mut io=DataIo::new(a,clock(Duration::from_secs(1)),None,None).unwrap();assert!(io.read().is_err());assert!(io.socket().is_err());
        }
        // Configure the connected socket before the peer truncates its frame.
        // On Darwin, setting socket options after disconnect can itself fail.
        let(a,mut b)=UnixStream::pair().unwrap();
        let mut io=DataIo::new(a,clock(Duration::from_secs(1)),None,None).unwrap();
        b.write_all(&8u32.to_be_bytes()).unwrap();b.write_all(b"short").unwrap();drop(b);
        assert!(io.read().is_err());assert!(io.socket().is_err());
        let(a,_peer)=UnixStream::pair().unwrap();let mut io=DataIo::new(a,clock(Duration::from_millis(20)),None,None).unwrap();
        let error=io.read().unwrap_err();assert!(matches!(error.kind(),io::ErrorKind::TimedOut|io::ErrorKind::WouldBlock));assert!(io.write(b"late").is_err());
    }
    #[test]
    fn proxy_private_frames_share_budget_across_endpoint_lifetimes_and_close_on_drop(){
        let root=directory();let count=budget();let server=endpoint(root.path(),count.clone()).unwrap();
        let client=crate::ipc::private_unix_connect_until(&root.path().join(NAME),Instant::now()+Duration::from_secs(1)).unwrap();
        let(stream,slot)=server.accept(clock(Duration::from_secs(1))).unwrap();
        let mut io=DataIo::new(stream,clock(Duration::from_secs(1)),Some(slot),Some(server.fault.clone())).unwrap();drop(server);
        assert!(io.write(b"stale").is_err());assert_eq!(count.load(Ordering::Acquire),1);
        let next=endpoint(root.path(),count.clone()).unwrap();let mut slots=Vec::new();for _ in 1..MAX_CONNECTIONS{slots.push(Slot::reserve(&count).unwrap());}
        assert!(Slot::reserve(&count).is_err());drop(io);slots.push(Slot::reserve(&count).unwrap());assert_eq!(count.load(Ordering::Acquire),MAX_CONNECTIONS);
        drop((next,client,slots));assert_eq!(count.load(Ordering::Acquire),0);
    }
    #[test]
    fn proxy_private_deadlines_keep_original_wall_cap_before_wait_and_frame_setup(){
        let root=directory();let server=endpoint(root.path(),budget()).unwrap();
        let original=IoDeadline::new(Instant::now()+Duration::from_secs(10),SystemTime::now()+Duration::from_secs(2)).unwrap();
        let(a,_peer)=UnixStream::pair().unwrap();let io=DataIo::new(a,original,None,None).unwrap();assert_eq!(io.deadline,original);
        std::thread::sleep(Duration::from_millis(2100));assert!(original.monotonic()>Instant::now());
        assert!(matches!(server.accept(original).err(),Some(error)if error.kind()==io::ErrorKind::TimedOut));
        let(a,_second_peer)=UnixStream::pair().unwrap();assert!(DataIo::new(a,original,None,None).is_err());
        assert!(crate::ipc::private_unix_connect_bounded(&root.path().join(NAME),original).is_err());
    }

    #[test]
    fn proxy_private_review_frames_preserve_large_complete_payloads_with_a_separate_bound(){
        let(mut a,mut b)=pair();let bytes=vec![b'x';MAX_REVIEW_FRAME];let expected=bytes.clone();
        let writer=std::thread::spawn(move||{a.write_frame(&bytes,Frame::Review).unwrap();a});
        assert_eq!(b.read_frame(Frame::Review).unwrap(),expected);drop(writer.join().unwrap());
    }
    #[test]
    fn proxy_private_control_frames_never_inherit_the_larger_review_limit(){
        let(a,mut peer)=UnixStream::pair().unwrap();peer.write_all(&((MAX_FRAME+1) as u32).to_be_bytes()).unwrap();
        let mut reader=DataIo::new(a,clock(Duration::from_secs(1)),None,None).unwrap();assert!(reader.read().is_err());assert!(reader.socket().is_err());
        let(mut writer,_peer)=pair();assert!(writer.write(&vec![0;MAX_FRAME+1]).is_err());
        for length in [0,MAX_REVIEW_FRAME as u32+1,u32::MAX]{
            let(a,mut peer)=UnixStream::pair().unwrap();peer.write_all(&length.to_be_bytes()).unwrap();let mut io=DataIo::new(a,clock(Duration::from_secs(1)),None,None).unwrap();
            assert!(io.read_frame(Frame::Review).is_err());assert!(io.read_frame(Frame::Review).is_err());
        }
    }
    #[test]
    fn proxy_private_review_and_control_share_the_same_four_frame_budget(){
        let(mut a,mut b)=pair();
        for kind in [Frame::Control,Frame::Review,Frame::Control,Frame::Review]{a.write_frame(b"one",kind).unwrap();assert_eq!(b.read_frame(kind).unwrap(),b"one");}
        assert!(a.write_frame(b"fifth",Frame::Review).is_err());assert!(b.read_frame(Frame::Review).is_err());
    }
    #[test]
    fn proxy_private_review_read_keeps_original_utc_and_partial_bytes_private(){
        let(a,mut peer)=UnixStream::pair().unwrap();peer.write_all(&100u32.to_be_bytes()).unwrap();peer.write_all(b"partial").unwrap();
        let original=IoDeadline::new(Instant::now()+Duration::from_secs(5),SystemTime::now()+Duration::from_millis(30)).unwrap();
        let mut io=DataIo::new(a,original,None,None).unwrap();let error=io.read_frame(Frame::Review).unwrap_err();
        assert!(matches!(error.kind(),io::ErrorKind::TimedOut|io::ErrorKind::WouldBlock));assert!(original.monotonic()>Instant::now());assert!(io.socket().is_err());
    }

    #[test]
    fn proxy_private_closed_peer_never_completes_a_truncated_receipt(){
        for wire in [&b"\x00\x00"[..],&b"\x00\x00\x00\x04abc"[..]]{
            let(mut server,mut client)=pair();
            server.write_all(wire).unwrap();drop(server);
            assert_eq!(client.read().unwrap_err().kind(),io::ErrorKind::UnexpectedEof);
            assert!(client.socket().is_err());
        }
    }

    #[test]
    fn proxy_private_queued_receipt_cannot_outlive_its_request(){
        let(mut server,mut client)=pair();
        let(guard,revoked)=request_guard(Duration::from_secs(1));
        client.bind_guard(guard).unwrap();
        server.write(b"decision_received").unwrap();drop(server);
        revoked.store(true,Ordering::Release);
        assert!(client.read().is_err());assert!(client.socket().is_err());
    }

    #[test]
    fn proxy_private_receipt_can_be_drained_after_the_authenticated_peer_closed(){
        let(mut server,mut client)=pair();server.write(b"decision_received").unwrap();drop(server);
        assert_eq!(client.read().unwrap(),b"decision_received");assert!(client.read().is_err());
    }

    #[test]
    #[ignore]
    fn proxy_private_low_fd_fixture(){
        assert_eq!(std::env::var("MILVAGO_PRIVATE_FD_FIXTURE").unwrap(),"1");
        let root=directory();let server=endpoint(root.path(),budget()).unwrap();let deadline=clock(Duration::from_secs(2));
        let client=crate::ipc::private_unix_connect_bounded(&root.path().join(NAME),deadline).unwrap();
        assert_eq!(unsafe{libc::close(0)},0);
        assert!(matches!(server.accept(deadline).err(),Some(error)if error.kind()==io::ErrorKind::PermissionDenied));
        assert!(matches!(crate::ipc::private_unix_connect_bounded(&root.path().join(NAME),deadline).err(),Some(error)if error.kind()==io::ErrorKind::PermissionDenied));
        let mut fds=[-1;2];assert_eq!(unsafe{libc::socketpair(libc::AF_UNIX,libc::SOCK_STREAM,0,fds.as_mut_ptr())},0);assert_eq!(fds[0],0);
        let a=UnixStream::from(unsafe{OwnedFd::from_raw_fd(fds[0])});let _b=unsafe{OwnedFd::from_raw_fd(fds[1])};
        assert!(matches!(DataIo::new(a,deadline,None,None).err(),Some(error)if error.kind()==io::ErrorKind::PermissionDenied));
        drop(client);println!("private_low_fd_checks=3");
    }
    #[test]
    fn proxy_private_channels_refuse_to_occupy_closed_standard_streams(){
        let output=std::process::Command::new(std::env::current_exe().unwrap())
            .args(["proxy::private_ipc::tests::proxy_private_low_fd_fixture","--exact","--ignored","--nocapture","--test-threads=1"])
            .env_clear().env("PATH","/usr/bin:/bin").env("TMPDIR",std::env::temp_dir()).env("MILVAGO_PRIVATE_FD_FIXTURE","1")
            .stdin(std::process::Stdio::null()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped()).output().unwrap();
        assert!(output.status.success(),"{}",String::from_utf8_lossy(&output.stderr));
        assert!(String::from_utf8(output.stdout).unwrap().contains("private_low_fd_checks=3"));
    }

}
