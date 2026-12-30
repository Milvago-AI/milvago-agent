//! Owned fileport transport. This is not an application-flow/document factory.
//! Public ingress stays header-only; complex receive requires the exact XPC
//! token receipt first. Installed policy/bootstrap/runtime integration is separate.
use super::{Header,ReceiveRight,SendOnceRight,SEND_OPTIONS,RECEIVE_OPTIONS,SEND_STATE,
    Error,mach_msg,mach_msg_destroy,mach_port_deallocate,task,fresh_io};
use super::handoff::Destination;
use super::super::flow::{self as wire,ControlToken,Stamp};
use crate::proxy::{transport::IoDeadline,macos::{ConnectedPeer,inspect_kernel_audit,kernel_audit_identity},
    peer::PeerError,runtime::{self,Role},worker::Verifier};
use std::{os::{fd::{AsRawFd,FromRawFd},unix::net::UnixStream},sync::Arc,time::{Duration,Instant,SystemTime}};
use milvago_macos_flow_ipc::{Call,ReplyIdentity};

static IDS:super::super::IdSequence=super::super::IdSequence::new();
unsafe extern "C"{
    fn fileport_makeport(fd:i32,name:*mut u32)->i32;
    fn fileport_makefd(name:u32)->i32;
}
fn raw_now()->Result<u64,Error>{
    crate::proxy::clock::now().map_err(|_|Error::Closed)
}
fn stamp(deadline:IoDeadline)->Result<Stamp,Error>{
    // Read the shared continuous clock BEFORE remaining(): scheduling gaps can
    // shorten the exported cap, never add a fresh duration on the receiver.
    let raw=raw_now()?;stamp_at(deadline,raw)
}
fn stamp_at(deadline:IoDeadline,raw:u64)->Result<Stamp,Error>{
    let left=deadline.remaining().map_err(|_|Error::Expired)?;
    let raw_ns=raw.checked_add(u64::try_from(left.as_nanos()).map_err(|_|Error::Expired)?).ok_or(Error::Expired)?;
    let wall_ms=u64::try_from(deadline.wall().duration_since(SystemTime::UNIX_EPOCH).map_err(|_|Error::Expired)?.as_millis()).map_err(|_|Error::Expired)?;
    Ok(Stamp{wall_ms,raw_ns})
}
fn cap(token:ControlToken,original:IoDeadline)->Result<IoDeadline,Error>{
    let captured=Instant::now();let raw=raw_now()?;token.stamp().cap_at(original,captured,raw)
}
fn fresh_token(token:ControlToken,deadline:IoDeadline)->Result<(),Error>{fresh_io(deadline)?;token.stamp().check_raw(raw_now()?)?;Ok(())}
fn fresh_stamp(cap:Stamp,deadline:IoDeadline)->Result<(),Error>{fresh_io(deadline)?;cap.check_raw(raw_now()?)?;Ok(())}
pub(in crate::proxy) fn bounded_deadline(original:IoDeadline)->Result<IoDeadline,Error>{super::super::bootstrap::bounded(original)}
/// Untrusted correlation and limits only; only Hello carries a kernel sender.
pub(in crate::proxy) fn call_key(call:&Call)->Result<(u32,u32,u32),Error>{
    if call.uid()!=0||call.pid()<=0{return Err(Error::Packet);}
    Ok((call.pid() as u32,call.audit_session(),ControlToken::decode(*call.nonce())?.id()))
}
pub(in crate::proxy) fn call_deadline(call:&Call,original:IoDeadline)->Result<IoDeadline,Error>{
    call_key(call)?;let token=ControlToken::decode(*call.nonce())?;let deadline=cap(token,original)?;
    fresh_token(token,deadline)?;Ok(deadline)
}
// The mutable borrow covers the WHOLE initialized message, including descriptors.
// Never pass &mut Header while mach_msg reads bytes beyond that field's borrow.
fn send<const N:usize,const R:usize>(words:&mut[u32;N],indices:[usize;R],owned:&mut[u32;R],deadline:IoDeadline,cap:Stamp)->Result<(),Error>{
    fresh_io(deadline)?;
    cap.check_raw(raw_now()?)?;
    if N<6||words[1] as usize!=N*4||indices.iter().any(|index|*index>=N){return Err(Error::Packet);}
    let timeout=deadline.remaining().map_err(|_|Error::Expired)?.as_millis().clamp(1,30_000) as u32;
    let status=unsafe{mach_msg(words.as_mut_ptr().cast::<Header>(),SEND_OPTIONS,(N*4) as u32,0,0,timeout,0)};
    SEND_STATE.finish(status,indices.map(|index|words[index]),owned)?;
    let after=fresh_io(deadline).and_then(|_|cap.check_raw(raw_now()?));
    match after{Err(Error::Expired)=>Err(Error::QueuedAfterDeadline),other=>other}
}
struct Received{words:[u32;wire::FILEPORT_RECEIVE_WORDS],translated:bool}
impl Drop for Received{fn drop(&mut self){if self.translated{unsafe{mach_msg_destroy(self.words.as_mut_ptr().cast());}}}}
fn receive(port:&ReceiveRight,words:usize,deadline:IoDeadline,wait:Duration)->Result<Option<Received>,Error>{
    fresh_io(deadline)?;
    if !matches!(words,wire::HELLO_RECEIVE_WORDS|wire::FILEPORT_RECEIVE_WORDS){return Err(Error::Packet);}
    let timeout=super::super::receive_wait(deadline,wait)?;
    let mut message=Received{words:[0;wire::FILEPORT_RECEIVE_WORDS],translated:false};
    let result=unsafe{mach_msg(message.words.as_mut_ptr().cast(),RECEIVE_OPTIONS,0,(words*4) as u32,port.0,timeout,0)};
    message.translated=wire::receive_owns_message(result);
    if result==0x10004003{fresh_io(deadline)?;return Ok(None);}
    if result!=0{return Err(Error::Kernel(result));}
    fresh_io(deadline)?;Ok(Some(message))
}
struct Fileport(u32);
impl Drop for Fileport{fn drop(&mut self){if self.0!=0{unsafe{mach_port_deallocate(task(),self.0);}}}}
impl Fileport{
    fn export(stream:UnixStream)->Result<Self,Error>{
        let mut name=0;
        if unsafe{fileport_makeport(stream.as_raw_fd(),&mut name)}!=0{return Err(Error::Descriptor);}
        let owned=Self(name);if name==0||name==u32::MAX{return Err(Error::Descriptor);}Ok(owned)
    }
    fn stream(self)->Result<UnixStream,Error>{
        let fd=unsafe{fileport_makefd(self.0)};if fd<0{return Err(Error::Descriptor);}
        let stream=unsafe{UnixStream::from_raw_fd(fd)};
        if fd<3{return Err(Error::Descriptor);}
        let flags=unsafe{libc::fcntl(fd,libc::F_GETFD)};
        if flags<0||unsafe{libc::fcntl(fd,libc::F_SETFD,flags|libc::FD_CLOEXEC)}<0{return Err(Error::Descriptor);}
        socket(&stream)?;Ok(stream)
    }
}
fn socket(stream:&UnixStream)->Result<(),Error>{
    let fd=stream.as_raw_fd();if fd<3{return Err(Error::Descriptor);}
    let mut kind=0i32;let mut size=size_of::<i32>() as libc::socklen_t;
    if unsafe{libc::getsockopt(fd,libc::SOL_SOCKET,libc::SO_TYPE,std::ptr::from_mut(&mut kind).cast(),&mut size)}!=0
        ||size as usize!=size_of::<i32>()||kind!=libc::SOCK_STREAM{return Err(Error::Descriptor);}
    for peer in [false,true]{
        let mut address=unsafe{std::mem::zeroed::<libc::sockaddr_storage>()};let mut size=size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        let status=unsafe{if peer{libc::getpeername(fd,std::ptr::from_mut(&mut address).cast(),&mut size)}else{libc::getsockname(fd,std::ptr::from_mut(&mut address).cast(),&mut size)}};
        if status!=0||size<2||address.ss_family as i32!=libc::AF_UNIX{return Err(Error::Descriptor);}
    }
    let enabled=1i32;
    if unsafe{libc::setsockopt(fd,libc::SOL_SOCKET,libc::SO_NOSIGPIPE,std::ptr::from_ref(&enabled).cast(),size_of::<i32>() as libc::socklen_t)}!=0{return Err(Error::Descriptor);}
    let mut value=0i32;let mut size=size_of::<i32>() as libc::socklen_t;
    if unsafe{libc::getsockopt(fd,libc::SOL_SOCKET,libc::SO_NOSIGPIPE,std::ptr::from_mut(&mut value).cast(),&mut size)}!=0||size as usize!=size_of::<i32>()||value==0{return Err(Error::Descriptor);}
    Ok(())
}

pub(in crate::proxy) struct Request{reply:ReceiveRight,token:ControlToken,deadline:IoDeadline}
impl Request{
    fn send(mut destination:Destination,deadline:IoDeadline,source:Stamp)->Result<Self,Error>{
        fresh_io(deadline)?;
        source.check_raw(raw_now()?)?;
        let mut salt=[0;12];rustls::crypto::ring::default_provider().secure_random.fill(&mut salt).map_err(|_|Error::Closed)?;
        let token=ControlToken::new(IDS.next()?,source,salt)?;
        let(reply,mut once)=ReceiveRight::new()?;
        let mut words=wire::hello(destination.0,once.0,token.id())?;let mut owned=[destination.0,once.0];
        let result=send(&mut words,[2,3],&mut owned,deadline,source);destination.0=owned[0];once.0=owned[1];result?;
        if let Err(error)=fresh_token(token,deadline){return Err(if error==Error::Expired{Error::QueuedAfterDeadline}else{error});}
        Ok(Self{reply,token,deadline})
    }
    pub(in crate::proxy) fn token(&self)->[u8;32]{self.token.bytes()}
    pub(in crate::proxy) fn query_deadline(&self)->Result<milvago_macos_flow_ipc::Deadline,Error>{
        fresh_token(self.token,self.deadline)?;
        milvago_macos_flow_ipc::Deadline::new_continuous(self.deadline.monotonic(),self.deadline.wall(),self.token.stamp().raw_ns).map_err(|_|Error::Expired)
    }
    pub(in crate::proxy) fn receive(self,receipt:&ReplyIdentity)->Result<Parcel,Error>{
        // Do not even ask the kernel to copy out a complex body before the
        // installed XPC handler has matched THIS token to its genuine HELLO.
        if *receipt.nonce()!=self.token.bytes(){return Err(Error::Packet);}
        loop{
            fresh_token(self.token,self.deadline)?;
            let Some(mut message)=receive(&self.reply,wire::FILEPORT_RECEIVE_WORDS,self.deadline,Duration::from_millis(50))? else{continue;};
            let packet=wire::decode_fileport(&message.words,self.reply.0)?;
            if packet.token!=self.token||packet.audit!=*receipt.audit(){return Err(Error::Packet);}
            let(uid,pid)=kernel_audit_identity(packet.audit).map_err(Error::Peer)?;
            if uid!=receipt.uid()||pid!=receipt.pid() as u32{return Err(Error::Peer(PeerError::Changed));}
            fresh_token(self.token,self.deadline)?;
            let ports=packet.names.map(Fileport);message.words[7]=0;message.words[10]=0;
            return Ok(Parcel{ports,token:self.token,audit:packet.audit,deadline:self.deadline});
        }
    }
}
pub(in crate::proxy) struct Parcel{ports:[Fileport;2],token:ControlToken,audit:[u32;8],deadline:IoDeadline}
impl Parcel{
    // Kept private until the installed Root factory binds policy/epoch/flow.
    fn streams(self)->Result<(UnixStream,UnixStream),Error>{
        fresh_token(self.token,self.deadline)?;let[first,second]=self.ports;
        let first=first.stream()?;let second=second.stream()?;
        for stream in [&first,&second]{if crate::proxy::macos::kernel_socket_audit(stream).map_err(Error::Peer)?!=self.audit{return Err(Error::Peer(PeerError::Changed));}}
        fresh_token(self.token,self.deadline)?;Ok((first,second))
    }
}

pub(in crate::proxy) struct Inbox(pub(super) ReceiveRight);
impl Inbox{
    pub(in crate::proxy) fn poll(&self,deadline:IoDeadline,wait:Duration,policy:Arc<crate::proxy::clock::Cap>)->Result<Option<Hello>,Error>{
        let local=stamp(deadline)?;
        let received=Stamp{raw_ns:local.raw_ns.min(policy.end().map_err(|_|Error::Expired)?),..local};
        let Some(mut message)=receive(&self.0,wire::HELLO_RECEIVE_WORDS,deadline,wait)? else{return Ok(None);};
        let packet=wire::decode_hello(&message.words[..wire::HELLO_RECEIVE_WORDS],self.0.0)?;
        policy.remaining().map_err(|_|Error::Expired)?;fresh_stamp(received,deadline)?;message.words[2]=0;message.words[0]&=!0x1f;
        Ok(Some(Hello{reply:SendOnceRight(packet.reply),id:packet.id,audit:packet.audit,deadline,received,policy}))
    }
}
pub(in crate::proxy) struct Hello{reply:SendOnceRight,id:u32,audit:[u32;8],deadline:IoDeadline,received:Stamp,policy:Arc<crate::proxy::clock::Cap>}
impl Hello{
    pub(in crate::proxy) fn id(&self)->u32{self.id}
    pub(in crate::proxy) fn key(&self)->Result<(u32,u32,u32),Error>{
        let(uid,pid)=kernel_audit_identity(self.audit).map_err(Error::Peer)?;
        if uid!=0{return Err(Error::Peer(PeerError::Account));}
        Ok((pid,crate::proxy::macos::kernel_audit_session(self.audit),self.id))
    }
    pub(in crate::proxy) fn deadline(&self)->IoDeadline{self.deadline}
    pub(in crate::proxy) fn valid(&self)->bool{self.policy.remaining().is_ok()&&fresh_stamp(self.received,self.deadline).is_ok()}
    pub(in crate::proxy) fn deliver(mut self,call:&Call,verifier:Arc<Verifier>)->Result<PendingChannel,Error>{
        self.policy.remaining().map_err(|_|Error::Expired)?;
        fresh_stamp(self.received,self.deadline)?;
        let token=ControlToken::decode(*call.nonce())?;
        let(uid,pid)=kernel_audit_identity(self.audit).map_err(Error::Peer)?;
        if token.id()!=self.id||uid!=0||call.uid()!=0||pid!=call.pid() as u32
            ||crate::proxy::macos::kernel_audit_session(self.audit)!=call.audit_session(){return Err(Error::Peer(PeerError::Changed));}
        let deadline=cap(token,self.deadline)?;
        let guard=self.received.capped(token.stamp());
        fresh_stamp(guard,deadline)?;
        crate::child_process::initialize().map_err(|_|Error::Closed)?;
        let pins=runtime::installed().map_err(|_|Error::Closed)?;
        let peer=inspect_kernel_audit(self.audit,pins.policy(Role::Flow),0,deadline.monotonic(),&verifier).map_err(Error::Peer)?;
        self.policy.remaining().map_err(|_|Error::Expired)?;
        fresh_stamp(guard,deadline)?;
        let(service,client)=UnixStream::pair().map_err(|_|Error::Descriptor)?;socket(&service)?;socket(&client)?;
        let(upstream,delegated)=UnixStream::pair().map_err(|_|Error::Descriptor)?;socket(&upstream)?;socket(&delegated)?;
        let mut port=Fileport::export(client)?;let mut second=Fileport::export(delegated)?;
        let mut words=wire::fileport(self.reply.0,[port.0,second.0],token)?;let mut owned=[self.reply.0,port.0,second.0];
        self.policy.remaining().map_err(|_|Error::Expired)?;
        let result=send(&mut words,[2,7,10],&mut owned,deadline,guard);self.reply.0=owned[0];port.0=owned[1];second.0=owned[2];result?;
        if let Err(error)=fresh_stamp(guard,deadline){return Err(if error==Error::Expired{Error::QueuedAfterDeadline}else{error});}
        self.policy.remaining().map_err(|_|Error::QueuedAfterDeadline)?;
        Ok(PendingChannel{stream:service,upstream,peer,token,deadline,guard,policy:self.policy})
    }
}
/// Socketpair peer credentials describe its creator, NOT the Root process that
/// received the other endpoint. Keep its separate real kernel HELLO observation.
pub(in crate::proxy) struct PendingChannel{stream:UnixStream,upstream:UnixStream,peer:ConnectedPeer,token:ControlToken,deadline:IoDeadline,guard:Stamp,policy:Arc<crate::proxy::clock::Cap>}
impl PendingChannel{pub(in crate::proxy) fn valid(&self)->bool{self.policy.remaining().is_ok()&&fresh_stamp(self.guard,self.deadline).is_ok()}}

impl PendingChannel{
    /// The owned socket carries routing or one no-body block decision. Neither
    /// metadata parsing nor routing delivery creates TLS/inspection authority.
    pub(in crate::proxy) fn serve_control(self,verifier:&Verifier,checks:Arc<crate::proxy::agent_stream::Checks>)->Result<(),Error>{
        let Self{mut stream,upstream,peer,token,deadline,guard,policy}=self;
        let inputs=checks.inputs();
        let remaining=||{
            checks.request_remaining().map_err(|_|std::io::ErrorKind::PermissionDenied)?;
            let local=policy.remaining().map_err(|_|std::io::ErrorKind::PermissionDenied)?;
            fresh_stamp(guard,deadline).map_err(|_|std::io::ErrorKind::PermissionDenied)?;
            let raw=guard.raw_ns.checked_sub(raw_now().map_err(|_|std::io::ErrorKind::PermissionDenied)?).filter(|n|*n!=0).ok_or(std::io::ErrorKind::PermissionDenied)?;
            let left=deadline.remaining().map_err(|_|std::io::ErrorKind::PermissionDenied)?;
            Ok(left.min(local).min(Duration::from_nanos(raw)))
        };
        let recheck=||{
            remaining().map_err(|_|Error::Closed)?;
            let pins=runtime::installed().map_err(|_|Error::Closed)?;
            // Socketpair credentials describe Agent. Recheck the separately
            // captured HELLO sender instead, including its full audit token.
            let now=inspect_kernel_audit(peer.kernel_audit(),pins.policy(Role::Flow),0,deadline.monotonic(),verifier).map_err(Error::Peer)?;
            if now.process_digest()!=peer.process_digest(){return Err(Error::Closed);}
            remaining().map_err(|_|Error::Closed)?;Ok(())
        };
        recheck()?;
        stream.set_read_timeout(Some(Duration::from_millis(50))).map_err(|_|Error::Descriptor)?;
        stream.set_write_timeout(Some(Duration::from_millis(50))).map_err(|_|Error::Descriptor)?;
        let mut io=crate::proxy::flow_protocol::ControlIo::new(&mut stream,&remaining);
        let request=crate::proxy::flow_protocol::read(&mut io,&token.bytes()).map_err(|_|Error::Packet)?;
        recheck()?;
        let scope=match crate::proxy::routing_scope::RoutingScope::installed(inputs){
            Ok(scope)=>scope,
            Err(_)=>return crate::proxy::flow_protocol::qualification_required(&mut io,&token.bytes()).map_err(|_|Error::Closed),
        };
        let tcp=matches!(&request,crate::proxy::flow_protocol::Request::Tcp(_));
        match request{
            crate::proxy::flow_protocol::Request::Scope=>{
                recheck()?;
                crate::proxy::flow_protocol::deny_scope(&mut io,&token.bytes(),scope.entries()).map_err(|_|Error::Closed)
            },
            crate::proxy::flow_protocol::Request::Flow(metadata)|crate::proxy::flow_protocol::Request::Tcp(metadata)=>{
                let binding=metadata.hostname().and_then(|host|scope.binding(&metadata.cdhash(),host)).ok_or(Error::Declined)?;
                if !binding.block&&(!binding.inspection&&!binding.capture||!tcp||binding.codec.is_none()||binding.kind!=crate::detection::ApplicationKind::Native||!metadata.supports_tls_destination()){return crate::proxy::flow_protocol::qualification_required(&mut io,&token.bytes()).map_err(|_|Error::Closed);}
                remaining().map_err(|_|Error::Closed)?;
                let(uid,_)=crate::proxy::macos::kernel_audit_identity(metadata.audit()).map_err(Error::Peer)?;
                let observed=crate::proxy::macos::inspect_application_audit(metadata.audit(),&binding.policy,uid,deadline.monotonic(),verifier).map_err(Error::Peer)?;
                if observed.cdhash()!=metadata.cdhash(){return Err(Error::Closed);}
                remaining().map_err(|_|Error::Closed)?;
                if binding.block{return crate::proxy::flow_protocol::blocked(&mut io,&token.bytes()).map_err(|_|Error::Closed);}
                let codec=binding.codec.ok_or(Error::Declined)?;
                let material=crate::proxy::tls_material::installed(&binding.host,inputs).map_err(|_|Error::Closed)?;
                recheck()?;
                crate::proxy::flow_protocol::tls_ready(&mut io,&token.bytes(),&metadata,&codec.digest()).map_err(|_|Error::Closed)?;
                drop(io);
                crate::proxy::agent_stream::serve(stream,upstream,&metadata,binding,observed,verifier,checks.clone(),policy,deadline,guard.raw_ns,&token.bytes(),material)
            },
        }
    }
}

/// Capture in the NE callback before queueing or metadata work. Reusing this
/// opaque window across connection attempts never renews any source clock.
pub(in crate::proxy) struct RootWindow{deadline:IoDeadline,source:Stamp,continuous:Arc<crate::proxy::clock::Cap>,cancelled:Arc<std::sync::atomic::AtomicBool>}
impl RootWindow{
    pub(in crate::proxy) fn cancel(&self){self.cancelled.store(true,std::sync::atomic::Ordering::Release);self.continuous.close();}
    pub(in crate::proxy) fn begin_request()->Result<Self,Error>{
        let capture=crate::proxy::clock::capture().map_err(|_|Error::Closed)?.ok_or(Error::Closed)?;
        let wall=SystemTime::now().checked_add(Duration::from_secs(30)).ok_or(Error::Expired)?;
        let deadline=IoDeadline::new(Instant::now()+Duration::from_secs(30),wall).map_err(|_|Error::Expired)?;
        Self::captured(capture,deadline)
    }
    pub(in crate::proxy) fn capture(original:IoDeadline)->Result<Self,Error>{
        let capture=crate::proxy::clock::capture().map_err(|_|Error::Closed)?.ok_or(Error::Closed)?;
        Self::captured(capture,original)
    }
    fn captured(capture:crate::proxy::clock::Capture,original:IoDeadline)->Result<Self,Error>{
        let deadline=super::super::bootstrap::bounded(original)?;
        let continuous=Arc::new(capture.cap(deadline.remaining().map_err(|_|Error::Expired)?).map_err(|_|Error::Expired)?);
        Self::from_cap(continuous,deadline,Arc::new(std::sync::atomic::AtomicBool::new(false)))
    }
    fn from_cap(continuous:Arc<crate::proxy::clock::Cap>,deadline:IoDeadline,cancelled:Arc<std::sync::atomic::AtomicBool>)->Result<Self,Error>{
        let raw_ns=continuous.end().map_err(|_|Error::Expired)?;
        let wall_ms=u64::try_from(deadline.wall().duration_since(SystemTime::UNIX_EPOCH).map_err(|_|Error::Expired)?.as_millis()).map_err(|_|Error::Expired)?;
        let value=Self{deadline,source:Stamp{wall_ms,raw_ns},continuous,cancelled};value.remaining()?;Ok(value)
    }
    fn remaining(&self)->Result<Duration,Error>{
        let result=(||{
            if self.cancelled.load(std::sync::atomic::Ordering::Acquire){return Err(Error::Closed);}
            let continuous=self.continuous.remaining().map_err(|_|Error::Expired)?;
            fresh_stamp(self.source,self.deadline)?;
            Ok(continuous.min(self.deadline.remaining().map_err(|_|Error::Expired)?))
        })();
        if result.is_err(){self.continuous.close();}result
    }
    fn retained(&self)->Self{Self{deadline:self.deadline,source:self.source,continuous:self.continuous.clone(),cancelled:self.cancelled.clone()}}
}

// A ciphertext carrier has a sealed outer210s watchdog from the NE callback.
// HTTP request30 and response180 are independently enforced by Agent; this
// outer watchdog grants neither application bytes nor upstream connectivity.
pub(in crate::proxy) struct RootFlowWindow{
    request:RootWindow,relay:crate::proxy::clock::RootRelayCap,
    wall:SystemTime,monotonic:Instant,started:std::sync::atomic::AtomicBool,
    carrier:std::sync::OnceLock<RootCarrier>,
    reply:std::sync::OnceLock<RootReplyWindow>,reply_active:Arc<std::sync::atomic::AtomicBool>,
}
struct RootReplyWindow{raw:crate::proxy::clock::RootReplyCap,deadline:IoDeadline}
impl RootFlowWindow{
    pub(in crate::proxy) fn begin()->Result<Self,Error>{
        let capture=crate::proxy::clock::capture().map_err(|_|Error::Closed)?.ok_or(Error::Closed)?;
        let wall=SystemTime::now();let monotonic=Instant::now();
        let(request,relay)=capture.root_flow().map_err(|_|Error::Expired)?;
        let deadline=IoDeadline::new(monotonic+Duration::from_secs(30),wall.checked_add(Duration::from_secs(30)).ok_or(Error::Expired)?).map_err(|_|Error::Expired)?;
        let cancelled=Arc::new(std::sync::atomic::AtomicBool::new(false));
        let request=RootWindow::from_cap(Arc::new(request),deadline,cancelled)?;
        Ok(Self{request,relay,wall:wall.checked_add(Duration::from_secs(210)).ok_or(Error::Expired)?,monotonic:monotonic+Duration::from_secs(210),started:std::sync::atomic::AtomicBool::new(false),carrier:std::sync::OnceLock::new(),reply:std::sync::OnceLock::new(),reply_active:Arc::new(std::sync::atomic::AtomicBool::new(false))})
    }
    pub(in crate::proxy) fn cancel(&self){
        self.request.cancel();self.relay.close();
        if let Some(carrier)=self.carrier.get(){let _=carrier.socket.shutdown(std::net::Shutdown::Both);if let Some(socket)=&carrier.upstream_socket{let _=socket.shutdown(std::net::Shutdown::Both);}}
    }
    fn remaining(&self)->Result<Duration,Error>{
        let result=(||{
            if self.request.cancelled.load(std::sync::atomic::Ordering::Acquire){return Err(Error::Closed);}
            let raw=self.relay.remaining().map_err(|_|Error::Expired)?;
            let mono=self.monotonic.checked_duration_since(Instant::now()).filter(|d|!d.is_zero()).ok_or(Error::Expired)?;
            let wall=self.wall.duration_since(SystemTime::now()).ok().filter(|d|!d.is_zero()).ok_or(Error::Expired)?;
            if self.request.cancelled.load(std::sync::atomic::Ordering::Acquire){return Err(Error::Closed);}
            let left=raw.min(mono).min(wall);
            if self.reply_active.load(std::sync::atomic::Ordering::Acquire){
                let reply=self.reply.get().ok_or(Error::Closed)?;
                return Ok(left.min(reply.raw.remaining().map_err(|_|Error::Expired)?).min(reply.deadline.remaining().map_err(|_|Error::Expired)?));
            }Ok(left)
        })();if result.is_err(){self.cancel();}result
    }
    pub(in crate::proxy) fn decide(&self,metadata:&crate::proxy::flow_protocol::Metadata,tcp:bool)->Result<bool,Error>{
        if self.started.swap(true,std::sync::atomic::Ordering::AcqRel){self.cancel();return Err(Error::Closed);}
        let channel=RootChannel::connect(&self.request).map_err(|(_,error)|error)?;
        if !tcp{return channel.block_flow(metadata).map(|()|false);}
        match channel.open_tcp(metadata,self.reply_active.clone())?{
            Some(carrier)=>{self.remaining()?;self.carrier.set(carrier).map_err(|_|Error::Closed)?;self.remaining()?;Ok(true)},
            None=>Ok(false),
        }
    }
    pub(in crate::proxy) fn alive(&self)->bool{self.carrier.get().is_some()&&self.remaining().is_ok()}
    pub(in crate::proxy) fn read(&self,bytes:&mut[u8])->Result<usize,Error>{
        if bytes.is_empty()||bytes.len()>16*1024{return Err(Error::Packet);}
        self.remaining()?;let carrier=self.carrier.get().ok_or(Error::Closed)?;
        let mut reader=carrier.reader.try_lock().map_err(|_|Error::Capacity)?;
        let guard=||self.remaining().map_err(|_|std::io::ErrorKind::PermissionDenied.into());
        let mut io=crate::proxy::flow_protocol::ControlIo::new(reader.as_mut().ok_or(Error::Closed)?,guard);
        std::io::Read::read(&mut io,bytes).map_err(|_|Error::Closed)
    }
    pub(in crate::proxy) fn write(&self,bytes:&[u8])->Result<(),Error>{
        if bytes.is_empty()||bytes.len()>64*1024{return Err(Error::Packet);}
        self.remaining()?;let carrier=self.carrier.get().ok_or(Error::Closed)?;
        let mut writer=carrier.writer.try_lock().map_err(|_|Error::Capacity)?;
        let guard=||self.remaining().map_err(|_|std::io::ErrorKind::PermissionDenied.into());
        let mut io=crate::proxy::flow_protocol::ControlIo::new(writer.as_mut().ok_or(Error::Closed)?,guard);
        std::io::Write::write_all(&mut io,bytes).map_err(|_|Error::Closed)
    }
    pub(in crate::proxy) fn finish_input(&self)->Result<(),Error>{
        self.remaining()?;self.carrier.get().ok_or(Error::Closed)?.socket.shutdown(std::net::Shutdown::Write).map_err(|_|Error::Descriptor)?;self.remaining()?;Ok(())
    }
    fn upstream_remaining(&self,kind:u8)->Result<Duration,Error>{
        let relay=self.remaining()?;
        if matches!(kind,1|5|6)||(matches!(kind,2|4)&&!self.reply_active.load(std::sync::atomic::Ordering::Acquire)){
            fresh_stamp(self.request.source,self.request.deadline)?;return Ok(relay.min(self.request.deadline.remaining().map_err(|_|Error::Expired)?));
        }Ok(relay)
    }
    pub(in crate::proxy) fn upstream_alive(&self,kind:u8)->bool{matches!(kind,1..=4)&&self.upstream_remaining(kind).is_ok()}
    pub(in crate::proxy) fn upstream_next(&self,bytes:&mut[u8])->Result<Option<(u8,usize)>,Error>{
        let result=(||{
        let carrier=self.carrier.get().ok_or(Error::Closed)?;let mut server=carrier.upstream.try_lock().map_err(|_|Error::Capacity)?;
        let server=server.as_mut().ok_or(Error::Closed)?;
        loop{
            let next=server.next(bytes,&||self.remaining().map_err(|_|std::io::ErrorKind::PermissionDenied.into())).map_err(|_|Error::Packet)?;
            let Some((kind,size))=next else{return Ok(None);};self.upstream_remaining(kind)?;
            if kind==5{
                let end=u64::from_be_bytes(bytes[..8].try_into().map_err(|_|Error::Packet)?);
                let capture=crate::proxy::clock::capture().map_err(|_|Error::Closed)?.ok_or(Error::Closed)?;
                let wall=SystemTime::now();let mono=Instant::now();
                let raw=capture.root_reply(end,&self.relay).map_err(|_|Error::Expired)?;
                let left=raw.remaining().map_err(|_|Error::Expired)?.min(self.remaining()?).min(Duration::from_secs(180));
                let deadline=IoDeadline::new(mono+left,wall.checked_add(left).ok_or(Error::Expired)?).map_err(|_|Error::Expired)?;
                self.reply.set(RootReplyWindow{raw,deadline}).map_err(|_|Error::Closed)?;
            }else if kind==6{
                let reply=self.reply.get().ok_or(Error::Closed)?;
                if self.reply_active.load(std::sync::atomic::Ordering::Acquire){return Err(Error::Closed);}
                reply.raw.remaining().map_err(|_|Error::Expired)?;reply.deadline.remaining().map_err(|_|Error::Expired)?;
            }else{return Ok(Some((kind,size)));}
            server.complete(&[],&||self.upstream_remaining(kind).map_err(|_|std::io::ErrorKind::PermissionDenied.into())).map_err(|_|Error::Closed)?;
            if kind==6{
                if !server.response_active(){return Err(Error::Closed);}
                if !self.reply_active.load(std::sync::atomic::Ordering::Acquire){return Err(Error::Closed);}self.remaining()?;
            }
        }
        })();if result.is_err(){self.cancel();}result
    }
    pub(in crate::proxy) fn upstream_complete(&self,bytes:&[u8])->Result<(),Error>{
        let carrier=self.carrier.get().ok_or(Error::Closed)?;let mut server=carrier.upstream.try_lock().map_err(|_|Error::Capacity)?;let server=server.as_mut().ok_or(Error::Closed)?;
        let kind=server.pending_kind().ok_or(Error::Packet)?;
        server.complete(bytes,&||self.upstream_remaining(kind).map_err(|_|std::io::ErrorKind::PermissionDenied.into())).map_err(|_|Error::Closed)
    }
}
struct RootCarrier{reader:std::sync::Mutex<Option<UnixStream>>,writer:std::sync::Mutex<Option<UnixStream>>,socket:UnixStream,upstream:std::sync::Mutex<Option<crate::proxy::upstream_wire::Server>>,upstream_socket:Option<UnixStream>,_codec:[u8;32],_slot:crate::proxy::transport::SessionSlot}
impl RootCarrier{
    fn new(stream:UnixStream,upstream:UnixStream,address:std::net::IpAddr,active:Arc<std::sync::atomic::AtomicBool>,slot:crate::proxy::transport::SessionSlot,codec:[u8;32])->Result<Self,Error>{
        let mut carrier=Self{reader:std::sync::Mutex::new(None),writer:std::sync::Mutex::new(None),socket:stream,upstream:std::sync::Mutex::new(None),upstream_socket:Some(upstream),_codec:codec,_slot:slot};
        let delegated=carrier.upstream_socket.as_ref().ok_or(Error::Closed)?;socket(delegated)?;
        let server=crate::proxy::upstream_wire::Server::with_response_flag(delegated.try_clone().map_err(|_|Error::Descriptor)?,address,active).map_err(|_|Error::Descriptor)?;
        *carrier.upstream.get_mut().map_err(|_|Error::Closed)?=Some(server);
        carrier.socket.set_read_timeout(Some(Duration::from_millis(50))).map_err(|_|Error::Descriptor)?;carrier.socket.set_write_timeout(Some(Duration::from_millis(50))).map_err(|_|Error::Descriptor)?;
        let reader=carrier.socket.try_clone().map_err(|_|Error::Descriptor)?;socket(&reader)?;
        *carrier.reader.lock().map_err(|_|Error::Closed)?=Some(reader);
        let writer=carrier.socket.try_clone().map_err(|_|Error::Descriptor)?;socket(&writer)?;
        *carrier.writer.lock().map_err(|_|Error::Closed)?=Some(writer);
        Ok(carrier)
    }
}
impl Drop for RootCarrier{fn drop(&mut self){let _=self.socket.shutdown(std::net::Shutdown::Both);if let Some(socket)=&self.upstream_socket{let _=socket.shutdown(std::net::Shutdown::Both);}}}

/// A transport connection only. No public stream extraction or application-flow
/// authority: the retained NE object and current policy still have to bind it.
pub(in crate::proxy) struct RootChannel{
    stream:UnixStream,upstream:UnixStream,audit:[u32;8],token:ControlToken,window:RootWindow,
    _slot:crate::proxy::transport::SessionSlot,
}
// Keep the failed step local to this attempt. Concurrent application flows
// must never overwrite the routing query's diagnostic.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(in crate::proxy) enum ConnectStep { Window, Pins, Capacity, Lookup, Hello, Identity, Reply, Sockets }
impl RootChannel{
    pub(in crate::proxy) fn connect(window:&RootWindow)->Result<Self,(ConnectStep,Error)>{
        let deadline=window.deadline;let source=window.source;
        window.remaining().map_err(|error|(ConnectStep::Window,error))?;
        let mut step=ConnectStep::Pins;
        let result=(||{
        let pins=crate::proxy::root_pins::installed().map_err(|_|Error::Closed)?;
        step=ConnectStep::Capacity;
        static BUDGET:std::sync::OnceLock<Result<crate::proxy::transport::SessionBudget,crate::proxy::transport::SessionError>>=std::sync::OnceLock::new();
        let budget=BUDGET.get_or_init(||crate::proxy::transport::SessionBudget::new(16)).as_ref().map_err(|_|Error::Closed)?;
        let slot=budget.reserve().map_err(|_|Error::Capacity)?;
        step=ConnectStep::Lookup;
        let(destination,slot)=super::rendezvous::lookup_flow(deadline,slot)?;
        window.remaining()?;
        step=ConnectStep::Hello;
        let request=Request::send(destination,deadline,source)?;
        step=ConnectStep::Identity;
        let receipt=milvago_macos_flow_ipc::query_identity(pins.names().authentication(),&pins.agent().message_requirement(),request.token(),&request.query_deadline()?).map_err(|_|Error::Closed)?;
        step=ConnectStep::Reply;
        let parcel=request.receive(&receipt)?;let token=parcel.token;let audit=parcel.audit;
        step=ConnectStep::Sockets;
        let(stream,upstream)=parcel.streams()?;fresh_token(token,deadline)?;
        Ok(Self{stream,upstream,audit,token,window:window.retained(),_slot:slot})
        })();
        // A lower layer may already have observed expiry before UTC rolls
        // back. Fail the whole attempt closed instead of resampling it open.
        let channel=result.map_err(|error|{window.continuous.close();(step,error)})?;
        window.remaining().map_err(|error|(ConnectStep::Window,error))?;
        Ok(channel)
    }
    fn open_tcp(mut self,metadata:&crate::proxy::flow_protocol::Metadata,active:Arc<std::sync::atomic::AtomicBool>)->Result<Option<RootCarrier>,Error>{
        let result=(||{
            let guard=||self.window.remaining().map_err(|_|std::io::ErrorKind::PermissionDenied.into());
            self.stream.set_read_timeout(Some(Duration::from_millis(50))).map_err(|_|Error::Descriptor)?;self.stream.set_write_timeout(Some(Duration::from_millis(50))).map_err(|_|Error::Descriptor)?;
            let mut io=crate::proxy::flow_protocol::ControlIo::new(&mut self.stream,guard);
            crate::proxy::flow_protocol::tcp_query(&mut io,&self.token.bytes(),metadata).map_err(|_|Error::Closed)?;
            crate::proxy::flow_protocol::read_flow_reply(&mut io,&self.token.bytes(),metadata).map_err(|_|Error::Packet)
        })();
        self.window.continuous.close();
        match result?{
            crate::proxy::flow_protocol::FlowReply::Blocked=>Ok(None),
            crate::proxy::flow_protocol::FlowReply::Tls(codec)=>{
                RootCarrier::new(self.stream,self.upstream,metadata.address().ok_or(Error::Packet)?,active,self._slot,codec).map(Some)
            },
        }
    }
    pub(in crate::proxy) fn query_routing(mut self)->Result<crate::proxy::flow_protocol::RoutingReply,Error>{
        let result=(||{
            let guard=||self.window.remaining().map_err(|_|std::io::ErrorKind::PermissionDenied.into());
            self.stream.set_read_timeout(Some(Duration::from_millis(50))).map_err(|_|Error::Descriptor)?;
            self.stream.set_write_timeout(Some(Duration::from_millis(50))).map_err(|_|Error::Descriptor)?;
            let mut io=crate::proxy::flow_protocol::ControlIo::new(&mut self.stream,guard);
            crate::proxy::flow_protocol::scope_query(&mut io,&self.token.bytes()).map_err(|_|Error::Closed)?;
            crate::proxy::flow_protocol::read_routing(&mut io,&self.token.bytes()).map_err(|_|Error::Packet)
        })();
        self.window.continuous.close();result
    }
    pub(in crate::proxy) fn block_flow(mut self,metadata:&crate::proxy::flow_protocol::Metadata)->Result<(),Error>{
        let result=(||{
            let guard=||self.window.remaining().map_err(|_|std::io::ErrorKind::PermissionDenied.into());
            self.stream.set_read_timeout(Some(Duration::from_millis(50))).map_err(|_|Error::Descriptor)?;
            self.stream.set_write_timeout(Some(Duration::from_millis(50))).map_err(|_|Error::Descriptor)?;
            let mut io=crate::proxy::flow_protocol::ControlIo::new(&mut self.stream,guard);
            crate::proxy::flow_protocol::flow_query(&mut io,&self.token.bytes(),metadata).map_err(|_|Error::Closed)?;
            crate::proxy::flow_protocol::read_blocked(&mut io,&self.token.bytes()).map_err(|_|Error::Packet)
        })();
        self.window.continuous.close();result
    }
    pub(in crate::proxy) fn query_scope(mut self)->Result<(),Error>{
        let result=(||{
        let guard=||{
            self.window.remaining().map_err(|_|std::io::ErrorKind::PermissionDenied.into())
        };
        self.stream.set_read_timeout(Some(Duration::from_millis(50))).map_err(|_|Error::Descriptor)?;
        self.stream.set_write_timeout(Some(Duration::from_millis(50))).map_err(|_|Error::Descriptor)?;
        let mut io=crate::proxy::flow_protocol::ControlIo::new(&mut self.stream,guard);
        crate::proxy::flow_protocol::scope_query(&mut io,&self.token.bytes()).map_err(|_|Error::Closed)?;
        crate::proxy::flow_protocol::read_qualification_required(&mut io,&self.token.bytes()).map_err(|_|Error::Packet)?;
        // A correctly authenticated refusal is still a refusal, never a scope.
        Err(Error::Declined)
        })();
        self.window.continuous.close();result
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    use std::io::{Read,Write};
    fn deadline()->IoDeadline{let utc=SystemTime::now()+Duration::from_secs(2);IoDeadline::new(Instant::now()+Duration::from_secs(2),utc).unwrap()}
    #[test]fn macos_flow_fileport_recreates_a_connected_private_socket_with_safe_flags(){
        let(mut other,client)=UnixStream::pair().unwrap();let mut client=Fileport::export(client).unwrap().stream().unwrap();
        assert_ne!(unsafe{libc::fcntl(client.as_raw_fd(),libc::F_GETFD)}&libc::FD_CLOEXEC,0);
        client.set_read_timeout(Some(Duration::from_secs(1))).unwrap();other.write_all(b"synthetic").unwrap();
        let mut bytes=[0;9];client.read_exact(&mut bytes).unwrap();assert_eq!(&bytes,b"synthetic");
    }
    #[test]fn macos_flow_kernel_fileport_message_moves_one_port_and_preserves_sender(){
        // Actual kernel mechanism only: not a signed Agent/Root flow fixture.
        let deadline=deadline();let(receive_port,mut reply)=ReceiveRight::new().unwrap();
        let token=ControlToken::new(41,stamp(deadline).unwrap(),[7;12]).unwrap();
        let(mut other,client)=UnixStream::pair().unwrap();let mut port=Fileport::export(client).unwrap();
        let(mut second_peer,second)=UnixStream::pair().unwrap();let mut second=Fileport::export(second).unwrap();
        let mut words=wire::fileport(reply.0,[port.0,second.0],token).unwrap();let mut owned=[reply.0,port.0,second.0];
        let result=send(&mut words,[2,7,10],&mut owned,deadline,token.stamp());reply.0=owned[0];port.0=owned[1];second.0=owned[2];result.unwrap();
        let mut message=receive(&receive_port,wire::FILEPORT_RECEIVE_WORDS,deadline,Duration::from_secs(1)).unwrap().unwrap();
        let packet=wire::decode_fileport(&message.words,receive_port.0).unwrap();assert!(packet.token==token);
        assert_eq!(kernel_audit_identity(packet.audit).unwrap(),(unsafe{libc::geteuid()},std::process::id()));
        message.words[7]=0;message.words[10]=0;let[first,second]=packet.names.map(Fileport);let mut imported=first.stream().unwrap();let mut second=second.stream().unwrap();drop(message);
        imported.set_read_timeout(Some(Duration::from_secs(1))).unwrap();other.write_all(b"x").unwrap();
        let mut byte=[0;1];imported.read_exact(&mut byte).unwrap();assert_eq!(byte,[b'x']);
        second_peer.write_all(b"y").unwrap();second.read_exact(&mut byte).unwrap();assert_eq!(byte,[b'y']);
    }
}
