//! Dedicated one-shot Root metadata channel; the preflight 8192-byte protocol is unchanged.
use crate::Result;
use std::{io::{Read,Write},os::{fd::{AsRawFd,FromRawFd,IntoRawFd},unix::net::UnixStream}};
const LIMIT:usize=super::discovery_service::RESPONSE_LIMIT;
fn refused()->Box<dyn std::error::Error+Send+Sync>{"host metadata channel refused".into()}
pub(super) struct Channel{stream:UnixStream}
impl Channel{
    fn new(stream:UnixStream)->Result<Self>{
        stream.set_nonblocking(true)?;
        #[cfg(target_os="macos")]{let value:libc::c_int=1;if unsafe{libc::setsockopt(stream.as_raw_fd(),libc::SOL_SOCKET,libc::SO_NOSIGPIPE,(&value as *const libc::c_int).cast(),std::mem::size_of_val(&value)as libc::socklen_t)}!=0{return Err(refused());}}
        Ok(Self{stream})
    }
    pub(super) fn pair()->Result<(Self,UnixStream)>{
        let(a,b)=UnixStream::pair()?;
        for socket in [&a,&b]{if socket.as_raw_fd()<3||unsafe{libc::fcntl(socket.as_raw_fd(),libc::F_GETFD)}&libc::FD_CLOEXEC==0{return Err(refused());}}
        Ok((Self::new(a)?,b))
    }
    /// Only the internal fresh worker can take ownership of its validated fd0.
    /// Peer credentials describe the Root creator, not the later service UID.
    pub(super) fn inherited()->Result<Self>{
        let mut kind:libc::c_int=0;let mut size=std::mem::size_of_val(&kind)as libc::socklen_t;
        if unsafe{libc::getsockopt(0,libc::SOL_SOCKET,libc::SO_TYPE,(&mut kind as *mut libc::c_int).cast(),&mut size)}!=0
            ||size as usize!=std::mem::size_of_val(&kind)||kind!=libc::SOCK_STREAM{return Err(refused());}
        #[cfg(target_os="macos")]{
            let(mut uid,mut gid)=(u32::MAX,u32::MAX);
            if unsafe{libc::getpeereid(0,&mut uid,&mut gid)}!=0||uid!=0{return Err(refused());}
        }
        #[cfg(target_os="linux")]{
            let mut peer=unsafe{std::mem::zeroed::<libc::ucred>()};let mut size=std::mem::size_of_val(&peer)as libc::socklen_t;
            if unsafe{libc::getsockopt(0,libc::SOL_SOCKET,libc::SO_PEERCRED,(&mut peer as *mut libc::ucred).cast(),&mut size)}!=0||size as usize!=std::mem::size_of_val(&peer)||peer.uid!=0{return Err(refused());}
        }
        let channel=Self::new(unsafe{UnixStream::from_raw_fd(0)})?;
        if !channel.stream.local_addr()?.is_unnamed()||!channel.stream.peer_addr()?.is_unnamed(){return Err(refused());}Ok(channel)
    }
    pub(super) fn is_input(&self)->bool{self.stream.as_raw_fd()==0}
    #[cfg(target_os="macos")]
    pub(super) fn inspect_root_parent(&self,policy:&super::peer::MacPeerPolicy,deadline:std::time::Instant)->Result<super::macos::ConnectedPeer>{
        if !self.is_input(){return Err(refused());}
        super::macos::inspect_root_parent(&self.stream,policy,deadline).map_err(|_|refused())
    }
    fn wait(&self,events:i16,guard:&mut impl FnMut()->Result<()>)->Result<()>{
        guard()?;let mut descriptor=libc::pollfd{fd:self.stream.as_raw_fd(),events,revents:0};
        let result=unsafe{libc::poll(&mut descriptor,1,10)};
        if result<0&&std::io::Error::last_os_error().kind()!=std::io::ErrorKind::Interrupted{return Err(refused());}
        if descriptor.revents&libc::POLLNVAL!=0{return Err(refused());}guard()
    }
    fn read(&mut self,bytes:&mut[u8],guard:&mut impl FnMut()->Result<()>)->Result<()>{
        let mut at=0;
        while at<bytes.len(){guard()?;match self.stream.read(&mut bytes[at..]){
            Ok(0)=>return Err(refused()),Ok(n)=>at+=n,
            Err(e)if e.kind()==std::io::ErrorKind::WouldBlock=>self.wait(libc::POLLIN,guard)?,
            Err(e)if e.kind()==std::io::ErrorKind::Interrupted=>{},Err(e)=>return Err(e.into()),
        }}guard()
    }
    pub(super) fn receive(&mut self,mut guard:impl FnMut()->Result<()>)->Result<zeroize::Zeroizing<Vec<u8>>>{
        let mut length=[0;4];self.read(&mut length,&mut guard)?;let length=u32::from_be_bytes(length)as usize;
        if length==0||length>LIMIT{return Err(refused());}let mut bytes=zeroize::Zeroizing::new(vec![0;length]);self.read(&mut bytes,&mut guard)?;
        // Each direction carries exactly one message and then EOF. Additional
        // bytes, truncated messages and an unclosed peer all fail closed.
        loop{guard()?;let mut extra=[0];match self.stream.read(&mut extra){Ok(0)=>break,Ok(_)=>return Err(refused()),
            Err(e)if e.kind()==std::io::ErrorKind::WouldBlock=>self.wait(libc::POLLIN,&mut guard)?,
            Err(e)if e.kind()==std::io::ErrorKind::Interrupted=>{},Err(e)=>return Err(e.into()),}}
        guard()?;Ok(bytes)
    }
    pub(super) fn send(&mut self,bytes:&[u8],mut guard:impl FnMut()->Result<()>)->Result<()>{
        if bytes.is_empty()||bytes.len()>LIMIT{return Err(refused());}
        let mut frame=zeroize::Zeroizing::new(Vec::with_capacity(bytes.len()+4));frame.extend_from_slice(&(bytes.len()as u32).to_be_bytes());frame.extend_from_slice(bytes);let mut at=0;
        while at<frame.len(){guard()?;
            #[cfg(target_os="linux")]let count=unsafe{libc::send(self.stream.as_raw_fd(),frame[at..].as_ptr().cast(),frame.len()-at,libc::MSG_NOSIGNAL)};
            #[cfg(not(target_os="linux"))]let count=unsafe{libc::send(self.stream.as_raw_fd(),frame[at..].as_ptr().cast(),frame.len()-at,0)};
            if count>0{at+=count as usize;}else if count==0{return Err(refused());}else{let e=std::io::Error::last_os_error();match e.kind(){std::io::ErrorKind::WouldBlock=>self.wait(libc::POLLOUT,&mut guard)?,std::io::ErrorKind::Interrupted=>{},_=>return Err(e.into())}}
        }
        self.stream.shutdown(std::net::Shutdown::Write)?;guard()
    }
    pub(super) fn close(self)->Result<()>{if unsafe{libc::close(self.stream.into_raw_fd())}!=0{return Err(std::io::Error::last_os_error().into());}Ok(())}
}
