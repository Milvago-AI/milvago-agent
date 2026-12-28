//! Private one-shot data exchange. Parsed expectations and replies confer no
//! authority: the Root caller must own the fresh process and recheck its Source.
use crate::Result;
use serde::{Serialize,Deserialize};
#[cfg_attr(target_os = "macos", allow(unused_imports))]
use std::{io::{Read,Write},os::{fd::{AsRawFd,FromRawFd,IntoRawFd},unix::net::UnixStream}};
pub(super) const WORKER:&str="--macos-service-preflight-worker";
pub(super) const RELEASE_WORKER:&str="--macos-release-service-preflight-worker";
pub(super) const PARENT_RELEASE_WORKER:&str="--macos-release-parent-preflight-worker";
#[path="service_check_parent.rs"]
mod parent;
pub(super) use parent::ParentReleaseRequest;
const LIMIT:usize=8192;
fn refused()->Box<dyn std::error::Error+Send+Sync>{"service preflight exchange refused".into()}
fn hash(bytes:&[u8])->[u8;32]{super::policy::digest(b"milvago.service-preflight.exchange.v1",&[bytes])}
pub(super) fn public_digest(bytes:&[u8])->[u8;32]{super::policy::digest(b"milvago.service-preflight.public-data.v1",&[bytes])}

#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Facts{
    pub uid:u32,pub gid:u32,pub user:uuid::Uuid,pub group:uuid::Uuid,pub directory:crate::macos_file_identity::PersistentIdentity,
    pub anchor:[u8;32],pub runtime:[u8;32],pub machine:[u8;32],pub installation:[u8;32],pub authority:[u8;32],
    pub policy:[u8;32],pub catalogue:[u8;32],pub generation:u64,pub scope:[u8;32],pub tls:Option<[u8;32]>,
}
impl Facts{
    pub(super) fn commitment(&self) -> Result<[u8; 32]> {
        self.validate()?;
        Ok(public_digest(&serde_json::to_vec(self)?))
    }
    fn validate(&self)->Result<()>{
        if self.uid==0||self.gid==0||self.uid>i32::MAX as u32||self.gid>i32::MAX as u32||!self.directory.is_valid()
            ||self.user.is_nil()||self.user==uuid::Uuid::max()||self.group.is_nil()||self.group==uuid::Uuid::max()||self.user==self.group
            ||[self.anchor,self.runtime,self.machine,self.installation,self.authority,self.policy,self.catalogue,self.scope].contains(&[0;32])
            ||self.tls==Some([0;32]){return Err(refused());}Ok(())
    }
    pub(super) fn bind_inputs(&mut self,input:&super::policy::VerifiedInputs){
        self.installation=input.installation_digest();self.authority=input.authority_digest();self.policy=input.policy_digest();
        self.catalogue=input.catalog_digest();self.generation=input.authorization_generation();
    }
}
pub(super) fn scope(hosts:&[String])->Result<[u8;32]>{
    if hosts.len()>32||hosts.windows(2).any(|p|p[0]>=p[1])||hosts.iter().any(|h|h.len()>253||super::custody::Scope::new([h.clone()]).is_err()){return Err(refused());}
    Ok(super::policy::digest(b"milvago.service-preflight.native-hosts.v1",&[&serde_json::to_vec(hosts)?]))
}
#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub(super) enum JobState{Prepared,Published,Recovering}

#[derive(Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Request{schema:u32,nonce:[u8;32],pub jobs:JobState,pub expected:Facts}
impl Request{
    pub(super) fn new(expected:Facts,jobs:JobState)->Result<Self>{
        expected.validate()?;let mut nonce=[0;32];crate::fill_random(&mut nonce);let result=Self{schema:2,nonce,jobs,expected};result.validate()?;Ok(result)
    }
    fn validate(&self)->Result<()>{if self.schema!=2||self.nonce==[0;32]{return Err(refused());}self.expected.validate()}
    pub(super) fn bytes(&self)->Result<Vec<u8>>{self.validate()?;bounded(serde_json::to_vec(self)?)}
    pub(super) fn parse(bytes:&[u8])->Result<Self>{
        if bytes.is_empty()||bytes.len()>LIMIT{return Err(refused());}
        let value:Self=serde_json::from_slice(bytes)?;value.validate()?;
        if value.bytes()?!=bytes{return Err(refused());}Ok(value)
    }
    pub(super) fn check_reply(&self,bytes:&[u8])->Result<()>{
        if bytes.is_empty()||bytes.len()>LIMIT{return Err(refused());}
        let reply:Reply=serde_json::from_slice(bytes)?;reply.observed.validate()?;
        if reply.schema!=2||reply.nonce!=self.nonce||reply.request!=hash(&self.bytes()?)||reply.observed!=self.expected||serde_json::to_vec(&reply)?!=bytes{return Err(refused());}Ok(())
    }
    pub(super) fn reply(&self,observed:Facts)->Result<Vec<u8>>{
        observed.validate()?;
        if observed!=self.expected{return Err(refused());}
        bounded(serde_json::to_vec(&Reply{schema:2,nonce:self.nonce,request:hash(&self.bytes()?),observed})?)
    }
}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply{schema:u32,nonce:[u8;32],request:[u8;32],observed:Facts}
// This purpose has no JobState or active-loader override. Its digest commits
// the expectations AND the independently captured fenced file observations.
#[derive(Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ReleaseRequest{schema:u32,nonce:[u8;32],snapshot:[u8;32],pub expected:Facts}
fn release_hash(bytes:&[u8])->[u8;32]{super::policy::digest(b"milvago.service-release-read.exchange.v1",&[bytes])}
impl ReleaseRequest{
    pub(super) fn new(expected:Facts,snapshot:&super::service_release_read::Snapshot)->Result<Self>{
        let mut nonce=[0;32];crate::fill_random(&mut nonce);
        let value=Self{schema:1,nonce,snapshot:snapshot.commitment()?,expected};value.validate()?;Ok(value)
    }
    fn validate(&self)->Result<()>{
        if self.schema!=1||self.nonce==[0;32]||self.snapshot==[0;32]{return Err(refused());}self.expected.validate()
    }
    pub(super) fn bytes(&self)->Result<Vec<u8>>{self.validate()?;bounded(serde_json::to_vec(self)?)}
    pub(super) fn parse(bytes:&[u8])->Result<Self>{
        if bytes.is_empty()||bytes.len()>LIMIT{return Err(refused());}
        let value:Self=serde_json::from_slice(bytes)?;value.validate()?;
        if value.bytes()?!=bytes{return Err(refused());}Ok(value)
    }
    pub(super) fn check_snapshot(&self,snapshot:&super::service_release_read::Snapshot)->Result<()>{
        self.validate()?;if snapshot.commitment()?!=self.snapshot{return Err(refused());}Ok(())
    }
    pub(super) fn reply(&self,observed:Facts,snapshot:&super::service_release_read::Snapshot)->Result<Vec<u8>>{
        self.check_snapshot(snapshot)?;observed.validate()?;
        if observed!=self.expected{return Err(refused());}
        bounded(serde_json::to_vec(&ReleaseReply{schema:1,nonce:self.nonce,request:release_hash(&self.bytes()?),snapshot:snapshot.commitment()?,observed})?)
    }
    pub(super) fn check_reply(&self,bytes:&[u8])->Result<()>{
        self.validate()?;if bytes.is_empty()||bytes.len()>LIMIT{return Err(refused());}
        let value:ReleaseReply=serde_json::from_slice(bytes)?;value.observed.validate()?;
        if value.schema!=1||value.nonce!=self.nonce||value.request!=release_hash(&self.bytes()?)||value.snapshot!=self.snapshot
            ||value.observed!=self.expected||serde_json::to_vec(&value)?!=bytes{return Err(refused());}Ok(())
    }
    #[cfg(test)]
    pub(super) fn fixture_bad_reply(&self,observed:Facts,snapshot:&super::service_release_read::Snapshot,field:usize)->Result<Vec<u8>>{
        let mut reply:ReleaseReply=serde_json::from_slice(&self.reply(observed,snapshot)?)?;
        match field{0=>reply.nonce[0]^=1,1=>reply.snapshot[0]^=1,2=>reply.request[0]^=1,_=>return Err(refused())}
        Ok(serde_json::to_vec(&reply)?)
    }
}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct ReleaseReply{schema:u32,nonce:[u8;32],request:[u8;32],snapshot:[u8;32],observed:Facts}
fn bounded(bytes:Vec<u8>)->Result<Vec<u8>>{if bytes.is_empty()||bytes.len()>LIMIT{Err(refused())}else{Ok(bytes)}}

#[cfg(target_os="macos")]
struct RetirementPeer{peer:super::macos::ConnectedPeer,origin:super::macos::processes::RootPeer}
pub(super) struct Channel{stream:UnixStream,#[cfg(target_os="macos")]retirement:Option<RetirementPeer>}
impl Channel{
    #[cfg(test)]pub(super) fn fixture(stream:UnixStream)->Result<Self>{Self::new(stream)}
    fn new(stream:UnixStream)->Result<Self>{
        stream.set_nonblocking(true)?;
        #[cfg(target_os="macos")]{let value:libc::c_int=1;if unsafe{libc::setsockopt(stream.as_raw_fd(),libc::SOL_SOCKET,libc::SO_NOSIGPIPE,(&value as *const libc::c_int).cast(),std::mem::size_of_val(&value)as libc::socklen_t)}!=0{return Err(refused());}}
        Ok(Self{stream,#[cfg(target_os="macos")]retirement:None})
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
    #[cfg(target_os="macos")]
    pub(super) fn retirement_relay(stream:UnixStream,policy:&super::peer::MacPeerPolicy,deadline:std::time::Instant)->Result<Self>{
        let peer=super::macos::inspect_retirement_root(&stream,policy,deadline).map_err(|_|refused())?;
        let origin=super::macos::processes::RootPeer::retirement_origin(&peer,policy,deadline)?;
        let mut channel=Self::new(stream)?;channel.retirement=Some(RetirementPeer{peer,origin});channel.inspect_retirement_root(policy,deadline)?;Ok(channel)
    }
    #[cfg(target_os="macos")]
    pub(super) fn inspect_retirement_root(&self,policy:&super::peer::MacPeerPolicy,deadline:std::time::Instant)->Result<super::macos::ConnectedPeer>{
        if self.is_input(){return Err(refused());}
        let original=self.retirement.as_ref().ok_or_else(refused)?;
        original.origin.check()?;
        let peer=super::macos::inspect_retirement_root(&self.stream,policy,deadline).map_err(|_|refused())?;
        if peer.kernel_audit()!=original.peer.kernel_audit()||peer.process_digest()!=original.peer.process_digest(){return Err(refused());}original.origin.check()?;Ok(peer)
    }
    #[cfg(target_os="macos")]
    pub(super) fn check_retirement_origin(&self,policy:&super::peer::MacPeerPolicy,deadline:std::time::Instant)->Result<()>{
        if self.is_input()||std::time::Instant::now()>=deadline{return Err(refused());}
        let original=self.retirement.as_ref().ok_or_else(refused)?;
        if !original.peer.matches_policy(policy){return Err(refused());}
        original.origin.revalidate()?;
        if std::time::Instant::now()>=deadline{return Err(refused());}Ok(())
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
    pub(super) fn receive(&mut self,mut guard:impl FnMut()->Result<()>)->Result<Vec<u8>>{
        let bytes=self.receive_frame(&mut guard)?;self.require_eof(&mut guard)?;Ok(bytes)
    }
    // The read-only handoff and the separately bounded mutation exchange both
    // require their final message and EOF. Callers enforce the closed sequence.
    pub(super) fn receive_frame(&mut self,mut guard:impl FnMut()->Result<()>)->Result<Vec<u8>>{
        let mut length=[0;4];self.read(&mut length,&mut guard)?;let length=u32::from_be_bytes(length)as usize;
        if length==0||length>LIMIT{return Err(refused());}let mut bytes=vec![0;length];self.read(&mut bytes,&mut guard)?;
        guard()?;Ok(bytes)
    }
    pub(super) fn require_eof(&mut self,mut guard:impl FnMut()->Result<()>)->Result<()>{
        // Only after a direction's final message. Additional bytes, truncated
        // messages and an unclosed peer all fail closed.
        loop{guard()?;let mut extra=[0];match self.stream.read(&mut extra){Ok(0)=>break,Ok(_)=>return Err(refused()),
            Err(e)if e.kind()==std::io::ErrorKind::WouldBlock=>self.wait(libc::POLLIN,&mut guard)?,
            Err(e)if e.kind()==std::io::ErrorKind::Interrupted=>{},Err(e)=>return Err(e.into()),}}
        guard()
    }
    pub(super) fn send(&mut self,bytes:&[u8],mut guard:impl FnMut()->Result<()>)->Result<()>{
        self.send_frame(bytes,&mut guard)?;self.stream.shutdown(std::net::Shutdown::Write)?;guard()
    }
    pub(super) fn send_frame(&mut self,bytes:&[u8],mut guard:impl FnMut()->Result<()>)->Result<()>{
        if bytes.is_empty()||bytes.len()>LIMIT{return Err(refused());}
        let mut frame=Vec::with_capacity(bytes.len()+4);frame.extend_from_slice(&(bytes.len()as u32).to_be_bytes());frame.extend_from_slice(bytes);let mut at=0;
        while at<frame.len(){guard()?;
            #[cfg(target_os="linux")]let count=unsafe{libc::send(self.stream.as_raw_fd(),frame[at..].as_ptr().cast(),frame.len()-at,libc::MSG_NOSIGNAL)};
            #[cfg(not(target_os="linux"))]let count=unsafe{libc::send(self.stream.as_raw_fd(),frame[at..].as_ptr().cast(),frame.len()-at,0)};
            if count>0{at+=count as usize;}else if count==0{return Err(refused());}else{let e=std::io::Error::last_os_error();match e.kind(){std::io::ErrorKind::WouldBlock=>self.wait(libc::POLLOUT,&mut guard)?,std::io::ErrorKind::Interrupted=>{},_=>return Err(e.into())}}
        }
        guard()
    }
    pub(super) fn close(self)->Result<()>{
        #[cfg(target_os="macos")]
        let origin=self.retirement.map(|peer|peer.origin.close()).transpose();
        let closed=unsafe{libc::close(self.stream.into_raw_fd())};
        #[cfg(target_os="macos")]
        origin?;
        if closed!=0{return Err(std::io::Error::last_os_error().into());}Ok(())
    }
}

#[cfg(test)]
#[path="service_check_tests.rs"]
mod tests;
