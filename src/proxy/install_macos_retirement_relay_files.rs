//! Exclusive transient Root endpoint. A collision is never adopted or removed.
use super::*;
use std::os::unix::{ffi::OsStrExt,net::{UnixListener,UnixStream}};
use crate::protected_unix::SocketIdentity;
pub(in crate::proxy::policy::installation) const NAME:&str="retirement.sock";

pub(in crate::proxy::policy::installation) struct Located<'a>{root:&'a RootDirectory,node:SocketIdentity}
impl<'a> Located<'a>{
    pub(in crate::proxy::policy::installation) fn capture(root:&'a RootDirectory)->Result<Option<Self>>{
        root.check()?;if !root.private{return Err(refused());}
        if !root.has_entry(NAME)?{root.check()?;return Ok(None);}
        let value=Self{root,node:root.directory.socket_identity(NAME)?};value.check()?;Ok(Some(value))
    }
    pub(in crate::proxy::policy::installation) fn check(&self)->Result<()>{
        self.root.check()?;
        if self.root.directory.socket_identity(NAME)?!=self.node{return Err(refused());}
        let path=self.root.path.join(NAME);protected_unix::verify_socket(&path,0,0o600)?;
        if std::fs::symlink_metadata(&path)?.gid()!=0{return Err(refused());}
        if self.root.directory.socket_identity(NAME)?!=self.node{return Err(refused());}self.root.check()
    }
    pub(in crate::proxy::policy::installation) fn connect(&self,deadline:crate::proxy::transport::IoDeadline)->Result<UnixStream>{
        self.check()?;
        let stream=crate::ipc::private_unix_connect_bounded(&self.root.path.join(NAME),deadline)?;
        self.check()?;deadline.remaining().map_err(|_|refused())?;Ok(stream)
    }
}

pub(in crate::proxy::policy::installation) struct Endpoint<'a>{root:&'a RootDirectory,listener:Option<UnixListener>,node:Option<SocketIdentity>,owner:Option<retirement_ownership::Owned>}
impl<'a> Endpoint<'a>{
    pub(in crate::proxy::policy::installation) fn open(root:&'a RootDirectory,lease:&dyn Fn()->Result<()>)->Result<Self>{
        lease()?;root.check()?;
        if !root.private||root.has_entry(NAME)?{return Err(refused());}
        let mut result=Self{root,listener:None,node:None,owner:None};
        let path=root.path.join(NAME);let bytes=path.as_os_str().as_bytes();
        let mut address=unsafe{std::mem::zeroed::<libc::sockaddr_un>()};
        if !path.is_absolute()||bytes.is_empty()||bytes.len()>=address.sun_path.len()||bytes.contains(&0){return Err(refused());}
        address.sun_family=libc::AF_UNIX as _;
        for(slot,byte)in address.sun_path.iter_mut().zip(bytes){*slot=*byte as libc::c_char;}
        let length=std::mem::offset_of!(libc::sockaddr_un,sun_path)+bytes.len()+1;
        #[cfg(target_os="macos")]{address.sun_len=length as u8;}
        #[cfg(target_os="linux")]let kind=libc::SOCK_STREAM|libc::SOCK_CLOEXEC|libc::SOCK_NONBLOCK;
        #[cfg(not(target_os="linux"))]let kind=libc::SOCK_STREAM;
        let fd=unsafe{libc::socket(libc::AF_UNIX,kind,0)};
        if fd<0{return Err(std::io::Error::last_os_error().into());}
        let listener=unsafe{UnixListener::from_raw_fd(fd)};
        crate::ipc::private_unix_socket_options(fd)?;
        let flags=unsafe{libc::fcntl(fd,libc::F_GETFD)};
        if flags<0||unsafe{libc::fcntl(fd,libc::F_SETFD,flags|libc::FD_CLOEXEC)}<0{return Err(refused());}
        listener.set_nonblocking(true)?;lease()?;root.check()?;
        if unsafe{libc::bind(fd,std::ptr::from_ref(&address).cast(),length as libc::socklen_t)}!=0{return Err(std::io::Error::last_os_error().into());}
        // Capture before any fallible setup. Cleanup stays anchored to this
        // directory and inode, even when its named ancestry subsequently moves.
        result.listener=Some(listener);let node=root.directory.socket_identity(NAME)?;result.node=Some(node);
        let name=std::ffi::CString::new(NAME)?;
        if unsafe{libc::fchownat(root.file.as_raw_fd(),name.as_ptr(),0,0,libc::AT_SYMLINK_NOFOLLOW)}!=0
            ||unsafe{libc::fchmodat(root.file.as_raw_fd(),name.as_ptr(),0o600,libc::AT_SYMLINK_NOFOLLOW)}!=0{return Err(refused());}
        result.check()?;lease()?;
        if unsafe{libc::listen(fd,4)}!=0{return Err(std::io::Error::last_os_error().into());}
        result.check()?;lease()?;Ok(result)
    }
    pub(in crate::proxy::policy::installation) fn open_release(identity:&'a super::super::Identity,boot:uuid::Uuid,lease:&dyn Fn()->Result<()>)->Result<Self>{
        lease()?;let scope=retirement_ownership::scope(identity)?;lease()?;
        if identity.recovery||identity.installation.has_entry(retirement_ownership::NAME)?{return Err(refused());}
        let mut result=Self::open(&identity.installation,lease)?;
        result.owner=Some(retirement_ownership::Owned::create(result.root,scope,boot,result.node.ok_or_else(refused)?,lease)?);
        result.check()?;lease()?;Ok(result)
    }
    pub(in crate::proxy::policy::installation) fn check(&self)->Result<()>{
        if self.listener.is_none(){return Err(refused());}
        let node=self.node.ok_or_else(refused)?;Located{root:self.root,node}.check()?;
        if let Some(owner)=&self.owner{owner.check(self.root,node)?;}Ok(())
    }
    // The owner polls between checks of its original lease and successor. Never
    // start a background dispatcher or wait for an unbounded client queue.
    pub(in crate::proxy::policy::installation) fn accept(&self)->Result<Option<UnixStream>>{
        self.check()?;
        match self.listener.as_ref().ok_or_else(refused)?.accept(){
            Ok((stream,_))=>{self.check()?;Ok(Some(stream))},
            Err(e)if e.kind()==std::io::ErrorKind::WouldBlock=>{self.check()?;Ok(None)},
            Err(e)=>Err(e.into()),
        }
    }
    pub(in crate::proxy::policy::installation) fn close(mut self)->Result<()>{
        let checked=self.check();
        let closed=self.listener.take().map(|listener|unsafe{libc::close(listener.into_raw_fd())}).is_none_or(|status|status==0);
        let removed=self.node.take().map(|node|self.root.directory.remove_socket(NAME,node)).transpose();
        checked?;if !closed{return Err(refused());}removed?;
        if let Some(owner)=self.owner.take(){owner.remove(self.root,&||self.root.check())?;}Ok(())
    }
    #[cfg(test)]
    pub(in crate::proxy::policy::installation) fn fixture_detach(mut self)->Result<UnixListener>{
        self.check()?;let listener=self.listener.take().ok_or_else(refused)?;self.node.take();
        if let Some(owner)=self.owner.take(){owner.close()?;}Ok(listener)
    }
}
impl Drop for Endpoint<'_>{fn drop(&mut self){
    drop(self.listener.take());
    if let Some(node)=self.node.take(){let _=self.root.directory.remove_socket(NAME,node);}
}}
