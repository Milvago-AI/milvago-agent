//! Existing per-user namespaces, retained before mutation. This inventory is
//! data only; every selected user still needs the native identity observation
//! and the original receipt/node checks before its metadata can be rebound.
use super::*;
use std::collections::BTreeMap;
use crate::macos_file_identity::PersistentIdentity as Node;

fn profile(name:&[u8],service:u32)->Result<Option<u32>>{
    let Some(number)=name.strip_prefix(b"review-")else{return Ok(None);};
    if number.is_empty()||number.len()>10||number[0]==b'0'||!number.iter().all(u8::is_ascii_digit){return Err(refused());}
    let uid=std::str::from_utf8(number)?.parse::<u32>()?;
    if uid==0||uid>i32::MAX as u32||uid==service{return Err(refused());}Ok(Some(uid))
}
fn node(root:&RootDirectory,name:&str,private:bool)->Result<Node>{
    let held=root.directory.directory(name,0,private)?;
    let result:Result<Node>=(||{let m=held.metadata()?;let node=held.persistent_identity()?;
        if m.uid()!=0||m.gid()!=0||m.mode()&0o7777!=if private{0o700}else{0o755}||!node.is_valid(){return Err(refused());}
        let named=root.directory.directory(name,0,private)?;
        let checked=if named.persistent_identity()?!=node{Err(refused())}else{Ok(())};checked.and(named.close().map_err(Into::into))?;Ok(node)
    })();let closed=held.close();let value=result?;closed?;Ok(value)
}
fn scan(root:&RootDirectory,service:u32,private:bool,lease:&dyn Fn()->Result<()>)->Result<BTreeMap<u32,Node>>{
    lease()?;root.check()?;if root.private!=private{return Err(refused());}
    // An independent open description avoids changing a retained parent's
    // directory offset, including during another metadata check.
    let fd=unsafe{libc::openat(root.file.as_raw_fd(),c".".as_ptr(),libc::O_RDONLY|libc::O_DIRECTORY|libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC)};
    if fd<0{return Err(std::io::Error::last_os_error().into());}
    let directory=unsafe{libc::fdopendir(fd)};
    if directory.is_null(){let error=std::io::Error::last_os_error();close(unsafe{File::from_raw_fd(fd)})?;return Err(error.into());}
    let result:Result<BTreeMap<u32,Node>>=(||{let mut found=BTreeMap::new();loop{
        lease()?;
        #[cfg(target_os="macos")]unsafe{*libc::__error()=0;}
        #[cfg(target_os="linux")]unsafe{*libc::__errno_location()=0;}
        let entry=unsafe{libc::readdir(directory)};
        if entry.is_null(){
            #[cfg(target_os="macos")]let error=unsafe{*libc::__error()};
            #[cfg(target_os="linux")]let error=unsafe{*libc::__errno_location()};
            if error!=0{return Err(std::io::Error::from_raw_os_error(error).into());}break;
        }
        let name=unsafe{std::ffi::CStr::from_ptr((*entry).d_name.as_ptr())}.to_bytes();
        // Fixed code-delivery locations have their own strict publishers;
        // ignoring them here grants no permission to publish or adopt them.
        if !private&&name==b".review-app.pending"{continue;}
        if private&&matches!(name,b"review-source"|b"review-bundle.intent.json"|b"review-bundle.complete.json"){continue;}
        if name.starts_with(b".review-"){return Err(refused());}
        if let Some(uid)=profile(name,service)?{
            let actual=node(root,std::str::from_utf8(name)?,private)?;
            if found.insert(uid,actual).is_some(){return Err(refused());}
        }
    }Ok(found)})();
    let closed:Result<()>=if unsafe{libc::closedir(directory)}==0{Ok(())}else{Err(std::io::Error::last_os_error().into())};
    let found=result?;closed?;root.check()?;lease()?;Ok(found)
}
pub(in crate::proxy::policy::installation) struct Inventory{service:u32,nodes:BTreeMap<u32,[Node;2]>}
impl Inventory{
    fn read(public:&RootDirectory,installation:&RootDirectory,service:u32,lease:&dyn Fn()->Result<()>)->Result<BTreeMap<u32,[Node;2]>>{
        if service==0||service>i32::MAX as u32{return Err(refused());}
        let a=scan(public,service,false,lease)?;let b=scan(installation,service,true,lease)?;
        if a.keys().ne(b.keys()){return Err(refused());}
        if scan(public,service,false,lease)?!=a||scan(installation,service,true,lease)?!=b{return Err(refused());}
        a.into_iter().map(|(uid,node)|Ok((uid,[node,*b.get(&uid).ok_or_else(refused)?]))).collect()
    }
    pub(in crate::proxy::policy::installation) fn capture(public:&RootDirectory,installation:&RootDirectory,service:u32,lease:&dyn Fn()->Result<()>)->Result<Self>{
        Ok(Self{service,nodes:Self::read(public,installation,service,lease)?})
    }
    pub(in crate::proxy::policy::installation) fn uids(&self)->impl Iterator<Item=u32>+'_ {self.nodes.keys().copied()}
    pub(in crate::proxy::policy::installation) fn check(&self,public:&RootDirectory,installation:&RootDirectory,lease:&dyn Fn()->Result<()>)->Result<()>{
        if Self::read(public,installation,self.service,lease)?!=self.nodes{return Err(refused());}Ok(())
    }
}
