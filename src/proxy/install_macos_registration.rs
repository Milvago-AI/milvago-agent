//! Root-private enrollment Store, with nonblocking locks and retained descriptors.
use super::*;
use aes_gcm::{Aes256Gcm,aead::{Aead,KeyInit,Payload}};

fn optional(parent:&RootDirectory,name:&'static str,limit:usize)->Result<Option<Record>>{
    match parent.directory.open_regular(name,limit,true){
        Ok(_)=>Ok(Some(parent.record(name,limit,true)?)),
        Err(e)if e.kind()==std::io::ErrorKind::NotFound=>{parent.check()?;Ok(None)},
        Err(e)=>Err(e.into()),
    }
}
fn lock(parent:&RootDirectory,create:bool,lease:&impl Fn()->Result<()>)->Result<File>{
    parent.check()?;if !parent.private{return Err(refused());}
    if create{
        lease()?;
        let raw=unsafe{libc::openat(parent.file.as_raw_fd(),c"state.lock".as_ptr(),
            libc::O_RDWR|libc::O_CREAT|libc::O_EXCL|libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC,0o600)};
        if raw>=0{
            let file=unsafe{File::from_raw_fd(raw)};let metadata=file.metadata()?;
            if !metadata.is_file()||metadata.uid()!=0||metadata.nlink()!=1||metadata.len()!=0||metadata.mode()&0o7777!=0o600{return Err(refused());}
            sync(&file)?;sync(&parent.file)?;close(file)?;
        }else if std::io::Error::last_os_error().kind()!=std::io::ErrorKind::AlreadyExists{return Err(std::io::Error::last_os_error().into());}
    }
    parent.state_lock()
}
pub(super) fn load<'a>(parent:&'a RootDirectory,create:bool,lease:&impl Fn()->Result<()>)->Result<Registration<'a>>{
    lease()?;
    let _exclusive=lock(parent,create,lease)?;
    let state_record=optional(parent,"state.bin",crate::STATE_LIMIT)?;
    let key=match optional(parent,"state.key",32)?{
        Some(value)=>value,
        None=>{
            if !create||state_record.is_some(){return Err(refused());}
            let mut key=Zeroizing::new(vec![0u8;32]);crate::fill_random(&mut key);parent.create_leased("state.key",&key,0o600,lease)?
        },
    };
    if key.bytes().len()!=32{return Err(refused());}
    let state=match &state_record{
        None=>super::super::PrivateState(crate::State::default()),
        Some(record)=>{
            let bytes=record.bytes();if bytes.len()<29||bytes[0]!=1{return Err(refused());}
            let cipher=Aes256Gcm::new_from_slice(key.bytes()).map_err(|_|refused())?;
            let plain=Zeroizing::new(cipher.decrypt((&bytes[1..13]).try_into().map_err(|_|refused())?,Payload{msg:&bytes[13..],aad:crate::AAD}).map_err(|_|refused())?);
            super::super::PrivateState(serde_json::from_slice(&plain)?)
        },
    };
    let observer=parent.directory.open_regular("state.lock",1,false)?;
    parent.check_lock("state.lock",&observer)?;
    let result=Registration{parent,key,state_record,lock:observer,state};result.check()?;lease()?;Ok(result)
    // _exclusive is dropped here. HTTP must never inherit this lock.
}
impl Registration<'_>{
    pub(in crate::proxy::policy::installation) fn seal(self,lease:&impl Fn()->Result<()>)->Result<EnrolledStore>{
        lease()?;self.check_bytes()?;
        let exclusive=self.parent.state_lock()?;
        self.check_bytes()?;self.parent.check_lock("state.lock",&exclusive)?;lease()?;
        let Registration{parent:_,key,state_record,lock,state}=self;
        let record=state_record.ok_or_else(refused)?;
        close(lock)?;lease()?;
        Ok(EnrolledStore{key,record,lock:exclusive,state})
    }
    pub(in crate::proxy::policy::installation) fn check_bytes(&self)->Result<()>{
        self.check()?;self.key.check_bytes(self.parent)?;
        if let Some(record)=&self.state_record{record.check_bytes(self.parent)?;}self.check()
    }
    pub(in crate::proxy::policy::installation) fn check(&self)->Result<()>{
        self.parent.check()?;self.parent.check_lock("state.lock",&self.lock)?;self.key.check(self.parent)?;
        match &self.state_record{
            Some(record)=>record.check(self.parent)?,
            None=>{if self.parent.has_entry("state.bin")?{return Err(refused());}},
        }
        Ok(())
    }
    pub(in crate::proxy::policy::installation) fn save(mut self,mut guard:impl FnMut()->Result<()>,lease:&impl Fn()->Result<()>)->Result<Self>{
        lease()?;
        guard()?;self.check()?;
        let _exclusive=self.parent.state_lock()?;
        self.check()?;guard()?;
        let plain=Zeroizing::new(serde_json::to_vec(&self.state.0)?);
        if plain.len()>crate::STATE_LIMIT-64{return Err(refused());}
        let mut nonce=[0u8;12];crate::fill_random(&mut nonce);
        let cipher=Aes256Gcm::new_from_slice(self.key.bytes()).map_err(|_|refused())?;
        let encrypted=cipher.encrypt((&nonce).try_into().map_err(|_|refused())?,Payload{msg:&plain,aad:crate::AAD}).map_err(|_|refused())?;
        let mut bytes=Zeroizing::new(Vec::with_capacity(13+encrypted.len()));bytes.push(1);bytes.extend_from_slice(&nonce);bytes.extend_from_slice(&encrypted);
        if self.state_record.is_some(){
            self.parent.directory.replace_existing_private_leased("state.bin",&bytes,crate::STATE_LIMIT,
                ||lease().map_err(|_|std::io::Error::new(std::io::ErrorKind::TimedOut,"enrollment write deadline expired")))?;
            self.state_record=Some(self.parent.record("state.bin",crate::STATE_LIMIT,true)?);
        }else{self.state_record=Some(self.parent.create_leased("state.bin",&bytes,0o600,lease)?);}
        let record=self.state_record.as_ref().ok_or_else(refused)?;
        if record.bytes()!=bytes.as_slice(){return Err(refused());}record.durable(self.parent)?;
        self.check()?;guard()?;lease()?;Ok(self)
        // Any late error leaves the committed file for an explicit retry.
    }
}
impl EnrolledStore{
    pub(in crate::proxy::policy::installation) fn check(&self,parent:&RootDirectory)->Result<()>{
        parent.check_lock("state.lock",&self.lock)?;self.key.check_bytes(parent)?;self.record.check_bytes(parent)?;
        parent.check_lock("state.lock",&self.lock)
    }
    pub(in crate::proxy::policy::installation) fn close(self)->Result<()>{
        let key=self.key.close();let record=self.record.close();let lock=close(self.lock);key.and(record).and(lock)
    }
}
