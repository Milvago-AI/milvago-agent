//! Retained, administrator-owned input. This observes filesystem protection;
//! it is not application attestation, a signed policy or an authorization permit.
use crate::Result;
use std::path::{Path,PathBuf};
use zeroize::Zeroizing;
use sha2::{Digest,Sha256};

const MAX_DOCUMENT:usize=65_536;
/// Observe a descriptor's metadata around a deny-only ACL check. Ownership,
/// mode, object kind and ancestry remain the caller's separate obligations.
#[cfg(unix)]
pub fn descriptor_acl_metadata(file:&std::fs::File)->std::io::Result<std::fs::Metadata>{
    crate::protected_unix::acl_metadata(file)
}
pub struct RootDocument{bytes:Zeroizing<Vec<u8>>,snapshot:RootSnapshot}
/// Retains the verified object and a digest, without the document plaintext.
pub struct RootSnapshot{path:PathBuf,limit:usize,digest:[u8;32],object:platform::Object}
impl RootDocument{
    pub fn read(path:&Path,limit:usize)->Result<Self>{
        if limit==0||limit>MAX_DOCUMENT{return Err("installed document limit refused".into());}
        let(object,bytes)=platform::open(path,limit)?;
        let digest=Sha256::digest(&*bytes).into();
        Ok(Self{bytes,snapshot:RootSnapshot{path:path.into(),limit,digest,object}})
    }
    pub fn bytes(&self)->&[u8]{&self.bytes}
    /// Compare captured observations without IO. Use check() for a fresh path
    /// observation. A new file with identical bytes does not inherit this one.
    pub fn same(&self,other:&Self)->bool{
        self.snapshot.same(&other.snapshot)
    }
    /// Consumes and zeroizes the temporary plaintext buffer.
    pub fn seal(self)->RootSnapshot{self.snapshot}
    pub fn check(&self)->Result<()>{self.snapshot.check()}
}
impl RootSnapshot{
    /// Compare captured observations without IO, including while a caller holds
    /// its publication lock. This is not a fresh filesystem observation.
    pub fn same(&self,other:&Self)->bool{
        self.path==other.path&&self.limit==other.limit&&self.digest==other.digest&&self.object.same(&other.object)
    }
    /// Observe the same installed path again without replacing this snapshot.
    pub fn check(&self)->Result<()>{
        let current=RootDocument::read(&self.path,self.limit)?.seal();
        if !self.same(&current){return Err("installed document changed".into());}Ok(())
    }
    pub fn path(&self)->&Path{&self.path}
    pub fn limit(&self)->usize{self.limit}
}

#[cfg(unix)]mod platform{
    use super::*;use std::{fs::File,io::Read,os::unix::fs::MetadataExt};
    type Stamp=(u64,u64,u32,u32,u32,u64,u64,i64,i64,i64,i64);
    fn stamp(file:&File)->Result<Stamp>{
        let m=crate::protected_unix::acl_metadata(file)?;
        Ok((m.dev(),m.ino(),m.mode(),m.uid(),m.gid(),m.nlink(),m.size(),m.mtime(),m.mtime_nsec(),m.ctime(),m.ctime_nsec()))
    }
    pub(super) struct Object{_file:File,stamp:Stamp}
    impl Object{pub(super) fn same(&self,other:&Self)->bool{
        self.stamp==other.stamp
    }}
    pub(super) fn open(path:&Path,limit:usize)->Result<(Object,Zeroizing<Vec<u8>>)>{
        let mut file=crate::protected_unix::verify(path,crate::protected_unix::Leaf::Regular{owner:0,limit})?;
        let before=stamp(&file)?;
        let mut bytes=Zeroizing::new(Vec::new());(&mut file).take(limit as u64+1).read_to_end(&mut bytes)?;
        if bytes.len()>limit||bytes.len()as u64!=before.6||stamp(&file)?!=before{return Err("installed document changed during read".into());}
        Ok((Object{_file:file,stamp:before},bytes))
    }
}
#[cfg(windows)]mod platform{
    use super::*;use std::{fs::File,io::Read};
    use crate::cache_windows::{Directory,service_state::root_document_stamp};
    pub(super) struct Object{_file:File,stamp:[u64;8],_directory:Directory}
    impl Object{pub(super) fn same(&self,other:&Self)->bool{
        self.stamp==other.stamp
    }}
    pub(super) fn open(path:&Path,limit:usize)->Result<(Object,Zeroizing<Vec<u8>>)>{
        let directory=Directory::open(path.parent().ok_or("installed document parent unavailable")?,false)?;
        let mut file=directory.hold_file(path.file_name().ok_or("installed document name unavailable")?)?;
        directory.verify_root_document(&file)?;let before=root_document_stamp(&file)?;
        if before[5]>limit as u64{return Err("installed document exceeds limit".into());}
        let mut bytes=Zeroizing::new(Vec::new());(&mut file).take(limit as u64+1).read_to_end(&mut bytes)?;
        directory.verify_root_document(&file)?;
        if bytes.len()>limit||bytes.len()as u64!=before[5]||root_document_stamp(&file)?!=before{return Err("installed document changed during read".into());}
        Ok((Object{_file:file,stamp:before,_directory:directory},bytes))
    }
}

