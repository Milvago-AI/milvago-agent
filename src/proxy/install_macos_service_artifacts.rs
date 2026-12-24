//! Retain the two fixed installed job executables through Root preparation.
//! Signing facts remain distinct from factory captures and execution authority.
use super::*;
use crate::protected_unix::Directory;
use milvago_macos_artifact_identity::{ExpectedInstalledBinary,inspect_installed_binary};
use sha2::{Digest,Sha256};
use std::{os::unix::fs::{FileExt,MetadataExt},time::Duration};
type Stamp=(u64,u64,u32,u32,u32,u64,u64,i64,i64,i64,i64);
fn stamp(m:&std::fs::Metadata)->Stamp{(m.dev(),m.ino(),m.uid(),m.gid(),m.mode(),m.nlink(),m.len(),m.mtime(),m.mtime_nsec(),m.ctime(),m.ctime_nsec())}
fn time(started:BootstrapBudget)->Result<()>{started.check()}
pub(super) fn native(expected:&ExpectedInstalledBinary)->Result<()>{
    let observed=inspect_installed_binary(expected).map_err(|_|refused())?;if !observed.matches(expected){return Err(refused());}Ok(())
}
pub(super) fn hash(file:&File,expected:&ExpectedInstalledBinary,started:impl Into<BootstrapBudget>)->Result<()>{
        let started=started.into();started.check()?;
    time(started)?;let before=crate::protected_unix::acl_metadata(file)?;
    if before.len()!=expected.bytes(){return Err(refused());}
    let mut digest=Sha256::new();let mut buffer=[0u8;65536];let mut offset=0;
    while offset<expected.bytes(){time(started)?;let amount=(expected.bytes()-offset).min(buffer.len()as u64)as usize;
        let count=file.read_at(&mut buffer[..amount],offset)?;if count==0{return Err(refused());}digest.update(&buffer[..count]);offset+=count as u64;
    }
    let mut extra=[0];if file.read_at(&mut extra,offset)?!=0||stamp(&before)!=stamp(&crate::protected_unix::acl_metadata(file)?){return Err(refused());}
    let actual:[u8;32]=digest.finalize().into();if &actual!=expected.sha256(){return Err(refused());}time(started)
}
pub(super) struct Held<'a>{public:&'a Directory,bin:Directory,directory:Stamp,files:Vec<File>,nodes:Vec<Stamp>,expected:[ExpectedInstalledBinary;2],started:BootstrapBudget}
// Owned executable FD, with the original public directory supplied by the
// lock-free installation witness. No self-reference or Store handle.
pub(super) struct HeldAgent{bin:Directory,directory:Stamp,file:File,node:Stamp,expected:ExpectedInstalledBinary,started:BootstrapBudget}
impl HeldAgent{
    pub(super) fn open(public:&Directory,expected:ExpectedInstalledBinary,started:impl Into<BootstrapBudget>)->Result<Self>{
        let started=started.into();started.check()?;
        let name=if crate::extension_update::EDITION=="community"{"milvago-browser-agent"}else{"milvago-commercial-bridge"};
        if expected.name()!=name{return Err(refused());}
        let bin=public.directory("bin",0,false)?;let m=bin.metadata()?;
        if m.gid()!=0||m.mode()&0o7777!=0o755{return Err(refused());}
        let file=bin.installed_executable(name)?;let node=stamp(&file.metadata()?);
        let value=Self{bin,directory:stamp(&m),file,node,expected,started};value.check(public)?;Ok(value)
    }
    pub(super) fn check(&self,public:&Directory)->Result<()>{
        time(self.started)?;let current=public.directory("bin",0,false)?;
        if !current.same_directory(&self.bin)?||stamp(&current.metadata()?)!=self.directory{return Err(refused());}
        let named=current.installed_executable(self.expected.name())?;
        if stamp(&named.metadata()?)!=self.node||stamp(&crate::protected_unix::acl_metadata(&self.file)?)!=self.node{return Err(refused());}
        hash(&self.file,&self.expected,self.started)
    }
    pub(super) fn revalidate(&self,public:&Directory,inspect:impl FnOnce(&ExpectedInstalledBinary)->Result<()>)->Result<()>{
        self.check(public)?;inspect(&self.expected)?;self.check(public)
    }
    pub(super) fn close(self)->Result<()>{files::close(self.file).and(self.bin.close().map_err(|e|Box::new(e)as Box<dyn std::error::Error+Send+Sync>))}
}
impl<'a> Held<'a>{
    pub(super) fn open(public:&'a Directory,expected:[ExpectedInstalledBinary;2],started:impl Into<BootstrapBudget>,inspect:&mut impl FnMut(&ExpectedInstalledBinary)->Result<()>,guard:&mut impl FnMut()->Result<()>)->Result<Self>{
        let started=started.into();started.check()?;
        guard()?;time(started)?;let bin=public.directory("bin",0,false)?;let m=bin.metadata()?;
        if m.gid()!=0||m.mode()&0o7777!=0o755{return Err(refused());}
        let mut files=Vec::new();let mut nodes=Vec::new();
        for value in &expected{let file=bin.installed_executable(value.name())?;nodes.push(stamp(&file.metadata()?));files.push(file);}
        let held=Self{public,bin,directory:stamp(&m),files,nodes,expected,started};held.revalidate(inspect,guard)?;Ok(held)
    }
    pub(super) fn check(&self)->Result<()>{
        time(self.started)?;let current=self.public.directory("bin",0,false)?;
        if !current.same_directory(&self.bin)?||stamp(&current.metadata()?)!=self.directory{return Err(refused());}
        for(index,value)in self.expected.iter().enumerate(){
            let named=current.installed_executable(value.name())?;
            if stamp(&named.metadata()?)!=self.nodes[index]||stamp(&crate::protected_unix::acl_metadata(&self.files[index])?)!=self.nodes[index]{return Err(refused());}
        }Ok(())
    }
    pub(super) fn check_pair(&self,public:&RootDirectory)->Result<()>{
        self.check()?;if !public.directory().same_directory(self.public)?{return Err(refused());}
        let bin=files::tls::child(public,"bin",false)?;
        let checked=(||{
            self.check()?;
            if !bin.directory().same_directory(&self.bin)?||stamp(&bin.directory().metadata()?)!=self.directory{return Err(refused());}
            files::service_layout::binary_inventory(&bin,&self.expected)?;self.check()
        })();let closed=bin.close();checked.and(closed).and(self.started.check())
    }
    pub(super) fn revalidate(&self,inspect:&mut impl FnMut(&ExpectedInstalledBinary)->Result<()>,guard:&mut impl FnMut()->Result<()>)->Result<()>{
        for(index,value)in self.expected.iter().enumerate(){guard()?;self.check()?;hash(&self.files[index],value,self.started)?;
            inspect(value)?;guard()?;self.check()?;hash(&self.files[index],value,self.started)?;
        }guard()?;self.check()
    }
    pub(super) fn close(self)->Result<()>{let mut result=Ok(());for file in self.files{result=result.and(files::close(file));}result.and(self.bin.close().map_err(|e|Box::new(e)as Box<dyn std::error::Error+Send+Sync>))}
}
