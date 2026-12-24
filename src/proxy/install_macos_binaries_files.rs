//! Exclusive two-executable directory publication; no loading or execution.
use super::*;
use super::super::binary_source::Input;
use milvago_macos_artifact_identity::ExpectedInstalledBinary;
use serde::Serialize;
use sha2::{Digest,Sha256};
use std::os::unix::fs::FileExt;
const INTENT:&str="service-binaries.intent.json";
const COMPLETE:&str="service-binaries.complete.json";
const STAGE:&str=".bin.pending";
const NEXT:&str=".release-bin.next";
const NEXT_INTENT:&str=".release-binaries-intent.next";
const NEXT_COMPLETE:&str=".release-binaries-complete.next";
#[derive(Clone,Copy)]enum Destination{Initial,Release}
impl Destination{
    fn directory(self)->&'static str{match self{Self::Initial=>"bin",Self::Release=>NEXT}}
    fn intent(self)->&'static str{match self{Self::Initial=>INTENT,Self::Release=>NEXT_INTENT}}
    fn complete(self)->&'static str{match self{Self::Initial=>COMPLETE,Self::Release=>NEXT_COMPLETE}}
}
#[path="install_macos_release_binaries_files.rs"]
mod replacement;
pub(in crate::proxy::policy::installation) use replacement::Replacement;
#[derive(Serialize)]struct Intent{schema:u32,operation:uuid::Uuid,source:[u8;32]}
type Node=crate::macos_file_identity::PersistentIdentity;
#[derive(Serialize)]struct Completion{schema:u32,intent_sha256:String,directory:Node,files:[Node;2]}
fn fixed(name:&str)->bool{matches!(name,"milvago-browser-agent"|"milvago-commercial-bridge"|"milvago-code-verifier")}
fn time(started:super::super::BootstrapBudget)->Result<()>{started.check()}
fn copy(parent:&RootDirectory,source:&File,e:&ExpectedInstalledBinary,started:super::super::BootstrapBudget,lease:&mut impl FnMut(bool)->Result<()>)->Result<File>{
    parent.check()?;time(started)?;if !parent.private||!parent.path.file_name().is_some_and(|v|v==STAGE)||!fixed(e.name()){return Err(refused());}
    let name=std::ffi::CString::new(e.name())?;let raw=unsafe{libc::openat(parent.file.as_raw_fd(),name.as_ptr(),libc::O_RDWR|libc::O_CREAT|libc::O_EXCL|libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC,0o600)};
    if raw<0{return Err(std::io::Error::last_os_error().into());}let mut file=unsafe{File::from_raw_fd(raw)};let before=protected_unix::acl_metadata(&file)?;
    if !before.is_file()||before.uid()!=0||before.gid()!=0||before.nlink()!=1||before.mode()&0o7777!=0o600||before.len()!=0{return Err(refused());}
    let mut hash=Sha256::new();let mut buffer=[0u8;65536];let mut offset=0;
    while offset<e.bytes(){time(started)?;lease(false)?;let amount=(e.bytes()-offset).min(buffer.len()as u64)as usize;let n=source.read_at(&mut buffer[..amount],offset)?;if n==0{return Err(refused());}file.write_all(&buffer[..n])?;hash.update(&buffer[..n]);offset+=n as u64;}
    let mut extra=[0];let actual:[u8;32]=hash.finalize().into();if source.read_at(&mut extra,offset)?!=0||&actual!=e.sha256(){return Err(refused());}
    #[cfg(test)]fault(Fault::BinariesCopied)?;
    if unsafe{libc::fchmod(file.as_raw_fd(),0o755)}!=0{return Err(std::io::Error::last_os_error().into());}sync(&file)?;sync(&parent.file)?;
    super::super::service_artifacts::hash(&file,e,started)?;let m=protected_unix::acl_metadata(&file)?;
    if m.dev()!=before.dev()||m.ino()!=before.ino()||m.gid()!=0||m.mode()&0o7777!=0o755||m.nlink()!=1{return Err(refused());}
    let mut s=std::mem::MaybeUninit::<libc::stat>::uninit();if unsafe{libc::fstatat(parent.file.as_raw_fd(),name.as_ptr(),s.as_mut_ptr(),libc::AT_SYMLINK_NOFOLLOW)}!=0{return Err(std::io::Error::last_os_error().into());}let s=unsafe{s.assume_init()};
    if s.st_dev as u64!=m.dev()||s.st_ino as u64!=m.ino()||s.st_mode as u32!=m.mode(){return Err(refused());}
    let fd=unsafe{libc::openat(parent.file.as_raw_fd(),name.as_ptr(),libc::O_RDONLY|libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC)};
    if fd<0{return Err(std::io::Error::last_os_error().into());}let readonly=unsafe{File::from_raw_fd(fd)};
    if identity(&protected_unix::acl_metadata(&readonly)?)!=identity(&m){return Err(refused());}
    close(file)?;super::super::service_artifacts::hash(&readonly,e,started)?;time(started)?;Ok(readonly)
}
fn check_staged(stage:&RootDirectory,files:&[File],nodes:&[Metadata],input:&impl Input,started:super::super::BootstrapBudget)->Result<()>{
    stage.check()?;
    let names=input.files().map(|(e,_)|e.name());super::service_layout::inventory(&stage.file,&names)?;
    for(index,(e,_))in input.files().into_iter().enumerate(){
        let name=std::ffi::CString::new(e.name())?;let fd=unsafe{libc::openat(stage.file.as_raw_fd(),name.as_ptr(),libc::O_RDONLY|libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC)};
        if fd<0{return Err(std::io::Error::last_os_error().into());}let named=unsafe{File::from_raw_fd(fd)};
        if identity(&protected_unix::acl_metadata(&named)?)!=identity(&nodes[index])||identity(&protected_unix::acl_metadata(&files[index])?)!=identity(&nodes[index]){return Err(refused());}
        super::super::service_artifacts::hash(&named,e,started)?;close(named)?;
    }stage.check()
}
pub(in crate::proxy::policy::installation) struct Published{bin:RootDirectory,files:Vec<File>,nodes:Vec<Metadata>,directory:Metadata,intent:Record,completion:std::sync::OnceLock<Record>,destination:Destination,name:&'static str}
impl Published{
    fn check_completion(&self,installation:&RootDirectory)->Result<()>{if let Some(record)=self.completion.get(){record.check_bytes(installation)?;}Ok(())}
    pub(in crate::proxy::policy::installation) fn check(&self,public:&RootDirectory,installation:&RootDirectory,expected:&[ExpectedInstalledBinary;2])->Result<()>{
        public.check()?;installation.check()?;self.bin.check()?;self.intent.check(installation)?;self.check_completion(installation)?;
        if identity(&self.bin.file.metadata()?)!=identity(&self.directory){return Err(refused());}tls::named(public,self.name,&self.bin.file,0,0,0o755)?;
        let names=expected.iter().map(ExpectedInstalledBinary::name).collect::<Vec<_>>();super::service_layout::inventory(&self.bin.file,&names)?;
        for(index,e)in expected.iter().enumerate(){let named=self.bin.directory.installed_executable(e.name())?;
            if identity(&protected_unix::acl_metadata(&named)?)!=identity(&self.nodes[index])||identity(&protected_unix::acl_metadata(&self.files[index])?)!=identity(&self.nodes[index]){return Err(refused());}
        }Ok(())
    }
    pub(in crate::proxy::policy::installation) fn complete(&self,public:&RootDirectory,installation:&RootDirectory,expected:&[ExpectedInstalledBinary;2],mut guard:impl FnMut()->Result<()>)->Result<()>{
        guard()?;self.check(public,installation,expected)?;
        let receipt=installation.create(self.destination.complete(),&serde_json::to_vec(&Completion{schema:2,intent_sha256:crate::sha256_hex(self.intent.bytes()),directory:Node::of_file(&self.bin.file)?,files:[Node::of_file(&self.files[0])?,Node::of_file(&self.files[1])?]})?,0o600)?;receipt.durable(installation)?;self.completion.set(receipt).map_err(|_|refused())?;
        #[cfg(test)]fault(Fault::BinariesComplete)?;
        guard()?;self.check(public,installation,expected)?;self.check_completion(installation)?;guard()?;self.check(public,installation,expected)
    }
    pub(in crate::proxy::policy::installation) fn close(self)->Result<()>{let mut closed=Ok(());for file in self.files{closed=closed.and(close(file));}let a=self.bin.close();let b=self.intent.close();let c=self.completion.into_inner().map(Record::close).transpose().map(|_|());closed.and(a).and(b).and(c)}
}
pub(in crate::proxy::policy::installation) fn publish(public:&RootDirectory,installation:&RootDirectory,source:[u8;32],input:&impl Input,started:impl Into<super::super::BootstrapBudget>,guard:impl FnMut()->Result<()>,lease:impl FnMut(bool)->Result<()>)->Result<Published>{
    publish_into(public,installation,source,input,started.into(),guard,lease,Destination::Initial)
}
fn publish_into(public:&RootDirectory,installation:&RootDirectory,source:[u8;32],input:&impl Input,started:super::super::BootstrapBudget,mut guard:impl FnMut()->Result<()>,mut lease:impl FnMut(bool)->Result<()>,destination:Destination)->Result<Published>{
    started.check()?;
    guard()?;public.check()?;installation.check()?;input.check()?;
    if public.private||!installation.private||source==[0;32]||installation.has_entry(destination.intent())?||installation.has_entry(destination.complete())?||public.has_entry(STAGE)?||public.has_entry(destination.directory())?{return Err(refused());}
    let names=input.files().map(|(e,_)|e.name());
    if names!=[if crate::extension_update::EDITION=="community"{"milvago-browser-agent"}else{"milvago-commercial-bridge"},"milvago-code-verifier"]{return Err(refused());}
    lease(false)?;let intent=installation.create(destination.intent(),&serde_json::to_vec(&Intent{schema:1,operation:uuid::Uuid::new_v4(),source})?,0o600)?;intent.durable(installation)?;
    #[cfg(test)]fault(Fault::BinariesIntent)?;
    guard()?;input.check()?;let stage=tls::stage(public,STAGE,true)?;let mut files=Vec::new();let mut nodes=Vec::new();
    for(e,file)in input.files(){guard()?;input.check()?;intent.check(installation)?;let copied=copy(&stage,file,e,started,&mut lease)?;nodes.push(protected_unix::acl_metadata(&copied)?);files.push(copied);guard()?;input.check()?;}
    #[cfg(test)]fault(Fault::BinariesStaged)?;
    guard()?;input.check()?;intent.check(installation)?;
    check_staged(&stage,&files,&nodes,input,started)?;
    stage.check()?;let directory_before=stage.file.metadata()?;
    guard()?;input.check()?;intent.check(installation)?;
    if identity(&stage.file.metadata()?)!=identity(&directory_before){return Err(refused());}check_staged(&stage,&files,&nodes,input,started)?;
    #[cfg(test)]fault(Fault::BinariesBeforePublish)?;
    tls::named(public,STAGE,&stage.file,0,0,0o700)?;
    let destination_c=std::ffi::CString::new(destination.directory())?;
    // All slow metadata/hash/observer work precedes this pure signed lease
    // check. No native observer or filesystem read intervenes before rename.
    lease(true)?;
    #[cfg(target_os="macos")]
    let renamed=unsafe{libc::renameatx_np(public.file.as_raw_fd(),c".bin.pending".as_ptr(),public.file.as_raw_fd(),destination_c.as_ptr(),libc::RENAME_EXCL)};
    #[cfg(all(test,target_os="linux"))]
    let renamed=unsafe{libc::renameat2(public.file.as_raw_fd(),c".bin.pending".as_ptr(),public.file.as_raw_fd(),destination_c.as_ptr(),libc::RENAME_NOREPLACE)};
    #[cfg(not(any(target_os="macos",all(test,target_os="linux"))))]
    let renamed=-1;
    if renamed!=0{return Err(std::io::Error::last_os_error().into());}sync(&stage.file)?;sync(&public.file)?;
    #[cfg(test)]fault(Fault::BinariesPrivatePublished)?;
    // The renamed directory is still private. Do not expose executable paths
    // under either name until a fresh pure lease also admits this mode change.
    lease(false)?;if unsafe{libc::fchmod(stage.file.as_raw_fd(),0o755)}!=0{return Err(std::io::Error::last_os_error().into());}sync(&stage.file)?;sync(&public.file)?;
    #[cfg(test)]fault(Fault::BinariesPublished)?;
    guard()?;input.check()?;tls::named(public,destination.directory(),&stage.file,0,0,0o755)?;
    let bin=tls::child(public,destination.directory(),false)?;stage.close()?;let directory=bin.file.metadata()?;
    let mut readonly=Vec::new();for(index,(e,_))in input.files().into_iter().enumerate(){let file=bin.directory.installed_executable(e.name())?;if identity(&file.metadata()?)!=identity(&nodes[index]){return Err(refused());}close(files.remove(0))?;readonly.push(file);}
    let published=Published{bin,files:readonly,nodes,directory,intent,completion:std::sync::OnceLock::new(),destination,name:destination.directory()};guard()?;input.check()?;Ok(published)
}
