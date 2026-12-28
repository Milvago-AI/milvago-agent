//! Fresh fixed directory transaction. It does not prepare an account or service.
use super::*;
use serde::{Deserialize,Serialize};
#[cfg_attr(target_os = "macos", allow(unused_imports))]
use std::time::{Duration,Instant};

const LOCK:&str=".milvago-directories.lock";
const INTENT:&str=".milvago-directories.intent.json";
const PREPARED:&str=".milvago-directories.prepared.json";
const COMPLETE:&str=".milvago-directories.complete.json";
const STAGE:&str=".milvago-directories.pending";
const FINAL:&str="Milvago";
const BUDGET:Duration=Duration::from_secs(30);
fn refused()->Box<dyn std::error::Error+Send+Sync>{"macOS directory preparation requires reconciliation".into()}
fn machine(value:&str)->bool{value.strip_prefix("macos|").and_then(crate::bootstrap::canonical_hardware_uuid).is_some_and(|id|value==format!("macos|{id}"))}
#[derive(Deserialize,Serialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
struct Intent{edition:String,kind:String,machine:String,schema:u32,transaction:uuid::Uuid}
type Object=crate::macos_file_identity::PersistentIdentity;
#[derive(Deserialize,Serialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
struct Prepared{directories:[Object;4],intent_sha256:String,kind:String,schema:u32}
#[derive(Deserialize,Serialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
struct Complete{kind:String,prepared_sha256:String,schema:u32}
fn optional(parent:&RootDirectory,name:&'static str)->Result<Option<Record>>{
    if !parent.has_entry(name)?{return Ok(None);}
    let record=parent.record(name,LIMIT,true)?;
    if record.metadata.mode()&0o7777!=0o600||record.metadata.gid()!=0{return Err(refused());}Ok(Some(record))
}
fn open(path:&Path,private:bool)->Result<RootDirectory>{
    #[cfg(target_os="macos")]
    {RootDirectory::open(path,private)}
    #[cfg(all(test,not(target_os="macos")))]
    {RootDirectory::strict_fixture(path,private)}
}
// Call only for the descriptor obtained after an exclusive creation succeeds.
// Existing parents, journals and locks must never be normalized by this helper.
pub(super) fn fresh_group(file:&File)->Result<()>{fresh_group_leased(file,&||Ok(()))}
pub(super) fn fresh_group_leased(file:&File,lease:&impl Fn()->Result<()>)->Result<()>{
    let m=file.metadata()?;
    if m.uid()!=0||!m.is_dir()&&!m.is_file(){return Err(refused());}
    if m.gid()!=0{lease()?;if unsafe{libc::fchown(file.as_raw_fd(),!0 as libc::uid_t,0)}!=0{return Err(std::io::Error::last_os_error().into());}}
    let after=file.metadata()?;
    if after.uid()!=0||after.gid()!=0||after.dev()!=m.dev()||after.ino()!=m.ino(){return Err(refused());}Ok(())
}
#[cfg(test)]
fn lock(parent:&RootDirectory)->Result<File>{lock_leased(parent,&||Ok(()))}
fn lock_leased(parent:&RootDirectory,lease:&impl Fn()->Result<()>)->Result<File>{
    parent.check()?;lease()?;
    let mut created=true;
    let mut raw=unsafe{libc::openat(parent.file.as_raw_fd(),c".milvago-directories.lock".as_ptr(),libc::O_RDWR|libc::O_CREAT|libc::O_EXCL|libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC,0o600)};
    if raw<0&&std::io::Error::last_os_error().raw_os_error()==Some(libc::EEXIST){
        created=false;raw=unsafe{libc::openat(parent.file.as_raw_fd(),c".milvago-directories.lock".as_ptr(),libc::O_RDWR|libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC)};
    }
    if raw<0{return Err(std::io::Error::last_os_error().into());}
    let file=unsafe{File::from_raw_fd(raw)};
    if created{fresh_group_leased(&file,lease)?;}
    let metadata=file.metadata()?;
    if !metadata.is_file()||metadata.uid()!=0||metadata.gid()!=0||metadata.nlink()!=1||metadata.mode()&0o7777!=0o600||metadata.len()!=0{return Err(refused());}
    fs2::FileExt::try_lock_exclusive(&file)?;
    let named=parent.directory.open_regular(LOCK,1,true)?;
    if identity(&metadata)!=identity(&named.metadata()?){return Err(refused());}
    close(named)?;parent.check()?;sync(&file)?;sync(&parent.file)?;Ok(file)
}
fn mkdir(parent:&RootDirectory,name:&'static str,mode:u32,lease:&impl Fn()->Result<()>)->Result<RootDirectory>{
    parent.check()?;let name_c=std::ffi::CString::new(name)?;
    if !matches!(name,STAGE|"community"|"commercial"|"installation"|"registration")||!matches!(mode,0o700|0o755){return Err(refused());}
    lease()?;
    if unsafe{libc::mkdirat(parent.file.as_raw_fd(),name_c.as_ptr(),0o700)}!=0{return Err(std::io::Error::last_os_error().into());}
    let raw=unsafe{libc::openat(parent.file.as_raw_fd(),name_c.as_ptr(),libc::O_RDONLY|libc::O_DIRECTORY|libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC)};
    if raw<0{return Err(std::io::Error::last_os_error().into());}
    let file=unsafe{File::from_raw_fd(raw)};let metadata=file.metadata()?;
    if !metadata.is_dir()||metadata.uid()!=0||metadata.mode()&0o7777&!0o700!=0{return Err(refused());}
    // Only a newly and exclusively created object may have its mode completed.
    fresh_group_leased(&file,lease)?;
    lease()?;
    if unsafe{libc::fchmod(file.as_raw_fd(),mode as libc::mode_t)}!=0{return Err(std::io::Error::last_os_error().into());}
    let directory=open(&parent.path.join(name),mode==0o700)?;
    if directory.file.metadata()?.gid()!=0||directory.directory.object_identity()?!=(metadata.dev(),metadata.ino()){return Err(refused());}
    directory.check()?;parent.check()?;sync(&file)?;sync(&parent.file)?;close(file)?;Ok(directory)
}
fn inventory(parent:&RootDirectory,expected:&[&str])->Result<()>{
    parent.check()?;let raw=unsafe{libc::fcntl(parent.file.as_raw_fd(),libc::F_DUPFD_CLOEXEC,0)};
    if raw<0{return Err(std::io::Error::last_os_error().into());}
    let directory=unsafe{libc::fdopendir(raw)};
    if directory.is_null(){close(unsafe{File::from_raw_fd(raw)})?;return Err(refused());}
    unsafe{libc::rewinddir(directory)};
    let mut found=Vec::new();let mut ended=false;let mut valid=true;
    for _ in 0..6{
        #[cfg(target_os="macos")]
        unsafe{*libc::__error()=0;}
        #[cfg(target_os="linux")]
        unsafe{*libc::__errno_location()=0;}
        let entry=unsafe{libc::readdir(directory)};
        if entry.is_null(){
            ended=true;
            #[cfg(target_os="macos")]
            {valid=unsafe{*libc::__error()==0};}
            #[cfg(target_os="linux")]
            {valid=unsafe{*libc::__errno_location()==0};}
            break;
        }
        let bytes=unsafe{std::ffi::CStr::from_ptr((*entry).d_name.as_ptr())}.to_bytes();
        if bytes==b"."||bytes==b".."{continue;}
        match expected.iter().position(|name|name.as_bytes()==bytes){Some(index)if !found.contains(&index)=>found.push(index),_=>{valid=false;break;}}
    }
    let closed=unsafe{libc::closedir(directory)}==0;
    if !valid||!ended||!closed||found.len()!=expected.len(){return Err(refused());}parent.check()
}
struct Layout{directories:[RootDirectory;4]}
impl Layout{
    fn create(parent:&RootDirectory,lease:&impl Fn()->Result<()>)->Result<Self>{
        let base=mkdir(parent,STAGE,0o755,lease)?;let edition=mkdir(&base,crate::extension_update::EDITION,0o755,lease)?;
        let installation=mkdir(&edition,"installation",0o700,lease)?;let registration=mkdir(&installation,"registration",0o700,lease)?;
        let value=Self{directories:[base,edition,installation,registration]};value.check(true)?;Ok(value)
    }
    fn load(parent:&RootDirectory,staged:bool)->Result<Self>{
        let path=parent.path.join(if staged{STAGE}else{FINAL});let base=open(&path,false)?;let edition=open(&path.join(crate::extension_update::EDITION),false)?;
        let installation=open(&edition.path.join("installation"),true)?;let registration=open(&installation.path.join("registration"),true)?;
        Ok(Self{directories:[base,edition,installation,registration]})
    }
    fn check(&self,empty:bool)->Result<()>{
        for directory in &self.directories{directory.check()?;if directory.file.metadata()?.gid()!=0{return Err(refused());}}
        let ids=self.objects()?;for i in 0..ids.len(){if ids[i].inode==0||ids[..i].contains(&ids[i]){return Err(refused());}}
        if empty{for(directory,names)in self.directories.iter().zip([&[crate::extension_update::EDITION][..],&["installation"][..],&["registration"][..],&[][..]]){inventory(directory,names)?;}}Ok(())
    }
    fn objects(&self)->Result<[Object;4]>{
        let mut values=Vec::new();for directory in &self.directories{values.push(directory.directory.persistent_identity()?);}
        values.try_into().map_err(|_|refused())
    }
    fn prepared(&self,intent:&Record)->Result<Vec<u8>>{Ok(serde_json::to_vec(&Prepared{directories:self.objects()?,intent_sha256:crate::sha256_hex(intent.bytes()),kind:"macos-directories-prepared".into(),schema:2})?)}
    fn published(&mut self,parent:&RootDirectory){
        let base=parent.path.join(FINAL);let edition=base.join(crate::extension_update::EDITION);let installation=edition.join("installation");let registration=installation.join("registration");
        for(directory,path)in self.directories.iter_mut().zip([base,edition,installation,registration]){directory.path=path;}
    }
    fn durable(&self)->Result<()>{for directory in self.directories.iter().rev(){sync(&directory.file)?;}Ok(())}
    fn finish(self)->Result<()>{let mut result=Ok(());for directory in self.directories.into_iter().rev(){let closed=directory.close();result=result.and(closed);}result}
}
struct Context{parent:RootDirectory,lock:File,intent:Option<Record>,prepared:Option<Record>,complete:Option<Record>,layout:Option<Layout>,machine:String,budget:super::super::BootstrapBudget}
impl Context{
    fn load(parent:RootDirectory,machine:String)->Result<Self>{
        Self::load_at(parent,machine,super::super::BootstrapBudget::capture(BUDGET)?)
    }
    fn load_at(parent:RootDirectory,machine:String,budget:super::super::BootstrapBudget)->Result<Self>{
        budget.check()?;
        root()?;parent.check()?;
        if parent.private||!self::machine(&machine){return Err(refused());}
        let lock=lock_leased(&parent,&||{budget.check()})?;let intent=optional(&parent,INTENT)?;let prepared=optional(&parent,PREPARED)?;let complete=optional(&parent,COMPLETE)?;
        let value=Self{parent,lock,intent,prepared,complete,layout:None,machine,budget};value.check()?;Ok(value)
    }
    fn lease(&self)->Result<()>{self.budget.check()}
    fn check(&self)->Result<()>{
        self.lease()?;
        self.parent.check()?;
        let m=self.lock.metadata()?;let named=self.parent.directory.open_regular(LOCK,1,true)?;
        if m.len()!=0||m.gid()!=0||m.mode()&0o7777!=0o600||identity(&m)!=identity(&named.metadata()?){return Err(refused());}close(named)?;
        for record in [&self.intent,&self.prepared,&self.complete].into_iter().flatten(){record.check(&self.parent)?;}
        if let Some(layout)=&self.layout{layout.check(false)?;}
        self.budget.check()?;Ok(())
    }
    fn guard(&self,observe:&mut impl FnMut()->Result<String>)->Result<()>{self.check()?;if observe()?!=self.machine{return Err(refused());}self.check()}
    fn finish(self)->Result<()>{
        let mut result=Ok(());if let Some(layout)=self.layout{result=result.and(layout.finish());}
        for record in [self.complete,self.prepared,self.intent].into_iter().flatten(){let closed=record.close();result=result.and(closed);}
        let lock=close(self.lock);let parent=self.parent.close();result.and(lock).and(parent)
    }
}
fn complete(prepared:&Record)->Result<Vec<u8>>{Ok(serde_json::to_vec(&Complete{kind:"macos-directories-complete".into(),prepared_sha256:crate::sha256_hex(prepared.bytes()),schema:1})?)}
fn run(context:&mut Context,observe:&mut impl FnMut()->Result<String>)->Result<()>{
        context.guard(observe)?;
        let final_present=context.parent.milvago_root_present()?;let stage_present=context.parent.has_entry(STAGE)?;
        if final_present&&stage_present||context.intent.is_none()&&(final_present||stage_present||context.prepared.is_some()||context.complete.is_some()){return Err(refused());}
        if let Some(record)=&context.intent{
            let value:Intent=serde_json::from_slice(record.bytes())?;
            if value.schema!=1||value.kind!="macos-directories-intent"||value.edition!=crate::extension_update::EDITION||value.machine!=context.machine||value.transaction.get_version_num()!=4||value.transaction.get_variant()!=uuid::Variant::RFC4122||serde_json::to_vec(&value)?!=record.bytes(){return Err(refused());}
        }else{
            let bytes=serde_json::to_vec(&Intent{edition:crate::extension_update::EDITION.into(),kind:"macos-directories-intent".into(),machine:context.machine.clone(),schema:1,transaction:uuid::Uuid::new_v4()})?;
            context.intent=Some(context.parent.create_leased(INTENT,&bytes,0o600,&||context.lease())?);
            #[cfg(test)]
            fault(Fault::DirectoryIntent)?;
        }
        context.intent.as_ref().ok_or_else(refused)?.durable(&context.parent)?;
        context.guard(observe)?;
        if context.complete.is_some()&&!final_present||context.prepared.is_some()&&!final_present&&!stage_present||context.prepared.is_none()&&(final_present||stage_present){return Err(refused());}
        context.layout=Some(if context.prepared.is_some(){Layout::load(&context.parent,!final_present)?}else{Layout::create(&context.parent,&||context.lease())?});
        context.guard(observe)?;
        let layout=context.layout.as_ref().ok_or_else(refused)?;layout.check(context.complete.is_none())?;
        let expected=layout.prepared(context.intent.as_ref().ok_or_else(refused)?)?;
        if let Some(record)=&context.prepared{
            let value:Prepared=serde_json::from_slice(record.bytes())?;
            if serde_json::to_vec(&value)?!=record.bytes()||record.bytes()!=expected{return Err(refused());}
        }else{
            #[cfg(test)]
            fault(Fault::DirectoryStage)?;
            layout.durable()?;context.guard(observe)?;
            context.prepared=Some(context.parent.create_leased(PREPARED,&expected,0o600,&||context.lease())?);
            #[cfg(test)]
            fault(Fault::DirectoryPrepared)?;
        }
        context.layout.as_ref().ok_or_else(refused)?.durable()?;
        context.prepared.as_ref().ok_or_else(refused)?.durable(&context.parent)?;
        context.guard(observe)?;
        if !final_present{
            if context.complete.is_some()||context.parent.milvago_root_present()?{return Err(refused());}
            context.layout.as_ref().ok_or_else(refused)?.check(true)?;
            #[cfg(test)]
            fault(Fault::DirectoryBeforeRename)?;
            context.guard(observe)?;
            context.lease()?;
            #[cfg(target_os="macos")]
            let renamed=unsafe{libc::renameatx_np(context.parent.file.as_raw_fd(),c".milvago-directories.pending".as_ptr(),context.parent.file.as_raw_fd(),c"Milvago".as_ptr(),libc::RENAME_EXCL)};
            #[cfg(all(test,target_os="linux"))]
            let renamed=unsafe{libc::renameat2(context.parent.file.as_raw_fd(),c".milvago-directories.pending".as_ptr(),context.parent.file.as_raw_fd(),c"Milvago".as_ptr(),libc::RENAME_NOREPLACE)};
            #[cfg(not(any(target_os="macos",all(test,target_os="linux"))))]
            let renamed=-1;
            if renamed!=0{return Err(std::io::Error::last_os_error().into());}
            context.layout.as_mut().ok_or_else(refused)?.published(&context.parent);
            #[cfg(test)]
            fault(Fault::DirectoryAfterRename)?;
        }
        context.guard(observe)?;let layout=context.layout.as_ref().ok_or_else(refused)?;
        if context.parent.has_entry(STAGE)?{return Err(refused());}
        layout.check(context.complete.is_none())?;layout.durable()?;sync(&context.parent.file)?;context.guard(observe)?;
        let bytes=complete(context.prepared.as_ref().ok_or_else(refused)?)?;
        if let Some(record)=&context.complete{let value:Complete=serde_json::from_slice(record.bytes())?;if serde_json::to_vec(&value)?!=record.bytes()||record.bytes()!=bytes{return Err(refused());}}
        else{context.complete=Some(context.parent.create_leased(COMPLETE,&bytes,0o600,&||context.lease())?);}
        context.complete.as_ref().ok_or_else(refused)?.durable(&context.parent)?;
        #[cfg(test)]
        fault(Fault::DirectoryComplete)?;
        context.guard(observe)
}
fn perform(mut context:Context,mut observe:impl FnMut()->Result<String>)->Result<()>{
    let result=run(&mut context,&mut observe);
    let budget=context.budget;let finished=context.finish();
    #[cfg(test)]
    if let Some(delay)=AFTER_CLOSE.with(|value|value.take()){std::thread::sleep(delay);}
    let timed=budget.check();
    #[cfg(test)]
    let finished=finished.and(fault(Fault::DirectoryClose));
    result.and(finished).and(timed)
}
#[cfg(target_os="macos")]
pub(in crate::proxy) fn installed()->Result<()>{
    root()?;let observe=||->Result<String>{Ok(format!("macos|{}",crate::macos::platform_uuid().ok_or_else(refused)?))};
    let machine=observe()?;let parent=open(Path::new("/Library/Application Support"),false)?;perform(Context::load(parent,machine)?,observe)
}
#[cfg(test)]
std::thread_local!{static AFTER_CLOSE:std::cell::Cell<Option<Duration>>=const{std::cell::Cell::new(None)};}
#[cfg(test)]
pub(super) fn fixture(path:&Path,machine:&str)->Result<()>{perform(Context::load(open(path,false)?,machine.into())?,||Ok(machine.into()))}
#[cfg(test)]
#[path="install_macos_directories_tests.rs"]
mod tests;

/// The successful original transaction stays open across later bootstrap phases.
pub(in crate::proxy::policy::installation) struct Foundation{context:Context}
impl Foundation{
    pub(in crate::proxy::policy::installation) fn prepare(parent:RootDirectory,machine:String,budget:super::super::BootstrapBudget,
        mut observe:impl FnMut()->Result<String>)->Result<Self>{
        let mut context=Context::load_at(parent,machine,budget)?;
        if let Err(error)=run(&mut context,&mut observe){context.finish()?;return Err(error);}
        Ok(Self{context})
    }
    pub(in crate::proxy::policy::installation) fn check(&self)->Result<()>{
        self.context.check()?;
        if self.context.parent.has_entry(STAGE)?||self.context.complete.is_none(){return Err(refused());}
        self.context.intent.as_ref().ok_or_else(refused)?.check_bytes(&self.context.parent)?;
        self.context.prepared.as_ref().ok_or_else(refused)?.check_bytes(&self.context.parent)?;
        self.context.complete.as_ref().ok_or_else(refused)?.check_bytes(&self.context.parent)?;
        self.context.layout.as_ref().ok_or_else(refused)?.check(false)
    }
    pub(in crate::proxy::policy::installation) fn roots(&self)->Result<[RootDirectory;3]>{
        self.check()?;let layout=self.context.layout.as_ref().ok_or_else(refused)?;
        let roots=[layout.directories[1].reopen()?,layout.directories[2].reopen()?,layout.directories[3].reopen()?];
        self.check()?;Ok(roots)
    }
    pub(in crate::proxy::policy::installation) fn close(self)->Result<()>{
        let budget=self.context.budget;let checked=self.check();let closed=self.context.finish();
        checked.and(closed).and_then(|_|budget.check())
    }
}
