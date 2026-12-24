//! A reboot records fresh readiness without rewriting or replaying an old start.
use super::*;
use crate::proxy::{lifecycle_service::{Pins,readiness_facts},service_launchd::Node};
use serde::{Deserialize,Serialize};

pub(in crate::proxy::policy::installation) const START:&str="network-start.intent.json";
pub(in crate::proxy::policy::installation) const ACCEPTED:&str="network-start.accepted.json";
pub(in crate::proxy::policy::installation) const READY:&str="network-start.ready.json";
const EPOCH:&str="network-start.epoch.json";
#[derive(Serialize,Deserialize)]#[serde(deny_unknown_fields)]
pub(in crate::proxy::policy::installation) struct Start{pub schema:u32,pub boot:uuid::Uuid,pub publication:[u8;32],pub facts:[u8;32]}
#[derive(Serialize)]
pub(in crate::proxy::policy::installation) struct Accepted{pub schema:u32,pub intent:[u8;32]}
#[derive(Serialize,Deserialize)]#[serde(deny_unknown_fields)]
pub(in crate::proxy::policy::installation) struct Ready{pub schema:u32,pub intent:[u8;32],pub facts:[u8;32],pub process:[u8;32]}
#[derive(Serialize,Deserialize)]#[serde(deny_unknown_fields)]
struct Header{schema:u32,boot:uuid::Uuid,publication:[u8;32],base:[u8;32],parent:Node,directory:Node}
fn valid(value:[u8;32])->bool{value!=[0;32]&&value!=[255;32]}
fn parse<T:serde::de::DeserializeOwned+Serialize>(record:&Record)->Result<T>{
    let value:T=serde_json::from_slice(record.bytes())?;if serde_json::to_vec(&value)?!=record.bytes(){return Err(refused());}Ok(value)
}
fn name(boot:uuid::Uuid)->Result<String>{
    if boot.is_nil()||boot==uuid::Uuid::max(){return Err(refused());}Ok(format!("boot-{boot}"))
}
struct Base{start:Record,accepted:Option<Record>,ready:Option<Record>,boot:uuid::Uuid,facts:[u8;32],publication:[u8;32]}
impl Base{
    fn check(&self,parent:&RootDirectory)->Result<()>{
        self.start.check_bytes(parent)?;
        if parent.has_entry(ACCEPTED)?!=self.accepted.is_some()||parent.has_entry(READY)?!=self.ready.is_some(){return Err(refused());}
        let start:Start=parse(&self.start)?;
        if start.schema!=1||start.boot!=self.boot||start.facts!=self.facts||start.publication!=self.publication{return Err(refused());}
        if let Some(value)=&self.accepted{
            value.check_bytes(parent)?;if value.bytes()!=serde_json::to_vec(&Accepted{schema:1,intent:self.start.witness()})?{return Err(refused());}
        }
        if let Some(record)=&self.ready{
            record.check_bytes(parent)?;let value:Ready=parse(record)?;
            if value.schema!=1||value.intent!=self.start.witness()||value.facts!=self.facts||!valid(value.process){return Err(refused());}
        }Ok(())
    }
    fn durable(&self,parent:&RootDirectory,guard:&impl Fn()->Result<()>,pure:&impl Fn()->Result<()>)->Result<()>{
        for r in std::iter::once(&self.start).chain(self.accepted.iter()).chain(self.ready.iter()){
            guard()?;self.check(parent)?;r.durable(parent)?;self.check(parent)?;pure()?;
        }Ok(())
    }
    fn close(self)->Result<()>{self.start.close().and(self.accepted.map(Record::close).transpose().map(|_|())).and(self.ready.map(Record::close).transpose().map(|_|()))}
}
fn epoch_count(parent:&RootDirectory)->Result<usize>{
    parent.check()?;let raw=unsafe{libc::fcntl(parent.file.as_raw_fd(),libc::F_DUPFD_CLOEXEC,0)};
    if raw<0{return Err(std::io::Error::last_os_error().into());}
    let stream=unsafe{libc::fdopendir(raw)};
    if stream.is_null(){close(unsafe{File::from_raw_fd(raw)})?;return Err(refused());}
    unsafe{libc::rewinddir(stream)};let(mut count,mut ended,mut valid)=(0usize,false,true);
    for _ in 0..4096{
        #[cfg(target_os="macos")]unsafe{*libc::__error()=0;}
        #[cfg(target_os="linux")]unsafe{*libc::__errno_location()=0;}
        let entry=unsafe{libc::readdir(stream)};
        if entry.is_null(){
            ended=true;
            #[cfg(target_os="macos")]{valid=unsafe{*libc::__error()==0};}
            #[cfg(target_os="linux")]{valid=unsafe{*libc::__errno_location()==0};}
            break;
        }
        let bytes=unsafe{std::ffi::CStr::from_ptr((*entry).d_name.as_ptr())}.to_bytes();
        if let Some(id)=bytes.strip_prefix(b"boot-"){
            if let Ok(text)=std::str::from_utf8(id){
                if let Ok(boot)=uuid::Uuid::parse_str(text){if name(boot).is_ok_and(|n|n.as_bytes()==bytes){count+=1;continue;}}
            }valid=false;break;
        }
    }
    let closed=unsafe{libc::closedir(stream)}==0;
    if !valid||!ended||!closed||count>256{return Err(refused());}parent.check()?;Ok(count)
}
fn child(parent:&RootDirectory,name:&str)->Result<RootDirectory>{
    parent.check()?;if !parent.private{return Err(refused());}
    let id=name.strip_prefix("boot-").ok_or_else(refused)?;let boot=uuid::Uuid::parse_str(id)?;
    if self::name(boot)?!=name{return Err(refused());}
    let c=std::ffi::CString::new(name)?;
    let raw=unsafe{libc::openat(parent.file.as_raw_fd(),c.as_ptr(),libc::O_RDONLY|libc::O_DIRECTORY|libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC)};
    if raw<0{return Err(std::io::Error::last_os_error().into());}
    let file=unsafe{File::from_raw_fd(raw)};tls::named(parent,name,&file,0,0,0o700)?;
    #[cfg(target_os="macos")]let directory=RootDirectory::open(&parent.path.join(name),true)?;
    #[cfg(all(test,target_os="linux"))]let directory=parent.fixture_child(&parent.path.join(name),true)?;
    #[cfg(not(any(target_os="macos",all(test,target_os="linux"))))]return Err(refused());
    #[cfg(any(target_os="macos",all(test,target_os="linux")))]{
        if {let a=file.metadata()?;let b=directory.file.metadata()?;(a.dev(),a.ino())!=(b.dev(),b.ino())}{return Err(refused());}
        close(file)?;parent.check()?;Ok(directory)
    }
}
fn create_child(parent:&RootDirectory,name:&str,guard:&impl Fn()->Result<()>,pure:&impl Fn()->Result<()>)->Result<RootDirectory>{
    let boot=uuid::Uuid::parse_str(name.strip_prefix("boot-").ok_or_else(refused)?)?;
    if self::name(boot)?!=name{return Err(refused());}
    let c=std::ffi::CString::new(name)?;guard()?;parent.check()?;if !parent.private{return Err(refused());}
    if epoch_count(parent)? >=256{return Err(refused());}pure()?;
    if unsafe{libc::mkdirat(parent.file.as_raw_fd(),c.as_ptr(),0o700)}!=0{return Err(std::io::Error::last_os_error().into());}
    let raw=unsafe{libc::openat(parent.file.as_raw_fd(),c.as_ptr(),libc::O_RDONLY|libc::O_DIRECTORY|libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC)};
    if raw<0{return Err(std::io::Error::last_os_error().into());}
    let file=unsafe{File::from_raw_fd(raw)};let before=protected_unix::acl_metadata(&file)?;
    if !before.is_dir()||before.uid()!=0||before.mode()&0o7777!=0o700{return Err(refused());}
    directories::fresh_group_leased(&file,&||{guard()?;pure()})?;
    let value=child(parent,name)?;
    if {let m=value.file.metadata()?;(m.dev(),m.ino())}!=(before.dev(),before.ino()){return Err(refused());}
    close(file)?;sync(&value.file)?;sync(&parent.file)?;guard()?;value.check()?;epoch_count(parent)?;pure()?;Ok(value)
}

pub(in crate::proxy::policy::installation) struct Scope{parent:RootDirectory,directory:RootDirectory,name:String,base:Base,header:Record,boot:uuid::Uuid,publication:[u8;32]}
enum Origin{Fresh,Current(Record),Reboot(Scope)}
pub(in crate::proxy::policy::installation) struct State{
    parent:RootDirectory,origin:Origin,publication:[u8;32],boot:uuid::Uuid,facts:[u8;32],
    records:std::cell::RefCell<Vec<Record>>,creating:std::cell::Cell<bool>,no_accepted:std::cell::Cell<bool>,
}
impl State{
    pub(in crate::proxy::policy::installation) fn prepare(parent:&RootDirectory,publication:[u8;32],pins:&Pins,boot:uuid::Uuid,
        guard:&impl Fn()->Result<()>,authorize:&impl Fn()->Result<()>,pure:&impl Fn()->Result<()>)->Result<Self>{
        guard()?;parent.check()?;let name=name(boot)?;if !parent.private||!valid(publication){return Err(refused());}
        if !parent.has_entry(START)?{
            if parent.has_entry(ACCEPTED)?||parent.has_entry(READY)?||epoch_count(parent)?!=0{return Err(refused());}
            let value=Self::new(parent,Origin::Fresh,publication,boot,readiness_facts(pins,boot)?)?;
            guard()?;value.check_owned()?;pure()?;return Ok(value);
        }
        let start=parent.record_exact(START,4096,0o600)?;let old:Start=parse(&start)?;
        if old.schema!=1||old.publication!=publication||old.facts!=readiness_facts(pins,old.boot)?{return Err(refused());}
        if old.boot==boot{
            if epoch_count(parent)?!=0{return Err(refused());}
            let value=Self::new(parent,Origin::Current(start),publication,boot,old.facts)?;
            guard()?;value.check_owned()?;pure()?;return Ok(value);
        }
        let accepted=if parent.has_entry(ACCEPTED)?{Some(parent.record_exact(ACCEPTED,4096,0o600)?)}else{None};
        let ready=if parent.has_entry(READY)?{Some(parent.record_exact(READY,4096,0o600)?)}else{None};
        let base=Base{start,accepted,ready,boot:old.boot,facts:old.facts,publication};base.check(parent)?;
        let retained=||{guard()?;base.check(parent)?;authorize()?;base.check(parent)?;pure()};
        retained()?;base.durable(parent,&retained,pure)?;
        let count=epoch_count(parent)?;let present=parent.has_entry(&name)?;
        if !present&&count>=256{return Err(refused());}
        let directory=if present{child(parent,&name)?}else{create_child(parent,&name,&retained,pure)?};
        let expected=serde_json::to_vec(&Header{schema:1,boot,publication,base:base.start.witness(),parent:Node::of_file(&parent.file)?,directory:Node::of_file(&directory.file)?})?;
        let header=if present{directory.record_exact(EPOCH,4096,0o600)?}
            else{directory.create_leased(EPOCH,&expected,0o600,&||{retained()?;directory.check()?;tls::named(parent,&name,&directory.file,0,0,0o700)?;pure()})?};
        if header.bytes()!=expected{return Err(refused());}header.durable(&directory)?;retained()?;
        let scope=Scope{parent:parent.reopen()?,directory,name,base,header,boot,publication};scope.check(parent,publication,boot)?;
        let value=Self::new(parent,Origin::Reboot(scope),publication,boot,readiness_facts(pins,boot)?)?;
        guard()?;value.check_owned()?;pure()?;Ok(value)
    }
}
impl Scope{
    pub(in crate::proxy::policy::installation) fn directory(&self)->&RootDirectory{&self.directory}
    pub(in crate::proxy::policy::installation) fn check(&self,parent:&RootDirectory,publication:[u8;32],boot:uuid::Uuid)->Result<()>{
        parent.check()?;
        if parent.directory().object_identity()?!=self.parent.directory().object_identity()?||publication!=self.publication||boot!=self.boot{return Err(refused());}self.check_owned()
    }
    pub(in crate::proxy::policy::installation) fn check_owned(&self)->Result<()>{
        self.parent.check()?;self.directory.check()?;self.base.check(&self.parent)?;self.header.check_bytes(&self.directory)?;
        let header:Header=parse(&self.header)?;
        if self.base.boot==self.boot||self.name!=name(self.boot)?||!valid(self.publication)
            ||header.schema!=1||header.boot!=self.boot||header.publication!=self.publication||header.base!=self.base.start.witness()
            ||header.parent!=Node::of_file(&self.parent.file)?||header.directory!=Node::of_file(&self.directory.file)?
            ||self.directory.has_entry(ACCEPTED)?{return Err(refused());}
        tls::named(&self.parent,&self.name,&self.directory.file,0,0,0o700)
    }
    pub(in crate::proxy::policy::installation) fn close(self)->Result<()>{self.base.close().and(self.header.close()).and(self.directory.close()).and(self.parent.close())}
}
impl State{
    fn new(parent:&RootDirectory,origin:Origin,publication:[u8;32],boot:uuid::Uuid,facts:[u8;32])->Result<Self>{
        let value=Self{parent:parent.reopen()?,origin,publication,boot,facts,records:std::cell::RefCell::new(Vec::new()),creating:std::cell::Cell::new(false),no_accepted:std::cell::Cell::new(false)};
        value.check_owned()?;Ok(value)
    }
    pub(in crate::proxy::policy::installation) fn is_reboot(&self)->bool{matches!(self.origin,Origin::Reboot(_))}
    pub(in crate::proxy::policy::installation) fn directory(&self)->&RootDirectory{match &self.origin{Origin::Reboot(s)=>s.directory(),_=>&self.parent}}
    pub(in crate::proxy::policy::installation) fn check(&self,parent:&RootDirectory,publication:[u8;32],boot:uuid::Uuid)->Result<()>{
        parent.check()?;
        if parent.directory().object_identity()?!=self.parent.directory().object_identity()?||publication!=self.publication||boot!=self.boot{return Err(refused());}self.check_owned()
    }
    pub(in crate::proxy::policy::installation) fn check_owned(&self)->Result<()>{
        self.parent.check()?;let records=self.records.borrow();let start=records.iter().find(|r|r.name==START);
        match &self.origin{
            Origin::Fresh=>{
                if epoch_count(&self.parent)?!=0{return Err(refused());}
                if start.is_none(){
                    if !self.creating.get()&&self.parent.has_entry(START)?||self.parent.has_entry(ACCEPTED)?||self.parent.has_entry(READY)?{return Err(refused());}
                }else if self.creating.get(){return Err(refused());}
            },
            Origin::Current(original)=>{
                original.check_bytes(&self.parent)?;if epoch_count(&self.parent)?!=0||start.is_some_and(|r|r.witness()!=original.witness()){return Err(refused());}
            },
            Origin::Reboot(s)=>s.check(&self.parent,self.publication,self.boot)?,
        }
        let directory=self.directory();for record in records.iter(){record.check_bytes(directory)?;}
        if self.no_accepted.get()&&directory.has_entry(ACCEPTED)?{return Err(refused());}Ok(())
    }
    pub(in crate::proxy::policy::installation) fn begin_start(&self)->Result<()>{
        self.check_owned()?;
        match &self.origin{
            Origin::Fresh=>{if self.creating.get()||self.records.borrow().iter().any(|r|r.name==START){return Err(refused());}self.creating.set(true);},
            Origin::Current(_)=>return Err(refused()),
            Origin::Reboot(_)=>{},
        }Ok(())
    }
    pub(in crate::proxy::policy::installation) fn track(&self,record:&Record)->Result<()>{
        record.check_bytes(self.directory())?;
        if record.name==START{
            if matches!(&self.origin,Origin::Fresh)&&!self.creating.get(){return Err(refused());}
            if record.bytes()!=serde_json::to_vec(&Start{schema:1,boot:self.boot,publication:self.publication,facts:self.facts})?{return Err(refused());}
            if let Origin::Current(original)=&self.origin{if original.witness()!=record.witness(){return Err(refused());}}
        }else{
            let records=self.records.borrow();let start=records.iter().find(|r|r.name==START).ok_or_else(refused)?;
            match record.name{
                ACCEPTED=>if self.is_reboot()||record.bytes()!=serde_json::to_vec(&Accepted{schema:1,intent:start.witness()})?{return Err(refused());},
                READY=>{let ready:Ready=parse(record)?;if ready.schema!=1||ready.intent!=start.witness()||ready.facts!=self.facts||!valid(ready.process){return Err(refused());}},
                _=>return Err(refused()),
            }
        }
        {
            let mut records=self.records.borrow_mut();
            if let Some(old)=records.iter().find(|r|r.name==record.name){if old.witness()!=record.witness(){return Err(refused());}}
            else{if records.len()>=3{return Err(refused());}records.push(record.duplicate()?);}
        }
        if record.name==START{self.creating.set(false);}self.check_owned()
    }
    pub(in crate::proxy::policy::installation) fn without_acceptance(&self)->Result<()>{
        if self.directory().has_entry(ACCEPTED)?{return Err(refused());}self.no_accepted.set(true);self.check_owned()
    }
    pub(in crate::proxy::policy::installation) fn close(self)->Result<()>{
        let mut result=Ok(());for record in self.records.into_inner(){result=result.and(record.close());}
        let closed=match self.origin{Origin::Fresh=>Ok(()),Origin::Current(r)=>r.close(),Origin::Reboot(s)=>s.close()};
        result.and(closed).and(self.parent.close())
    }
}
