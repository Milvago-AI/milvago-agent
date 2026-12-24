//! Fresh Root-private provisioning import. This neither enrolls nor installs.
use super::{Account,PrivateProvision,BootstrapBudget,files::{RootDirectory,Record,close}};
use crate::{Result,bootstrap::InstallerProvision};
use std::{fs::File,time::{Duration,Instant},os::fd::RawFd};
use zeroize::Zeroizing;
fn refused()->Box<dyn std::error::Error+Send+Sync>{"macOS provisioning import requires reconciliation".into()}
const INPUT_LIMIT:usize=16384;
pub(super) fn fresh(value:&InstallerProvision)->Result<()>{
    if value.version!=env!("CARGO_PKG_VERSION")||value.server_url.len()>2048||value.expires_at<=milvago_browser_agent::Timestamp::now(){return Err(refused());}
    super::enrollment::provision_identity(value,false)?;Ok(())
}
pub(super) fn parse(bytes:&[u8])->Result<PrivateProvision>{
    let result=(||->Result<PrivateProvision>{
        if bytes.is_empty()||bytes.len()>INPUT_LIMIT{return Err(refused());}
        let value=PrivateProvision(serde_json::from_slice(bytes)?);fresh(&value.0)?;
        let canonical=Zeroizing::new(serde_json::to_vec(&value.0)?);
        if canonical.len()>4096{return Err(refused());}Ok(value)
    })();result.map_err(|_|refused())
}
fn machine(value:&str)->bool{
    value.strip_prefix("macos|").and_then(crate::bootstrap::canonical_hardware_uuid).is_some_and(|uuid|value==format!("macos|{uuid}"))
}
pub(super) struct Context{public:RootDirectory,installation:RootDirectory,registration:RootDirectory,runtime:Record,
    runtime_binding:super::runtime::Binding,lock:File,account:Account,machine:String,budget:BootstrapBudget}
impl Context{
    #[cfg(test)]
    pub(super) fn load(public:RootDirectory,installation:RootDirectory,registration:RootDirectory,account:Account,machine:String)->Result<Self>{
        Self::load_at(public,installation,registration,account,machine,BootstrapBudget::capture(Duration::from_secs(45))?)
    }
    pub(super) fn load_at(public:RootDirectory,installation:RootDirectory,registration:RootDirectory,account:Account,machine:String,budget:BootstrapBudget)->Result<Self>{
        Self::load_held(public,installation,registration,account,machine,budget,None)
    }
    pub(super) fn load_held(public:RootDirectory,installation:RootDirectory,registration:RootDirectory,account:Account,machine:String,budget:BootstrapBudget,held:Option<&super::files::EnrollmentLock>)->Result<Self>{
        budget.check()?;
        account.validate()?;if account.uid>i32::MAX as u32||account.gid>i32::MAX as u32||!self::machine(&machine){return Err(refused());}
        public.check()?;installation.check()?;registration.empty_registration()?;
        let runtime=public.record("runtime.json",16384,false)?;
        if super::super::super::runtime::read_client(public.directory())?.service_uid()!=account.uid{return Err(refused());}
        let runtime_binding=super::runtime::Binding::load(&installation,runtime.bytes(),account,&machine)?;
        let lock=match held{Some(lock)=>lock.duplicate(&installation)?,None=>installation.enrollment_lock_leased(&||{budget.check()})?};
        let context=Self{public,installation,registration,runtime,runtime_binding,lock,account,machine,budget};context.check()?;Ok(context)
    }
    fn check(&self)->Result<()>{
        self.budget.check()?;
        self.public.check()?;self.installation.check()?;self.registration.empty_registration()?;
        self.installation.check_lock("enrollment.lock",&self.lock)?;self.runtime.check(&self.public)?;
        self.runtime_binding.check(&self.installation,self.runtime.bytes(),self.account,&self.machine)?;
        super::enrollment::markers(&self.public,&self.installation)?;
        if self.installation.has_entry("root-enrollment.intent.json")?{return Err(refused());}
        self.budget.check()
    }
    fn finish(self)->Result<()>{
        let binding=self.runtime_binding.close();let a=self.runtime.close();let b=self.registration.close();let c=self.public.close();let d=self.installation.close();let e=close(self.lock);
        binding?;a?;b?;c?;d?;e
    }
}
pub(super) fn perform_retained(context:Context,value:&PrivateProvision,mut observe:impl FnMut()->Result<(Account,String)>)->Result<Record>{
    context.runtime_binding.provision(&value.0)?;
    let bytes=Zeroizing::new(serde_json::to_vec(&value.0).map_err(|_|refused())?);
    let lease=||{context.budget.check()?;fresh(&value.0)?;context.budget.check()};
    let result=context.installation.publish_provision_retained(&bytes,||{
        context.check()?;fresh(&value.0)?;
        let(account,machine)=observe()?;
        if account!=context.account||machine!=context.machine{return Err(refused());}
        context.check()?;fresh(&value.0)
    },&lease);
    let budget=context.budget;let finished=context.finish();
    (||->Result<Record>{let record=result?;finished?;budget.check()?;fresh(&value.0)?;Ok(record)})().map_err(|_|refused())
}
pub(super) fn perform(context:Context,value:&PrivateProvision,observe:impl FnMut()->Result<(Account,String)>)->Result<()>{
    let result=(||{
        let budget=context.budget;let record=perform_retained(context,value,observe)?;record.close()?;
        #[cfg(test)]
        super::files::fault(super::files::Fault::ProvisionClose)?;
        budget.check()?;fresh(&value.0)
    })();result.map_err(|_|refused())
}
// Poll bounds input waiting. A blocked filesystem syscall still requires the
// installer's independent process supervisor, as do native account lookups.
pub(super) fn read_input(fd:RawFd,deadline:Instant)->Result<Zeroizing<Vec<u8>>>{
    read_input_bounded(fd,deadline,INPUT_LIMIT)
}
pub(super) fn read_input_bounded(fd:RawFd,deadline:Instant,limit:usize)->Result<Zeroizing<Vec<u8>>>{
    if limit==0||limit>2*1024*1024{return Err(refused());}
    if fd<0||unsafe{libc::isatty(fd)}==1{return Err(refused());}
    let mut bytes=Zeroizing::new(Vec::new());let mut chunk=Zeroizing::new([0u8;4096]);
    loop{
        let left=deadline.checked_duration_since(Instant::now()).ok_or_else(refused)?;
        let millis=left.as_millis().min(30000)as i32;if millis==0{return Err(refused());}
        let mut poll=libc::pollfd{fd,events:libc::POLLIN,revents:0};
        let ready=unsafe{libc::poll(&mut poll,1,millis)};
        if ready<0{if std::io::Error::last_os_error().kind()==std::io::ErrorKind::Interrupted{continue;}return Err(refused());}
        if ready==0||poll.revents&(libc::POLLERR|libc::POLLNVAL)!=0{return Err(refused());}
        let cap=chunk.len().min(limit+1-bytes.len());
        let count=unsafe{libc::read(fd,chunk.as_mut_ptr().cast(),cap)};
        if count<0{if std::io::Error::last_os_error().kind()==std::io::ErrorKind::Interrupted{continue;}return Err(refused());}
        if Instant::now()>=deadline{return Err(refused());}
        if count==0{return Ok(bytes);}bytes.extend_from_slice(&chunk[..count as usize]);
        if bytes.len()>limit{return Err(refused());}
    }
}
#[cfg(target_os="macos")]
pub(super) fn installed()->Result<()>{
    let budget=BootstrapBudget::capture(Duration::from_secs(45))?;
    let result=(||->Result<()>{
        if unsafe{libc::getuid()}!=0||unsafe{libc::geteuid()}!=0{return Err(refused());}
        let bytes=read_input(libc::STDIN_FILENO,(budget.started+Duration::from_secs(30)).min(budget.deadline))?;let value=parse(&bytes)?;
        let path=std::path::Path::new("/Library/Application Support/Milvago").join(crate::extension_update::EDITION);
        let public=RootDirectory::open(&path,false)?;
        let uid=super::super::super::runtime::read_client(public.directory())?.service_uid();
        let observe=||->Result<(Account,String)>{Ok((Account::installed(uid)?,format!("macos|{}",crate::macos::platform_uuid().ok_or_else(refused)?)))};
        let(account,machine)=observe()?;
        let context=Context::load_at(public,RootDirectory::open(&path.join("installation"),true)?,RootDirectory::open(&path.join("installation/registration"),true)?,account,machine,budget)?;
        perform(context,&value,observe)
    })();result.map_err(|_|refused())
}
