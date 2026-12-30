//! Initial directories/account/runtime/import/enrollment under retained witnesses.
use super::*;
use serde::Deserialize;
use std::time::Duration;

const LIMIT:usize=65536;
const BUDGET:Duration=Duration::from_secs(30);
fn denied()->Box<dyn std::error::Error+Send+Sync>{"macOS initial bootstrap requires reconciliation".into()}

// Keep the sensitive field protected even when a later outer field fails to parse.
struct Secret(Zeroizing<String>);
impl<'de> Deserialize<'de> for Secret{
    fn deserialize<D:serde::Deserializer<'de>>(input:D)->std::result::Result<Self,D::Error>{
        String::deserialize(input).map(|value|Self(Zeroizing::new(value)))
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Wire{schema:u32,account_request:String,runtime_request:String,provision_request:Secret}
pub(super) struct Request{account:account_create::Request,runtime:String,provision:PrivateProvision}
impl Request{
    pub(super) fn parse(bytes:&[u8])->Result<Self>{
        let result=(||{
            if bytes.is_empty()||bytes.len()>LIMIT{return Err(denied());}
            let value:Wire=serde_json::from_slice(bytes)?;
            if value.schema!=1||value.runtime_request.len()>16384||value.provision_request.0.len()>16384{return Err(denied());}
            let account=account_create::Request::parse(value.account_request.as_bytes())?;
            let provision=PrivateProvision(serde_json::from_str(&value.provision_request.0)?);
            enrollment::provision_identity(&provision.0,false)?;
            if Zeroizing::new(serde_json::to_vec(&provision.0)?).len()>4096{return Err(denied());}
            runtime::preflight_request(value.runtime_request.as_bytes(),account.uid(),&provision.0)?;
            Ok(Self{account,runtime:value.runtime_request,provision})
        })();result.map_err(|_|denied())
    }
}

pub(super) trait Host:account_create::Backend{
    fn check_initial_keychain(&mut self)->Result<()>;
    fn identity(&mut self)->Result<(String,String)>;
    fn account(&mut self,expected:Account)->Result<Account>;
}
struct Creator<'a,H>(&'a std::cell::RefCell<H>);
impl<H:Host> account_create::Backend for Creator<'_,H>{
    fn inspect(&mut self,value:Account)->Result<account_create::Presence>{self.0.borrow_mut().inspect(value)}
    fn create_group(&mut self,value:Account)->Result<()>{self.0.borrow_mut().create_group(value)}
    fn create_user(&mut self,value:Account)->Result<()>{self.0.borrow_mut().create_user(value)}
}
struct Held{
    foundation:files::directories::Foundation,
    public:RootDirectory,private:RootDirectory,registration:RootDirectory,
    lock:files::EnrollmentLock,machine:String,name:String,budget:BootstrapBudget,
    creator:Option<account_create::Prepared>,runtime:Option<runtime::Prepared>,provision:Option<Record>,
}
impl Held{
    fn check_files(&self)->Result<()>{
        retirement::require_active(&self.public,&self.private)?;
        self.budget.check()?;self.foundation.check()?;
        self.public.check()?;self.private.check()?;self.registration.check()?;self.lock.check(&self.private)?;
        if let Some(creator)=&self.creator{
            creator.evidence.check(&self.private)?;
            if let Some(runtime)=&self.runtime{runtime.check(&self.public,&self.private,creator.account,&self.machine)?;}
        }
        if let Some(record)=&self.provision{record.check_bytes(&self.private)?;}
        self.budget.check()
    }
    fn check(&self,host:&mut impl Host)->Result<()>{
        self.check_files()?;
        if host.identity()? !=(self.machine.clone(),self.name.clone()){return Err(denied());}
        if let Some(creator)=&self.creator{
            if host.inspect(creator.account)?!=account_create::Presence::Complete||host.account(creator.account)?!=creator.account{return Err(denied());}
        }
        self.check_files()
    }
    fn close(self)->Result<()>{
        let mut result=Ok(());
        if let Some(record)=self.provision{result=result.and(record.close());}
        if let Some(runtime)=self.runtime{result=result.and(runtime.close());}
        if let Some(creator)=self.creator{result=result.and(creator.evidence.close());}
        let registration=self.registration.close();let public=self.public.close();let private=self.private.close();
        let lock=self.lock.close();let foundation=self.foundation.close();
        result.and(registration).and(public).and(private).and(lock).and(foundation).and_then(|_|self.budget.check())
    }
}

fn prepare<H:Host>(parent:RootDirectory,request:&Request,budget:BootstrapBudget,mut host:H,complete:bool)->Result<Ready<H>>{
    budget.check()?;
    let(machine,name)=host.identity()?;budget.check()?;
    if !enrollment::hostname(&name){return Err(denied());}
    let host=std::cell::RefCell::new(host);
    let foundation=files::directories::Foundation::prepare(parent,machine.clone(),budget,||{
        budget.check()?;let(current,current_name)=host.borrow_mut().identity()?;
        if current_name!=name{return Err(denied());}budget.check()?;Ok(current)
    })?;
    let [public,private,registration]=foundation.roots()?;
    let lock=files::EnrollmentLock::acquire(&private,&||budget.check())?;
    let mut held=Held{foundation,public,private,registration,lock,machine,name,budget,creator:None,runtime:None,provision:None};
    let result=(||->Result<ReadyState>{
        held.check(&mut *host.borrow_mut())?;
        let resumed=held.private.has_entry("root-enrollment.intent.json")?;
        if !resumed{
            provision::fresh(&request.provision.0)?;
            // Avoid leaving an account and runtime behind on a locked store.
            // Resumption still depends on the original enrollment witnesses.
            host.borrow_mut().check_initial_keychain()
                .map_err(crate::proxy::install_operation::initial::classify)?;
            held.check(&mut *host.borrow_mut())?;
        }
        if held.public.has_entry("runtime.json")?||held.private.has_entry("runtime-bootstrap.json")?{
            held.creator=Some(account_create::Prepared::capture(&held.private,&request.account,&held.machine)?);
        }else{
            let context=account_create::Context::load_held(held.public.reopen()?,held.private.reopen()?,held.machine.clone(),budget,Some(&held.lock))?;
            held.creator=Some(account_create::perform_retained(context,&request.account,Creator(&host),||{
                held.check(&mut *host.borrow_mut())?;Ok(held.machine.clone())
            })?);
        }
        #[cfg(test)]
        boundary(Stage::Account)?;
        held.check(&mut *host.borrow_mut())?;
        let creator=held.creator.as_ref().ok_or_else(denied)?;
        if !request.account.matches(creator.account){return Err(denied());}
        runtime::preflight_request(request.runtime.as_bytes(),creator.account.uid,&request.provision.0)?;
        if resumed||held.private.has_entry("provision.json")?||held.private.has_entry(".provision.pending")?{
            held.runtime=Some(runtime::Prepared::capture(&held.public,&held.private,creator.account,&held.machine)?);
        }else{
            let context=runtime::Context::load_held(held.public.reopen()?,held.private.reopen()?,held.registration.reopen()?,
                request.runtime.as_bytes(),creator.account,held.machine.clone(),budget,Some(&held.lock))?;
            held.runtime=Some(runtime::perform_retained(context,||{
                held.check(&mut *host.borrow_mut())?;Ok((creator.account,held.machine.clone()))
            })?);
        }
        held.check(&mut *host.borrow_mut())?;
        #[cfg(test)]
        boundary(Stage::Runtime)?;
        let runtime=held.runtime.as_ref().ok_or_else(denied)?;
        runtime.admit(&held.public,&held.private,request.runtime.as_bytes(),creator.account,&held.machine,&creator.evidence)?;
        runtime.provision(&request.provision.0)?;
        if resumed||held.private.has_entry("provision.json")?{
            let record=held.private.record_exact("provision.json",4096,0o600)?;
            if record.bytes()!=Zeroizing::new(serde_json::to_vec(&request.provision.0)?).as_slice(){return Err(denied());}
            record.check_bytes(&held.private)?;held.provision=Some(record);
        }else{
            let context=provision::Context::load_held(held.public.reopen()?,held.private.reopen()?,held.registration.reopen()?,
                creator.account,held.machine.clone(),budget,Some(&held.lock))?;
            held.provision=Some(provision::perform_retained(context,&request.provision,||{
                held.check(&mut *host.borrow_mut())?;Ok((creator.account,held.machine.clone()))
            })?);
        }
        held.check(&mut *host.borrow_mut())?;
        #[cfg(test)]
        boundary(Stage::Provision)?;
        held.check(&mut *host.borrow_mut())?;
        let state=if complete&&post_enrollment_progress(&held.public,&held.private)?{
            ReadyState::Existing(Source::load_initial(held.public.reopen()?,held.private.reopen()?,held.registration.reopen()?,
                creator.account,held.machine.clone(),&held.lock,budget)?)
        }else{
            let context=enrollment::Enrollment::load_held(held.public.reopen()?,held.private.reopen()?,held.registration.reopen()?,
                creator.account,held.machine.clone(),held.name.clone(),budget,Some(&held.lock))?;
            let enrolled=enrollment::perform_retained(context,||{
                held.check(&mut *host.borrow_mut())?;Ok((creator.account,held.machine.clone(),held.name.clone()))
            })?;
            ReadyState::Enrolled(enrolled)
        };
        #[cfg(test)]
        boundary(Stage::Enrollment)?;
        held.check(&mut *host.borrow_mut())?;state.check()?;budget.check()?;Ok(state)
    })();
    match result{
        Ok(state)=>Ok(Ready{held,host,state}),
        Err(error)=>{held.close()?;Err(error)}
    }.map_err(|error|crate::proxy::install_operation::initial::redact(error,denied))
}
fn post_enrollment_progress(public:&RootDirectory,private:&RootDirectory)->Result<bool>{
    for name in ["anchor.json",".anchor.pending","state",".state.pending"]{if public.has_entry(name)?{return Ok(true);}}
    for name in ["proxy-installation.json","service-state.intent.json","service-state.prepared.json","service-state.delegating.json","service-state.complete.json","installation-preparation.intent.json","installation-preparation.complete.json"]{
        if private.has_entry(name)?{return Ok(true);}
    }
    Ok(false)
}
enum ReadyState{Enrolled(enrollment::Enrolled),Existing(Source)}
impl ReadyState{
    fn check(&self)->Result<()>{match self{Self::Enrolled(e)=>e.check(),Self::Existing(s)=>s.check()}}
    fn close(self)->Result<()>{match self{Self::Enrolled(e)=>e.close(),Self::Existing(s)=>s.finish()}}
    fn into_source(self)->Result<Source>{match self{Self::Enrolled(e)=>e.into_source(),Self::Existing(s)=>Ok(s)}}
}
struct Ready<H>{held:Held,host:std::cell::RefCell<H>,state:ReadyState}
impl<H:Host> Ready<H>{
    fn close(self)->Result<()>{
        let checked=self.held.check(&mut *self.host.borrow_mut()).and_then(|_|self.state.check());
        let state=self.state.close();let held=self.held.close();checked.and(state).and(held)
    }
    fn finish(self,finish:impl FnOnce(&Source,&mut dyn FnMut()->Result<(Account,String)>)->Result<flow::Completed>)->Result<()>{
        let Self{held,host,state}=self;
        let mut source=match state.into_source(){Ok(source)=>source,Err(error)=>{held.close()?;return Err(error);}};
        let result=(||->Result<flow::Completed>{
            // The release expiry captured before initial runtime publication
            // survives holder closes; a later UTC observation cannot renew it.
            if let Some(release)=held.runtime.as_ref().and_then(runtime::Prepared::publication_budget){
                source.identity.initial.as_mut().ok_or_else(denied)?.budget.release=Some(release);
            }
            let mut observe=||->Result<(Account,String)>{
                source.check()?;held.check(&mut *host.borrow_mut())?;source.check()?;
                Ok((source.account,source.machine.clone()))
            };
            observe()?;
            let completed=finish(&source,&mut observe)?;completed.check()?;
            source.check()?;held.check_files()?;source.check()?;completed.check()?;Ok(completed)
        })();
        let source=source.finish();let held=held.close();let completed=result?;source?;held?;completed.finish()
    }
}
pub(super) fn perform(parent:RootDirectory,request:&Request,budget:BootstrapBudget,host:impl Host)->Result<()>{
    prepare(parent,request,budget,host,false)?.close().map_err(|_|denied())
}
pub(super) fn install(parent:RootDirectory,request:&Request,budget:BootstrapBudget,host:impl Host,
    finish:impl FnOnce(&Source,&mut dyn FnMut()->Result<(Account,String)>)->Result<flow::Completed>)->Result<()>{
    prepare(parent,request,budget,host,true)?.finish(finish).map_err(|_|denied())
}

#[cfg(target_os="macos")]
pub(super) fn installed()->Result<()>{
    let budget=BootstrapBudget::capture(BUDGET)?;
    if unsafe{libc::getuid()}!=0||unsafe{libc::geteuid()}!=0{return Err(denied());}
    let bytes=provision::read_input_bounded(libc::STDIN_FILENO,budget.deadline,LIMIT)?;
    let request=Request::parse(&bytes)?;
    let host=Native{backend:local_account::creation_backend(budget.deadline)?};
    perform(RootDirectory::open(std::path::Path::new("/Library/Application Support"),false)?,&request,budget,host)
}

#[cfg(target_os="macos")]
struct Native<B>{backend:B}
#[cfg(target_os="macos")]
impl<B:account_create::Backend> account_create::Backend for Native<B>{
        fn inspect(&mut self,a:Account)->Result<account_create::Presence>{self.backend.inspect(a)}
        fn create_group(&mut self,a:Account)->Result<()>{self.backend.create_group(a)}
        fn create_user(&mut self,a:Account)->Result<()>{self.backend.create_user(a)}
    }
#[cfg(target_os="macos")]
impl<B:account_create::Backend> Host for Native<B>{
        fn check_initial_keychain(&mut self)->Result<()>{
            #[cfg(feature="hybrid-channel")]
            crate::hybrid::retained::check_initial_keychain()?;
            Ok(())
        }
        fn identity(&mut self)->Result<(String,String)>{Ok((format!("macos|{}",crate::macos::platform_uuid().ok_or_else(denied)?),crate::macos::hostname().ok_or_else(denied)?))}
        fn account(&mut self,a:Account)->Result<Account>{Account::installed(a.uid)}
    }

#[cfg(target_os="macos")]
pub(super) fn native(deadline:Instant)->Result<impl Host>{Ok(Native{backend:local_account::creation_backend(deadline)?})}

#[cfg(test)]
#[derive(Clone,Copy,PartialEq,Eq)]
pub(super) enum Stage{Account,Runtime,Provision,Enrollment}
#[cfg(test)]
std::thread_local!{pub(super) static AFTER_PHASE:std::cell::RefCell<Option<(Stage,Box<dyn FnOnce()->Result<()>>)>>=const{std::cell::RefCell::new(None)};}
#[cfg(test)]
fn boundary(stage:Stage)->Result<()>{
    let action=AFTER_PHASE.with(|value|{let mut value=value.borrow_mut();if value.as_ref().is_some_and(|(at,_)|*at==stage){value.take().map(|(_,action)|action)}else{None}});
    action.map_or(Ok(()),|action|action())
}
