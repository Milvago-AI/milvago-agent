//! Read-only retired-process observation after all installation locks close.
//! This does not stop Root or authorize Provider/trust/data/account cleanup.
use super::*;
use crate::proxy::{lifecycle_service::Pins,service_jobs::CoordinatorJob,service_launchd::Node};
pub(super) trait Manager{
    /// Pure clock checks only: no host, signature or filesystem callbacks.
    fn lease(&self)->Result<()>;
    fn boot_session(&self)->Result<uuid::Uuid>;
    fn observe(&self,uid:u32)->Result<(Account,String)>;
    fn inspect(&self,expected:&milvago_macos_artifact_identity::ExpectedInstalledBinary)->Result<()>;
    fn registry_absent(&self,pins:&Pins,boot:uuid::Uuid,deadline:Instant,check:&dyn Fn()->Result<()>)->Result<()>;
    fn survey(&self,pins:&Pins,boot:uuid::Uuid,uid:u32,deadline:Instant,check:&dyn Fn()->Result<()>)->Result<[u8;32]>;
}
struct Detached{
    witness:network_coordinator::ProbeWitness,global:RootDirectory,administrative:provider_retirement::CurrentRequest,
    publication:files::network_job::Published,lifecycle:Record,context:network_lifecycle::Context,
    agent:service_artifacts::HeldAgent,boot:uuid::Uuid,budget:BootstrapBudget,
}
impl Detached{
    fn capture(identity:&Identity,global:RootDirectory,budget:BootstrapBudget,manager:&impl Manager,retirement_manager:&impl retirement::Manager)->Result<Self>{
        manager.lease()?;budget.check()?;identity.check()?;
        let boot=manager.boot_session()?;
        let witness=network_coordinator::ProbeWitness::capture(identity,budget)?;
        crate::proxy::lifecycle_service::readiness_facts(&witness.pins,boot)?;
        let administrative=provider_retirement::CurrentRequest::capture(identity,&global,budget,retirement_manager)?;
        let context=network_lifecycle::Context::capture(identity)?;
        let snapshot=files::network_lifecycle::capture(&identity.installation,&identity._enrollment_lock,context,&||budget.check())?;
        snapshot.state().require_retirement_observed(context,boot)?;
        snapshot.check(&identity.installation,&identity._enrollment_lock,context)?;
        let lifecycle=identity.installation.record_exact("network-lifecycle.json",4096,0o600)?;
        if lifecycle.bytes()!=snapshot.state().encode(context)?{return Err(refused());}
        snapshot.check(&identity.installation,&identity._enrollment_lock,context)?;snapshot.close()?;
        let job=CoordinatorJob::new(&witness.pins)?;
        let publication=files::network_job::reopen(&witness.installation,&global,files::network_job::Context{
            installation:witness.pins.context,release:witness.binding.release_commitment(),preparation:administrative.preparation_witness()?,
            publication:administrative.publication_witnesses(),job:job.commitment(),directory:global.directory().persistent_identity()?,
        },&job)?;
        let[expected,_]=witness.binding.installed_binaries()?;
        let agent=service_artifacts::HeldAgent::open(witness.public.directory(),expected,budget.started)?;
        let value=Self{witness,global,administrative,publication,lifecycle,context,agent,boot,budget};
        value.check(manager)?;identity.check()?;Ok(value)
    }
    fn pure(&self,manager:&impl Manager)->Result<()>{
        manager.lease()?;self.budget.check()?;let w=&self.witness;w.check()?;
        self.administrative.check_detached(&w.public,&w.installation,&self.global)?;
        self.publication.check(&w.installation,&self.global)?;
        self.lifecycle.check_bytes(&w.installation)?;
        if w.installation.has_entry(".network-lifecycle.pending")?{return Err(refused());}
        network_lifecycle::State::parse(self.lifecycle.bytes(),self.context)?.require_retirement_observed(self.context,self.boot)?;
        self.budget.check()
    }
    fn check(&self,manager:&impl Manager)->Result<()>{
        self.pure(manager)?;
        if manager.boot_session()?!=self.boot||manager.observe(self.witness.account.uid)?!=(self.witness.account,self.witness.machine.clone()){return Err(refused());}
        self.agent.revalidate(self.witness.public.directory(),|expected|manager.inspect(expected))?;
        self.pure(manager)
    }
    fn close(self)->Result<()>{
        let a=self.agent.close();let b=self.administrative.close();let c=self.publication.close();let d=self.lifecycle.close();
        a.and(b).and(c).and(d).and(self.global.close()).and(self.witness.close()).and(self.budget.check())
    }
}
pub(super) fn perform(identity:Identity,global:RootDirectory,budget:BootstrapBudget,manager:&impl Manager,retirement_manager:&impl retirement::Manager)->Result<[u8;32]>{
    let captured=Detached::capture(&identity,global,budget,manager,retirement_manager);
    // The readiness backend must reacquire both locks. Only original immutable
    // witnesses survive; no fresh Source or renewed admission is constructed.
    let closed=identity.finish();let retained=captured?;closed?;
    let result=(||->Result<[u8;32]>{
        retained.check(manager)?;
        manager.registry_absent(&retained.witness.pins,retained.boot,budget.deadline,&||retained.pure(manager))?;
        retained.check(manager)?;
        let process=manager.survey(&retained.witness.pins,retained.boot,retained.witness.account.uid,budget.deadline,&||retained.pure(manager))?;
        if process==[0;32]||process==[u8::MAX;32]{return Err(refused());}
        retained.check(manager)?;
        manager.registry_absent(&retained.witness.pins,retained.boot,budget.deadline,&||retained.pure(manager))?;
        retained.check(manager)?;Ok(process)
    })();
    let checked=retained.pure(manager);let closed=retained.close();let value=result?;checked?;closed?;
    #[cfg(test)] CLOSING_HOOK.with(|hook|{if let Some(run)=hook.borrow_mut().take(){run();}});
    manager.lease()?;budget.check()?;Ok(value)
}

pub(super) fn wall_lease(start:std::time::SystemTime,now:std::time::SystemTime)->Result<()>{
    if now.duration_since(start).map_err(|_|refused())?>=std::time::Duration::from_secs(30){return Err(refused());}Ok(())
}
#[cfg(test)]
std::thread_local!{static CLOSING_HOOK:std::cell::RefCell<Option<Box<dyn FnOnce()>>>=const{std::cell::RefCell::new(None)};}
#[cfg(test)]
pub(super) fn closing_hook(run:impl FnOnce()+'static){CLOSING_HOOK.with(|hook|{assert!(hook.borrow().is_none());*hook.borrow_mut()=Some(Box::new(run));});}

#[cfg(target_os="macos")]
struct Native{continuous:crate::proxy::clock::Cap,wall:std::time::SystemTime}
#[cfg(target_os="macos")]
impl Manager for Native{
    fn lease(&self)->Result<()>{self.continuous.remaining()?;
        wall_lease(self.wall,std::time::SystemTime::now())}
    fn boot_session(&self)->Result<uuid::Uuid>{service_start::native_boot_session()}
    fn observe(&self,uid:u32)->Result<(Account,String)>{self.lease()?;
        Ok((Account::installed(uid)?,format!("macos|{}",crate::macos::platform_uuid().ok_or_else(refused)?)))}
    fn inspect(&self,expected:&milvago_macos_artifact_identity::ExpectedInstalledBinary)->Result<()>{self.lease()?;service_artifacts::native(expected)}
    fn registry_absent(&self,pins:&Pins,boot:uuid::Uuid,deadline:Instant,check:&dyn Fn()->Result<()>)->Result<()>{
        self.lease()?;check()?;pins.validate()?;
        if self.boot_session()?!=boot{return Err(refused());}
        let wall=self.wall.checked_add(std::time::Duration::from_secs(30)).ok_or_else(refused)?;
        let cap=milvago_macos_flow_ipc::Deadline::new_continuous(deadline,wall,self.continuous.end()?).map_err(|_|refused())?;
        let identifier=format!("ai.milvago.{}.network-proxy",pins.edition);
        milvago_macos_flow_ipc::system_extension_absent(&identifier,&cap,&||self.lease().and_then(|_|check()).is_ok()).map_err(|_|refused())?;
        check()?;self.lease()
    }
    fn survey(&self,pins:&Pins,boot:uuid::Uuid,uid:u32,deadline:Instant,check:&dyn Fn()->Result<()>)->Result<[u8;32]>{
        self.lease()?;check()?;
        let peer=crate::proxy::mach::native::lifecycle::probe_peer(pins,boot,deadline)?;check()?;
        let observed=crate::proxy::macos::processes::observe(pins,peer,uid,deadline,&||{self.lease()?;check()})?;
        check()?;self.lease()?;Ok(observed)
    }
}
#[cfg(target_os="macos")]
pub(super) fn installed()->Result<()>{
    let capture=crate::proxy::clock::capture()?.ok_or_else(refused)?;let wall=std::time::SystemTime::now();
    let budget=BootstrapBudget::capture(std::time::Duration::from_secs(30))?;
    let manager=Native{continuous:capture.cap(std::time::Duration::from_secs(30))?,wall};manager.lease()?;
    if unsafe{libc::getuid()}!=0||unsafe{libc::geteuid()}!=0{return Err(refused());}
    let path=std::path::Path::new("/Library/Application Support/Milvago").join(crate::extension_update::EDITION);
    let public=RootDirectory::open(&path,false)?;let uid=crate::proxy::runtime::read_client(public.directory())?.service_uid();
    let(account,machine)=manager.observe(uid)?;
    let identity=Identity::load_inner(public,RootDirectory::open(&path.join("installation"),true)?,
        RootDirectory::open(&path.join("installation/registration"),true)?,account,machine,None,Some(budget))?;
    let global=RootDirectory::open(std::path::Path::new(crate::proxy::service_launchd::DIRECTORY),false)?;
    perform(identity,global,budget,&manager,&retirement::Native).map(|_|())
}
