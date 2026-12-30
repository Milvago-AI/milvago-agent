//! The retained old owner's retirement phase, before any successor mutation.
use super::*;
use crate::proxy::{lifecycle_service::Pins,service_launchd::Job};

pub(super) trait Driver:retirement::Manager+coordinator_freeze::Manager{
    fn guard(&self)->Result<()>;
    fn update_apps(&self, identity: &Identity, pins: &Pins, deadline: Instant) -> Result<Vec<(u32, uuid::Uuid)>>;
    fn poll(&self,relay:&retirement_relay::Retained<'_>,check:&dyn Fn()->Result<()>)->Result<bool>;
    fn providers_absent(&self,pins:&Pins,budget:BootstrapBudget,check:&dyn Fn()->Result<()>)->Result<()>;
}
// The original read-only admission clocks remain pure at every durable write.
// Native/account/process observations belong to the surrounding guarded calls.
struct Guarded<'a,D>{driver:&'a D,pure:&'a dyn Fn()->Result<()>}
impl<D:Driver> Guarded<'_,D>{
    // Each enclosing transaction already brackets native callbacks with its
    // retained data checks. Add clocks/child ownership here, not another loader.
    fn check(&self)->Result<()>{(self.pure)()?;self.driver.guard()?;(self.pure)()}
}
impl<D:Driver> retirement::Manager for Guarded<'_,D>{
    fn boot_session(&self)->Result<uuid::Uuid>{self.check()?;let boot=retirement::Manager::boot_session(self.driver)?;self.check()?;Ok(boot)}
    fn unregister(&self,job:Job,check:&dyn Fn()->Result<()>)->Result<()>{
        let guarded=||{self.check()?;check()};guarded()?;retirement::Manager::unregister(self.driver,job,&guarded)?;guarded()
    }
    fn service_processes_absent(&self,uid:u32,check:&dyn Fn()->Result<()>)->Result<()>{
        let guarded=||{self.check()?;check()};guarded()?;retirement::Manager::service_processes_absent(self.driver,uid,&guarded)?;guarded()
    }
}
impl<D:Driver> coordinator_freeze::Manager for Guarded<'_,D>{
    fn lease(&self)->Result<()>{(self.pure)()?;coordinator_freeze::Manager::lease(self.driver)}
    fn boot_session(&self)->Result<uuid::Uuid>{self.check()?;let boot=coordinator_freeze::Manager::boot_session(self.driver)?;self.check()?;Ok(boot)}
    fn observe(&self,uid:u32)->Result<(Account,String)>{self.check()?;let value=coordinator_freeze::Manager::observe(self.driver,uid)?;self.check()?;Ok(value)}
    fn inspect(&self,expected:&milvago_macos_artifact_identity::ExpectedInstalledBinary)->Result<()>{self.check()?;coordinator_freeze::Manager::inspect(self.driver,expected)?;self.check()}
    fn loaded(&self,pins:&Pins,deadline:Instant)->Result<bool>{self.check()?;let loaded=coordinator_freeze::Manager::loaded(self.driver,pins,deadline)?;self.check()?;Ok(loaded)}
    fn unregister(&self,check:&dyn Fn()->Result<()>)->Result<()>{
        let guarded=||{self.check()?;check()};guarded()?;coordinator_freeze::Manager::unregister(self.driver,&guarded)?;guarded()
    }
    fn processes(&self,pins:&Pins,uid:u32,deadline:Instant,check:&dyn Fn()->Result<()>)->Result<[u8;32]>{
        let guarded=||{self.check()?;check()};guarded()?;let result=coordinator_freeze::Manager::processes(self.driver,pins,uid,deadline,&guarded)?;guarded()?;Ok(result)
    }
}

pub(super) fn perform(identity:&Identity,global:&RootDirectory,budget:BootstrapBudget,driver:&impl Driver,
    original:&dyn Fn()->Result<()>)->Result<[u8;32]>{
    let pure=||{original()?;budget.check()?;identity.operation().check()};
    let manager=Guarded{driver,pure:&pure};let check=||{pure()?;identity.check()?;manager.check()?;identity.check()?;pure()};check()?;
    let boot=retirement::Manager::boot_session(&manager)?;
    if coordinator_freeze::Manager::boot_session(&manager)?!=boot{return Err(refused());}
    let peers=identity.runtime_binding.lifecycle_peers()?;let context=network_lifecycle::Context::capture(identity)?;
    let pins=network_coordinator::pins(&peers,context)?;
    // Do not withdraw either service if there is nobody to answer the relay.
    // This snapshot cannot authorize retirement or stand in for its observation.
    let journal = files::network_lifecycle::capture(&identity.installation, &identity._enrollment_lock, context, &pure)?;
    let preflight = (|| -> Result<()> {
        journal.check(&identity.installation, &identity._enrollment_lock, context)?;
        check()?;
        let apps = driver.update_apps(identity, &pins, budget.deadline)?;
        check()?;
        journal.state().require_update_apps(context, &apps)?;
        journal.check(&identity.installation, &identity._enrollment_lock, context)
    })();
    preflight.and(journal.close())?;
    check()?;
    let observe=||coordinator_freeze::Manager::observe(&manager,identity.account.uid);
    retirement::perform_retained(identity,global,budget,observe,&manager)?;check()?;
    provider_retirement::perform_retained(identity,global,budget,observe,&manager)?;check()?;
    let relay=retirement_relay::Retained::open_release(identity,global,budget,&manager,&check,boot)?;
    let result=(||->Result<()>{
        loop{
            check()?;
            if retirement::Manager::boot_session(&manager)?!=boot{return Err(refused());}
            let journal=files::network_lifecycle::capture(&identity.installation,&identity._enrollment_lock,context,&pure)?;
            let observed=journal.state().require_retirement_observed(context,boot).is_ok();
            let checked=journal.check(&identity.installation,&identity._enrollment_lock,context);let closed=journal.close();checked?;closed?;check()?;
            if observed{break;}
            if !driver.poll(&relay,&check)?{check()?;std::thread::sleep(std::time::Duration::from_millis(10));}
        }
        // An App observation is history. Require the actual OS registry before
        // sealing, and again after coordinator withdrawal before returning Go data.
        driver.providers_absent(&pins,budget,&check)?;check()?;
        network_coordinator::seal_retirement_retained(identity,global,budget,&observe,&manager)?;check()
    })();
    let closed=relay.close(&check);result?;closed?;check()?;
    if identity.installation.has_entry(files::retirement_relay::NAME)?||identity.installation.has_entry(files::retirement_ownership::NAME)?{return Err(refused());}
    // Do not unpublish the two service plist files here: RuntimeSwap retains
    // and replaces those exact originals. Both jobs have already been retired.
    let stopped=coordinator_freeze::perform_retained(identity,global.reopen()?,budget,&manager)?;
    check()?;driver.providers_absent(&pins,budget,&check)?;check()?;
    retirement::Manager::service_processes_absent(&manager,identity.account.uid,&check)?;
    if retirement::Manager::boot_session(&manager)?!=boot||coordinator_freeze::Manager::loaded(&manager,&pins,budget.deadline)?{return Err(refused());}
    let final_processes=coordinator_freeze::Manager::processes(&manager,&pins,identity.account.uid,budget.deadline,&check)?;
    if [stopped,final_processes].iter().any(|v|*v==[0;32]||*v==[u8::MAX;32]){return Err(refused());}
    check()?;pure()?;Ok(final_processes)
}

#[cfg(target_os="macos")]
pub(super) struct Native<'a>{successor:&'a crate::proxy::macos::processes::RootPeer,external:&'a dyn Fn()->Result<()>,
    budget:BootstrapBudget,continuous:crate::proxy::clock::Cap,wall:std::time::SystemTime}
#[cfg(target_os="macos")]
impl<'a> Native<'a>{
    pub(super) fn new(successor:&'a crate::proxy::macos::processes::RootPeer,external:&'a dyn Fn()->Result<()>,budget:BootstrapBudget)->Result<Self>{
        external()?;budget.check()?;successor.check_owned_child()?;
        let capture=crate::proxy::clock::capture()?.ok_or_else(refused)?;let wall=std::time::SystemTime::now();
        let continuous=capture.cap(budget.remaining()?)?;let value=Self{successor,external,budget,continuous,wall};value.guard()?;Ok(value)
    }
    fn pure(&self)->Result<()>{
        self.budget.check()?;self.continuous.remaining()?;
        let left=std::time::SystemTime::now().duration_since(self.wall).map_err(|_|refused())?;
        if left>=self.budget.limit(){return Err(refused());}Ok(())
    }
    fn boot(&self)->Result<uuid::Uuid>{self.guard()?;let boot=service_start::native_boot_session()?;self.guard()?;Ok(boot)}
}
#[cfg(target_os="macos")]
impl retirement::Manager for Native<'_>{
    fn boot_session(&self)->Result<uuid::Uuid>{self.boot()}
    fn unregister(&self,job:Job,check:&dyn Fn()->Result<()>)->Result<()>{retirement::Manager::unregister(&retirement::Native,job,&||{self.guard()?;check()})}
    fn service_processes_absent(&self,uid:u32,check:&dyn Fn()->Result<()>)->Result<()>{retirement::Manager::service_processes_absent(&retirement::Native,uid,&||{self.guard()?;check()})}
}
#[cfg(target_os="macos")]
impl coordinator_freeze::Manager for Native<'_>{
    fn lease(&self)->Result<()>{self.pure()}
    fn boot_session(&self)->Result<uuid::Uuid>{self.boot()}
    fn observe(&self,uid:u32)->Result<(Account,String)>{self.guard()?;let result=(Account::installed(uid)?,format!("macos|{}",crate::macos::platform_uuid().ok_or_else(refused)?));self.guard()?;Ok(result)}
    fn inspect(&self,expected:&milvago_macos_artifact_identity::ExpectedInstalledBinary)->Result<()>{self.guard()?;service_artifacts::native(expected)?;self.guard()}
    fn loaded(&self,pins:&Pins,deadline:Instant)->Result<bool>{self.guard()?;let loaded=crate::proxy::macos::processes::coordinator_loaded(pins,deadline)?;self.guard()?;Ok(loaded)}
    fn unregister(&self,check:&dyn Fn()->Result<()>)->Result<()>{crate::proxy::install_operation::unregister_network_coordinator(&||{self.guard()?;check()})}
    fn processes(&self,pins:&Pins,uid:u32,deadline:Instant,check:&dyn Fn()->Result<()>)->Result<[u8;32]>{
        crate::proxy::macos::processes::stopped_coordinator_with_successor(pins,self.successor,uid,deadline,&||{self.guard()?;check()})
    }
}
#[cfg(target_os="macos")]
impl Driver for Native<'_>{
    fn update_apps(&self, identity: &Identity, pins: &Pins, deadline: Instant) -> Result<Vec<(u32, uuid::Uuid)>> {
        let app = identity.runtime_binding.installed_application()?;
        let executable = app.path().join("Contents/MacOS/milvago-safari-app");
        crate::proxy::macos::processes::update_apps(pins, &executable, deadline,
            &|| self.guard(), &|uid| local_account::lifecycle_owner(uid, deadline))
    }
    fn guard(&self)->Result<()>{self.pure()?;(self.external)()?;self.successor.check_owned_child()?;self.pure()}
    fn poll(&self,relay:&retirement_relay::Retained<'_>,check:&dyn Fn()->Result<()>)->Result<bool>{relay.poll(self,&||{self.guard()?;check()})}
    fn providers_absent(&self,pins:&Pins,budget:BootstrapBudget,check:&dyn Fn()->Result<()>)->Result<()>{
        self.guard()?;check()?;self.successor.revalidate()?;pins.validate()?;
        let wall=self.wall.checked_add(self.budget.limit()).ok_or_else(refused)?;
        let deadline=milvago_macos_flow_ipc::Deadline::new_continuous(budget.deadline,wall,self.continuous.end()?).map_err(|_|refused())?;
        let identifier=format!("ai.milvago.{}.network-proxy",pins.edition);
        milvago_macos_flow_ipc::system_extension_absent(&identifier,&deadline,&||self.guard().and_then(|_|check()).is_ok()).map_err(|_|refused())?;
        self.successor.revalidate()?;check()?;self.guard()
    }
}
