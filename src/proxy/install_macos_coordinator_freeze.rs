//! Root-only migration prerequisite. No Provider, account or trust cleanup.
use super::*;
use crate::proxy::{lifecycle_service::Pins,service_jobs::{Bundle,CoordinatorJob}};
use files::coordinator_freeze as storage;
#[path="install_macos_coordinator_migrate.rs"]
mod migration;
#[cfg_attr(target_os = "macos", allow(unused_imports))]
pub(super) use migration::{migrate,repair};
#[cfg(target_os="macos")]
pub(super) use migration::{installed_migrate,installed_repair};
pub(super) trait Manager{
    /// Pure clock checks only; no host, signature or filesystem callbacks.
    fn lease(&self)->Result<()>;
    fn boot_session(&self)->Result<uuid::Uuid>;
    fn observe(&self,uid:u32)->Result<(Account,String)>;
    fn inspect(&self,expected:&milvago_macos_artifact_identity::ExpectedInstalledBinary)->Result<()>;
    fn loaded(&self,pins:&Pins,deadline:Instant)->Result<bool>;
    fn unregister(&self,check:&dyn Fn()->Result<()>)->Result<()>;
    fn processes(&self,pins:&Pins,uid:u32,deadline:Instant,check:&dyn Fn()->Result<()>)->Result<[u8;32]>;
}
#[derive(Clone,Copy,PartialEq,Eq)]
enum CaptureMode{Freeze,ReconcileQuota,LegacyMigration}
struct Pending<'a,M:Manager>{
    identity:&'a Identity,global:RootDirectory,lock:files::network_job::Lock,entry:files::network_job::Lock,prepared:Record,
    publication:files::service_launchd::Origin,bundle:Bundle,agent:service_artifacts::HeldAgent,
    journal:storage::Journal,pins:Pins,boot:uuid::Uuid,budget:BootstrapBudget,manager:&'a M,
}
impl<'a,M:Manager> Pending<'a,M>{
    fn capture(identity:&'a Identity,global:RootDirectory,budget:BootstrapBudget,manager:&'a M,mode:CaptureMode)->Result<Self>{
        manager.lease()?;budget.check()?;identity.check()?;
        if mode==CaptureMode::LegacyMigration&&files::network_generation::namespace_present(&identity.installation)?{return Err(refused());}
        if mode==CaptureMode::ReconcileQuota{storage::require_recovery_candidate(&identity.installation)?;}
        let lock=files::network_job::Lock::acquire(&identity.installation,&||{manager.lease()?;budget.check()?;identity.check()})?;
        let entry=files::network_job::Lock::acquire_entry(&identity.installation,&||{manager.lease()?;budget.check()?;identity.check()})?;
        let peers=identity.runtime_binding.lifecycle_peers()?;let context=network_lifecycle::Context::capture(&identity)?;
        let pins=network_coordinator::pins(&peers,context)?;
        let public=crate::proxy::runtime::read_client(identity.public.directory())?;
        let prepared=identity.installation.record_exact("installation-preparation.complete.json",16384,0o600)?;
        let(team,_,_)=peers.agent().worker_parts();let bundle=Bundle::new(public.digest(),team,identity.account.uid,identity.account.gid)?;
        let publication=files::service_launchd::reopen_origin(&identity.public,&identity.installation,&global,service_launchd::stamp(&identity),prepared.witness(),&bundle)?;
        let[expected,_]=identity.runtime_binding.installed_binaries()?;
        let agent=service_artifacts::HeldAgent::open(identity.public.directory(),expected,budget.started)?;
        let boot=manager.boot_session()?;crate::proxy::lifecycle_service::readiness_facts(&pins,boot)?;
        let original=||->Result<()>{
            manager.lease()?;budget.check()?;identity.check()?;lock.check(&identity.installation)?;
            if mode==CaptureMode::LegacyMigration&&files::network_generation::namespace_present(&identity.installation)?{return Err(refused());}
            prepared.check_bytes(&identity.installation)?;publication.check(&identity.public,&identity.installation,&global,&bundle)?;
            if manager.boot_session()?!=boot||manager.observe(identity.account.uid)?!=(identity.account,identity.machine.clone()){return Err(refused());}
            agent.revalidate(identity.public.directory(),|expected|manager.inspect(expected))?;
            identity.check()?;lock.check(&identity.installation)?;entry.check(&identity.installation)?;
            prepared.check_bytes(&identity.installation)?;publication.check(&identity.public,&identity.installation,&global,&bundle)?;
            if mode==CaptureMode::LegacyMigration&&files::network_generation::namespace_present(&identity.installation)?{return Err(refused());}
            manager.lease()?;budget.check()
        };
        original()?;let job=CoordinatorJob::new(&pins)?;
        let expected=files::network_job::Context{installation:context.digest(),release:identity.runtime_binding.release_commitment(),preparation:prepared.witness(),
            publication:publication.witnesses(),job:job.commitment(),directory:global.directory().persistent_identity()?};
        let seed=files::discovery_quota::Seed::capture(&identity)?;
        let origin=storage::Origin::open(&identity.installation,&global,expected,&pins,&seed)?;
        let journal=storage::Journal::begin(&identity.installation,&global,origin,&original)?;
        if mode==CaptureMode::ReconcileQuota{journal.require_observed(&identity.installation,&global)?;}
        original()?;
        let value=Self{identity,global,lock,entry,prepared,publication,bundle,agent,journal,pins,boot,budget,manager};value.check()?;Ok(value)
    }
    fn original(&self)->Result<()>{
        self.manager.lease()?;self.budget.check()?;let i=&self.identity;i.check()?;self.lock.check(&i.installation)?;self.entry.check(&i.installation)?;
        self.prepared.check_bytes(&i.installation)?;self.publication.check(&i.public,&i.installation,&self.global,&self.bundle)?;
        if self.manager.boot_session()?!=self.boot||self.manager.observe(i.account.uid)?!=(i.account,i.machine.clone()){return Err(refused());}
        self.agent.revalidate(i.public.directory(),|expected|self.manager.inspect(expected))?;
        i.check()?;self.lock.check(&i.installation)?;self.entry.check(&i.installation)?;
        self.prepared.check_bytes(&i.installation)?;self.publication.check(&i.public,&i.installation,&self.global,&self.bundle)?;
        self.manager.lease()?;self.budget.check()
    }
    fn check(&self)->Result<()>{self.original()?;self.journal.check(&self.identity.installation,&self.global)?;self.budget.check()}
    fn files(&self)->Result<()>{
        let i=&self.identity;self.budget.check()?;i.check()?;self.lock.check(&i.installation)?;self.entry.check(&i.installation)?;
        self.prepared.check_bytes(&i.installation)?;self.publication.check(&i.public,&i.installation,&self.global,&self.bundle)?;
        self.journal.check(&i.installation,&self.global)?;self.budget.check()
    }
    fn loaded(&self)->Result<bool>{
        self.check()?;let value=self.manager.loaded(&self.pins,self.budget.deadline)?;self.check()?;Ok(value)
    }
    fn run(&mut self)->Result<[u8;32]>{
        self.check()?;
        // Hold both Store locks while withdrawing and stopping. An old worker
        // may not know the fence; its continued existence forbids completion.
        let i=&self.identity;let global=&self.global;let manager=self.manager;let budget=self.budget;
        let original=||->Result<()>{
            manager.lease()?;budget.check()?;i.check()?;self.lock.check(&i.installation)?;self.entry.check(&i.installation)?;
            self.prepared.check_bytes(&i.installation)?;self.publication.check(&i.public,&i.installation,global,&self.bundle)?;
            if manager.boot_session()?!=self.boot||manager.observe(i.account.uid)?!=(i.account,i.machine.clone()){return Err(refused());}
            self.agent.revalidate(i.public.directory(),|expected|manager.inspect(expected))?;i.check()?;
            self.lock.check(&i.installation)?;self.entry.check(&i.installation)?;
            self.prepared.check_bytes(&i.installation)?;self.publication.check(&i.public,&i.installation,global,&self.bundle)?;
            manager.lease()?;budget.check()
        };
        self.journal.withdraw(&i.installation,global,&original,&||{manager.lease()?;budget.check()})?;
        let loaded={self.journal.check(&i.installation,global)?;let value=manager.loaded(&self.pins,budget.deadline)?;original()?;self.journal.check(&i.installation,global)?;value};
        if loaded&&self.journal.intend_stop(&i.installation,global,self.boot,&original)?{
            manager.unregister(&||{original()?;self.journal.check(&i.installation,global)})?;
            original()?;self.journal.check(&i.installation,global)?;
            self.journal.accepted(&i.installation,global,&original)?;
        }
        // A prior intent is never replayed. Its only recovery is fresh positive
        // absence evidence; a live job remains pending and consumes this budget.
        while self.loaded()?{std::thread::sleep(std::time::Duration::from_millis(50));}
        let processes=manager.processes(&self.pins,i.account.uid,budget.deadline,&||self.check())?;
        self.check()?;if self.loaded()?{return Err(refused());}
        self.journal.observed(&i.installation,global,self.boot,processes,&original)?;
        self.check()?;if self.loaded()?{return Err(refused());}
        let final_processes=manager.processes(&self.pins,i.account.uid,budget.deadline,&||self.check())?;
        self.check()?;if self.loaded()?{return Err(refused());}Ok(final_processes)
    }
    fn finish(mut self)->Result<[u8;32]>{
        let result=self.run();let checked=self.check();
        let manager=self.manager;let budget=self.budget;let closed=self.close();
        let value=result?;checked?;closed?;manager.lease()?;budget.check()?;Ok(value)
    }
    fn reconcile(mut self,clock:&impl files::discovery_quota::Clock)->Result<storage::QuotaRecovery>{
        let result=(||->Result<storage::QuotaRecovery>{
            // Re-read the job and real processes before touching a quota. A
            // persisted observation record alone never grants this operation.
            self.run()?;
            let value=self.journal.reconcile_quota(&self.identity,&self.global,clock,&||self.check(),&||{self.manager.lease()?;self.budget.check()})?;
            let retained=||{self.check()?;value.check(&self.identity.installation)};
            retained()?;if self.loaded()?{return Err(refused());}retained()?;
            self.manager.processes(&self.pins,self.identity.account.uid,self.budget.deadline,&retained)?;
            retained()?;if self.loaded()?{return Err(refused());}retained()?;
            value.finish(&self.identity.installation)
        })();
        let checked=self.files();let manager=self.manager;let budget=self.budget;let closed=self.close();
        let value=result?;checked?;closed?;manager.lease()?;budget.check()?;Ok(value)
    }
    fn close(self)->Result<()>{
        self.journal.close().and(self.agent.close()).and(self.publication.close()).and(self.prepared.close())
            .and(self.entry.close()).and(self.lock.close()).and(self.global.close())
    }
}
pub(super) fn perform_retained(identity:&Identity,global:RootDirectory,budget:BootstrapBudget,manager:&impl Manager)->Result<[u8;32]>{
    let result=Pending::capture(identity,global,budget,manager,CaptureMode::Freeze).and_then(|pending|pending.finish());
    let checked=identity.check();let value=result?;checked?;manager.lease()?;identity.check()?;manager.lease()?;identity.operation().check()?;budget.check()?;Ok(value)
}
pub(super) fn perform(identity:Identity,global:RootDirectory,budget:BootstrapBudget,manager:&impl Manager)->Result<[u8;32]>{
    let result=perform_retained(&identity,global,budget,manager);
    let closed=identity.finish();let value=result?;closed?;manager.lease()?;budget.check()?;Ok(value)
}
pub(super) fn reconcile_retained(identity:&Identity,global:RootDirectory,budget:BootstrapBudget,manager:&impl Manager,clock:&impl files::discovery_quota::Clock)->Result<storage::QuotaRecovery>{
    let result=Pending::capture(identity,global,budget,manager,CaptureMode::ReconcileQuota).and_then(|pending|pending.reconcile(clock));
    let checked=identity.check();let value=result?;checked?;manager.lease()?;identity.check()?;manager.lease()?;identity.operation().check()?;budget.check()?;Ok(value)
}
pub(super) fn reconcile(identity:Identity,global:RootDirectory,budget:BootstrapBudget,manager:&impl Manager,clock:&impl files::discovery_quota::Clock)->Result<storage::QuotaRecovery>{
    let result=reconcile_retained(&identity,global,budget,manager,clock);
    let closed=identity.finish();let value=result?;closed?;manager.lease()?;budget.check()?;Ok(value)
}

pub(super) fn startup<T>(root:RootDirectory,budget:BootstrapBudget,run:impl FnOnce(&dyn Fn()->Result<()>)->Result<T>)->Result<T>{
    let lock=files::network_job::Lock::acquire_entry(&root,&||budget.check())?;
    let gate=storage::Unfrozen::capture(&root)?;
    let check=||->Result<()>{budget.check()?;lock.check(&root)?;gate.check()};
    let result:Result<T>=(||{check()?;let value=run(&check)?;check()?;Ok(value)})();
    let closed=lock.close().and(root.close()).and(gate.check()).and(gate.close());let value=result?;closed?;budget.check()?;Ok(value)
}
#[cfg(target_os="macos")]
pub(super) fn admit_startup<T>(run:impl FnOnce(&dyn Fn()->Result<()>)->Result<T>)->Result<T>{
    if unsafe{libc::getuid()}!=0||unsafe{libc::geteuid()}!=0{return Err(refused());}
    let budget=BootstrapBudget::capture(std::time::Duration::from_secs(30))?;
    let path=std::path::Path::new("/Library/Application Support/Milvago").join(crate::extension_update::EDITION).join("installation");
    startup(RootDirectory::open(&path,true)?,budget,run)
}

#[cfg(target_os="macos")]
struct Native{continuous:crate::proxy::clock::Cap,wall:std::time::SystemTime}
#[cfg(target_os="macos")]
impl Manager for Native{
    fn lease(&self)->Result<()>{self.continuous.remaining()?;retired_processes::wall_lease(self.wall,std::time::SystemTime::now())}
    fn boot_session(&self)->Result<uuid::Uuid>{service_start::native_boot_session()}
    fn observe(&self,uid:u32)->Result<(Account,String)>{self.lease()?;Ok((Account::installed(uid)?,format!("macos|{}",crate::macos::platform_uuid().ok_or_else(refused)?)))}
    fn inspect(&self,expected:&milvago_macos_artifact_identity::ExpectedInstalledBinary)->Result<()>{self.lease()?;service_artifacts::native(expected)}
    fn loaded(&self,pins:&Pins,deadline:Instant)->Result<bool>{self.lease()?;let value=crate::proxy::macos::processes::coordinator_loaded(pins,deadline)?;self.lease()?;Ok(value)}
    fn unregister(&self,check:&dyn Fn()->Result<()>)->Result<()>{crate::proxy::install_operation::unregister_network_coordinator(&||{self.lease()?;check()})}
    fn processes(&self,pins:&Pins,uid:u32,deadline:Instant,check:&dyn Fn()->Result<()>)->Result<[u8;32]>{
        crate::proxy::macos::processes::stopped_coordinator(pins,uid,deadline,&||{self.lease()?;check()})
    }
}
#[cfg(target_os="macos")]
pub(super) fn installed()->Result<()>{
    installed_operation(false)
}
#[cfg(target_os="macos")]
pub(super) fn installed_reconcile()->Result<()>{
    installed_operation(true)
}
#[cfg(target_os="macos")]
fn installed_operation(recovering:bool)->Result<()>{
    let capture=crate::proxy::clock::capture()?.ok_or_else(refused)?;let wall=std::time::SystemTime::now();
    let budget=BootstrapBudget::capture(std::time::Duration::from_secs(30))?;
    let manager=Native{continuous:capture.cap(std::time::Duration::from_secs(30))?,wall};manager.lease()?;
    if unsafe{libc::getuid()}!=0||unsafe{libc::geteuid()}!=0{return Err(refused());}
    let path=std::path::Path::new("/Library/Application Support/Milvago").join(crate::extension_update::EDITION);
    let public=RootDirectory::open(&path,false)?;let uid=crate::proxy::runtime::read_client(public.directory())?.service_uid();
    let(account,machine)=manager.observe(uid)?;
    let identity=Identity::load_inner(public,RootDirectory::open(&path.join("installation"),true)?,RootDirectory::open(&path.join("installation/registration"),true)?,account,machine,None,Some(budget))?;
    let global=RootDirectory::open(std::path::Path::new(crate::proxy::service_launchd::DIRECTORY),false)?;
    if recovering{reconcile(identity,global,budget,&manager,&files::discovery_quota::NativeClock).map(|_|())}
    else{perform(identity,global,budget,&manager).map(|_|())}
}
