//! Same-release administrative migration. Pending generations require a
//! separate exact recovery path; they must never trigger a second freeze.
use super::*;
#[path="install_macos_coordinator_recover.rs"]
mod recovery;
#[derive(Clone,Copy)]
pub(super) enum ResumeMode{Ordinary,RepairSelector}

fn absent(identity:&Identity,global:&RootDirectory,journal:&storage::Journal,pins:&Pins,
    budget:BootstrapBudget,manager:&impl Manager,lease:&impl Fn()->Result<()>)->Result<()>{
    lease()?;journal.check_frozen_data(&identity.installation)?;
    if manager.loaded(pins,budget.deadline)?{return Err(refused());}
    lease()?;journal.check_frozen_data(&identity.installation)?;
    manager.processes(pins,identity.account.uid,budget.deadline,&||{
        lease()?;journal.check_frozen_data(&identity.installation)?;global.check()?;lease()
    })?;
    lease()?;journal.check_frozen_data(&identity.installation)?;
    if manager.loaded(pins,budget.deadline)?{return Err(refused());}lease()
}

fn prepare<'a>(source:&Source,global:RootDirectory,budget:BootstrapBudget,manager:&'a impl Manager,
    clock:&'a impl files::discovery_quota::Clock,start:Box<dyn network_job::Manager>,mode:ResumeMode)->Result<network_job::Replacement<'a>>{
    source.check()?;budget.check()?;manager.lease()?;
    // This guard precedes journal creation, stop and quota recovery. A retry
    // must not retire the successor selected by an interrupted invocation.
    if files::network_generation::namespace_present(&source.installation)?{
        return recovery::resume(source,global,budget,manager,clock,start,mode);
    }
    if matches!(mode,ResumeMode::RepairSelector){return Err(refused());}
    let evidence=preparation::PreparedEvidence::capture(source)?;
    let observation=ObservationBudget::capture(source)?.with_tls(evidence.tls_budget(source)?);
    let mut pending=Pending::capture(source,global,budget,manager,CaptureMode::LegacyMigration)?;
    let shared=files::service_launchd::reopen(&source.public,&source.installation,&pending.global,
        service_launchd::stamp(source),evidence.witness(),&pending.bundle)?;
    if shared.witnesses()!=pending.publication.witnesses()||pending.prepared.witness()!=evidence.witness(){return Err(refused());}
    source.check()?;evidence.check(source)?;observation.check()?;
    pending.run()?;pending.check()?;
    let plan=pending.journal.generation_plan(source,&pending.global)?;
    let Pending{identity:_,global,lock,entry,prepared,publication,bundle,agent,mut journal,pins,boot,..}=pending;
    let result=(||->Result<network_job::Replacement<'a>>{
        let original=||->Result<()>{
            manager.lease()?;budget.check()?;observation.check()?;source.check()?;
            lock.check_startup(&source.installation)?;entry.check(&source.installation)?;
            prepared.check_bytes(&source.installation)?;publication.check(&source.public,&source.installation,&global,&bundle)?;
            shared.check_at(&source.public,&source.installation,&global,&bundle)?;evidence.check(source)?;
            if manager.boot_session()?!=boot||manager.observe(source.account.uid)?!=(source.account,source.machine.clone()){return Err(refused());}
            agent.revalidate(source.public.directory(),|expected|manager.inspect(expected))?;
            source.check()?;lock.check_startup(&source.installation)?;entry.check(&source.installation)?;
            prepared.check_bytes(&source.installation)?;publication.check(&source.public,&source.installation,&global,&bundle)?;
            shared.check_at(&source.public,&source.installation,&global,&bundle)?;evidence.check(source)?;
            manager.lease()?;budget.check()?;observation.check()
        };
        absent(source,&global,&journal,&pins,budget,manager,&original)?;
        let generation=files::network_generation::publish_successor(source,&global,&mut journal,plan,clock,&original,
            move||{manager.lease()?;budget.check()?;observation.check()})?;
        absent(source,&global,&journal,&pins,budget,manager,&original)?;generation.check(&source.installation,&global)?;
        network_job::Replacement::capture(source,&global,&evidence,shared,observation,None,start,lock,generation,journal)
    })();
    let closed=agent.close().and(publication.close()).and(prepared.close()).and(entry.close()).and(global.close()).and(evidence.close());
    let replacement=result?;closed?;replacement.check()?;Ok(replacement)
}

pub(in crate::proxy::policy::installation) fn migrate(source:Source,global:RootDirectory,budget:BootstrapBudget,
    manager:&impl Manager,clock:&impl files::discovery_quota::Clock,start:Box<dyn network_job::Manager>)->Result<()>{
    finish(source,global,budget,manager,clock,start,ResumeMode::Ordinary)
}
pub(in crate::proxy::policy::installation) fn repair(source:Source,global:RootDirectory,budget:BootstrapBudget,
    manager:&impl Manager,clock:&impl files::discovery_quota::Clock,start:Box<dyn network_job::Manager>)->Result<()>{
    finish(source,global,budget,manager,clock,start,ResumeMode::RepairSelector)
}
fn finish(source:Source,global:RootDirectory,budget:BootstrapBudget,manager:&impl Manager,
    clock:&impl files::discovery_quota::Clock,start:Box<dyn network_job::Manager>,mode:ResumeMode)->Result<()>{
    let prepared=prepare(&source,global,budget,manager,clock,start,mode);
    // The new daemon must acquire both Identity locks and the entry lock.
    // Replacement owns the startup lock and original proofs across this cut.
    let closed=source.finish();let replacement=prepared?;closed?;replacement.check()?;replacement.finish()
}

#[cfg(target_os="macos")]
pub(in crate::proxy::policy::installation) fn installed_migrate()->Result<()>{
    installed(ResumeMode::Ordinary)
}
#[cfg(target_os="macos")]
pub(in crate::proxy::policy::installation) fn installed_repair()->Result<()>{
    installed(ResumeMode::RepairSelector)
}
#[cfg(target_os="macos")]
fn installed(mode:ResumeMode)->Result<()>{
    use super::super::service_start::ServiceManager as _;
    let capture=crate::proxy::clock::capture()?.ok_or_else(refused)?;let wall=std::time::SystemTime::now();
    let budget=BootstrapBudget::capture(std::time::Duration::from_secs(30))?;
    let manager=Native{continuous:capture.cap(std::time::Duration::from_secs(30))?,wall};manager.lease()?;
    if unsafe{libc::getuid()}!=0||unsafe{libc::geteuid()}!=0{return Err(refused());}
    let path=std::path::Path::new("/Library/Application Support/Milvago").join(crate::extension_update::EDITION);
    let public=RootDirectory::open(&path,false)?;let installation=RootDirectory::open(&path.join("installation"),true)?;
    let uid=crate::proxy::runtime::read_client(public.directory())?.service_uid();let(account,machine)=manager.observe(uid)?;
    let identity=Identity::load_inner(public,installation,RootDirectory::open(&path.join("installation/registration"),true)?,account,machine,None,Some(budget))?;
    let source=Source::from_identity(identity)?;
    let global=RootDirectory::open(std::path::Path::new(crate::proxy::service_launchd::DIRECTORY),false)?;
    finish(source,global,budget,&manager,&files::discovery_quota::NativeClock,service_start::native_manager().root_manager(None)?,mode)
}
