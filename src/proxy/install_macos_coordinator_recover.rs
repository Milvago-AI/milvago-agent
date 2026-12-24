//! Continue the recorded successor without repeating its predecessor's freeze.
use super::*;
enum Publication{
    Selected(files::network_generation::VerifiedSelection),
    Pending(files::network_generation::PendingPublication),
}
impl Publication{
    fn plan(&self)->&files::network_generation::Plan{match self{Self::Selected(v)=>v.plan(),Self::Pending(v)=>v.plan()}}
    fn check(&self,root:&RootDirectory,global:&RootDirectory)->Result<()>{match self{Self::Selected(v)=>v.check(root),Self::Pending(v)=>v.check(root,global)}}
}

pub(super) fn resume<'a>(source:&Source,global:RootDirectory,budget:BootstrapBudget,manager:&'a impl Manager,
    clock:&'a impl files::discovery_quota::Clock,start:Box<dyn network_job::Manager>,mode:ResumeMode)->Result<network_job::Replacement<'a>>{
    source.check()?;budget.check()?;manager.lease()?;
    let publication=if source.installation.has_entry(files::network_generation::REQUEST)?||source.installation.has_entry(files::network_generation::CURRENT_STAGE)?{
        let value=match mode{
            ResumeMode::Ordinary=>files::network_generation::PendingPublication::capture(&source.installation,&global)?,
            ResumeMode::RepairSelector=>files::network_generation::PendingPublication::capture_repair(&source.installation,&global)?,
        };Publication::Pending(value)
    }else{
        let selected=files::network_generation::VerifiedSelection::open(&source.installation)?;
        if selected.selection_witness().is_none()||matches!(mode,ResumeMode::RepairSelector)&&!selected.repaired(){return Err(refused());}Publication::Selected(selected)
    };
    let plan=publication.plan().clone();let pending=matches!(&publication,Publication::Pending(_));
    // A committed generation already owns these lock files. Their absence is
    // corruption, not authority to recreate a new startup/entry namespace.
    let lock=files::network_job::Lock::acquire_metadata(&source.installation,&||{source.check()?;manager.lease()?;budget.check()})?;
    let entry=files::network_job::Lock::acquire_existing_entry(&source.installation,&||{source.check()?;manager.lease()?;budget.check()})?;
    publication.check(&source.installation,&global)?;
    let evidence=preparation::PreparedEvidence::capture(source)?;
    let observation=ObservationBudget::capture(source)?.with_tls(evidence.tls_budget(source)?);
    let peers=source.runtime_binding.lifecycle_peers()?;
    let context=network_lifecycle::Context::capture(source)?;let pins=network_coordinator::pins(&peers,context)?;
    let public=crate::proxy::runtime::read_client(source.public.directory())?;
    let(team,_,_)=peers.agent().worker_parts();let bundle=Bundle::new(public.digest(),team,source.account.uid,source.account.gid)?;
    let shared=files::service_launchd::reopen(&source.public,&source.installation,&global,service_launchd::stamp(source),evidence.witness(),&bundle)?;
    let expected=files::network_job::Context{installation:context.digest(),release:source.runtime_binding.release_commitment(),
        preparation:evidence.witness(),publication:shared.witnesses(),job:CoordinatorJob::new(&pins)?.commitment(),directory:global.directory().persistent_identity()?};
    if plan.context!=expected||serde_json::to_vec(&plan.pins)?!=serde_json::to_vec(&pins)?{return Err(refused());}
    let mut journal=storage::Journal::reopen_frozen(source,&global,&plan)?;
    let[expected,_]=source.runtime_binding.installed_binaries()?;
    let agent=service_artifacts::HeldAgent::open(source.public.directory(),expected,budget.started)?;
    let boot=manager.boot_session()?;crate::proxy::lifecycle_service::readiness_facts(&pins,boot)?;
    let result=(||->Result<network_job::Replacement<'a>>{
        let original=||->Result<()>{
            manager.lease()?;budget.check()?;observation.check()?;source.check()?;
            retirement::require_active(&source.public,&source.installation)?;
            lock.check_startup(&source.installation)?;entry.check(&source.installation)?;
            shared.check_at(&source.public,&source.installation,&global,&bundle)?;evidence.check(source)?;
            if manager.boot_session()?!=boot||manager.observe(source.account.uid)?!=(source.account,source.machine.clone()){return Err(refused());}
            agent.revalidate(source.public.directory(),|expected|manager.inspect(expected))?;
            source.check()?;retirement::require_active(&source.public,&source.installation)?;
            lock.check_startup(&source.installation)?;entry.check(&source.installation)?;
            shared.check_at(&source.public,&source.installation,&global,&bundle)?;evidence.check(source)?;
            manager.lease()?;budget.check()?;observation.check()
        };
        original()?;
        publication.check(&source.installation,&global)?;
        if pending{absent(source,&global,&journal,&pins,budget,manager,&original)?;publication.check(&source.installation,&global)?;}
        let pure=move||{manager.lease()?;budget.check()?;observation.check()};
        let generation=match publication{
            Publication::Selected(selected)=>files::network_generation::resume_selected(source,&global,selected,&journal,clock,&original,pure)?,
            Publication::Pending(value)=>value.resume(source,&global,&mut journal,clock,&original,pure)?,
        };
        if pending{absent(source,&global,&journal,&pins,budget,manager,&original)?;}
        original()?;generation.check(&source.installation,&global)?;journal.check_frozen_data(&source.installation)?;
        network_job::Replacement::capture(source,&global,&evidence,shared,observation,None,start,lock,generation,journal)
    })();
    let closed=agent.close().and(entry.close()).and(global.close()).and(evidence.close());
    let replacement=result?;closed?;replacement.check()?;Ok(replacement)
}
