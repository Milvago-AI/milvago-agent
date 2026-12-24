//! Prepare immutable job data under the edition directory, never launchd's
//! discovery directories. Loading jobs needs the complete installer lifecycle.
use super::*;
pub(super) fn prepare(source:Source,observe:impl FnMut()->Result<(Account,String)>)->Result<()>{prepare_inner(source,observe,service_artifacts::native)}
#[cfg(test)]
pub(super) fn prepare_fixture(source:Source,observe:impl FnMut()->Result<(Account,String)>)->Result<()>{prepare_inner(source,observe,|_|Ok(()))}
#[cfg(test)]
pub(super) fn prepare_fixture_with_inspection(source:Source,observe:impl FnMut()->Result<(Account,String)>,inspect:impl FnMut(&milvago_macos_artifact_identity::ExpectedInstalledBinary)->Result<()>)->Result<()>{prepare_inner(source,observe,inspect)}
pub(super) fn retained(source:&Source,budget:&ComponentBudget,observe:impl FnMut()->Result<(Account,String)>)->Result<()>{prepare_lease(SourceLease::Retained(source,budget),observe,service_artifacts::native)}
fn prepare_inner(source:Source,observe:impl FnMut()->Result<(Account,String)>,inspect:impl FnMut(&milvago_macos_artifact_identity::ExpectedInstalledBinary)->Result<()>)->Result<()>{prepare_lease(SourceLease::Owned(source),observe,inspect)}
pub(super) fn prepare_lease(source:SourceLease<'_>,mut observe:impl FnMut()->Result<(Account,String)>,mut inspect:impl FnMut(&milvago_macos_artifact_identity::ExpectedInstalledBinary)->Result<()>)->Result<()>{
    let mut acknowledgement=None;
    let result=(||->Result<()>{
        source.check()?;let pins=crate::proxy::runtime::read_client(source.public.directory())?;
        let(team,_,_)=pins.agent().worker_parts();let bundle=crate::proxy::service_jobs::Bundle::new(pins.digest(),team,source.account.uid,source.account.gid)?;
        let budget=tls_policy::current_budget_at(source.current_state(),source.operation())?;acknowledgement=Some(budget);
        let release=source.runtime_binding.release_commitment();
        let stamp=super::super::digest(b"milvago.macos.service-jobs-source.v2",&[&release,source.runtime_record.bytes(),source.provision_record.bytes(),source.state_record.bytes(),
            source.account.user_record.as_bytes(),source.account.group_record.as_bytes(),source.machine.as_bytes()]);
        let mut guard=||->Result<()>{
            budget.check()?;source.check()?;
            if observe()? !=(source.account,source.machine.clone()){return Err(refused());}source.check()?;budget.check()
        };
        let artifacts=service_artifacts::Held::open(source.public.directory(),source.runtime_binding.installed_binaries()?,source.operation(),&mut inspect,&mut guard)?;
        let publication=files::service_jobs::publish_leased(&source.public,&source.installation,stamp,&bundle,||{guard()?;artifacts.check()},&||{source.lease()?;budget.check()})?;
        artifacts.revalidate(&mut inspect,&mut guard)?;guard()?;artifacts.check()?;
        if crate::proxy::service_jobs::verify_bundle(source.public.directory(),&bundle)?!=*publication.value(){return Err(refused());}
        publication.check(&source.installation)?;let a=artifacts.close();let b=publication.close();a.and(b)?;budget.check()
    })();
    let started=source.operation();let closed=source.finish();
    #[cfg(test)]let fault=files::fault(files::Fault::JobsAck);
    #[cfg(not(test))]let fault=Ok(());
    let time=if let Err(error)=started.check(){Err(error)}else{acknowledgement.map_or(Ok(()),|budget|budget.check())};result.and(closed).and(fault).and(time)
}
