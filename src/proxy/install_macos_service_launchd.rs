//! Publish the already prepared fixed jobs without invoking launchctl.
use super::*;
pub(super) fn stamp(source:&Identity)->[u8;32]{
    let release=source.runtime_binding.release_commitment();
    stamp_data(source,release,source.runtime_record.bytes())
}
pub(super) fn stamp_data(source:&Identity,release:[u8;32],runtime:&[u8])->[u8;32]{
    super::super::digest(b"milvago.macos.service-launchd-source.v1",&[&release,runtime,source.provision_record.bytes(),source.state_record.bytes(),
        source.account.user_record.as_bytes(),source.account.group_record.as_bytes(),source.machine.as_bytes()])
}
pub(super) fn prospective_stamp(source:&Identity,future:&runtime::ProspectiveRuntime<'_>)->Result<[u8;32]>{
    let(previous,current)=future.release_pair()?;
    if previous!=source.runtime_binding.release_commitment(){return Err(refused());}
    Ok(stamp_data(source,current,future.bytes()))
}
pub(super) fn origin_stamp(source:&Identity)->[u8;32]{
    super::super::digest(b"milvago.macos.service-launchd-source.v1",&[&source.origin_release(),source.origin_runtime(),source.provision_record.bytes(),source.state_record.bytes(),
        source.account.user_record.as_bytes(),source.account.group_record.as_bytes(),source.machine.as_bytes()])
}
#[cfg(target_os="macos")]
pub(super) fn installed(source:Source,observe:impl FnMut()->Result<(Account,String)>)->Result<()>{
    let global=RootDirectory::open(std::path::Path::new("/Library/LaunchDaemons"),false)?;
    if preparation::has_records(&source)? {
        preparation::publish_jobs(source,global,|inputs|crate::proxy::routing_scope::RoutingScope::installed(inputs)
            .map(|scope|scope.native_tls_hosts()).map_err(|_|refused()),observe,preflight::bound::Native,preflight::bound::Native,service_artifacts::native)
    } else {
        perform(source,global,observe,service_artifacts::native)
    }
}
#[cfg(test)]
pub(super) fn fixture(source:Source,global:RootDirectory,observe:impl FnMut()->Result<(Account,String)>)->Result<()>{perform(source,global,observe,|_|Ok(()))}
#[cfg(test)]
pub(super) fn fixture_inspection(source:Source,global:RootDirectory,observe:impl FnMut()->Result<(Account,String)>,inspect:impl FnMut(&milvago_macos_artifact_identity::ExpectedInstalledBinary)->Result<()>)->Result<()>{perform(source,global,observe,inspect)}
pub(super) fn retained(source:&Source,budget:&ComponentBudget,global:RootDirectory,observe:impl FnMut()->Result<(Account,String)>)->Result<()>{perform_lease(SourceLease::Retained(source,budget),global,observe,service_artifacts::native)}
fn perform(source:Source,global:RootDirectory,observe:impl FnMut()->Result<(Account,String)>,inspect:impl FnMut(&milvago_macos_artifact_identity::ExpectedInstalledBinary)->Result<()>)->Result<()>{perform_lease(SourceLease::Owned(source),global,observe,inspect)}
pub(super) fn perform_lease(source:SourceLease<'_>,global:RootDirectory,observe:impl FnMut()->Result<(Account,String)>,inspect:impl FnMut(&milvago_macos_artifact_identity::ExpectedInstalledBinary)->Result<()>)->Result<()>{
    perform_guarded(source,global,files::service_launchd::Mode::Fresh(None),observe,inspect,preparation::require_legacy)
}
pub(super) fn perform_guarded(source:SourceLease<'_>,global:RootDirectory,mode:files::service_launchd::Mode,observe:impl FnMut()->Result<(Account,String)>,inspect:impl FnMut(&milvago_macos_artifact_identity::ExpectedInstalledBinary)->Result<()>,admit:impl Fn(&Source)->Result<()>)->Result<()>{
    let result=publish_held(&source,&global,mode,observe,inspect,admit,&||source.lease())
        .and_then(|(publication,budget)|{publication.close()?;Ok(budget)});
    let started=source.operation();let a=global.close();let b=source.finish();
    #[cfg(test)]let fault=files::fault(files::Fault::LaunchdAck);
    #[cfg(not(test))]let fault=Ok(());
    let budget=result?;a.and(b).and(fault)?;
    started.check()?;
    budget.check()
}

// The caller retains the original publication through its next phase. A lease
// only constrains this call; it cannot grant access to an arbitrary destination.
pub(super) fn publish_held(source:&Source,global:&RootDirectory,mode:files::service_launchd::Mode,mut observe:impl FnMut()->Result<(Account,String)>,mut inspect:impl FnMut(&milvago_macos_artifact_identity::ExpectedInstalledBinary)->Result<()>,admit:impl Fn(&Source)->Result<()>,lease:&impl Fn()->Result<()>)->Result<(files::service_launchd::Published,tls_policy::Budget)>{
    lease()?;
        source.check()?;admit(source)?;let pins=crate::proxy::runtime::read_client(source.public.directory())?;let(team,_,_)=pins.agent().worker_parts();
        let bundle=crate::proxy::service_jobs::Bundle::new(pins.digest(),team,source.account.uid,source.account.gid)?;
        let original=crate::proxy::service_jobs::verify_bundle(source.public.directory(),&bundle)?;
        let budget=tls_policy::current_budget_at(source.current_state(),source.operation())?;
        let stamp=stamp(&source);
        let mut guard=||->Result<()>{
            lease()?;budget.check()?;source.check()?;admit(source)?;
            if observe()? !=(source.account,source.machine.clone()){return Err(refused());}
            source.check()?;admit(source)?;
            files::service_layout::verify_complete(&source.public,&source.installation,service_layout::stamp(&source),pins.digest(),source.account.uid,source.account.gid)?;
            if crate::proxy::service_jobs::verify_bundle(source.public.directory(),&bundle)?!=original{return Err(refused());}budget.check()
        };
        let artifacts=service_artifacts::Held::open(source.public.directory(),source.runtime_binding.installed_binaries()?,source.operation(),&mut inspect,&mut guard)?;
        let publication=files::service_launchd::publish(&source.public,&source.installation,&global,stamp,&bundle,mode,|full|{
            guard()?;artifacts.check()?;if full{artifacts.revalidate(&mut inspect,&mut guard)?;}guard()?;artifacts.check()
        },&||{lease()?;budget.check()})?;
        artifacts.revalidate(&mut inspect,&mut guard)?;guard()?;artifacts.check()?;
        publication.check_at(&source.public,&source.installation,&global,&bundle)?;
        artifacts.close()?;budget.check()?;lease()?;
        Ok((publication,budget))

}
