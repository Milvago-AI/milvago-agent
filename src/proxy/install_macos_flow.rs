//! Finish the enrolled service transaction without releasing its original Source.
use super::*;
use crate::proxy::policy::VerifiedInputs;
use preflight::bound::{Inspector, Launcher};

pub(super) fn perform_retained<I: Inspector, L: Launcher>(
    source: &Source, bytes: &[u8], global: RootDirectory,
    mut select: impl FnMut(&VerifiedInputs) -> Result<Vec<String>>,
    mut observe: impl FnMut() -> Result<(Account, String)>,
    mut stages: impl components::Stages,
    mut preflight: impl FnMut() -> (I, L),
    inspect: impl FnMut(&milvago_macos_artifact_identity::ExpectedInstalledBinary) -> Result<()>,
    manager: impl service_start::ServiceManager,
) -> Result<Completed> {
    let result = (|| -> Result<(ObservationBudget, ObservationBudget, Option<ComponentBudget>, network_job::Pending)> {
        let original = ObservationBudget::capture(&source)?;
        let complete = source.public.has_entry(crate::proxy::service_launchd::RECEIPT)?;
        // A final receipt must reopen successfully. Never reinterpret an
        // invalid final as permission to repair or manufacture a replacement.
        let manufacture = if complete { None } else { Some(ComponentBudget::capture(&source)?) };
        let mut observe = || {
            original.check()?;
            if let Some(budget) = manufacture { budget.check()?; }
            let observed = observe()?;
            if observed != (source.account, source.machine.clone()) { return Err(refused()); }
            original.check()?;
            if let Some(budget) = manufacture { budget.check()?; }
            Ok(observed)
        };
        let preparation::Prepared { evidence, tls } = if preparation::has_records(&source)? {
            let evidence = preparation::PreparedEvidence::capture(&source)?;
            evidence.admit_request(&source, bytes, &mut select)?;
            let tls = evidence.tls_budget(&source)?;
            preparation::Prepared { evidence, tls }
        } else {
            if complete { return Err(refused()); }
            let (mut inspector, mut launcher) = preflight();
            preparation::prepare_retained(&source, manufacture.as_ref().ok_or_else(refused)?, bytes,
                &mut select, &mut observe, &mut stages, &mut inspector, &mut launcher)?
        };
        let budget = original.with_tls(tls);
        let manufacture = manufacture.map(|value| value.with_tls(tls));
        let check = || {
            budget.check()?;
            if let Some(budget) = manufacture { budget.check()?; }
            source.check()?; evidence.check(&source)?;
            budget.check()
        };
        preparation::observe_checked(&source, &mut observe, &check)?;
        evidence.durable(&source, &check)?;
        if source.public.has_entry(crate::proxy::service_launchd::RECEIPT)? != complete { return Err(refused()); }
        let pins = crate::proxy::runtime::read_client(source.public.directory())?;
        let (team, _, _) = pins.agent().worker_parts();
        let bundle = crate::proxy::service_jobs::Bundle::new(pins.digest(), team, source.account.uid, source.account.gid)?;
        let (publication, published_tls) = if complete {
            (files::service_launchd::reopen(&source.public, &source.installation, &global,
                service_launchd::stamp(&source), evidence.witness(), &bundle)?, None)
        } else {
            let (mut inspector, mut launcher) = preflight();
            let (publication, current_tls) = preparation::publish_retained(&source,
                manufacture.as_ref().ok_or_else(refused)?, &evidence, &global, &mut select, &mut observe,
                &mut inspector, &mut launcher, inspect)?;
            current_tls.map_or(Ok(()), tls_renewal::Budget::check)?;
            (publication, current_tls)
        };
        // Each observation can shorten the mono cap even for the same material.
        // Carry the publisher's cap into startup and the final checked closes.
        let budget = budget.with_tls(published_tls);
        let manufacture = manufacture.map(|value| value.with_tls(published_tls));
        budget.check()?;
        check()?;
        publication.check_at(&source.public, &source.installation, &global, &bundle)?;
        let (mut inspector, mut launcher) = preflight();
        let manager_root=manager.root_manager(None)?;
        let started = service_start::perform_retained(&source, &global, &evidence, &publication, &budget,
            &mut select, &mut observe, &mut inspector, &mut launcher, &manager, None)?;
        check()?; started.check()?;
        publication.check_at(&source.public, &source.installation, &global, &bundle)?;
        let root_manager=manager_root;
        let root=network_job::Pending::capture(source,&global,&evidence,publication,started,manufacture,root_manager)?;
        evidence.close()?;
        budget.check()?; started.check()?;
        if let Some(budget) = manufacture { budget.check()?; }
        Ok((budget, started, manufacture, root))
    })();
    let closed = stages.close().and(global.close());
    let (budget, started, manufacture, root) = result?;
    closed?;
    let completed=Completed{budget,started,manufacture,root};completed.check()?;Ok(completed)
}
pub(super) struct Completed{budget:ObservationBudget,started:ObservationBudget,manufacture:Option<ComponentBudget>,root:network_job::Pending}
impl Completed{
    #[cfg(test)]
    pub(super) fn expired_initial_for_test(mut self)->Self{
        // Tighten only a cap inherited from the actual enrollment producer.
        let initial=self.budget.initial.as_mut().expect("initial admission must survive full flow");
        initial.documents=initial.documents.elapsed_for_test();self
    }
    #[cfg(test)]
    pub(super) fn expired_initial_release_for_test(mut self)->Self{
        let initial=self.budget.initial.as_mut().expect("initial release admission must survive full flow");
        initial.release=Some(initial.release.expect("initial publication cap must be retained").elapsed_for_test());self
    }
    pub(super) fn check(&self)->Result<()>{self.budget.check()?;self.started.check()?;self.manufacture.map_or(Ok(()),|b|b.check())}
    pub(super) fn finish(self)->Result<()>{self.check()?;self.root.finish()?;self.budget.check()?;self.started.check()?;self.manufacture.map_or(Ok(()),|b|b.check())}
}
pub(super) fn perform<I:Inspector,L:Launcher>(source:Source,bytes:&[u8],global:RootDirectory,
    select:impl FnMut(&VerifiedInputs)->Result<Vec<String>>,observe:impl FnMut()->Result<(Account,String)>,stages:impl components::Stages,
    preflight:impl FnMut()->(I,L),inspect:impl FnMut(&milvago_macos_artifact_identity::ExpectedInstalledBinary)->Result<()>,manager:impl service_start::ServiceManager)->Result<()>{
    let result=perform_retained(&source,bytes,global,select,observe,stages,preflight,inspect,manager);
    let closed=source.finish();let completed=result?;closed?;completed.finish()
}

#[cfg(target_os = "macos")]
pub(super) fn installed_retained(source: &Source, bytes: &[u8], observe: impl FnMut() -> Result<(Account, String)>) -> Result<Completed> {
    let stages = match components::Native::open() {
        Ok(stages) => stages,
        Err(error) => return Err(error),
    };
    let global = match RootDirectory::open(std::path::Path::new(crate::proxy::service_launchd::DIRECTORY), false) {
        Ok(global) => global,
        Err(error) => {components::Stages::close(stages)?;return Err(error);}
    };
    let completed = perform_retained(source, bytes, global,
        |inputs| crate::proxy::routing_scope::RoutingScope::installed(inputs)
            .map(|scope| scope.native_tls_hosts()).map_err(|_| refused()), observe, stages,
        || (preflight::bound::Native, preflight::bound::Native), service_artifacts::native,
        service_start::native_manager())?;
    browser_hosts::publish(source, || completed.check())?;
    Ok(completed)
}

#[cfg(target_os="macos")]
pub(super) fn installed(source:Source,bytes:&[u8],observe:impl FnMut()->Result<(Account,String)>)->Result<()>{
    let result=installed_retained(&source,bytes,observe);let closed=source.finish();let completed=result?;closed?;completed.finish()
}
