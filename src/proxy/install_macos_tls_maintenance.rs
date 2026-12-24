//! Acquire independently verified signed data, then renew through the real
//! installed transaction while retaining the original Root identity and budget.
use super::*;
use files::tls_maintenance as storage;
fn stamp(identity:&Identity,anchor:&[u8])->[u8;32]{super::super::digest(b"milvago.macos.tls-maintenance-source.v1",&[&tls_policy::context(identity,anchor)])}
pub(super) fn reopen(source:&Identity,anchor:&Anchor)->Result<storage::Prepared>{
    anchor.check(source)?;
    storage::prepared(&source.public,&source.installation,stamp(source,anchor.private.bytes()),source.account.uid,source.account.gid,source.origin_version())
}
pub(super) fn prepare_mailbox(
    source:&Source,anchor:&Anchor,fresh:bool,mut observe:impl FnMut()->Result<(Account,String)>,lease:&impl Fn()->Result<()>,
)->Result<storage::Prepared>{
    let check=||{
        lease()?;
        source.check()?;
        anchor.check(source)?;
        lease()
    };
    let mut guard = || {
        check()?;
        if observe()? != (source.account, source.machine.clone()) { return Err(refused()); }
        check()
    };
    check()?;
    let expected = stamp(source, anchor.private.bytes());
    if source.origin_version() != env!("CARGO_PKG_VERSION") {
        if fresh { return Err(refused()); }
        guard()?;
        let retained = reopen(source, anchor)?;
        guard()?;
        return Ok(retained);
    }
    storage::prepare(&source.public, &source.installation, expected, source.account.uid,
        source.account.gid, fresh, guard, lease)
}
pub(super) fn prepare(source:Source,observe:impl FnMut()->Result<(Account,String)>)->Result<()>{
    let mut acknowledgement=None;
    let result=(||->Result<()>{
        source.check()?;let anchor=Anchor::capture(&source)?;
        let budget=tls_policy::current_budget_at(source.current_state(),source.operation())?;acknowledgement=Some(budget);
        let lease=||{phase_lease(&source,None)?;budget.check()};
        let prepared=prepare_mailbox(&source,&anchor,false,observe,&lease);
        prepared.and_then(storage::Prepared::close).and(anchor.close())?;
        lease()
    })();
    let started=source.operation();let closed=source.finish();
    #[cfg(test)]let fault=files::fault(files::Fault::MaintenanceAck);
    #[cfg(not(test))]let fault=Ok(());
    let time=if let Err(error)=started.check(){Err(error)}else{acknowledgement.map_or(Ok(()),|budget|budget.check())};result.and(closed).and(fault).and(time)
}
pub(super) fn perform(identity:Identity,select:impl FnOnce(&super::super::VerifiedInputs)->Result<Vec<String>>,mut observe:impl FnMut()->Result<(Account,String)>)->Result<()>{
    let result=(||->Result<tls_policy::Budget>{
        identity.check()?;let(private,public,_)=tls_policy::anchors(&identity)?;let expected=stamp(&identity,private.bytes());
        let prepared=storage::prepared(&identity.public,&identity.installation,expected,identity.account.uid,identity.account.gid,identity.origin_version())?;
        if observe()? !=(identity.account,identity.machine.clone()){return Err(refused());}
        identity.check()?;private.check(&identity.installation)?;public.check(&identity.public)?;prepared.check(&identity.public,&identity.installation)?;
        let bytes=crate::proxy::tls_policy_mailbox::read(identity.public.directory(),identity.account.gid)?;
        identity.check()?;private.check(&identity.installation)?;public.check(&identity.public)?;prepared.check(&identity.public,&identity.installation)?;
        let a=prepared.close();let b=private.close();let c=public.close();a?;b?;c?;
        // The shared file lock has been released. Existing verification and
        // anti-rollback floors, not the inlet, authorize this data refresh.
        tls_policy::refresh(&identity,&bytes,||{
            if observe()? !=(identity.account,identity.machine.clone()){return Err(refused());}Ok((identity.account,identity.machine.clone()))
        })
    })();
    let budget=match result{Ok(value)=>value,Err(error)=>{let closed=identity.finish();closed?;return Err(error);}};
    budget.check()?;
    // Preserve the exact identity, descriptors, locks and original started time.
    // Only the current signed-policy snapshot is loaded after its publication.
    let source=Source::from_identity(identity)?;
    let renewed=tls_renewal::maintain(source,select,||{budget.check()?;let value=observe()?;budget.check()?;Ok(value)});
    renewed.and(budget.check())
}
#[cfg(target_os="macos")]
pub(super) fn installed(identity:Identity,observe:impl FnMut()->Result<(Account,String)>)->Result<()>{
    let pins=crate::proxy::runtime::read_client(identity.public.directory())?;let(team,_,_)=pins.agent().worker_parts();
    crate::proxy::service_launchd::verify(identity.public.directory(),pins.digest(),team,identity.account.uid,identity.account.gid)?;
    perform(identity,|inputs|crate::proxy::routing_scope::RoutingScope::installed(inputs).map(|scope|scope.native_tls_hosts()).map_err(|_|refused()),observe)
}
