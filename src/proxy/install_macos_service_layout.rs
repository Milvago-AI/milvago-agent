//! Prepare actual service resources with the enrolled Root source and both
//! native account record identities held through the final acknowledgement.
use super::*;
pub(super) fn stamp(source:&Source)->[u8;32]{
    super::super::digest(b"milvago.macos.service-layout-source.v1",&[source.runtime_record.bytes(),source.provision_record.bytes(),source.state_record.bytes(),
        source.account.user_record.as_bytes(),source.account.group_record.as_bytes(),source.machine.as_bytes()])
}
pub(super) fn prepare(source:Source,observe:impl FnMut()->Result<(Account,String)>)->Result<()>{prepare_lease(SourceLease::Owned(source),observe)}
pub(super) fn retained(source:&Source,budget:&ComponentBudget,observe:impl FnMut()->Result<(Account,String)>)->Result<()>{prepare_lease(SourceLease::Retained(source,budget),observe)}
fn prepare_lease(source:SourceLease<'_>,mut observe:impl FnMut()->Result<(Account,String)>)->Result<()>{
    let mut acknowledgement=None;
    let result=(||->Result<()>{
        source.check()?;let pins=crate::proxy::runtime::read_client(source.public.directory())?;
        let budget=tls_policy::current_budget_at(source.current_state(),source.operation())?;
        acknowledgement=Some(budget);
        let stamp=stamp(&source);
        files::service_layout::prepare(&source.public,&source.installation,stamp,pins.digest(),source.account.uid,source.account.gid,||{
            budget.check()?;source.check()?;
            if observe()? !=(source.account,source.machine.clone()){return Err(refused());}source.check()?;budget.check()
        },&||{source.lease()?;budget.check()})?;budget.check()
    })();
    let started=source.operation();let closed=source.finish();
    #[cfg(test)]let fault=files::fault(files::Fault::LayoutAck);
    #[cfg(not(test))]let fault=Ok(());
    let time=if let Err(error)=started.check(){Err(error)}else{acknowledgement.map_or(Ok(()),|budget|budget.check())};result.and(closed).and(fault).and(time)
}
