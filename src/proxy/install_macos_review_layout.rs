//! Root selects only an existing numeric UID. Both its native account identity
//! and the original enrolled service identity survive every publication guard.
use super::*;
use crate::proxy::review_user;
use milvago_macos_artifact_identity::{ExpectedInstalledReview,InstalledReviewObservation,inspect_installed_review};
pub(super) trait Admission{
    fn check(&self)->Result<()>;
    fn revalidate(&mut self)->Result<()>;
    fn close(self)->Result<()>;
}
impl Admission for InstalledReviewObservation{
    fn check(&self)->Result<()>{self.check().map_err(|_|refused())}
    fn revalidate(&mut self)->Result<()>{self.revalidate().map_err(|_|refused())}
    fn close(self)->Result<()>{self.close().map_err(|_|refused())}
}
pub(super) fn prepare(source:Source,bytes:&[u8],observe:impl FnMut()->Result<(Account,String)>,user:impl FnMut(u32)->Result<review_user::Identity>)->Result<()>{
    perform(source,bytes,observe,user,|expected|{
        let held=inspect_installed_review(expected).map_err(|_|refused())?;
        if !held.matches(expected){let _=held.close();return Err(refused());}Ok(held)
    })
}
#[cfg(test)]
struct NativeStandIn;
#[cfg(test)]
impl Admission for NativeStandIn{fn check(&self)->Result<()>{Ok(())}fn revalidate(&mut self)->Result<()>{Ok(())}fn close(self)->Result<()>{Ok(())}}
#[cfg(test)]
pub(super) fn fixture(source:Source,bytes:&[u8],observe:impl FnMut()->Result<(Account,String)>,user:impl FnMut(u32)->Result<review_user::Identity>)->Result<()>{perform(source,bytes,observe,user,|_|Ok(NativeStandIn))}
pub(super) fn perform<T:Admission>(source:Source,bytes:&[u8],mut observe:impl FnMut()->Result<(Account,String)>,mut user:impl FnMut(u32)->Result<review_user::Identity>,open:impl FnOnce(&ExpectedInstalledReview)->Result<T>)->Result<()>{
    let mut acknowledgement=None;
    let mut retained=None;
    let result=(||->Result<()>{
        source.check()?;let uid=review_user::selection(bytes,source.account.uid)?;let target=user(uid)?;
        if target.uid()!=uid{return Err(refused());}
        let pins=crate::proxy::runtime::read_client(source.public.directory())?;let budget=tls_policy::current_budget_at(source.current_state(),source.operation())?;acknowledgement=Some(budget);
        let release=source.runtime_binding.release_commitment();
        let stamp=super::super::digest(b"milvago.macos.review-layout-source.v2",&[&release,source.runtime_record.bytes(),source.provision_record.bytes(),source.state_record.bytes(),source.account.user_record.as_bytes(),source.account.group_record.as_bytes(),source.machine.as_bytes(),&target.digest()]);
        let expected=source.runtime_binding.installed_review()?;
        let mut guard=||->Result<()>{
            budget.check()?;source.check()?;
            if observe()? !=(source.account,source.machine.clone())||user(uid)?!=target{return Err(refused());}source.check()?;budget.check()
        };
        guard()?;retained=Some(open(&expected)?);let held=retained.as_mut().ok_or_else(refused)?;
        guard()?;held.check()?;
        files::service_layout::prepare_review(&source.public,&source.installation,stamp,pins.digest(),target.uid(),target.gid(),target.digest(),||{guard()?;held.check()})?;
        guard()?;held.check()?;held.revalidate()?;guard()?;held.check()?;budget.check()
    })();
    let artifact_closed=retained.map(Admission::close).transpose().map(|_|());
    let started=source.operation();let closed=source.finish();
    #[cfg(test)]let fault=files::fault(files::Fault::ReviewAck);
    #[cfg(not(test))]let fault=Ok(());
    let time=if let Err(error)=started.check(){Err(error)}else{acknowledgement.map_or(Ok(()),|budget|budget.check())};result.and(artifact_closed).and(closed).and(fault).and(time)
}
#[cfg(target_os="macos")]
pub(super) fn installed(source:Source,bytes:&[u8],observe:impl FnMut()->Result<(Account,String)>)->Result<()>{prepare(source,bytes,observe,|uid|Ok(review_user::observe(uid)?))}
