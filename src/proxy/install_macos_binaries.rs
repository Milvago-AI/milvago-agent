//! Fresh authenticated code placement. No process, job or proxy is activated.
use super::*;
pub(super) fn install(source:Source,observe:impl FnMut()->Result<(Account,String)>)->Result<()>{perform(source,observe,binary_source::native,service_artifacts::native)}
#[cfg(test)]
pub(super) fn fixture(source:Source,observe:impl FnMut()->Result<(Account,String)>)->Result<()>{perform(source,observe,|_|Ok(()),|_|Ok(()))}
#[cfg(test)]
pub(super) fn fixture_inspection(source:Source,observe:impl FnMut()->Result<(Account,String)>,incoming:impl FnMut(&milvago_macos_artifact_identity::ExpectedInstalledBinary)->Result<()>,installed:impl FnMut(&milvago_macos_artifact_identity::ExpectedInstalledBinary)->Result<()>)->Result<()>{perform(source,observe,incoming,installed)}
pub(super) fn retained(source:&Source,budget:&ComponentBudget,observe:impl FnMut()->Result<(Account,String)>)->Result<()>{perform_lease(SourceLease::Retained(source,budget),observe,binary_source::native,service_artifacts::native)}
fn perform(source:Source,observe:impl FnMut()->Result<(Account,String)>,incoming:impl FnMut(&milvago_macos_artifact_identity::ExpectedInstalledBinary)->Result<()>,installed:impl FnMut(&milvago_macos_artifact_identity::ExpectedInstalledBinary)->Result<()>)->Result<()>{perform_lease(SourceLease::Owned(source),observe,incoming,installed)}
pub(super) fn perform_lease(source:SourceLease<'_>,mut observe:impl FnMut()->Result<(Account,String)>,mut incoming:impl FnMut(&milvago_macos_artifact_identity::ExpectedInstalledBinary)->Result<()>,mut installed:impl FnMut(&milvago_macos_artifact_identity::ExpectedInstalledBinary)->Result<()>)->Result<()>{
    let mut acknowledgement=None;
    let result=(||->Result<()>{
        source.check()?;let release=source.runtime_binding.binary_publication_budget(source.operation())?;
        let policy=tls_policy::current_budget_at(source.current_state(),source.operation())?;acknowledgement=Some((release,policy));
        let expected=source.runtime_binding.installed_binaries()?;
        let mut limit=libc::rlimit{rlim_cur:0,rlim_max:0};if unsafe{libc::getrlimit(libc::RLIMIT_FSIZE,&mut limit)}!=0||expected.iter().any(|e|e.bytes()>limit.rlim_cur){return Err(refused());}
        let stamp=super::super::digest(b"milvago.macos.service-binaries-source.v1",&[&source.runtime_binding.release_commitment(),source.runtime_record.bytes(),source.provision_record.bytes(),source.state_record.bytes(),source.account.user_record.as_bytes(),source.account.group_record.as_bytes(),source.machine.as_bytes()]);
        let mut guard=||->Result<()>{release.check()?;policy.check()?;source.check()?;if observe()? !=(source.account,source.machine.clone()){return Err(refused());}source.check()?;policy.check()?;release.check()};
        let input=binary_source::Held::open(source.installation.directory(),expected.clone(),source.operation(),&mut incoming,&mut guard)?;
        let published=files::binaries::publish(&source.public,&source.installation,stamp,&input,source.operation(),||{guard()?;input.check()},|publishing|{
            #[cfg(test)]if publishing{files::wait_expiry_for_test(files::Fault::BinariesBeforePublishExpiryDelay,source.runtime_binding.release_expiry_for_test())?;}
            let _=publishing;source.lease()?;release.check()?;policy.check()
        })?;
        let output=service_artifacts::Held::open(source.public.directory(),expected.clone(),source.operation(),&mut installed,&mut guard)?;
        input.revalidate(&mut incoming,&mut guard)?;output.revalidate(&mut installed,&mut guard)?;
        published.complete(&source.public,&source.installation,&expected,||{guard()?;input.check()?;output.check()})?;
        input.revalidate(&mut incoming,&mut guard)?;output.revalidate(&mut installed,&mut guard)?;guard()?;input.check()?;output.check()?;published.check(&source.public,&source.installation,&expected)?;
        let a=output.close();let b=input.close();let c=published.close();a.and(b).and(c)?;release.check()?;policy.check()
    })();
    let started=source.operation();let closed=source.finish();
    #[cfg(test)]let fault=files::fault(files::Fault::BinariesAck);
    #[cfg(not(test))]let fault=Ok(());
    let time=if let Err(error)=started.check(){Err(error)}else{acknowledgement.map_or(Ok(()),|(release,policy)|release.check().and(policy.check()))};result.and(closed).and(fault).and(time)
}
