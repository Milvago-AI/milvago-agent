//! Fresh five-file Review placement; no job loading or application activation.
use super::*;
use milvago_macos_artifact_identity::{ExpectedInstalledReview,ReviewFile,ReviewSourceObservation,inspect_review_source,inspect_installed_review};
use super::review_layout::Admission;
#[derive(Clone,Copy,PartialEq,Eq)]
pub(super) struct Part{pub(super) bytes:u64,pub(super) sha256:[u8;32]}
#[derive(Clone,Copy,PartialEq,Eq)]
pub(super) enum Boundary{Progress,Publish,Visibility}
pub(super) trait Input{
    fn parts(&self)->[Part;5];
    fn check(&self)->Result<()>;
    fn revalidate(&mut self)->Result<()>;
    fn read(&self,part:ReviewFile,offset:u64,bytes:&mut[u8])->Result<usize>;
    fn close(self)->Result<()>;
}
impl Input for ReviewSourceObservation{
    fn parts(&self)->[Part;5]{std::array::from_fn(|i|Part{bytes:self.parts()[i].bytes(),sha256:*self.parts()[i].sha256()})}
    fn check(&self)->Result<()>{self.check().map_err(|_|refused())}
    fn revalidate(&mut self)->Result<()>{self.revalidate().map_err(|_|refused())}
    fn read(&self,part:ReviewFile,offset:u64,bytes:&mut[u8])->Result<usize>{self.read(part,offset,bytes).map_err(|_|refused())}
    fn close(self)->Result<()>{self.close().map_err(|_|refused())}
}
impl Input for milvago_macos_artifact_identity::ReleaseReviewObservation{
    fn parts(&self)->[Part;5]{std::array::from_fn(|i|Part{bytes:self.parts()[i].bytes(),sha256:*self.parts()[i].sha256()})}
    fn check(&self)->Result<()>{self.check().map_err(|_|refused())}
    fn revalidate(&mut self)->Result<()>{self.revalidate().map_err(|_|refused())}
    fn read(&self,part:ReviewFile,offset:u64,bytes:&mut[u8])->Result<usize>{self.read(part,offset,bytes).map_err(|_|refused())}
    fn close(self)->Result<()>{self.close().map_err(|_|refused())}
}
pub(super) fn install(source:Source,observe:impl FnMut()->Result<(Account,String)>)->Result<()>{install_lease(SourceLease::Owned(source),observe)}
pub(super) fn retained(source:&Source,budget:&ComponentBudget,observe:impl FnMut()->Result<(Account,String)>)->Result<()>{install_lease(SourceLease::Retained(source,budget),observe)}
fn install_lease(source:SourceLease<'_>,observe:impl FnMut()->Result<(Account,String)>)->Result<()>{
    perform_lease(source,observe,|expected|{
        let held=inspect_review_source(expected).map_err(|_|refused())?;if !held.matches(expected){let _=held.close();return Err(refused());}Ok(held)
    },|expected|{
        let held=inspect_installed_review(expected).map_err(|_|refused())?;if !held.matches(expected){let _=held.close();return Err(refused());}Ok(held)
    })
}
pub(super) fn perform<I:Input,O:Admission>(source:Source,observe:impl FnMut()->Result<(Account,String)>,incoming:impl FnOnce(&ExpectedInstalledReview)->Result<I>,installed:impl FnOnce(&ExpectedInstalledReview)->Result<O>)->Result<()>{perform_lease(SourceLease::Owned(source),observe,incoming,installed)}
pub(super) fn perform_lease<I:Input,O:Admission>(source:SourceLease<'_>,mut observe:impl FnMut()->Result<(Account,String)>,incoming:impl FnOnce(&ExpectedInstalledReview)->Result<I>,installed:impl FnOnce(&ExpectedInstalledReview)->Result<O>)->Result<()>{
    let mut acknowledgement=None;let mut input=None;let mut output=None;let mut publication=None;
    let result=(||->Result<()>{
        source.check()?;let release=source.runtime_binding.binary_publication_budget(source.operation())?;let policy=tls_policy::current_budget_at(source.current_state(),source.operation())?;acknowledgement=Some((release,policy));
        let expected=source.runtime_binding.installed_review()?;let mut allowance=libc::rlimit{rlim_cur:0,rlim_max:0};
        if unsafe{libc::getrlimit(libc::RLIMIT_FSIZE,&mut allowance)}!=0||expected.executable_sizes().iter().any(|bytes|*bytes>allowance.rlim_cur){return Err(refused());}
        let stamp=super::super::digest(b"milvago.macos.review-bundle-source.v1",&[&source.runtime_binding.release_commitment(),source.runtime_record.bytes(),source.provision_record.bytes(),source.state_record.bytes(),source.account.user_record.as_bytes(),source.account.group_record.as_bytes(),source.machine.as_bytes()]);
        let mut guard=||->Result<()>{release.check()?;policy.check()?;source.check()?;if observe()? !=(source.account,source.machine.clone()){return Err(refused());}source.check()?;policy.check()?;release.check()};
        guard()?;input=Some(incoming(&expected)?);let incoming=input.as_mut().ok_or_else(refused)?;guard()?;incoming.check()?;
        let parts=incoming.parts();for (index,part)in parts.iter().enumerate(){let minimum=if index==1||index==2{33}else{1};let maximum=if index==0{65536}else if index>=3{2*1024*1024}else{128*1024*1024};
            if part.bytes<minimum||part.bytes>maximum||part.bytes>allowance.rlim_cur||part.sha256==[0;32]{return Err(refused());}}
        for (i,(bytes,sha256))in expected.executable_sizes().into_iter().zip(expected.executable_sha256()).enumerate(){if parts[i+1]!=(Part{bytes,sha256}){return Err(refused());}}
        publication=Some(files::review_bundle::publish(&source.public,&source.installation,stamp,incoming,&parts,source.operation(),&mut guard,|publishing|{
            #[cfg(test)]match publishing{Boundary::Publish=>files::wait_expiry_for_test(files::Fault::ReviewBundleBeforePublishExpiryDelay,source.runtime_binding.release_expiry_for_test())?,Boundary::Visibility=>files::wait_expiry_for_test(files::Fault::ReviewBundleBeforeVisibilityExpiryDelay,source.runtime_binding.release_expiry_for_test())?,Boundary::Progress=>{}}
            let _=publishing;source.lease()?;release.check()?;policy.check()
        })?);
        let published=publication.as_ref().ok_or_else(refused)?;guard()?;incoming.check()?;published.check(&source.public,&source.installation,&parts)?;
        guard()?;incoming.check()?;release.check()?;policy.check()?;
        output=Some(installed(&expected)?);let output=output.as_mut().ok_or_else(refused)?;guard()?;output.check()?;
        release.check()?;policy.check()?;incoming.revalidate()?;guard()?;incoming.check()?;release.check()?;policy.check()?;output.revalidate()?;guard()?;output.check()?;
        published.complete(&source.public,&source.installation,&parts,||{guard()?;incoming.check()?;output.check()})?;
        release.check()?;policy.check()?;incoming.revalidate()?;release.check()?;policy.check()?;output.revalidate()?;guard()?;incoming.check()?;output.check()?;published.check(&source.public,&source.installation,&parts)?;release.check()?;policy.check()
    })();
    let a=output.map(Admission::close).transpose().map(|_|());let b=input.map(Input::close).transpose().map(|_|());let c=publication.map(files::review_bundle::Published::close).transpose().map(|_|());
    let started=source.operation();let d=source.finish();
    #[cfg(test)]let fault=files::fault(files::Fault::ReviewBundleAck);
    #[cfg(not(test))]let fault=Ok(());
    let time=if let Err(error)=started.check(){Err(error)}else{acknowledgement.map_or(Ok(()),|(release,policy)|release.check().and(policy.check()))};result.and(a).and(b).and(c).and(d).and(fault).and(time)
}
