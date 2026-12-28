//! Fresh complete application placement. No service loading or OS approval.
use super::*;
use super::review_layout::Admission;
use milvago_macos_artifact_identity::{APPLICATION_FILES,APPLICATION_EXECUTABLES,APPLICATION_RESOURCES,ExpectedInstalledApplication,ApplicationFile,ApplicationSourceObservation,StagedApplicationObservation,InstalledApplicationObservation,inspect_application_source,inspect_staged_application,inspect_installed_application};
#[derive(Clone,Copy,PartialEq,Eq,serde::Serialize)]
pub(super) struct Part{pub(super) bytes:u64,pub(super) sha256:[u8;32]}
#[derive(Clone,Copy,PartialEq,Eq)]
pub(super) enum Boundary{Progress,Publish,Visibility,Seal}
pub(super) trait Input{
    fn parts(&self)->[Part;APPLICATION_FILES];
    fn check(&self)->Result<()>;
    fn revalidate(&mut self)->Result<()>;
    fn read(&self,part:ApplicationFile,offset:u64,bytes:&mut[u8])->Result<usize>;
    fn close(self)->Result<()>;
}
impl Input for ApplicationSourceObservation{
    fn parts(&self)->[Part;APPLICATION_FILES]{std::array::from_fn(|i|Part{bytes:self.parts()[i].bytes(),sha256:*self.parts()[i].sha256()})}
    fn check(&self)->Result<()>{self.check().map_err(|_|refused())}
    fn revalidate(&mut self)->Result<()>{self.revalidate().map_err(|_|refused())}
    fn read(&self,part:ApplicationFile,offset:u64,bytes:&mut[u8])->Result<usize>{self.read(part,offset,bytes).map_err(|_|refused())}
    fn close(self)->Result<()>{self.close().map_err(|_|refused())}
}
impl Input for milvago_macos_artifact_identity::ReleaseApplicationObservation{
    fn parts(&self)->[Part;APPLICATION_FILES]{std::array::from_fn(|i|Part{bytes:self.parts()[i].bytes(),sha256:*self.parts()[i].sha256()})}
    fn check(&self)->Result<()>{self.check().map_err(|_|refused())}
    fn revalidate(&mut self)->Result<()>{self.revalidate().map_err(|_|refused())}
    fn read(&self,part:ApplicationFile,offset:u64,bytes:&mut[u8])->Result<usize>{self.read(part,offset,bytes).map_err(|_|refused())}
    fn close(self)->Result<()>{self.close().map_err(|_|refused())}
}
impl Admission for StagedApplicationObservation{
    fn check(&self)->Result<()>{self.check().map_err(|_|refused())}
    fn revalidate(&mut self)->Result<()>{self.revalidate().map_err(|_|refused())}
    fn close(self)->Result<()>{self.close().map_err(|_|refused())}
}
impl Admission for InstalledApplicationObservation{
    fn check(&self)->Result<()>{self.check().map_err(|_|refused())}
    fn revalidate(&mut self)->Result<()>{self.revalidate().map_err(|_|refused())}
    fn close(self)->Result<()>{self.close().map_err(|_|refused())}
}
pub(super) fn install(source:Source,observe:impl FnMut()->Result<(Account,String)>)->Result<()>{install_lease(SourceLease::Owned(source),observe)}
pub(super) fn retained(source:&Source,budget:&ComponentBudget,observe:impl FnMut()->Result<(Account,String)>)->Result<()>{install_lease(SourceLease::Retained(source,budget),observe)}
fn install_lease(source:SourceLease<'_>,observe:impl FnMut()->Result<(Account,String)>)->Result<()>{
    let parent=files::application_bundle::Applications::installed()?;
    perform_lease(source,observe,parent,|e|{let h=inspect_application_source(e).map_err(|_|refused())?;if !h.matches(e){let _=h.close();return Err(refused());}Ok(h)},
        |e|{let h=inspect_staged_application(e).map_err(|_|refused())?;if !h.matches(e){let _=h.close();return Err(refused());}Ok(h)},
        |e|{let h=inspect_installed_application(e).map_err(|_|refused())?;if !h.matches(e){let _=h.close();return Err(refused());}Ok(h)})
}
pub(super) fn perform<I:Input,S:Admission,O:Admission>(source:Source,observe:impl FnMut()->Result<(Account,String)>,parent:files::application_bundle::Applications,incoming:impl FnOnce(&ExpectedInstalledApplication)->Result<I>,staged:impl FnMut(&ExpectedInstalledApplication)->Result<S>,installed:impl FnOnce(&ExpectedInstalledApplication)->Result<O>)->Result<()>{perform_lease(SourceLease::Owned(source),observe,parent,incoming,staged,installed)}
pub(super) fn perform_lease<I:Input,S:Admission,O:Admission>(source:SourceLease<'_>,mut observe:impl FnMut()->Result<(Account,String)>,parent:files::application_bundle::Applications,
    incoming:impl FnOnce(&ExpectedInstalledApplication)->Result<I>,mut staged:impl FnMut(&ExpectedInstalledApplication)->Result<S>,installed:impl FnOnce(&ExpectedInstalledApplication)->Result<O>)->Result<()>{
    let mut acknowledgement=None;let mut input=None;let mut output=None;let mut publication=None;let mut operational=None;
    let result=(||->Result<()>{
        source.check()?;parent.check()?;files::application_bundle::runtime_compatible(&source.public,&source.runtime_record,source.operation())?;let release=source.runtime_binding.binary_publication_budget(source.operation())?;let policy=tls_policy::current_budget_at(source.current_state(),source.operation())?;acknowledgement=Some((release,policy));
        let expected=source.runtime_binding.installed_application()?;
        let mut allowance=libc::rlimit{rlim_cur:0,rlim_max:0};if unsafe{libc::getrlimit(libc::RLIMIT_FSIZE,&mut allowance)}!=0||expected.executable_sizes().iter().any(|b|*b>allowance.rlim_cur){return Err(refused());}
        let stamp=super::super::digest(b"milvago.macos.application-bundle-source.v1",&[&source.runtime_binding.release_commitment(),source.runtime_record.bytes(),source.provision_record.bytes(),source.state_record.bytes(),source.account.user_record.as_bytes(),source.account.group_record.as_bytes(),source.machine.as_bytes()]);
        let expected_input=source.runtime_binding.application_expected_input(stamp)?;
        if expected_input.bytes().len()as u64>allowance.rlim_cur{return Err(refused());}files::application_bundle::expectations_absent(&source.public)?;
        let mut guard=||->Result<()>{files::application_bundle::runtime_compatible(&source.public,&source.runtime_record,source.operation())?;release.check()?;policy.check()?;source.check()?;parent.check()?;if observe()? !=(source.account,source.machine.clone()){return Err(refused());}source.check()?;parent.check()?;policy.check()?;release.check()};
        guard()?;input=Some(incoming(&expected)?);let incoming=input.as_mut().ok_or_else(refused)?;guard()?;incoming.check()?;
        let parts=incoming.parts();let mut total=0u64;let mut resources=0u64;
        for(file,part)in ApplicationFile::ALL.into_iter().zip(&parts){let max=file.maximum_bytes().map_err(|_|refused())?;
            if part.bytes<1||part.bytes>max||part.bytes>allowance.rlim_cur||part.sha256==[0;32]{return Err(refused());}total=total.checked_add(part.bytes).ok_or_else(refused)?;if APPLICATION_RESOURCES.contains(&file.index()){resources+=part.bytes;}}
        if total>128*1024*1024||resources>16*1024*1024{return Err(refused());}
        for(i,index)in APPLICATION_EXECUTABLES.into_iter().enumerate(){if parts[index]!=(Part{bytes:expected.executable_sizes()[i],sha256:expected.executable_sha256()[i]}){return Err(refused());}}
        publication=Some(files::application_bundle::publish(&parent,&source.installation,stamp,&expected,incoming,&parts,source.operation(),&mut guard,|boundary|{
            #[cfg(test)]match boundary{Boundary::Publish=>files::wait_expiry_for_test(files::Fault::ApplicationBeforePublishExpiryDelay,source.runtime_binding.release_expiry_for_test())?,Boundary::Visibility=>files::wait_expiry_for_test(files::Fault::ApplicationBeforeVisibilityExpiryDelay,source.runtime_binding.release_expiry_for_test())?,_=>{}}
            let _=boundary;source.lease()?;release.check()?;policy.check()
        },||{let mut held=staged(&expected)?;let result=held.check().and_then(|_|held.revalidate()).and_then(|_|held.check());let close=held.close();result.and(close)})?);
        let published=publication.as_ref().ok_or_else(refused)?;guard()?;incoming.check()?;published.check(&parent,&source.installation,&parts)?;
        output=Some(installed(&expected)?);let output=output.as_mut().ok_or_else(refused)?;guard()?;output.check()?;
        release.check()?;policy.check()?;incoming.revalidate()?;guard()?;incoming.check()?;output.revalidate()?;guard()?;output.check()?;
        published.complete(&parent,&source.installation,&parts,||{guard()?;incoming.check()?;output.check()})?;
        incoming.revalidate()?;release.check()?;policy.check()?;output.revalidate()?;guard()?;incoming.check()?;output.check()?;published.check(&parent,&source.installation,&parts)?;
        operational=Some(files::application_bundle::publish_expectations(&source.public,&expected_input,source.operation(),||{guard()?;incoming.check()?;output.check()?;published.check(&parent,&source.installation,&parts)},||{#[cfg(test)]files::wait_expiry_for_test(files::Fault::ApplicationExpectedBeforePublishExpiryDelay,source.runtime_binding.release_expiry_for_test())?;source.lease()?;release.check()?;policy.check()})?);
        guard()?;incoming.check()?;output.check()?;operational.as_ref().ok_or_else(refused)?.check(&source.public,&expected_input)?;release.check()?;policy.check()
    })();
    let a=output.map(Admission::close).transpose().map(|_|());let b=input.map(Input::close).transpose().map(|_|());let c=publication.map(files::application_bundle::Published::close).transpose().map(|_|());
    let f=operational.map(files::application_bundle::ExpectedPublished::close).transpose().map(|_|());let d=parent.close();let started=source.operation();let e=source.finish();
    #[cfg(test)]let fault=files::fault(files::Fault::ApplicationAck);
    #[cfg(not(test))]let fault=Ok(());
    let time=if let Err(error)=started.check(){Err(error)}else{acknowledgement.map_or(Ok(()),|(release,policy)|release.check().and(policy.check()))};
    result.and(a).and(b).and(c).and(f).and(d).and(e).and(fault).and(time)
}
