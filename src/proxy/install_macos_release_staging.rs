//! Stage one admitted successor as a complete private tree. This operation
//! does not select a runtime, activate code or change a quota origin.
use super::*;
use crate::proxy::install_operation::Inspection;
use files::release_store::{Layout,Part,Parts,Tree,WitnessFormat};
use release_transition::{Admission,Artifacts};
use milvago_macos_artifact_identity as native;
use serde::{Deserialize,Serialize};

const RECEIPT:&str="release-transition.staged.json";
#[derive(Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
struct Receipt{schema:u32,operation:uuid::Uuid,admission:[u8;32],imported:[u8;32],incoming:[u8;32],staged:[u8;32],parts:[u8;32]}
pub(super) fn witness_format(staged: &Record) -> Result<WitnessFormat> {
    let value: Receipt = release_transition::canonical(staged)?;
    WitnessFormat::from_schema(value.schema)
}
pub(super) fn check_historical(record: &Record, format: WitnessFormat, operation: uuid::Uuid, admission: [u8; 32],
    imported: [u8; 32], tree: [u8; 32], parts: [u8; 32]) -> Result<()> {
    let value: Receipt = release_transition::canonical(record)?;
    if value.schema != format as u32 || value.operation != operation || value.admission != admission
        || value.imported != imported || value.incoming != tree || value.parts != parts { return Err(refused()); }
    Ok(())
}


pub(super) trait Observation{
    fn parts(&self)->Parts;
    fn check(&self)->Result<()>;
    fn revalidate(&mut self)->Result<()>;
    fn inspect_executable(&self,_:&Artifacts,_:&native::ReleaseLocation)->Result<()>{Err(refused())}
    fn close(self)->Result<()>;
}
pub(super) struct Native{
    binaries:[native::ExpectedInstalledBinary;2],location:native::ReleaseLocation,
    review:native::ReleaseReviewObservation,application:native::ReleaseApplicationObservation,
}
impl Native{
    pub(super) fn open(expected:&Artifacts,location:&native::ReleaseLocation)->Result<Self>{
        let review=native::inspect_release_review(&expected.review,location).map_err(|_|refused())?;
        if !review.matches(&expected.review,location){let _=review.close();return Err(refused());}
        let application=match native::inspect_release_application(&expected.application,location){Ok(v)=>v,Err(_)=>{let _=review.close();return Err(refused());}};
        if !application.matches(&expected.application,location){let _=application.close();let _=review.close();return Err(refused());}
        let mut value=Self{binaries:expected.binaries.clone(),location:location.clone(),review,application};value.revalidate()?;Ok(value)
    }
}
impl Observation for Native{
    fn inspect_executable(&self,expected:&Artifacts,location:&native::ReleaseLocation)->Result<()>{
        let observed=native::inspect_release_binary(&expected.binaries[0],location).map_err(|_|refused())?;
        if !observed.matches(&expected.binaries[0],location){return Err(refused());}Ok(())
    }
    fn parts(&self)->Parts{std::array::from_fn(|i|{
        if i<2{Part{bytes:self.binaries[i].bytes(),sha256:*self.binaries[i].sha256()}}
        else if i<7{let p=&self.review.parts()[i-2];Part{bytes:p.bytes(),sha256:*p.sha256()}}
        else{let p=&self.application.parts()[i-7];Part{bytes:p.bytes(),sha256:*p.sha256()}}
    })}
    fn check(&self)->Result<()>{self.review.check().map_err(|_|refused())?;self.application.check().map_err(|_|refused())}
    fn revalidate(&mut self)->Result<()>{
        self.check()?;
        for expected in &self.binaries{let observed=native::inspect_release_binary(expected,&self.location).map_err(|_|refused())?;if !observed.matches(expected,&self.location){return Err(refused());}self.check()?;}
        self.review.revalidate().map_err(|_|refused())?;self.application.revalidate().map_err(|_|refused())?;self.check()
    }
    fn close(self)->Result<()>{let a=self.application.close().map_err(|_|refused());let b=self.review.close().map_err(|_|refused());a.and(b)}
}
pub(super) type Completion<'a>=dyn FnMut(&Source,&Admission,&Record,&release_handoff::Prepared,&release_executable::Prepared<'_>,&dyn Fn()->Result<()>,&dyn Fn()->Result<()>)->Result<()>+'a;
// Keep the original Source alive after every read-only artifact/receipt handle
// has closed. This is administrative data, not an activation or process permit.
// A mutation caller must separately retain and authenticate both live peers.
pub(super) struct Retained{source:Source,observation:ObservationBudget,publication:runtime::PublicationBudget}
/// Original administrative ownership after checked policy close, never an
/// active Source or a fresh-lock recovery claim. No clock is recaptured here.
pub(super) struct Administrative{identity:Identity,observation:ObservationBudget,publication:runtime::PublicationBudget}
impl Administrative{
    pub(super) fn check(&self)->Result<()>{
        self.observation.check()?;self.publication.check()?;
        if !self.identity.withdrawn||self.identity.recovery{return Err(refused());}self.identity.check()?;
        self.observation.check()?;self.publication.check()
    }
    pub(super) fn identity(&self)->Result<&Identity>{self.check()?;Ok(&self.identity)}
    #[cfg(target_os="macos")]
    pub(super) fn budgets(&self)->Result<(ObservationBudget,runtime::PublicationBudget)>{self.check()?;Ok((self.observation,self.publication))}
    pub(super) fn close(self)->Result<()>{
        let checked=self.check();let closed=self.identity.finish();checked.and(closed).and(self.observation.check()).and(self.publication.check())
    }
    pub(super) fn into_parts(self,guard:&dyn Fn()->Result<()>)->Result<(Identity,ObservationBudget,runtime::PublicationBudget)>{
        let checked=self.check().and_then(|_|{guard()?;self.check()});
        if let Err(error)=checked{return Err::<(),_>(error).and(self.close()).and_then(|_|Err(refused()));}
        Ok((self.identity,self.observation,self.publication))
    }
}
// Administrative ownership, never an activation permit. The process digest is
// correlation only; the live parent must reobserve before any subsequent Go.
pub(super) struct Retired{identity:Identity,view:release_parent::View,observation:ObservationBudget,publication:runtime::PublicationBudget,processes:[u8;32]}
impl Retired{
    #[cfg(target_os="macos")]
    pub(super) fn capture_parent_final_metadata(&self,guard:&impl Fn()->Result<()>)->Result<release_parent::metadata::FinalMetadata>{
        self.check()?;guard()?;if !self.identity.withdrawn||self.identity.recovery{return Err(refused());}
        let boot=service_start::native_boot_session()?;
        let global=RootDirectory::open(std::path::Path::new(crate::proxy::service_launchd::DIRECTORY),false)?;
        let value=release_parent::metadata::capture_final_metadata(&self.identity,&self.view,global,boot,guard)?;
        let checked=(||{self.check()?;guard()?;if service_start::native_boot_session()?!=boot{return Err(refused());}Ok(())})();
        match checked{Ok(())=>Ok(value),Err(error)=>Err::<(),_>(error).and(value.close_capture(&self.identity)).and_then(|_|Err(refused()))}
    }
    fn check(&self)->Result<()>{self.observation.check()?;self.publication.check()?;self.identity.check()?;self.view.check(&self.identity)?;self.observation.check()?;self.publication.check()}
    pub(super) fn finish(self)->Result<()>{
        let checked=self.check();let view=self.view.close();let closed=self.identity.finish();
        checked.and(view).and(closed).and(self.observation.check()).and(self.publication.check())
    }
    pub(super) fn phase(self,guard:&impl Fn()->Result<()>,next:impl FnOnce(Identity,release_parent::View,[u8;32],&dyn Fn()->Result<()>)->Result<()>)->Result<()>{
        let Self{identity,view,observation,publication,processes}=self;
        let lease=||{observation.check()?;publication.check()};
        let checked=(||{lease()?;guard()?;identity.check()?;view.check(&identity)?;lease()})();
        if let Err(error)=checked{return Err::<(),_>(error).and(view.close()).and(identity.finish()).and(lease());}
        let result=next(identity,view,processes,&lease);result.and(guard()).and(lease())
    }
}
impl Retained{
    #[cfg(target_os="macos")]
    pub(super) fn mutate_for_update(self,child:crate::proxy::install_operation::mutation::Live<crate::proxy::macos::processes::RootPeer>,original:&crate::proxy::clock::Cap,guard:&impl Fn()->Result<()>)->Result<()>{
        let ready=self.check().and_then(|_|child.require_original_end(original.end()?,guard)).and_then(|_|self.capture_parent_metadata(&||child.require_original_end(original.end()?,guard)));
        let captured=match ready{Ok(value)=>value,Err(error)=>return Err::<(),_>(error).and(child.cancel(guard)).and(self.finish())};
        let(child,retired)=self.retire_for_update(child,guard)?;
        release_parent::driver::native(child,retired,captured,original,guard)
    }
    #[cfg(target_os="macos")]
    pub(super) fn capture_parent_metadata(&self,guard:&impl Fn()->Result<()>)->Result<(release_parent::metadata::Layouts,release_parent::metadata::Components,release_parent::metadata::ReadContext,release_parent::metadata::Preparation,release_parent::metadata::Launchd)>{
        self.check()?;let admission=Admission::open(&self.source)?;let(operation,expected)=admission.parent_requirements(&self.source)?;
        let value:Result<_>=(||{
            let layouts=release_parent::metadata::capture_layouts(&self.source,operation,&expected,self.observation,self.publication,&|uid|crate::proxy::review_user::observe(uid).map_err(|_|refused()),guard)?;
            let components=release_parent::metadata::capture_components(&self.source,operation,&expected,self.observation,self.publication,guard)?;
            let read=release_parent::metadata::capture_read_context(&self.source,operation,&expected,self.observation,self.publication,
                |inputs|crate::proxy::routing_scope::RoutingScope::installed(inputs).map(|scope|scope.native_tls_hosts()).map_err(|_|refused()),guard)?;
            let preparation=release_parent::metadata::capture_preparation(&self.source,operation,&expected,self.observation,self.publication,guard)?;
            let global=RootDirectory::open(std::path::Path::new(crate::proxy::service_launchd::DIRECTORY),false)?;
            let launchd=release_parent::metadata::capture_launchd(&self.source,global,operation,&expected,self.observation,self.publication,guard)?;
            Ok((layouts,components,read,preparation,launchd))
        })();
        let closed=admission.close();let value=value?;closed?;self.check()?;guard()?;Ok(value)
    }
    pub(super) fn check(&self)->Result<()>{self.observation.check()?;self.publication.check()?;self.source.check()?;self.observation.check()?;self.publication.check()}
    pub(super) fn retire(self,global:RootDirectory,driver:&impl release_retirement::Driver)->Result<Retired>{
        let ready=(||{self.source.check()?;self.observation.check()?;self.publication.check()?;driver.guard()?;
            if self.source.installation.has_entry(files::retirement_relay::NAME)?||self.source.installation.has_entry(files::retirement_ownership::NAME)?{return Err(refused());}
            self.source.check()?;self.observation.check()?;self.publication.check()})();
        if let Err(error)=ready{return Err::<(),_>(error).and(global.close()).and(self.finish()).and_then(|_|Err(refused()));}
        let view=match release_parent::View::capture(&self.source,self.observation,self.publication){
            Ok(value)=>value,Err(error)=>return Err::<(),_>(error).and(global.close()).and(self.finish()).and_then(|_|Err(refused())),
        };
        let observation=self.observation;let publication=self.publication;let mut retired=None;let mut global=Some(global);
        let mut view=Some(view);
        let result=self.withdraw(&||driver.guard(),|identity,_,lease|{
            let global=global.take().ok_or_else(refused)?;
            let result=release_retirement::perform(&identity,&global,identity.operation(),driver,lease);
            let closed=global.close();
            match result.and_then(|value|{closed?;Ok(value)}){
                Ok(processes)=>{retired=Some(Retired{identity,view:view.take().ok_or_else(refused)?,observation,publication,processes});Ok(())},
                Err(error)=>Err::<(),_>(error).and(identity.finish()),
            }
        });
        let closed=global.map(RootDirectory::close).transpose().map(|_|()).and(view.map(release_parent::View::close).transpose().map(|_|()));
        match(result.and(closed),retired){
            (Ok(()),Some(value))=>match value.check(){Ok(())=>Ok(value),Err(error)=>{let closed=value.finish();Err::<(),_>(error).and(closed).and_then(|_|Err(refused()))}},
            (Err(error),Some(value))=>{let closed=value.finish();Err::<(),_>(error).and(closed).and_then(|_|Err(refused()))},
            (Err(error),None)=>Err(error),
            (Ok(()),None)=>Err(refused()),
        }
    }
    #[cfg(target_os="macos")]
    pub(super) fn retire_for_update(self,child:crate::proxy::install_operation::mutation::Live<crate::proxy::macos::processes::RootPeer>,guard:&impl Fn()->Result<()>)
        ->Result<(crate::proxy::install_operation::mutation::Live<crate::proxy::macos::processes::RootPeer>,Retired)>{
        child.retiring(guard,|successor,live|{
            self.source.check()?;self.observation.check()?;self.publication.check()?;
            let admission=Admission::open(&self.source)?;let peers=admission.successor_peers(&self.source)?;admission.close()?;
            successor.admit_successor(peers.agent())?;live()?;
            let driver=release_retirement::Native::new(successor,live,self.source.operation())?;
            let global=RootDirectory::open(std::path::Path::new(crate::proxy::service_launchd::DIRECTORY),false)?;
            self.retire(global,&driver)
        })
    }
    pub(super) fn finish(self)->Result<()>{
        let time=self.source.operation();let checked=self.source.check();let closed=self.source.finish();
        #[cfg(test)]AFTER_CLOSE.with(|v|{if let Some(delay)=v.take(){std::thread::sleep(delay);}});
        checked.and(closed).and(time.check()).and(self.observation.check()).and(self.publication.check())
    }
    pub(super) fn withdraw(self,guard:&impl Fn()->Result<()>,phase:impl FnOnce(Identity,&dyn Fn()->Result<()>,&dyn Fn()->Result<()>)->Result<()>)->Result<()>{
        let(identity,observation,publication)=self.administrative(guard)?.into_parts(guard)?;
        let time=identity.operation();let lease=||{time.check()?;observation.check()?;publication.check()};
        let result=phase(identity,guard,&lease);let observed=guard();result.and(observed).and(lease())
    }
    pub(super) fn administrative(self,guard:&dyn Fn()->Result<()>)->Result<Administrative>{
        let Self{source,observation,publication}=self;let time=source.operation();
        let lease=||{time.check()?;observation.check()?;publication.check()};
        let checked=(||{lease()?;source.check()?;guard()?;source.check()?;lease()})();
        if let Err(error)=checked{return Err::<(),_>(error).and(source.finish()).and(lease()).and_then(|_|Err(refused()));}
        let Source{mut identity,policy}=source;
        // Retirement invalidates active Source admission. Close only its
        // policy view; the administrative identity still owns both lock FDs.
        let checked=policy.close().and_then(|_|{identity.withdrawn=true;guard()?;identity.check()?;lease()});
        if let Err(error)=checked{return Err::<(),_>(error).and(identity.finish()).and(lease()).and_then(|_|Err(refused()));}
        let value=Administrative{identity,observation,publication};
        let checked=value.check().and_then(|_|{guard()?;value.check()});
        match checked{Ok(())=>Ok(value),Err(error)=>Err::<(),_>(error).and(value.close()).and_then(|_|Err(refused()))}
    }
}
enum Mode<'a>{Stage,Handoff(RootDirectory),Executable(RootDirectory),Enrolled(RootDirectory,Admission,runtime::PublicationBudget),Existing{global:RootDirectory,admission:Option<Admission>,complete:&'a mut Completion<'a>}}
pub(super) fn verify_existing<'a,O:Observation>(source:Source,global:RootDirectory,admission:Option<Admission>,observe:impl Fn()->Result<(Account,String)>,
    inspect_old:impl Fn(&native::ExpectedInstalledBinary)->Result<()>,factory:impl FnMut(&Artifacts,&native::ReleaseLocation)->Result<O>,complete:&'a mut Completion<'a>)->Result<()>{
    retain_existing(source,global,admission,observe,inspect_old,factory,complete)?.finish()
}
pub(super) fn retain_existing<'a,O:Observation>(source:Source,global:RootDirectory,admission:Option<Admission>,observe:impl Fn()->Result<(Account,String)>,
    inspect_old:impl Fn(&native::ExpectedInstalledBinary)->Result<()>,factory:impl FnMut(&Artifacts,&native::ReleaseLocation)->Result<O>,complete:&'a mut Completion<'a>)->Result<Retained>{
    let observation=ObservationBudget::capture(&source)?;
    verify_retained(source,observe,inspect_old,factory,observation,Mode::Existing{global,admission,complete})
}
fn expected_receipt(source:&Source,admission:&Admission,imported:&release_import::Imported,input:&Tree<'_>,output:&Tree<'_>)->Result<Receipt>{
    if input.parts()!=output.parts(){return Err(refused());}
    Ok(Receipt{schema:imported.format as u32,operation:admission.operation(source)?,admission:admission.witness(source)?,imported:imported.witness(),incoming:input.receipt_witness(imported.format)?,staged:output.receipt_witness(imported.format)?,
        parts:super::super::digest(b"milvago.macos.release-parts.v1",&[&serde_json::to_vec(&input.parts().to_vec())?])})
}
fn check_receipt(record:&Record,source:&Source,expected:&Receipt)->Result<()>{
    record.check_bytes(&source.installation)?;
    let value:Receipt=serde_json::from_slice(record.bytes())?;
    if serde_json::to_vec(&value)?!=record.bytes()||&value!=expected{return Err(refused());}Ok(())
}
fn verify_observation(source:&Source,admission:&Admission,tree:&Tree<'_>,observed:&mut impl Observation,
    lease:&impl Fn()->Result<()>,guard:&impl Fn()->Result<()>)->Result<()>{
    guard()?;tree.check()?;observed.check()?;if observed.parts()!=tree.parts(){return Err(refused());}lease()?;observed.revalidate()?;lease()?;
    observed.check()?;tree.revalidate(lease)?;guard()?;tree.check()?;observed.check()?;if observed.parts()!=tree.parts(){return Err(refused());}admission.check(source)?;lease()
}

pub(super) fn perform<O:Observation>(source:Source,observe:impl Fn()->Result<(Account,String)>,
    inspect_old:impl Fn(&native::ExpectedInstalledBinary)->Result<()>,factory:impl FnMut(&Artifacts,&native::ReleaseLocation)->Result<O>)->Result<()>{
    let observation=ObservationBudget::capture(&source)?;perform_retained(source,observe,inspect_old,factory,observation,Mode::Stage)
}
#[cfg(test)]
pub(super) fn prepare_handoff<O:Observation>(source:Source,global:RootDirectory,observe:impl Fn()->Result<(Account,String)>,
    inspect_old:impl Fn(&native::ExpectedInstalledBinary)->Result<()>,factory:impl FnMut(&Artifacts,&native::ReleaseLocation)->Result<O>)->Result<()>{
    let observation=ObservationBudget::capture(&source)?;perform_retained(source,observe,inspect_old,factory,observation,Mode::Handoff(global))
}
#[cfg(test)]
pub(super) fn prepare_executable<O:Observation>(source:Source,global:RootDirectory,observe:impl Fn()->Result<(Account,String)>,
    factory:impl FnMut(&Artifacts,&native::ReleaseLocation)->Result<O>)->Result<()>{
    let observation=ObservationBudget::capture(&source)?;perform_retained(source,observe,|_|Ok(()),factory,observation,Mode::Executable(global))
}
pub(super) fn prepare_enrolled_package<O: Observation>(
    source: Source, admission: Admission, package: &files::package::Package, global: RootDirectory,
    observe: impl Fn() -> Result<(Account, String)>,
    inspect_old: impl Fn(&native::ExpectedInstalledBinary) -> Result<()>,
    mut factory: impl FnMut(&Artifacts, &native::ReleaseLocation) -> Result<O>,
    observation: ObservationBudget,
) -> Result<()> {
    let publication = admission.publication_budget_at(milvago_browser_agent::Timestamp::now(), Instant::now(), source.operation())?;
    let lease = || { observation.check()?; publication.check() };
    let imported = (|| {
        admission.check(&source)?;
        let input = package.successor_input(&admission.artifacts(&source)?, source.operation(),
            admission.operation(&source)?, &lease)?;
        release_import::import_admitted(&source, &admission, input, &observe, &inspect_old,
            &mut factory, observation, publication)
    })();
    if let Err(error) = imported {
        return after_checks(Err(error), admission.close().and(global.close()).and(source.finish()));
    }
    perform_retained(source, observe, inspect_old, factory, observation, Mode::Enrolled(global, admission, publication))
}

fn perform_retained<O:Observation>(source:Source,observe:impl Fn()->Result<(Account,String)>,
    inspect_old:impl Fn(&native::ExpectedInstalledBinary)->Result<()>,mut factory:impl FnMut(&Artifacts,&native::ReleaseLocation)->Result<O>,observation:ObservationBudget,mode:Mode<'_>)->Result<()>{
    verify_retained(source,observe,inspect_old,&mut factory,observation,mode)?.finish()
}
fn verify_retained<O:Observation>(source:Source,observe:impl Fn()->Result<(Account,String)>,
    inspect_old:impl Fn(&native::ExpectedInstalledBinary)->Result<()>,mut factory:impl FnMut(&Artifacts,&native::ReleaseLocation)->Result<O>,observation:ObservationBudget,mode:Mode<'_>)->Result<Retained>{
    let retained_publication = match &mode { Mode::Enrolled(_, _, deadline) => Some(*deadline), _ => None };
    // A retry behind an executable receipt may only reopen the original
    // stage, quota and handoff. Never rebuild a missing predecessor record.
    let published = source.installation.has_entry(release_executable::RECEIPT)?;
    #[cfg(target_os="macos")]
    let restore_supervisor = published && matches!(&mode, Mode::Executable(_) | Mode::Enrolled(..));
    let(make_executable,existing,mut handoff_global,original,mut complete)=match mode{
        Mode::Enrolled(global,admission,_)=>(true,published,Some(global),Some(admission),None),
        Mode::Stage=>(false,published,None,None,None),
        Mode::Handoff(global)=>(false,published,Some(global),None,None),
        Mode::Executable(global)=>(true,published,Some(global),None,None),
        Mode::Existing{global,admission,complete}=>(true,true,Some(global),admission,Some(complete)),
    };
    observation.check()?;let time=source.operation();
    // Opening the admission never grants a fresh candidate budget.
    let utc=milvago_browser_agent::Timestamp::now();let monotonic=Instant::now();let admission=match original{Some(admission)=>{admission.check(&source)?;admission},None=>Admission::open(&source)?};
    let publication=match retained_publication {
        Some(deadline)=>{deadline.check()?; deadline}
        None=>admission.publication_budget_at(utc, monotonic, time)?,
    };
    let result=(||->Result<()>{
        let [expected_old,_]=source.runtime_binding.installed_binaries()?;
        let old=service_artifacts::HeldAgent::open(source.public.directory(),expected_old,source.operation())?;
        // Pure original clocks only. Inert copies carry no execution authority;
        // full Source/Admission/native checks surround all observer boundaries.
        let lease=||->Result<()>{time.check()?;observation.check()?;publication.check()};
        let guard=||->Result<()>{
            lease()?;source.check()?;admission.check(&source)?;old.revalidate(source.public.directory(),&inspect_old)?;
            if observe()? !=(source.account,source.machine.clone()){return Err(refused());}
            old.check(source.public.directory())?;source.check()?;admission.check(&source)?;lease()
        };
        let mut input_native:Option<O>=None;let mut output_native:Option<O>=None;
        let mut input:Option<Tree<'_>>=None;let mut output:Option<Tree<'_>>=None;let mut receipt:Option<Record>=None;let mut imported:Option<release_import::Imported>=None;
        let mut handoff:Option<release_handoff::Prepared>=None;
        let mut executable:Option<release_executable::Prepared<'_>>=None;
        let operation=(||->Result<()>{
            guard()?;admission.durable(&source,&guard)?;guard()?;
            let expected=admission.artifacts(&source)?;let operation=admission.operation(&source)?;
            let retry=source.installation.has_entry(RECEIPT)?;
            if existing&&!retry{return Err(refused());}
            if retry{receipt=Some(source.installation.record_exact(RECEIPT,4096,0o600)?);}
            guard()?;input_native=Some(factory(&expected,&expected.source)?);guard()?;
            let observed=input_native.as_mut().ok_or_else(refused)?;observed.check()?;let parts=observed.parts();
            let mut size_limit=libc::rlimit{rlim_cur:0,rlim_max:0};
            if unsafe{libc::getrlimit(libc::RLIMIT_FSIZE,&mut size_limit)}!=0||parts.iter().any(|p|p.bytes>size_limit.rlim_cur){return Err(refused());}
            input=Some(Tree::incoming(&source.installation,operation,Layout::new(&expected,parts)?,&lease)?);
            let incoming=input.as_ref().ok_or_else(refused)?;
            imported=Some(release_import::Imported::open(&source,&admission,incoming)?);
            let import_proof=imported.as_ref().ok_or_else(refused)?;
            let guard=||->Result<()>{guard()?;import_proof.check(&source,&admission,incoming)};
            import_proof.durable(&source,&admission,incoming,&lease)?;
            verify_observation(&source,&admission,incoming,observed,&lease,&guard)?;
            output=Some(if retry{Tree::staged(&source.installation,operation,Layout::new(&expected,parts)?,&lease)?}else{incoming.copy(&lease)?});
            guard()?;incoming.check()?;let staged=output.as_ref().ok_or_else(refused)?;staged.check()?;
            output_native=Some(factory(&expected,&expected.staging)?);guard()?;incoming.check()?;staged.check()?;
            let out=output_native.as_mut().ok_or_else(refused)?;
            if out.parts()!=parts{return Err(refused());}
            verify_observation(&source,&admission,staged,out,&lease,&guard)?;
            verify_observation(&source,&admission,incoming,observed,&lease,&guard)?;
            let expected_receipt=expected_receipt(&source,&admission,import_proof,incoming,staged)?;
            if retry{check_receipt(receipt.as_ref().ok_or_else(refused)?,&source,&expected_receipt)?;}
            else{
                guard()?;incoming.check()?;staged.check()?;observed.check()?;out.check()?;lease()?;
                receipt=Some(source.installation.create_leased(RECEIPT,&serde_json::to_vec(&expected_receipt)?,0o600,&lease)?);
            }
            // A valid existing receipt can follow an earlier failed sync. Its
            // durability is re-established before every successful retry.
            lease()?;receipt.as_ref().ok_or_else(refused)?.durable(&source.installation)?;lease()?;
            #[cfg(test)]files::fault(files::Fault::ReleaseStagingReceipt)?;
            guard()?;verify_observation(&source,&admission,staged,out,&lease,&guard)?;
            verify_observation(&source,&admission,incoming,observed,&lease,&guard)?;
            guard()?;incoming.check()?;staged.check()?;observed.check()?;out.check()?;
            let staged_receipt=receipt.as_ref().ok_or_else(refused)?;
            check_receipt(staged_receipt,&source,&expected_receipt)?;lease()?;
            if let Some(global)=handoff_global.take(){
                handoff=Some(if existing{release_handoff::Prepared::reopen(&source,&admission,staged_receipt,global,&guard,&lease)?}
                    else{release_handoff::Prepared::prepare(&source,&admission,staged_receipt,global,&guard,&lease)?});
                // No external observer follows this final held-object pass.
                incoming.revalidate(&lease)?;staged.revalidate(&lease)?;observed.check()?;out.check()?;
                check_receipt(staged_receipt,&source,&expected_receipt)?;
                handoff.as_ref().ok_or_else(refused)?.check(&source,&admission,staged_receipt)?;
                if make_executable{
                    let origin=handoff.as_ref().ok_or_else(refused)?;
                    // Register the independent supervisor before publishing the
                    // executable receipt. A failed registration remains retryable.
                    #[cfg(target_os="macos")]
                    if !existing { origin.register_release_job(&source, &admission, staged_receipt, &guard, &lease)?; }
                    let inspect=|expected:&Artifacts,location:&native::ReleaseLocation|out.inspect_executable(expected,location);
                    executable=Some(if existing{release_executable::Prepared::reopen(&source,&admission,staged_receipt,origin,staged,&expected,inspect,&guard,&lease)?}
                        else{release_executable::Prepared::prepare(&source,&admission,staged_receipt,origin,staged,&expected,inspect,&guard,&lease)?});
                    #[cfg(target_os="macos")]
                    if restore_supervisor {
                        // Only the verified original executable may restore the
                        // supervisor. Registration rechecks system authorization.
                        let prepared = executable.as_ref().ok_or_else(refused)?;
                        let live = || {
                            guard()?;
                            prepared.held(&source, &admission, staged_receipt, origin)?;
                            lease()
                        };
                        origin.register_release_job(&source, &admission, staged_receipt, &live, &lease)?;
                    }
                    if let Some(complete)=complete.as_mut(){complete(&source,&admission,staged_receipt,origin,executable.as_ref().ok_or_else(refused)?,&lease,&guard)?;}
                    // No external observer follows these complete byte checks.
                    incoming.revalidate(&lease)?;staged.revalidate(&lease)?;observed.check()?;out.check()?;
                    check_receipt(staged_receipt,&source,&expected_receipt)?;origin.check(&source,&admission,staged_receipt)?;
                    executable.as_ref().ok_or_else(refused)?.check(&source,&admission,staged_receipt,origin,&lease)?;
                }
            }
            lease()
        })();
        // Keep the original context alive until all artifact/receipt closes.
        let x=executable.map(release_executable::Prepared::close).transpose().map(|_|());
        let h=handoff.map(release_handoff::Prepared::close).transpose().map(|_|());
        let a=output_native.map(Observation::close).transpose().map(|_|());
        let b=input_native.map(Observation::close).transpose().map(|_|());
        let f=imported.map(release_import::Imported::close).transpose().map(|_|());
        let c=output.map(Tree::close).transpose().map(|_|());let d=input.map(Tree::close).transpose().map(|_|());
        let e=receipt.map(Record::close).transpose().map(|_|());
        // No external observer may run after the last artifact check/close.
        let checked=old.check(source.public.directory()).and(source.check()).and(admission.check(&source)).and(lease());let closed=old.close();
        operation.and(x).and(h).and(a).and(b).and(f).and(c).and(d).and(e).and(checked).and(closed).and(lease())
    })();
    let g=handoff_global.map(RootDirectory::close).transpose().map(|_|());
    let a=admission.close();
    let checked=result.and(g).and(a).and(time.check()).and(observation.check()).and(publication.check());
    match checked{
        Ok(())=>Ok(Retained{source,observation,publication}),
        Err(error)=>Err::<(),_>(error).and(source.finish()).and(time.check()).and(observation.check()).and(publication.check()).and_then(|_|Err(refused())),
    }
}

#[cfg(test)]std::thread_local!{static AFTER_CLOSE:std::cell::Cell<Option<std::time::Duration>>=const{std::cell::Cell::new(None)};}
#[cfg(test)]pub(super) fn fixture_close_budget<O:Observation>(source:Source,factory:impl FnMut(&Artifacts,&native::ReleaseLocation)->Result<O>,budget:ObservationBudget,delay:std::time::Duration)->Result<()>{
    let account=source.account;let machine=source.machine.clone();AFTER_CLOSE.with(|v|assert!(v.replace(Some(delay)).is_none()));
    let result=perform_retained(source,||Ok((account,machine.clone())),|_|Ok(()),factory,budget,Mode::Stage);AFTER_CLOSE.with(|v|v.set(None));result
}
#[cfg(test)]pub(super) fn fixture_handoff_close_budget<O:Observation>(source:Source,global:RootDirectory,factory:impl FnMut(&Artifacts,&native::ReleaseLocation)->Result<O>,budget:ObservationBudget,delay:std::time::Duration)->Result<()>{
    let account=source.account;let machine=source.machine.clone();AFTER_CLOSE.with(|v|assert!(v.replace(Some(delay)).is_none()));
    let result=perform_retained(source,||Ok((account,machine.clone())),|_|Ok(()),factory,budget,Mode::Handoff(global));AFTER_CLOSE.with(|v|v.set(None));result
}

#[cfg(test)]pub(super) fn fixture_executable_close_budget<O:Observation>(source:Source,global:RootDirectory,factory:impl FnMut(&Artifacts,&native::ReleaseLocation)->Result<O>,budget:ObservationBudget,delay:std::time::Duration)->Result<()>{
    let account=source.account;let machine=source.machine.clone();AFTER_CLOSE.with(|v|assert!(v.replace(Some(delay)).is_none()));
    let result=perform_retained(source,||Ok((account,machine.clone())),|_|Ok(()),factory,budget,Mode::Executable(global));AFTER_CLOSE.with(|v|v.set(None));result
}

#[cfg(target_os="macos")]
pub(super) fn installed()->Result<()>{
    installed_mode(||Ok(Mode::Stage))
}
#[cfg(target_os="macos")]
pub(super) fn installed_handoff()->Result<()>{
    installed_mode(||Ok(Mode::Handoff(RootDirectory::open(std::path::Path::new(crate::proxy::service_launchd::DIRECTORY),false)?)))
}
#[cfg(target_os="macos")]
pub(super) fn installed_executable()->Result<()>{
    installed_mode(||Ok(Mode::Executable(RootDirectory::open(std::path::Path::new(crate::proxy::service_launchd::DIRECTORY),false)?)))
}
#[cfg(target_os="macos")]
pub(super) fn installed_exchange()->Result<()>{
    let mut complete=|source:&Source,admission:&Admission,staged:&Record,handoff:&release_handoff::Prepared,executable:&release_executable::Prepared<'_>,lease:&dyn Fn()->Result<()>,outer:&dyn Fn()->Result<()>|->Result<()>{
        outer()?;
        let expected=admission.artifacts(source)?;
        let location=native::ReleaseLocation::new(&admission.operation(source)?.to_string(),native::ReleaseStage::Executable).map_err(|_|refused())?;
        let path=expected.binaries[0].release_path(&location).map_err(|_|refused())?;
        let peers=admission.successor_peers(source)?;
        let request=release_exchange::Request::new(handoff.facts(source,admission,staged,executable.witness())?)?;
        let pulse=||->Result<()>{lease()?;source.check()?;admission.check(source)?;handoff.check(source,admission,staged)?;executable.held(source,admission,staged,handoff)};
        let result=crate::proxy::install_operation::exchange_successor(&path,executable.file(),[&source._enrollment_lock,&source._state_lock],peers.agent(),
            &request,source.operation().deadline,&pulse);
        result.and(outer())
    };
    installed_mode(||Ok(Mode::Existing{global:RootDirectory::open(std::path::Path::new(crate::proxy::service_launchd::DIRECTORY),false)?,admission:None,complete:&mut complete}))
}
pub(super) fn load_update_source(
    public: RootDirectory, installation: RootDirectory, registration: RootDirectory,
    account: Account, machine: String, budget: BootstrapBudget,
    reconcile_relay: impl FnOnce(&Identity) -> Result<()>,
) -> Result<Source> {
    budget.check()?;
    if public.has_entry(crate::proxy::service_launchd::RELEASE_MUTATION)? {
        return Err(refused());
    }
    if installation.has_entry(files::retirement_ownership::NAME)?
        || installation.has_entry(files::retirement_relay::NAME)? {
        // A name only selects inspection. The recorded operation and the
        // endpoint must be authenticated under fresh locks before removal.
        let identity = Identity::load_recovery(
            public, installation, registration, account, machine, None, budget,
        )?;
        let recovered = if identity.public.has_entry(crate::proxy::service_launchd::RELEASE_MUTATION)? {
            Err(refused())
        } else {
            reconcile_relay(&identity)
        };
        // This invocation only reconciles the interrupted relay. A fresh
        // ordinary invocation must establish an active installation itself.
        return recovered.and(identity.finish()).and_then(|()| Err(refused()));
    }
    let identity = Identity::load_inner(
        public, installation, registration, account, machine, None, Some(budget),
    )?;
    Source::from_identity(identity)
}

#[cfg(target_os="macos")]
#[derive(Clone,Copy,PartialEq,Eq)]
pub(super) enum UpdateMode { Ordinary, Inspect, Reconcile, Finalize }
#[cfg(target_os="macos")]
pub(super) fn installed_update(mode: UpdateMode)->Result<Option<Inspection>>{
    // Select the existing complete-operation allowance once, before loading
    // any source. Every later phase inherits these original two clocks.
    let budget=BootstrapBudget::complete()?;
    let sample=crate::proxy::clock::capture()?.ok_or_else(refused)?;
    let original=sample.cap(budget.remaining()?)?;
    if unsafe{libc::getuid()}!=0||unsafe{libc::geteuid()}!=0{return Err(refused());}
    let path=std::path::Path::new("/Library/Application Support/Milvago").join(crate::extension_update::EDITION);
    let public=RootDirectory::open(&path,false)?;let uid=crate::proxy::runtime::read_client(public.directory())?.service_uid();
    let observe=||->Result<(Account,String)>{budget.check()?;original.remaining()?;let value=(Account::installed(uid)?,format!("macos|{}",crate::macos::platform_uuid().ok_or_else(refused)?));budget.check()?;original.remaining()?;Ok(value)};
    let(account,machine)=observe()?;
    let guard=||->Result<()>{if observe()?!=(account,machine.clone()){return Err(refused());}budget.check()?;original.remaining()?;Ok(())};
    let finalizer = if mode == UpdateMode::Finalize { Some(ReleaseSupervisorLease::acquire(budget.deadline)?) } else { None };
    let guard = || { guard()?; if let Some(owner) = &finalizer { owner.check()?; } original.remaining()?; Ok(()) };
    if mode == UpdateMode::Finalize && public.has_entry(crate::proxy::service_launchd::RELEASE_MUTATION)? { return Err(refused()); }
    if matches!(mode, UpdateMode::Reconcile | UpdateMode::Finalize) && !public.has_entry(crate::proxy::service_launchd::RELEASE_MUTATION)? {
        use crate::proxy::macos::processes::RootPeer;
        let identity = Identity::load_inner(public, RootDirectory::open(&path.join("installation"), true)?,
            RootDirectory::open(&path.join("installation/registration"), true)?, account, machine.clone(), None, Some(budget))?;
        let source = Source::from_identity(identity)?;
        let [agent, _] = source.runtime_binding.installed_binaries()?;
        if std::env::current_exe()? != agent.path() { return Err(refused()); }
        let peers = source.runtime_binding.lifecycle_peers()?;
        let peer = RootPeer::observe(std::process::id(), peers.agent(), budget.deadline)?;
        let checked = (|| {
            let global = RootDirectory::open(std::path::Path::new(crate::proxy::service_launchd::DIRECTORY), false)?;
            let check = || { guard()?; peer.revalidate()?; original.remaining()?; Ok(()) };
            if mode == UpdateMode::Finalize {
                retirement::finish_activated(source, global, &check)?;
            } else {
                retirement::start_activated(source, global, &check, |source| {
                    service_start::installed(source, || { check()?; observe() })
                })?;
            }
            check()?;
            Ok(Some(Inspection::Running))
        })();
        let closed = peer.close().and(guard());
        let lease = finalizer.map(ReleaseSupervisorLease::close).transpose().map(|_| ());
        return after_checks(checked, closed.and(lease));
    }
    if mode != UpdateMode::Ordinary {
        let identity = Identity::load_recovery(public, RootDirectory::open(&path.join("installation"), true)?,
            RootDirectory::open(&path.join("installation/registration"), true)?, account, machine.clone(), None, budget)?;
        let checked = inspect_updated(&identity, &original, &guard, mode == UpdateMode::Reconcile);
        return after_checks(checked.map(Some), identity.finish().and(guard()));
    }
    let source = load_update_source(
        public, RootDirectory::open(&path.join("installation"), true)?,
        RootDirectory::open(&path.join("installation/registration"), true)?,
        account, machine.clone(), budget, |identity| retirement_recovery::installed_relay(identity, &guard),
    )?;
    let mut pending=None;
    let mut complete=|source:&Source,admission:&Admission,staged:&Record,handoff:&release_handoff::Prepared,executable:&release_executable::Prepared<'_>,lease:&dyn Fn()->Result<()>,outer:&dyn Fn()->Result<()>|->Result<()>{
        guard()?;outer()?;if pending.is_some(){return Err(refused());}
        let expected=admission.artifacts(source)?;
        let location=native::ReleaseLocation::new(&admission.operation(source)?.to_string(),native::ReleaseStage::Executable).map_err(|_|refused())?;
        let path=expected.binaries[0].release_path(&location).map_err(|_|refused())?;
        let peers=admission.successor_peers(source)?;
        let facts=handoff.facts(source,admission,staged,executable.witness())?;
        let pulse=||->Result<()>{guard()?;outer()?;lease()?;source.check()?;admission.check(source)?;handoff.check(source,admission,staged)?;executable.held(source,admission,staged,handoff)};
        pending=Some(crate::proxy::install_operation::mutation::begin_native(&path,executable.file(),[&source._enrollment_lock,&source._state_lock],peers.agent(),facts,original.end()?,source.operation().deadline,&pulse)?);
        guard()?;outer()
    };
    let retained=retain_existing(source,RootDirectory::open(std::path::Path::new(crate::proxy::service_launchd::DIRECTORY),false)?,None,observe,service_artifacts::native,Native::open,&mut complete);
    drop(complete);
    let retained=match retained{
        Ok(value)=>value,
        Err(error)=>{let cleanup=pending.take().map(|child|child.cancel(&guard)).transpose().map(|_|());return after_checks(Err(error),cleanup);},
    };
    let child=match pending.take(){Some(child)=>child,None=>return after_checks(Err(refused()),retained.finish())};
    // The guard deliberately retains account/machine and clocks, not the old
    // active Source which retirement invalidates. The driver owns its locks.
    retained.mutate_for_update(child,&original,&guard).and(guard()).map(|_| None)
}

#[cfg(target_os="macos")]
fn inspect_updated(identity: &Identity, original: &crate::proxy::clock::Cap, outer: &impl Fn() -> Result<()>, reconcile: bool) -> Result<Inspection> {
    use crate::proxy::macos::processes::RootPeer;

    outer()?;
    let [agent, _] = identity.runtime_binding.installed_binaries()?;
    if std::env::current_exe()? != agent.path() { return Err(refused()); }
    let peers = identity.runtime_binding.lifecycle_peers()?;
    let boot = service_start::native_boot_session()?;
    let peer = RootPeer::observe(std::process::id(), peers.agent(), identity.operation().deadline)?;
    let phase = || {
        outer()?;
        if !identity.public.has_entry(crate::proxy::service_launchd::RELEASE_MUTATION)?
            || boot != service_start::native_boot_session()? { return Err(refused()); }
        peer.revalidate()?;
        outer()
    };
    // The nested file readers call their guard for each bounded read. Keep the
    // same task right and clocks there; repeat the host/signature observations
    // at phase boundaries so large catalogs do not open Directory Services and
    // Security Framework sessions once per filesystem read.
    let guard = || {
        identity.operation().check()?;
        original.remaining()?;
        peer.check()
    };
    let mut terminal = None;
    let checked = (|| {
        phase()?;
        let runtime = runtime::RecoveryRuntime::capture(identity, &guard)?;
        let inspected = (|| {
            phase()?;
            let mut code = release_parent::code::observe_recovery(&runtime, identity, &guard)?;
            let users = |uid| crate::proxy::review_user::observe(uid).map_err(|_| refused());
            let global = || RootDirectory::open(std::path::Path::new(crate::proxy::service_launchd::DIRECTORY), false);
            let inspected = inspect_updated_catalog(&mut code, &users, &guard, |catalog, code| {
                phase()?;
                let mut ready = release_parent::recovery_metadata::Ready::open_native(catalog, code, original, &users, &guard)?;
                let retired = || observe_retired(identity, boot, original, &guard);
                let mut movement = None;
                let report = phase().and_then(|()| inspect_service_state(&mut ready, code, &users, reconcile, &global, &retired, &guard, &mut movement));
                ready.finish_reconciliation(code, &users, report, movement, &mut terminal, &retired, &phase, &guard)
            });
            after_checks(inspected, code.close(&guard))
        })();
        after_checks(inspected, runtime.close(identity, &guard))
    })();
    let report = after_checks(checked, phase());
    let retired = || observe_retired(identity, boot, original, &guard);
    let report = finish_activation_fence(report, terminal, identity, &phase, &retired, &guard);
    after_checks(report, peer.close().and(outer()))
}

#[cfg(target_os="macos")]
fn observe_retired(identity: &Identity, boot: uuid::Uuid, original: &crate::proxy::clock::Cap,
    guard: &impl Fn() -> Result<()>) -> Result<()> {
    use crate::proxy::macos::processes;
    let pins = network_coordinator::pins(&identity.runtime_binding.lifecycle_peers()?, network_lifecycle::Context::capture(identity)?)?;
    let deadline = identity.operation().deadline;
    let remaining = original.remaining()?.min(identity.operation().remaining()?);
    let wall = std::time::SystemTime::now().checked_add(remaining).ok_or_else(refused)?;
    let cap = milvago_macos_flow_ipc::Deadline::new_continuous(deadline, wall, original.end()?).map_err(|_| refused())?;
    let identifier = format!("ai.milvago.{}.network-proxy", pins.edition);
    let check = || {
        guard()?;
        if service_start::native_boot_session()? != boot || !identity.public.has_entry(crate::proxy::service_launchd::RELEASE_MUTATION)? {
            return Err(refused());
        }
        Ok(())
    };
    let absent = || {
        check()?;
        processes::require_release_jobs_unloaded(&pins, deadline)?;
        milvago_macos_flow_ipc::system_extension_absent(&identifier, &cap, &|| check().is_ok()).map_err(|_| refused())?;
        check()
    };
    absent()?;
    processes::retired_after_update(&pins, identity.account.uid, deadline, &check)?;
    absent()
}

pub(super) fn finish_activation_fence(report: Result<Inspection>, terminal: Option<retirement::ActivationFence>,
    identity: &Identity, phase: &impl Fn() -> Result<()>, retired: &impl Fn() -> Result<()>, pure: &impl Fn() -> Result<()>) -> Result<Inspection> {
    if let Some(fence) = terminal {
        match report {
            Ok(Inspection::Published) => fence.release(identity, phase, retired, pure)?,
            other => { fence.markers.close()?; other?; return Err(refused()); }
        }
    }
    report
}

// The argument expressions run all checked closes even on an earlier error.
// A report is available only after both the inspection and its cleanup succeed.
fn after_checks<T>(result: Result<T>, checks: Result<()>) -> Result<T> {
    let value = result?;
    checks.map(|()| value)
}

pub(super) fn inspect_updated_catalog<O: release_parent::code::Observation, T>(
    code: &mut release_parent::code::Recovered<'_, O>,
    users: &impl Fn(u32) -> Result<crate::proxy::review_user::Identity>,
    guard: &impl Fn() -> Result<()>,
    inspect: impl FnOnce(&release_parent::recovery_metadata::Catalog<'_, '_>, &mut release_parent::code::Recovered<'_, O>) -> Result<T>,
) -> Result<T> {
    use release_parent::recovery_metadata::{Catalog, Prepared};
    let prepared = Prepared::open(code, guard)?;
    let inspected = Catalog::open(&prepared, code, users, guard).and_then(|catalog| {
        let result = inspect(&catalog, code);
        after_checks(result, catalog.close(code, users, guard))
    });
    after_checks(inspected, prepared.close(code, guard))
}

pub(super) fn inspect_service_state<O: release_parent::code::Observation>(
    ready: &mut release_parent::recovery_metadata::Ready<'_, '_, '_>,
    code: &mut release_parent::code::Recovered<'_, O>,
    users: &impl Fn(u32) -> Result<crate::proxy::review_user::Identity>,
    reconcile: bool,
    global: &impl Fn() -> Result<RootDirectory>, retired: &impl Fn() -> Result<()>, guard: &impl Fn() -> Result<()>,
    movement: &mut Option<retirement::MarkerRelease>,
) -> Result<Inspection> {
    use release_parent::recovery_metadata::{Publications, FinalMetadata, Decided};
    use crate::proxy::service_jobs::CoordinatorJob;
    let identity = ready.identity();
    let decision_present = || -> Result<bool> {
        guard()?;
        if identity.installation.has_entry(files::release_commit::STAGE)? { return Err(refused()); }
        identity.installation.has_entry(files::release_commit::NAME)
    };
    let decided = decision_present()?;
    let stable = || {
        if decision_present()? != decided { return Err(refused()); }
        guard()
    };
    if !decided {
        ready.check(code, users, guard)?;
        stable()?;
        return Ok(Inspection::Service);
    }
    // The identity owns both fresh locks for this operation. Each durable
    // reader checks its own stage and pinned files; keep the outer namespace
    // comparison at the phase boundaries instead of opening it on each read.
    stable()?;

    ready.observe_preparation(code, users, guard)?;
    let publications = Publications::open(ready, code, global()?, users, guard)?;
    let observed = (|| {
        let directory = global()?;
        // This name selects a reader. Both readers reconstruct the signed pair,
        // frozen origin and actual selector/quota from independently held files.
        let published = directory.has_entry(CoordinatorJob::names().1)?;
        let pending = identity.installation.has_entry(files::network_generation::REQUEST)?
            || identity.installation.has_entry(files::network_generation::CURRENT_STAGE)?;
        if reconcile && (pending || !published) {
            let mut metadata = if pending {
                FinalMetadata::open_pending(&publications,code,directory,users,guard)?
            } else {
                FinalMetadata::open(&publications,code,directory,users,guard)?
            };
            let finished = metadata.finish_pending_head(code,users,guard,retired).map(|()| Inspection::Published);
            return after_checks(finished,metadata.close(code,users,guard));
        }
        let metadata = if published {
            FinalMetadata::open_published(&publications, code, directory, users, guard)?
        } else {
            FinalMetadata::open(&publications, code, directory, users, guard)?
        };
        let observed = Decided::open(&metadata, code, users, guard).and_then(|decision| {
            let witnessed = if published && reconcile {
                decision.prepare_activation(code, users, retired, guard, global()?).map(|held| {
                    *movement = Some(held);
                    Inspection::Published
                })
            } else { decision.witnesses(code, users, guard).and_then(|(_, publication)| {
                retired()?;
                decision.check(code, users, guard)?;
                if publication.is_some() != published { return Err(refused()); }
                Ok(if published { Inspection::Published } else { Inspection::Decision })
            }) };
            after_checks(witnessed, decision.close(code, users, guard))
        });
        after_checks(observed, metadata.close(code, users, guard))
    })();
    after_checks(observed, publications.close(code, users, guard).and(stable()))
}

#[cfg(target_os="macos")]
fn installed_mode<'a>(mode:impl FnOnce()->Result<Mode<'a>>)->Result<()>{
    let budget=BootstrapBudget::capture(std::time::Duration::from_secs(30))?;
    if unsafe{libc::getuid()}!=0||unsafe{libc::geteuid()}!=0{return Err(refused());}
    let path=std::path::Path::new("/Library/Application Support/Milvago").join(crate::extension_update::EDITION);
    let public=RootDirectory::open(&path,false)?;let uid=crate::proxy::runtime::read_client(public.directory())?.service_uid();
    let observe=||->Result<(Account,String)>{budget.check()?;let value=(Account::installed(uid)?,format!("macos|{}",crate::macos::platform_uuid().ok_or_else(refused)?));budget.check()?;Ok(value)};
    let(account,machine)=observe()?;
    let identity=Identity::load_inner(public,RootDirectory::open(&path.join("installation"),true)?,RootDirectory::open(&path.join("installation/registration"),true)?,account,machine,None,Some(budget))?;
    let source=Source::from_identity(identity)?;let observation=ObservationBudget::capture(&source)?;
    perform_retained(source,observe,service_artifacts::native,Native::open,observation,mode()?)
}
