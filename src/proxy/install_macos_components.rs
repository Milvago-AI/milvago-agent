//! Coordinate actual component-file producers under one locked Source. This
//! operation does not create accounts, enroll, load jobs or grant OS approval.
use super::*;
use crate::proxy::service_check::JobState;
use serde::{Deserialize,Serialize};
#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize,Deserialize)]
pub(super) enum Step{Binaries,Review,Application,Layout,Jobs,Launchd}
const STEPS:[Step;6]=[Step::Binaries,Step::Review,Step::Application,Step::Layout,Step::Jobs,Step::Launchd];
fn steps(jobs: JobState) -> &'static [Step] {
    match jobs { JobState::Prepared | JobState::Recovering => &STEPS[..5], JobState::Published => &STEPS }
}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Intent{schema:u32,kind:String,operation:uuid::Uuid,source:[u8;32],release:[u8;32],steps:Vec<Step>}
#[derive(Serialize)]struct Completion{schema:u32,kind:&'static str,intent_sha256:String,files:Vec<files::components::Value>}
pub(super) trait Stages{
    fn preflight(&mut self,source:&Source)->Result<()>;
    fn require_undiscovered(&self,source:&Source)->Result<()>;
    fn run(&mut self,step:Step,source:&Source,budget:&ComponentBudget,observe:&mut dyn FnMut()->Result<(Account,String)>)->Result<()>;
    fn verified(&mut self,source:&Source,budget:&ComponentBudget,jobs:JobState,observe:&mut dyn FnMut()->Result<(Account,String)>,action:&mut dyn FnMut()->Result<()>)->Result<()>;
    fn close(self)->Result<()>;
}
pub(super) fn require_undiscovered(source:&Source,global:&RootDirectory)->Result<()>{
    global.check()?;
    files::service_launchd::require_fresh_private(&source.installation)?;
    crate::proxy::service_launchd::require_undiscovered(source.public.directory(),global.directory())?;
    global.check()
}
pub(super) fn destinations(source:&Source,global:&RootDirectory,apps:&files::application_bundle::Applications)->Result<()>{
    source.check()?;global.check()?;apps.absent(&source.runtime_binding.installed_application()?)?;
    files::service_launchd::require_fresh_private(&source.installation)?;
    for name in [files::components::INTENT,files::components::COMPLETE,"service-binaries.intent.json","service-binaries.complete.json","review-bundle.intent.json","review-bundle.complete.json","application-bundle.intent.json","application-bundle.complete.json","service-layout.intent.json","service-layout.prepared.json","service-layout.delegated.json","service-layout.complete.json","service-jobs.intent.json"]{if source.installation.has_entry(name)?{return Err(refused());}}
    if source.public.review_bundle_present()?{return Err(refused());}
    for name in ["bin",".bin.pending","review-app",".review-app.pending","application-runtime.expected",".application-runtime.pending","service",".service-layout.pending","service-jobs",".service-jobs.pending","service-launchd.json",".service-launchd.pending"]{if source.public.has_entry(name)?{return Err(refused());}}
    for(stage,name)in crate::proxy::service_launchd::names(){if global.has_entry(stage)?||global.has_entry(name)?{return Err(refused());}}
    files::application_bundle::runtime_compatible(&source.public,&source.runtime_record,source.operation())
}
fn guard(source:&Source,budget:&ComponentBudget,observe:&mut dyn FnMut()->Result<(Account,String)>)->Result<()>{
    budget.check()?;source.check()?;if observe()? !=(source.account,source.machine.clone()){return Err(refused());}source.check()?;budget.check()
}
pub(super) struct Published {
    intent: Record,
    completion: Record,
    captures: files::components::Captures,
}
impl Published {
    pub(super) fn check(&self, source: &Source) -> Result<()> {
        self.intent.check_bytes(&source.installation)?;
        self.completion.check_bytes(&source.installation)?;
        self.captures.check(source)
    }
    pub(super) fn witnesses(&self) -> [[u8; 32]; 2] {
        [&self.intent, &self.completion].map(Record::witness)
    }
    pub(super) fn close(self) -> Result<()> {
        let a = self.captures.close();
        let b = self.intent.close();
        let c = self.completion.close();
        a.and(b).and(c)
    }
}

pub(super) fn requirements(source: &Source) -> Result<()> {
    let binaries = source.runtime_binding.installed_binaries()?;
    let review = source.runtime_binding.installed_review()?;
    let app = source.runtime_binding.installed_application()?;
    let mut limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    if unsafe { libc::getrlimit(libc::RLIMIT_FSIZE, &mut limit) } != 0 || limit.rlim_cur < 16384 {
        return Err(refused());
    }
    for bytes in binaries.map(|item| item.bytes()).into_iter().chain(review.executable_sizes()).chain(app.executable_sizes()) {
        if bytes > limit.rlim_cur { return Err(refused()); }
    }
    Ok(())
}

pub(super) fn perform_retained(source: &Source, limits: &ComponentBudget, jobs:JobState, mut observe: impl FnMut() -> Result<(Account, String)>, stages: &mut impl Stages) -> Result<Published> {
    if jobs == JobState::Recovering { return Err(refused()); }
    requirements(source)?;
    guard(source, limits, &mut observe)?;
    stages.preflight(source)?;
    guard(source, limits, &mut observe)?;
    let bytes = serde_json::to_vec(&Intent { schema: 1, kind: "macos-component-files".into(), operation: uuid::Uuid::new_v4(),
        source: source_hash(source), release: source.runtime_binding.release_commitment(), steps: steps(jobs).to_vec() })?;
    let lease = || limits.check();
    let intent = files::components::publish(source, false, &bytes, &lease)?;
    #[cfg(test)] files::fault(files::Fault::ComponentsIntent)?;
    let mut captures = files::components::Captures::new();
    for &step in steps(jobs) {
        guard(source, limits, &mut observe)?;
        if jobs==JobState::Prepared{stages.require_undiscovered(source)?;}
        intent.check_bytes(&source.installation)?;
        stages.run(step, source, limits, &mut observe)?;
        captures.capture(source, step)?;
        #[cfg(test)] files::fault(files::Fault::ComponentsStep)?;
        guard(source, limits, &mut observe)?;
        captures.check(source)?;
    }
    let mut completion = None;
    guard(source, limits, &mut observe)?;
    stages.verified(source, limits, jobs, &mut observe, &mut || {
        if completion.is_some() { return Err(refused()); }
        limits.check()?;
        source.check()?;
        captures.check(source)?;
        intent.check_bytes(&source.installation)?;
        let bytes = completion_bytes(&intent, &captures)?;
        completion = Some(files::components::publish(source, true, &bytes, &lease)?);
        limits.check()
    })?;
    #[cfg(test)] files::fault(files::Fault::ComponentsComplete)?;
    let published = Published { intent, completion: completion.ok_or_else(refused)?, captures };
    if jobs==JobState::Prepared{stages.require_undiscovered(source)?;}
    source.check()?;
    published.check(source)?;
    limits.check()?;
    Ok(published)
}

fn source_hash(source:&Identity)->[u8;32]{
    source_hash_for(source,source.runtime_binding.release_commitment(),source.runtime_record.bytes())
}
fn source_hash_for(source:&Identity,release:[u8;32],runtime:&[u8])->[u8;32]{
    super::super::digest(b"milvago.macos.component-files-source.v1", &[
        &release, runtime, source.provision_record.bytes(),
        source.state_record.bytes(), source.account.user_record.as_bytes(), source.account.group_record.as_bytes(), source.machine.as_bytes(),
    ])
}
fn completion_bytes(intent:&Record,captures:&files::components::Captures)->Result<Vec<u8>>{
    completion_data(intent.bytes(),captures)
}
fn completion_data(intent:&[u8],captures:&files::components::Captures)->Result<Vec<u8>>{
    Ok(serde_json::to_vec(&Completion { schema: 2, kind: "macos-component-files",
        intent_sha256: crate::sha256_hex(intent), files: captures.values() })?)
}
// Expected data only. The parent separately retains real code/jobs/layout
// observations and actual fixed-file captures; these bytes grant no authority.
pub(super) fn prospective_record_data(identity:&Identity,operation:uuid::Uuid,expected:&runtime::SuccessorRequirements,captures:&files::components::Captures,guard:&dyn Fn()->Result<()>)->Result<[Vec<u8>;2]>{
    guard()?;expected.check_binding(&identity.runtime_binding)?;
    if operation.is_nil()||operation==uuid::Uuid::max(){return Err(refused());}
    let future=expected.prospective()?;
    let pins=crate::proxy::runtime::prospective_client_bytes(future.bytes(),&future).map_err(|_|refused())?;
    if pins.service_uid()!=identity.account.uid{return Err(refused());}
    captures.check_parent(identity,guard)?;
    let intent=serde_json::to_vec(&Intent{schema:1,kind:"macos-component-files".into(),operation,
        source:source_hash_for(identity,expected.commitment(),future.bytes()),release:expected.commitment(),steps:steps(JobState::Prepared).to_vec()})?;
    let complete=completion_data(&intent,captures)?;
    expected.check_binding(&identity.runtime_binding)?;captures.check_parent(identity,guard)?;guard()?;Ok([intent,complete])
}
pub(super) fn prepared_steps()->&'static [Step]{steps(JobState::Prepared)}
// Actual current captures, for administrative recovery. The caller keeps the
// independent code/jobs/layout observations; these expected bytes are data.
pub(super) fn current_prepared_record_data(identity:&Identity,operation:uuid::Uuid,captures:&files::components::Captures,guard:&dyn Fn()->Result<()>)->Result<[Vec<u8>;2]>{
    identity.check()?;guard()?;
    if operation.is_nil()||operation==uuid::Uuid::max(){return Err(refused());}
    captures.check_parent(identity,guard)?;
    let intent=serde_json::to_vec(&Intent{schema:1,kind:"macos-component-files".into(),operation,source:source_hash(identity),release:identity.runtime_binding.release_commitment(),steps:steps(JobState::Prepared).to_vec()})?;
    let complete=completion_data(&intent,captures)?;
    captures.check_parent(identity,guard)?;identity.check()?;guard()?;Ok([intent,complete])
}
// Administrative data checks under an already retained Identity. These cannot
// manufacture a Source, ComponentBudget, service observation or activation.
pub(super) fn verify_record_data(identity:&Identity,intent:&Record,complete:&Record,lease:&dyn Fn()->Result<()>)->Result<()>{
    identity.check()?;lease()?;intent.check_bytes(&identity.installation)?;complete.check_bytes(&identity.installation)?;
    let value:Intent=serde_json::from_slice(intent.bytes())?;
    if value.schema!=1||value.kind!="macos-component-files"||value.operation.is_nil()||value.operation==uuid::Uuid::max()
        ||value.source!=source_hash(identity)||value.release!=identity.runtime_binding.release_commitment()
        ||(value.steps!=steps(JobState::Prepared)&&value.steps!=steps(JobState::Published))||serde_json::to_vec(&value)?!=intent.bytes(){return Err(refused());}
    let mut captures=files::components::Captures::new();
    let result:Result<()>=(||{for step in value.steps{captures.capture_data(identity,step,lease)?;}if completion_data(intent.bytes(),&captures)?!=complete.bytes(){return Err(refused());}
        intent.check_bytes(&identity.installation)?;complete.check_bytes(&identity.installation)?;identity.check()?;lease()})();
    let closed=captures.close();result.and(closed).and(lease())
}
pub(super) fn prepared_record_data(identity:&Identity,operation:uuid::Uuid,lease:&dyn Fn()->Result<()>)->Result<[Vec<u8>;2]>{
    identity.check()?;lease()?;if operation.is_nil()||operation==uuid::Uuid::max(){return Err(refused());}
    let intent=serde_json::to_vec(&Intent{schema:1,kind:"macos-component-files".into(),operation,source:source_hash(identity),release:identity.runtime_binding.release_commitment(),steps:steps(JobState::Prepared).to_vec()})?;
    let mut captures=files::components::Captures::new();
    let result:Result<Vec<u8>>=(||{for &step in steps(JobState::Prepared){captures.capture_data(identity,step,lease)?;}let bytes=completion_data(&intent,&captures)?;identity.check()?;lease()?;Ok(bytes)})();
    let closed=captures.close();let complete=result?;closed?;lease()?;Ok([intent,complete])
}
pub(super) fn reopen_prepared(source:&Source)->Result<Published>{
    source.check()?;
    let intent=source.installation.record_exact(files::components::INTENT,16384,0o600)?;
    let completion=source.installation.record_exact(files::components::COMPLETE,16384,0o600)?;
    let value:Intent=serde_json::from_slice(intent.bytes())?;
    if value.schema!=1 || value.kind!="macos-component-files" || value.operation.is_nil()
        || value.source!=source_hash(source) || value.release!=source.runtime_binding.release_commitment()
        || value.steps!=steps(JobState::Prepared) || serde_json::to_vec(&value)?!=intent.bytes(){
        return Err(refused());
    }
    let mut captures=files::components::Captures::new();
    for &step in steps(JobState::Prepared){captures.capture(source,step)?;}
    if completion_bytes(&intent,&captures)?!=completion.bytes(){return Err(refused());}
    let result=Published{intent,completion,captures};
    result.check(source)?;
    Ok(result)
}

pub(super) fn perform(source: Source, observe: impl FnMut() -> Result<(Account, String)>, mut stages: impl Stages) -> Result<()> {
    let limits = ComponentBudget::capture(&source);
    let result = match &limits {
        Ok(limits) => preparation::require_legacy(&source)
            .and_then(|_|perform_retained(&source, limits, JobState::Published, observe, &mut stages))
            .and_then(Published::close),
        Err(_) => Err(refused()),
    };
    let a = stages.close();
    let started = source.operation();
    let b = source.finish();
    #[cfg(test)] let fault = files::fault(files::Fault::ComponentsAck);
    #[cfg(not(test))] let fault = Ok(());
    result.and(a).and(b).and(fault)?;
    started.check()?;
    limits?.check()
}
#[cfg(target_os="macos")]
pub(super) struct Native { global: RootDirectory, apps: files::application_bundle::Applications }
#[cfg(target_os="macos")]
impl Native {
    pub(super) fn open() -> Result<Self> {
        let global = RootDirectory::open(std::path::Path::new("/Library/LaunchDaemons"), false)?;
        let apps = match files::application_bundle::Applications::installed() {
            Ok(value) => value,
            Err(error) => { let _ = global.close(); return Err(error); }
        };
        Ok(Self { global, apps })
    }
}
#[cfg(target_os="macos")]
pub(super) fn installed(source: Source, observe: impl FnMut() -> Result<(Account, String)>) -> Result<()> {
    match Native::open() {
        Ok(stages) => perform(source, observe, stages),
        Err(error) => Err::<(), _>(error).and(source.finish()),
    }
}
#[cfg(target_os="macos")]
impl Stages for Native{
    fn preflight(&mut self,source:&Source)->Result<()>{destinations(source,&self.global,&self.apps)}
    fn require_undiscovered(&self,source:&Source)->Result<()>{require_undiscovered(source,&self.global)}
    fn run(&mut self,step:Step,source:&Source,budget:&ComponentBudget,observe:&mut dyn FnMut()->Result<(Account,String)>)->Result<()>{
        self.global.check()?;self.apps.check()?;
        match step{
            Step::Binaries=>binaries::retained(source,budget,observe),Step::Review=>review_bundle::retained(source,budget,observe),Step::Application=>application_bundle::retained(source,budget,observe),Step::Layout=>service_layout::retained(source,budget,observe),Step::Jobs=>service_jobs::retained(source,budget,observe),
            Step::Launchd=>service_launchd::retained(source,budget,RootDirectory::open(std::path::Path::new("/Library/LaunchDaemons"),false)?,observe),
        }
    }
    fn verified(&mut self,source:&Source,budget:&ComponentBudget,jobs:JobState,observe:&mut dyn FnMut()->Result<(Account,String)>,action:&mut dyn FnMut()->Result<()>)->Result<()>{
        inspect_existing(source,&self.global,&self.apps,jobs,||guard(source,budget,observe),action)
    }
    fn close(self)->Result<()>{let a=self.apps.close();let b=self.global.close();a.and(b)}
}

// Observation only: publication callers retain their typed ComponentBudget.
// This helper cannot construct a publication lease or a fresh release grant.
#[cfg(target_os="macos")]
fn inspect_existing(source:&Source,global:&RootDirectory,apps:&files::application_bundle::Applications,state:JobState,mut guard:impl FnMut()->Result<()>,action:&mut dyn FnMut()->Result<()>)->Result<()>{
        use milvago_macos_artifact_identity::{inspect_installed_review,inspect_installed_application};
        let mut inspect=service_artifacts::native;
        let binaries=service_artifacts::Held::open(source.public.directory(),source.runtime_binding.installed_binaries()?,source.operation(),&mut inspect,&mut guard)?;
        let mut review=None;let mut app=None;
        let result=(||{
            let expected_review=source.runtime_binding.installed_review()?;review=Some(inspect_installed_review(&expected_review).map_err(|_|refused())?);
            let expected_app=source.runtime_binding.installed_application()?;app=Some(inspect_installed_application(&expected_app).map_err(|_|refused())?);
            let review=review.as_mut().ok_or_else(refused)?;let app=app.as_mut().ok_or_else(refused)?;
            if !review.matches(&expected_review)||!app.matches(&expected_app){return Err(refused());}
            let pins=source.runtime_binding.client(source.public.directory())?;
            let(team,_,_)=pins.agent().worker_parts();
            let jobs=crate::proxy::service_jobs::Bundle::bound(pins.digest(),team,source.account.uid,source.account.gid,&source.runtime_binding.retained())?;
            let prepared=crate::proxy::service_jobs::verify_bundle(source.public.directory(),&jobs)?;
            let inspect_jobs = || -> Result<_> {
                use crate::proxy::service_launchd;
                let (public, discovery) = (source.public.directory(), global.directory());
                match state {
                    JobState::Prepared => { require_undiscovered(source, global)?; Ok((None, None)) }
                    JobState::Published => Ok((Some(service_launchd::verify_at(public, discovery, &jobs)?), None)),
                    JobState::Recovering => Ok((None, Some(service_launchd::recovery_at(public, discovery, &jobs)?))),
                }
            };
            let initial = inspect_jobs()?;
            for after in [false,true]{
                guard()?;global.check()?;apps.check()?;binaries.revalidate(&mut inspect,&mut guard)?;review.revalidate().map_err(|_|refused())?;app.revalidate().map_err(|_|refused())?;guard()?;binaries.check()?;review.check().map_err(|_|refused())?;app.check().map_err(|_|refused())?;
                files::service_layout::verify_enrolled(source)?;
                if crate::proxy::service_jobs::verify_bundle(source.public.directory(),&jobs)?!=prepared{return Err(refused());}
                if inspect_jobs()? != initial { return Err(refused()); }
                let stamp=super::super::digest(b"milvago.macos.application-bundle-source.v1",&[&source.runtime_binding.release_commitment(),source.runtime_record.bytes(),source.provision_record.bytes(),source.state_record.bytes(),source.account.user_record.as_bytes(),source.account.group_record.as_bytes(),source.machine.as_bytes()]);source.runtime_binding.application_expected_input(stamp)?.check_published().map_err(|_|refused())?;
                if !after{action()?;}
            }Ok(())
        })();
        let a=app.map(|v|v.close().map_err(|_|refused())).transpose().map(|_|());let b=review.map(|v|v.close().map_err(|_|refused())).transpose().map(|_|());let c=binaries.close();result.and(a).and(b).and(c)

}
#[cfg(target_os="macos")]
pub(super) fn verify_existing(source:&Source,jobs:JobState,guard:impl FnMut()->Result<()>,action:&mut dyn FnMut()->Result<()>)->Result<()>{
    let global=RootDirectory::open(std::path::Path::new("/Library/LaunchDaemons"),false)?;
    let apps=match files::application_bundle::Applications::installed(){Ok(value)=>value,Err(error)=>{let closed=global.close();return Err::<(),_>(error).and(closed);}};
    let result=inspect_existing(source,&global,&apps,jobs,guard,action);let a=apps.close();let b=global.close();result.and(a).and(b)
}
