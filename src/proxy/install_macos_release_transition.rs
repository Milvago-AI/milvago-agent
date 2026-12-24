//! The old installation admits a prospective release without switching runtime.
//! Artifact custody, activation and the owned old/new handoff are later phases.
use super::*;
use serde::{Deserialize,Serialize};

#[path="install_macos_release_campaign_history.rs"]
pub(super) mod history;

const INTENT:&str="release-transition.intent.json";
const RECEIPT:&str="release-transition.admitted.json";
const LIMIT:usize=49152;

#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Intent{schema:u32,operation:uuid::Uuid,source:[u8;32],previous:[u8;32],successor:String}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt{schema:u32,intent:[u8;32],successor:[u8;32]}
/// Retain only signed public requirements before live peer authentication.
/// The complete Source check remains mandatory after its shared locks load.
pub(super) struct RetainedRequest{intent:Record,receipt:Record,candidate:Vec<u8>}
impl RetainedRequest{
    pub(super) fn operation(&self,installation:&RootDirectory)->Result<uuid::Uuid>{self.check(installation)?;Ok(canonical::<Intent>(&self.intent)?.operation)}
    pub(super) fn open(installation:&RootDirectory)->Result<Self>{
        let intent=installation.record_exact(INTENT,LIMIT,0o600)?;
        let data:Intent=canonical(&intent)?;
        let receipt=installation.record_exact(RECEIPT,4096,0o600)?;
        let proof:Receipt=canonical(&receipt)?;
        if data.schema!=1||data.operation.is_nil()||data.operation==uuid::Uuid::max()||proof.schema!=1||proof.intent!=intent.witness(){return Err(refused());}
        let value=Self{intent,receipt,candidate:data.successor.into_bytes()};value.check(installation)?;Ok(value)
    }
    pub(super) fn candidate(&self)->&[u8]{&self.candidate}
    pub(super) fn check(&self,installation:&RootDirectory)->Result<()>{self.intent.check_bytes(installation)?;self.receipt.check_bytes(installation)}
    pub(super) fn recovery_scope(&self,identity:&Identity)->Result<(uuid::Uuid,[u8;32])>{
        identity.check()?;self.check(&identity.installation)?;
        let intent:Intent=canonical(&self.intent)?;let receipt:Receipt=canonical(&self.receipt)?;
        let successor=identity.runtime_binding.successor(&self.candidate)?;
        if intent.schema!=1||intent.operation.is_nil()||intent.operation==uuid::Uuid::max()
            ||intent.source!=identity_stamp(identity)?||intent.previous!=identity.runtime_binding.release_commitment()
            ||intent.previous!=successor.previous()||intent.successor.as_bytes()!=successor.encoded()?
            ||receipt.schema!=1||receipt.intent!=self.intent.witness()||receipt.successor!=successor.commitment(){return Err(refused());}
        successor.fresh()?;identity.check()?;self.check(&identity.installation)?;
        Ok((intent.operation,super::super::digest(b"milvago.macos.retirement-operation.v1",&[&intent.source,&self.intent.witness(),&self.receipt.witness()])))
    }
    pub(super) fn close(self)->Result<()>{let a=self.intent.close();let b=self.receipt.close();a.and(b)}
    pub(super) fn bind(self,source:&Source)->Result<Admission>{
        self.check(&source.installation)?;
        let successor=source.runtime_binding.successor(&self.candidate)?;
        let value=Admission{intent:self.intent,receipt:self.receipt,successor};value.check(source)?;Ok(value)
    }
}

fn source_stamp(source:&Source)->Result<[u8;32]>{
    source.check()?;let value=identity_stamp(source)?;source.check()?;Ok(value)
}
fn identity_stamp(source:&Identity)->Result<[u8;32]>{
    source.check()?;
    let directories=[source.public.directory().persistent_identity()?,source.installation.directory().persistent_identity()?,source.registration.directory().persistent_identity()?];
    Ok(super::super::digest(b"milvago.macos.release-admission-source.v2",&[
        &service_launchd::stamp(source),&source.runtime_binding.intent_witness(),
        &source.runtime_record.witness(),&source.provision_record.witness(),
        &source.key_record.witness(),&source.state_record.witness(),&serde_json::to_vec(&directories)?,
    ]))
}
pub(super) fn canonical<T:serde::de::DeserializeOwned+Serialize>(record:&Record)->Result<T>{
    let value:T=serde_json::from_slice(record.bytes())?;
    if serde_json::to_vec(&value)?!=record.bytes(){return Err(refused());}Ok(value)
}

// This proof is scoped to manifest admission. It grants neither artifact
// execution nor access to a different quota origin or installation context.
pub(super) struct Admission{intent:Record,receipt:Record,successor:runtime::VerifiedSuccessor}
/// Expected future artifacts and locations, never current runtime authority.
pub(super) struct Artifacts{
    pub(super) binaries:[milvago_macos_artifact_identity::ExpectedInstalledBinary;2],
    pub(super) review:milvago_macos_artifact_identity::ExpectedInstalledReview,
    pub(super) application:milvago_macos_artifact_identity::ExpectedInstalledApplication,
    pub(super) source:milvago_macos_artifact_identity::ReleaseLocation,
    pub(super) staging:milvago_macos_artifact_identity::ReleaseLocation,
}
impl Admission{
    pub(super) fn parent_requirements(&self,source:&Source)->Result<(uuid::Uuid,runtime::SuccessorRequirements)>{
        self.check(source)?;let operation=self.operation(source)?;
        let expected=source.runtime_binding.successor_requirements(&self.successor.encoded()?)?;
        self.check(source)?;Ok((operation,expected))
    }
    pub(super) fn successor_commitment(&self,source:&Source)->Result<[u8;32]>{self.check(source)?;Ok(self.successor.commitment())}
    pub(super) fn successor_peers(&self,source:&Source)->Result<runtime::LifecyclePeers>{self.check(source)?;self.successor.peers()}
    pub(super) fn operation(&self,source:&Source)->Result<uuid::Uuid>{self.check(source)?;Ok(canonical::<Intent>(&self.intent)?.operation)}
    pub(super) fn witness(&self,source:&Source)->Result<[u8;32]>{
        self.check(source)?;Ok(super::super::digest(b"milvago.macos.release-admission.v1",&[&self.intent.witness(),&self.receipt.witness(),&self.successor.commitment()]))
    }
    pub(super) fn publication_budget_at(
        &self, utc: milvago_browser_agent::Timestamp, monotonic: Instant, operation: BootstrapBudget,
    ) -> Result<runtime::PublicationBudget> {
        self.successor.publication_budget_at(utc, monotonic, operation)
    }
    pub(super) fn artifacts(&self,source:&Source)->Result<Artifacts>{
        use milvago_macos_artifact_identity::{ReleaseLocation,ReleaseStage};
        self.check(source)?;let intent:Intent=canonical(&self.intent)?;let operation=intent.operation.to_string();
        let artifacts=Artifacts{binaries:self.successor.binary_artifacts()?,review:self.successor.review_artifact()?,application:self.successor.application_artifact()?,
            source:ReleaseLocation::new(&operation,ReleaseStage::Source).map_err(|_|refused())?,
            staging:ReleaseLocation::new(&operation,ReleaseStage::Staging).map_err(|_|refused())?};
        self.check(source)?;Ok(artifacts)
    }
    pub(super) fn open(source:&Source)->Result<Self>{
        let intent=source.installation.record_exact(INTENT,LIMIT,0o600)?;
        let value:Intent=canonical(&intent)?;
        let successor=source.runtime_binding.successor(value.successor.as_bytes())?;
        let receipt=source.installation.record_exact(RECEIPT,4096,0o600)?;
        let value=Self{intent,receipt,successor};value.check(source)?;Ok(value)
    }
    pub(super) fn check(&self,source:&Source)->Result<()>{
        self.intent.check_bytes(&source.installation)?;self.receipt.check_bytes(&source.installation)?;
        let intent:Intent=canonical(&self.intent)?;let receipt:Receipt=canonical(&self.receipt)?;
        if intent.schema!=1||intent.operation.is_nil()||intent.operation==uuid::Uuid::max()
            ||intent.source!=source_stamp(source)?||intent.previous!=source.runtime_binding.release_commitment()
            ||intent.previous!=self.successor.previous()||intent.successor.as_bytes()!=self.successor.encoded()?
            ||receipt.schema!=1||receipt.intent!=self.intent.witness()||receipt.successor!=self.successor.commitment(){return Err(refused());}
        self.successor.fresh()?;source.check()
    }
    pub(super) fn durable(&self,source:&Source,guard:&impl Fn()->Result<()>)->Result<()>{
        for record in [&self.intent,&self.receipt]{guard()?;self.check(source)?;record.durable(&source.installation)?;self.check(source)?;guard()?;}Ok(())
    }
    pub(super) fn close(self)->Result<()>{self.intent.close().and(self.receipt.close())}
}

// These observations only schedule the supervised workers. Each worker
// acquires its own locks and independently checks the current authorization.
#[derive(Debug, PartialEq, Eq)]
pub(in crate::proxy) enum CampaignStep { Idle, Admit, RestoreSupervisor }

impl CampaignStep {
    pub(in crate::proxy) fn run(self, limits: impl FnOnce() -> Result<()>,
        admit: impl FnOnce() -> Result<()>, prepare: impl FnOnce() -> Result<()>) -> Result<()> {
        if self == Self::Idle { return Ok(()); }
        limits()?;
        if self == Self::Admit { admit()?; }
        prepare()
    }
}

// Pending records belong to activation recovery too. The admission worker
// runs in a separate process and cannot rely on the scheduler's observation.
fn activation_in_progress(installation: &RootDirectory) -> Result<bool> {
    use files::release_origin::{ACTIVATION, ACTIVATION_STAGE, RUNNING, RUNNING_STAGE, FINALIZING, FINALIZING_STAGE};
    for name in [ACTIVATION, ACTIVATION_STAGE, RUNNING, RUNNING_STAGE, FINALIZING, FINALIZING_STAGE] {
        if installation.has_entry(name)? {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(super) fn campaign_step(
    installation: &RootDirectory,
    state: &crate::protected_unix::Directory,
    supervisor_loaded: impl FnOnce() -> Result<bool>,
) -> Result<CampaignStep> {
    use CampaignStep::{Admit, Idle, RestoreSupervisor};
    match state.open_regular("update-campaign.json", 32768, true) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Idle),
        Err(error) => return Err(error.into()),
        Ok(file) => files::close(file)?,
    }
    if activation_in_progress(installation)? {
        return Ok(Idle);
    }
    if !installation.has_entry(release_executable::RECEIPT)? {
        if !installation.has_entry("runtime-bootstrap.json")? { return Ok(Admit); }
        let installed = installation.record_exact("runtime-bootstrap.json", 16384, 0o600)?;
        let bootstrap: serde_json::Value = serde_json::from_slice(installed.bytes())?;
        let request = match state.read("update-runtime.json", 16384, true) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => { installed.close()?; return Ok(Admit); }
            Err(e) => return Err(e.into()),
        };
        let due = bootstrap.get("release_request").and_then(|v|v.as_str()).map(str::as_bytes) != Some(request.as_slice());
        installed.check_bytes(installation)?; installed.close()?; return Ok(if due { Admit } else { Idle });
    }
    let staged = installation.record_exact(release_executable::RECEIPT, 4096, 0o600)?;
    let retained = RetainedRequest::open(installation)?;
    let runtime = state.read("update-runtime.json", 16384, true)?;
    // A durable executable receipt survives a lost launchd registration.
    // Probe only for the already admitted request. An ambiguous observation
    // must not trigger a new installation or a second registration.
    let step = if retained.candidate() != runtime.as_slice() {
        Admit
    } else if supervisor_loaded()? {
        Idle
    } else {
        RestoreSupervisor
    };
    retained.check(installation)?;
    staged.check_bytes(installation)?;
    retained.close()?;
    staged.close()?;
    Ok(step)
}

// The package cache and Apple receipt must not get ahead of an already
// admitted transition. Source holds the enrollment lock across this check.
pub(super) fn check_campaign_candidate(
    source: &Source,
    request: &[u8],
    version: &str,
) -> Result<()> {
    if activation_in_progress(&source.installation)? {
        return Err(refused());
    }
    let successor = source.runtime_binding.successor(request)?;
    if successor.version()? != version {
        return Err(refused());
    }
    match (
        source.installation.has_entry(INTENT)?,
        source.installation.has_entry(RECEIPT)?,
    ) {
        (false, false) => source.check(),
        (true, true) => {
            let retained = Admission::open(source)?;
            let checked = if retained.successor.encoded()? == successor.encoded()? {
                retained.check(source)
            } else {
                Err(refused())
            };
            checked.and(retained.close())
        }
        _ => Err(refused()),
    }
}

pub(super) fn perform(source:Source,bytes:&[u8],observe:impl Fn()->Result<(Account,String)>,
    inspect:impl Fn(&milvago_macos_artifact_identity::ExpectedInstalledBinary)->Result<()>)->Result<()>{
    let observation=ObservationBudget::capture(&source)?;
    perform_retained(source,bytes,observe,inspect,observation)
}
fn perform_retained(source:Source,bytes:&[u8],observe:impl Fn()->Result<(Account,String)>,
    inspect:impl Fn(&milvago_macos_artifact_identity::ExpectedInstalledBinary)->Result<()>,observation:ObservationBudget)->Result<()>{
    after_admission(source,bytes,observe,inspect,observation,|_,_,_|Ok(()))
}
fn after_admission(source:Source,bytes:&[u8],observe:impl Fn()->Result<(Account,String)>,
    inspect:impl Fn(&milvago_macos_artifact_identity::ExpectedInstalledBinary)->Result<()>,observation:ObservationBudget,
    next:impl FnOnce(&Source,&Admission,runtime::PublicationBudget)->Result<()>)->Result<()>{
    observation.check()?;
    let time=source.operation();
    let utc=milvago_browser_agent::Timestamp::now();let monotonic=Instant::now();
    let successor=source.runtime_binding.successor(bytes)?;
    let publication=successor.publication_budget_at(utc, monotonic, time)?;
    let result=(||->Result<()>{
        source.check()?;time.check()?;publication.check()?;
        // A signed pair cannot enter the base-only manual admission path.
        successor.require_standalone()?;
        let [expected,_]=source.runtime_binding.installed_binaries()?;
        let old=service_artifacts::HeldAgent::open(source.public.directory(),expected,source.operation())?;
        let guard=||->Result<()>{
            observation.check()?;time.check()?;publication.check()?;successor.fresh()?;source.check()?;
            old.revalidate(source.public.directory(),&inspect)?;
            if observe()? !=(source.account,source.machine.clone()){return Err(refused());}
            old.check(source.public.directory())?;source.check()?;time.check()?;publication.check()?;observation.check()
        };
        let prepared=(||->Result<Admission>{
            guard()?;
            let root=&source.installation;
            if activation_in_progress(root)? {
                return Err(refused());
            }
            let present=(root.has_entry(INTENT)?,root.has_entry(RECEIPT)?);
            let admission=match present{
                (true,true)=>{
                    let admission=Admission::open(&source)?;
                    if admission.successor.encoded()?!=successor.encoded()?{return Err(refused());}admission
                },
                (false,false)=>{
                    let value=Intent{schema:1,operation:uuid::Uuid::new_v4(),source:source_stamp(&source)?,
                        previous:successor.previous(),successor:String::from_utf8(successor.encoded()?)?};
                    let bytes=serde_json::to_vec(&value)?;
                    let intent=root.create_leased(INTENT,&bytes,0o600,&||{
                        guard()?;if root.has_entry(RECEIPT)?{return Err(refused());}time.check()?;publication.check()
                    })?;
                    intent.check_bytes(root)?;intent.durable(root)?;guard()?;intent.check_bytes(root)?;
                    #[cfg(test)]files::fault(files::Fault::ReleaseAdmissionIntent)?;
                    let bytes=serde_json::to_vec(&Receipt{schema:1,intent:intent.witness(),successor:successor.commitment()})?;
                    let receipt=root.create_leased(RECEIPT,&bytes,0o600,&||{
                        guard()?;intent.check_bytes(root)?;time.check()?;publication.check()
                    })?;
                    // Reopen only the parsed manifest. Both original record
                    // handles remain owned through the final guarded closes.
                    Admission{intent,receipt,successor:source.runtime_binding.successor(value.successor.as_bytes())?}
                },
                _=>return Err(refused()),
            };
            let _=admission.artifacts(&source)?;
            admission.durable(&source,&guard)?;guard()?;admission.check(&source)?;
            #[cfg(test)]files::fault(files::Fault::ReleaseAdmissionComplete)?;
            Ok(admission)
        })();
        let outcome=match prepared{Ok(admission)=>{
            let checked=guard().and(admission.check(&source)).and_then(|_|next(&source,&admission,publication))
                .and_then(|_|guard()).and_then(|_|admission.check(&source));
            let closed=admission.close();checked.and(closed)
        },Err(error)=>Err(error)};
        let closed=old.close();outcome.and(closed)
    })();
    let closed=source.finish();
    #[cfg(test)]AFTER_CLOSE.with(|value|{if let Some(delay)=value.take(){std::thread::sleep(delay);}});
    result.and(closed).and(time.check()).and(publication.check()).and(observation.check())
}

#[cfg(test)]std::thread_local!{static AFTER_CLOSE:std::cell::Cell<Option<std::time::Duration>>=const{std::cell::Cell::new(None)};}
#[cfg(test)]
pub(super) fn fixture_close_budget(source:Source,bytes:&[u8],observation:ObservationBudget,delay:std::time::Duration)->Result<()>{
    AFTER_CLOSE.with(|value|{assert!(value.get().is_none());value.set(Some(delay));});
    let account=source.account;let machine=source.machine.clone();
    let result=perform_retained(source,bytes,||Ok((account,machine.clone())),|_|Ok(()),observation);
    AFTER_CLOSE.with(|value|value.set(None));result
}

#[cfg(target_os="macos")]
pub(super) fn installed(campaign:bool)->Result<()>{
    let budget=if campaign {BootstrapBudget::complete()?} else {BootstrapBudget::capture(std::time::Duration::from_secs(30))?};
    if unsafe{libc::getuid()}!=0||unsafe{libc::geteuid()}!=0{return Err(refused());}
    let path=std::path::Path::new("/Library/Application Support/Milvago").join(crate::extension_update::EDITION);
    let public=RootDirectory::open(&path,false)?;
    let uid=crate::proxy::runtime::read_client(public.directory())?.service_uid();
    let observe=||->Result<(Account,String)>{
        budget.check()?;
        let value=(Account::installed(uid)?,format!("macos|{}",crate::macos::platform_uuid().ok_or_else(refused)?));
        budget.check()?;Ok(value)
    };
    let(account,machine)=observe()?;
    let identity=Identity::load_inner(public,RootDirectory::open(&path.join("installation"),true)?,
        RootDirectory::open(&path.join("installation/registration"),true)?,account,machine,None,Some(budget))?;
    let source=Source::from_identity(identity)?;
    let observation=ObservationBudget::capture(&source)?;
    // Capture the old locked Source before accepting a prospective manifest.
    // Input waiting never starts a fresh identity or lock acquisition budget.
    if campaign {
        use crate::maintenance_diagnostic::check;
        let prepared = (|| -> Result<Vec<u8>> {
            let state = check(c"open_campaign_cache", source.public.directory().directory("state", source.account.uid, true).map_err(Into::into))?;
            let notice = check(c"read_cached_offer", state.read("update-campaign.json", 32768, true).map_err(Into::into))?;
            let runtime = check(c"read_cached_manifest", state.read("update-runtime.json", 16384, true).map_err(Into::into))?;
            let guard = || -> Result<()> { observation.check()?; source.check()?; budget.check() };
            // The admission worker starts in a fresh process. Load the administrator's
            // transport settings from the verified installation for all three requests.
            let settings = crate::config::load(&source.public.service_home());
            let mut prior = None;
            let result = crate::update::confirm_native_campaign(settings, &source.provision.0, &source.state.0,
                source.runtime_binding.version(), &notice, &runtime, |release| {
                    guard()?;
                    check(c"candidate_identity", check_campaign_candidate(&source, &runtime, &release.version))?;
                    let observed = check(c"prior_deposit_receipt", files::campaign_deposit::before_package_stage(
                        &source.installation, release, source.runtime_binding.version(), &guard,
                    ))?;
                    check(c"campaign_package_binding", source.runtime_binding.successor(&runtime)?
                        .check_package(observed.combined, &release.sha256))?;
                    let package = check(c"open_cached_package", state.staged_update_package(release.size).map_err(Into::into))?;
                    files::campaign_package::stage(&source.installation, package, release, &guard, |path| {
                        crate::proxy::install_operation::apple_package::assess(path, source.runtime_binding.signing_team(), observed.combined, &guard)
                    })?;
                    prior = Some(observed);
                    Ok(())
                }, guard);
            state.close()?;
            let (release, request) = result?;
            let prior = prior.ok_or_else(refused)?;
            let successor = source.runtime_binding.successor(&request)?;
            if successor.version()? != release.version {return Err(refused());}
            successor.check_package(prior.combined, &release.sha256)?;
            let [expected, _] = source.runtime_binding.installed_binaries()?;
            let old = service_artifacts::HeldAgent::open(source.public.directory(), expected, source.operation())?;
            let valid = || -> Result<()> {
                guard()?;
                successor.fresh()?;
                if release.expires_at <= milvago_browser_agent::Timestamp::now() {return Err(refused());}
                old.check(source.public.directory())?;
                Ok(())
            };
            old.revalidate(source.public.directory(), &service_artifacts::native)?;
            valid()?;
            let deposited = files::campaign_deposit::native(&source.installation, &release, source.runtime_binding.version(), prior, &valid);
            let closed = old.close();
            deposited.and(closed)?;
            Ok(request)
        })();
        return match prepared {
            Ok(bytes) => after_admission(source, &bytes, &observe, service_artifacts::native, observation, |source, admission, publication| {
                let lease = || -> Result<()> { observation.check()?; publication.check() };
                let package = files::package::Package::installed_version(admission.successor.version()?)?;
                let result = (|| {
                    let input = package.successor_input(&admission.artifacts(source)?, source.operation(), admission.operation(source)?, &lease)?;
                    release_import::import_admitted(source, admission, input, &observe, service_artifacts::native,
                        release_staging::Native::open, observation, publication)
                })();
                result.and(package.close()).and(lease())
            }),
            Err(error) => {source.finish()?; Err(error)}
        };
    }
    match provision::read_input(libc::STDIN_FILENO,budget.deadline){
        Ok(bytes)=>perform_retained(source,&bytes,observe,service_artifacts::native,observation),
        Err(error)=>{source.finish()?;Err(error)},
    }
}
