//! Retire the two published jobs under their original installation identity.
//! An acknowledgement describes bootout acceptance, never process quiescence.
use super::*;
use crate::proxy::{service_jobs::Bundle, service_launchd::Job};
use serde::{Deserialize, Serialize};

#[cfg(target_os="macos")]
#[path="install_macos_service_retirement/native.rs"]
mod native;

const INTENT: &str = "service-retirement.intent.json";
const COMPLETE: &str = "service-retirement.accepted.json";
const KIND: &str = "macos-service-retirement";
const LIMIT: usize = 4096;
const ORDER: [Job; 2] = [Job::Maintenance, Job::Agent];
fn denied() -> Box<dyn std::error::Error + Send + Sync> { "macOS service retirement requires reconciliation".into() }
#[cfg(target_os="macos")]
pub(super) fn require_active_path() -> Result<()> {
    let path=std::path::Path::new("/Library/Application Support/Milvago").join(crate::extension_update::EDITION);
    let public=RootDirectory::open(&path,false)?;
    let private=RootDirectory::open(&path.join("installation"),true)?;
    let result=require_active(&public,&private);
    let closed=public.close().and(private.close()); result.and(closed)
}
fn names(job: Job) -> (&'static str, &'static str) {
    match job {
        Job::Maintenance => ("service-retire-maintenance.intent.json", "service-retire-maintenance.accepted.json"),
        Job::Agent => ("service-retire-agent.intent.json", "service-retire-agent.accepted.json"),
    }
}

pub(super) fn require_active(public: &RootDirectory, installation: &RootDirectory) -> Result<()> {
    for name in [crate::proxy::service_launchd::RETIREMENT,crate::proxy::service_launchd::PROVIDER_RETIREMENT,crate::proxy::service_launchd::PROVIDER_RETIREMENT_STAGE,crate::proxy::service_launchd::RELEASE_MUTATION] {if public.has_entry(name)? {return Err(denied());}}
    for name in [INTENT, COMPLETE].into_iter().chain(ORDER.into_iter().flat_map(|j| { let (a,b)=names(j); [a,b] })) {
        if installation.has_entry(name)? { return Err(denied()); }
    }
    Ok(())
}

pub(super) trait Manager {
    fn boot_session(&self) -> Result<uuid::Uuid>;
    fn unregister(&self, job: Job, lease: &dyn Fn() -> Result<()>) -> Result<()>;
    fn service_processes_absent(&self, uid: u32, lease: &dyn Fn() -> Result<()>) -> Result<()>;
}

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(super) enum ProcessOwner { Effective, Real }
impl ProcessOwner {
    pub(super) fn flavor(self)->u32 { match self { Self::Effective=>4, Self::Real=>5 } }
}
// An empty one-PID filtered query cannot be a truncated nonempty result. A
// positive Root control also prevents adopting an unavailable API as absence.
// These passages are point observations, not an atomic or durable cleanup grant.
pub(super) fn service_process_probes(uid:u32, lease:&dyn Fn()->Result<()>,
    mut probe:impl FnMut(ProcessOwner,u32)->(i32,i32,i32))->Result<()> {
    if uid==0 || uid>i32::MAX as u32 { return Err(denied()); }
    for owner in [ProcessOwner::Effective,ProcessOwner::Real,ProcessOwner::Effective,ProcessOwner::Real] {
        lease()?;
        let (bytes,error,pid)=probe(owner,0);
        lease()?;
        if bytes!=std::mem::size_of::<libc::pid_t>() as i32 || error!=0 || pid<0 { return Err(denied()); }
        lease()?;
        let (bytes,error,pid)=probe(owner,uid);
        lease()?;
        if bytes!=0 || error!=0 || pid != -1 { return Err(denied()); }
    }
    lease()
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Intent {
    schema: u32, kind: String, operation: uuid::Uuid, boot: uuid::Uuid, edition: String,
    source: [u8;32], release: [u8;32], publication: [[u8;32];2],
}
#[derive(Serialize)]
struct JobIntent { schema: u32, parent: [u8;32], job: Job, ordinal: usize }
#[derive(Serialize)]
struct Acceptance { schema: u32, intent: [u8;32] }
#[derive(Serialize)]
struct Completion { schema: u32, kind: &'static str, intent: [u8;32], acknowledgements: [[u8;32];2] }
#[derive(Clone, Copy)]
enum Attempt { Fresh, Pending, Accepted([u8;32]) }

#[derive(Default)]
struct Proofs { private: Vec<Record>, public: Vec<Record> }
impl Proofs {
    fn check(&self, identity: &Identity) -> Result<()> {
        self.check_detached(&identity.public,&identity.installation)
    }
    fn check_detached(&self,public:&RootDirectory,installation:&RootDirectory)->Result<()>{
        for record in &self.private { record.check_bytes(installation)?; }
        for record in &self.public { record.check_bytes(public)?; }
        Ok(())
    }
    fn durable(&self, identity: &Identity, lease: &impl Fn() -> Result<()>) -> Result<()> {
        for (records, root) in [(&self.private, &identity.installation), (&self.public, &identity.public)] {
            for record in records { lease()?; self.check(identity)?; record.durable(root)?; lease()?; self.check(identity)?; }
        }
        Ok(())
    }
    fn close(self) -> Result<()> {
        let mut result = Ok(());
        for record in self.private.into_iter().chain(self.public) { result = result.and(record.close()); }
        result
    }
}

struct Context {
    preparation: Option<preparation::RetirementEvidence>,
    publication: files::service_launchd::Published,
    bundle: Bundle, boot: uuid::Uuid, source: [u8;32], release: [u8;32], budget: BootstrapBudget,
}
impl Context {
    fn capture(identity: &Identity, global: &RootDirectory, budget: BootstrapBudget, manager: &impl Manager) -> Result<Self> {
        budget.check()?; identity.check()?;
        let bundle = identity.runtime_binding.service_jobs(identity.public.directory())?;
        let preparation = preparation::RetirementEvidence::capture(identity)?;
        let source = service_launchd::stamp(identity);
        let publication = files::service_launchd::reopen(&identity.public, &identity.installation, global,
            source, preparation.as_ref().map_or([0;32], preparation::RetirementEvidence::witness), &bundle)?;
        let boot = manager.boot_session()?;
        if boot.is_nil() || boot == uuid::Uuid::max() { return Err(denied()); }
        let context = Self { preparation, publication, bundle, boot, source,
            release: identity.runtime_binding.release_commitment(), budget };
        context.pure(identity, global)?;
        Ok(context)
    }
    fn pure(&self, identity: &Identity, global: &RootDirectory) -> Result<()> {
        self.budget.check()?; identity.check()?;
        identity.runtime_record.check_bytes(&identity.public)?;
        identity.provision_record.check_bytes(&identity.installation)?;
        identity.key_record.check_bytes(&identity.registration)?; identity.state_record.check_bytes(&identity.registration)?;
        if let Some(preparation) = &self.preparation { preparation.check(identity)?; }
        self.publication.check_at(&identity.public, &identity.installation, global, &self.bundle)?;
        self.budget.check()
    }
    fn check(&self, identity: &Identity, global: &RootDirectory, proofs: &Proofs,
        observe: &mut impl FnMut() -> Result<(Account,String)>, manager: &impl Manager) -> Result<()> {
        self.pure(identity, global)?; proofs.check(identity)?;
        if observe()? != (identity.account, identity.machine.clone()) || manager.boot_session()? != self.boot { return Err(denied()); }
        self.pure(identity, global)?; proofs.check(identity)
    }
    fn expected(&self, operation: uuid::Uuid) -> Intent {
        Intent { schema: 1, kind: KIND.into(), operation, boot: self.boot, edition: crate::extension_update::EDITION.into(),
            source: self.source, release: self.release, publication: self.publication.witnesses() }
    }
    fn encoded(&self,operation:uuid::Uuid)->Result<Vec<u8>> {
        let bytes=serde_json::to_vec(&self.expected(operation))?;
        let input=milvago_macos_artifact_identity::ApplicationRetirementRequest::from_bytes(&bytes).map_err(|_|denied())?;
        let edition=if crate::extension_update::EDITION=="community"{milvago_macos_artifact_identity::Edition::Community}else{milvago_macos_artifact_identity::Edition::Commercial};
        if input.edition()!=edition || input.operation()!=operation.as_bytes() || input.boot()!=self.boot.as_bytes()
            || input.source()!=&self.source || input.release_commitment()!=&self.release
            || input.publication()!=&self.publication.witnesses() { return Err(denied()); }
        Ok(bytes)
    }
    fn close(self) -> Result<()> {
        let publication = self.publication.close();
        let preparation = self.preparation.map(preparation::RetirementEvidence::close).transpose().map(|_|());
        publication.and(preparation)
    }
}

fn header(context: &Context, identity: &Identity, global: &RootDirectory, proofs: &mut Proofs) -> Result<[u8;32]> {
    let root = &identity.installation;
    let existing = root.has_entry(INTENT)?;
    if !existing {
        if identity.public.has_entry(crate::proxy::service_launchd::RETIREMENT)? || root.has_entry(COMPLETE)? { return Err(denied()); }
        for job in ORDER { let (a,b)=names(job); if root.has_entry(a)? || root.has_entry(b)? { return Err(denied()); } }
    }
    let record = if existing {
        let record = root.record_exact(INTENT, LIMIT, 0o600)?;
        let parsed: Intent = serde_json::from_slice(record.bytes())?;
        if parsed.operation.is_nil() || parsed.operation == uuid::Uuid::max()
            || context.encoded(parsed.operation)? != record.bytes() { return Err(denied()); }
        record
    } else {
        root.create_leased(INTENT, &context.encoded(uuid::Uuid::new_v4())?, 0o600, &||context.pure(identity, global))?
    };
    let witness = record.witness();
    let bytes = record.bytes().to_vec(); proofs.private.push(record);
    let marker = if identity.public.has_entry(crate::proxy::service_launchd::RETIREMENT)? {
        let record = identity.public.record_exact(crate::proxy::service_launchd::RETIREMENT, LIMIT, 0o644)?;
        if record.bytes() != bytes { return Err(denied()); } record
    } else {
        proofs.check(identity)?;
        identity.public.create_leased(crate::proxy::service_launchd::RETIREMENT, &bytes, 0o644, &|| {
            context.pure(identity, global)?; proofs.check(identity)
        })?
    };
    proofs.public.push(marker); proofs.check(identity)?;
    Ok(witness)
}
fn attempt(identity: &Identity, job: Job, expected: &[u8], proofs: &mut Proofs) -> Result<Attempt> {
    let root = &identity.installation; let (intent, accepted) = names(job);
    if !root.has_entry(intent)? {
        if root.has_entry(accepted)? { return Err(denied()); } return Ok(Attempt::Fresh);
    }
    let record = root.record_exact(intent, LIMIT, 0o600)?;
    if record.bytes() != expected { return Err(denied()); }
    let bytes = serde_json::to_vec(&Acceptance { schema: 1, intent: record.witness() })?;
    proofs.private.push(record);
    if !root.has_entry(accepted)? { return Ok(Attempt::Pending); }
    let record = root.record_exact(accepted, LIMIT, 0o600)?;
    if record.bytes() != bytes { return Err(denied()); }
    let witness = record.witness(); proofs.private.push(record); Ok(Attempt::Accepted(witness))
}
fn run(context: &Context, identity: &Identity, global: &RootDirectory, proofs: &mut Proofs,
    observe: &mut impl FnMut() -> Result<(Account,String)>, manager: &impl Manager) -> Result<()> {
    context.check(identity, global, proofs, observe, manager)?;
    let parent = header(context, identity, global, proofs)?;
    let requests = ORDER.map(|job| serde_json::to_vec(&JobIntent { schema: 1, parent, job, ordinal: if job == Job::Maintenance {0} else {1} })).into_iter().collect::<std::result::Result<Vec<_>,_>>()?;
    let mut attempts = [Attempt::Fresh;2];
    for index in 0..2 { attempts[index]=attempt(identity, ORDER[index], &requests[index], proofs)?; }
    if attempts.iter().any(|state|matches!(state,Attempt::Pending))
        || matches!(attempts[0],Attempt::Fresh) && !matches!(attempts[1],Attempt::Fresh)
        || identity.installation.has_entry(COMPLETE)? && attempts.iter().any(|s|!matches!(s,Attempt::Accepted(_))) { return Err(denied()); }
    let mut acknowledgements = [[0;32];2];
    for index in 0..2 {
        context.check(identity, global, proofs, observe, manager)?;
        proofs.durable(identity, &||context.pure(identity, global))?;
        if let Attempt::Accepted(witness)=attempts[index] { acknowledgements[index]=witness; continue; }
        let job=ORDER[index]; let (intent, accepted)=names(job);
        let record=identity.installation.create_leased(intent, &requests[index], 0o600, &|| { context.pure(identity, global)?; proofs.check(identity) })?;
        let witness=record.witness(); proofs.private.push(record);
        context.check(identity, global, proofs, observe, manager)?;
        proofs.durable(identity, &||context.pure(identity, global))?;
        manager.unregister(job, &|| { context.pure(identity, global)?; proofs.check(identity) })?;
        context.check(identity, global, proofs, observe, manager)?;
        let record=identity.installation.create_leased(accepted, &serde_json::to_vec(&Acceptance { schema: 1, intent: witness })?, 0o600,
            &|| { context.pure(identity, global)?; proofs.check(identity) })?;
        acknowledgements[index]=record.witness(); proofs.private.push(record);
        context.check(identity, global, proofs, observe, manager)?;
    }
    context.check(identity, global, proofs, observe, manager)?;
    manager.service_processes_absent(identity.account.uid, &|| {
        context.pure(identity, global)?; proofs.check(identity)
    })?;
    context.check(identity, global, proofs, observe, manager)?;
    let bytes=serde_json::to_vec(&Completion { schema: 1, kind: "macos-service-retirement-accepted", intent: parent, acknowledgements })?;
    let record=if identity.installation.has_entry(COMPLETE)? {
        let record=identity.installation.record_exact(COMPLETE, LIMIT, 0o600)?;
        if record.bytes()!=bytes { return Err(denied()); } record
    } else { identity.installation.create_leased(COMPLETE, &bytes, 0o600, &|| { context.pure(identity, global)?; proofs.check(identity) })? };
    proofs.private.push(record);
    context.check(identity, global, proofs, observe, manager)?;
    proofs.durable(identity, &||context.pure(identity, global))?;
    context.check(identity, global, proofs, observe, manager)?;
    manager.service_processes_absent(identity.account.uid, &|| {
        context.pure(identity, global)?; proofs.check(identity)
    })?;
    context.check(identity, global, proofs, observe, manager)
}
// A read-only authorization archive for later withdrawal. Its boot records
// history; it never attests current loaded jobs, processes or Provider absence.
pub(super) struct Completed { proofs:Proofs, witness:[u8;32], boot:uuid::Uuid }
impl Completed {
    pub(super) fn capture(identity:&Identity,publication:[[u8;32];2])->Result<Self> {
        let value = Self::from_source(identity, service_launchd::stamp(identity), identity.runtime_binding.release_commitment(), publication, &identity.public,
            &|_, name| identity.installation.record_exact(name, LIMIT, 0o600))?;
        value.check(identity)?;
        Ok(value)
    }
    fn from_source(identity:&Identity,source:[u8;32],release:[u8;32],publication:[[u8;32];2],
        marker_root: &RootDirectory, read: &impl Fn(usize, &'static str) -> Result<Record>) ->Result<Self> {
        identity.check()?;
        let mut proofs=Proofs::default();
        let intent=read(0, INTENT)?;
        let parsed:Intent=serde_json::from_slice(intent.bytes())?;
        if parsed.schema!=1 ||parsed.kind!=KIND ||parsed.operation.is_nil() ||parsed.operation==uuid::Uuid::max()
            ||parsed.boot.is_nil() ||parsed.boot==uuid::Uuid::max() ||parsed.edition!=crate::extension_update::EDITION
            ||parsed.source!=source ||parsed.release!=release
            ||parsed.publication!=publication ||serde_json::to_vec(&parsed)?!=intent.bytes()
            ||milvago_macos_artifact_identity::ApplicationRetirementRequest::from_bytes(intent.bytes()).is_err() {return Err(denied());}
        let parent=intent.witness();
        let marker=marker_root.record_exact(crate::proxy::service_launchd::RETIREMENT,LIMIT,0o644)?;
        if marker.bytes()!=intent.bytes(){return Err(denied());}
        proofs.private.push(intent);proofs.public.push(marker);
        let mut acknowledgements=[[0;32];2];
        for (index,job)in ORDER.into_iter().enumerate(){
            let request=serde_json::to_vec(&JobIntent{schema:1,parent,job,ordinal:index})?;
            let (intent_name, ack_name) = names(job);
            let intent = read(1 + 2 * index, intent_name)?;
            if intent.bytes() != request { return Err(denied()); }
            let ack = read(2 + 2 * index, ack_name)?;
            if ack.bytes() != serde_json::to_vec(&Acceptance { schema: 1, intent: intent.witness() })? { return Err(denied()); }
            acknowledgements[index] = ack.witness();
            proofs.private.push(intent);
            proofs.private.push(ack);
        }
        let complete=read(5, COMPLETE)?;
        if complete.bytes()!=serde_json::to_vec(&Completion{schema:1,kind:"macos-service-retirement-accepted",intent:parent,acknowledgements})? {return Err(denied());}
        let witness=complete.witness();proofs.private.push(complete);
        Ok(Self{proofs,witness,boot:parsed.boot})
    }
    pub(super) fn check(&self,identity:&Identity)->Result<()> {identity.check()?;self.proofs.check(identity)}
    pub(super) fn check_detached(&self,public:&RootDirectory,installation:&RootDirectory)->Result<()>{self.proofs.check_detached(public,installation)}
    // The common eight-field wire object is a REQUEST, not a job acceptance.
    // Refreshing its boot for GUI removal never changes the archived intent.
    pub(super) fn request_for_boot(&self,boot:uuid::Uuid)->Result<Vec<u8>> {
        if boot.is_nil()||boot==uuid::Uuid::max(){return Err(denied());}
        let original=self.proofs.private.first().ok_or_else(denied)?;
        let mut value:Intent=serde_json::from_slice(original.bytes())?;
        value.operation=uuid::Uuid::new_v4();value.boot=boot;
        let bytes=serde_json::to_vec(&value)?;
        if self.request_boot(&bytes)?!=boot{return Err(denied());}Ok(bytes)
    }
    pub(super) fn request_boot(&self,bytes:&[u8])->Result<uuid::Uuid> {
        if bytes.is_empty()||bytes.len()>LIMIT{return Err(denied());}
        let value:Intent=serde_json::from_slice(bytes)?;
        let original:Intent=serde_json::from_slice(self.proofs.private.first().ok_or_else(denied)?.bytes())?;
        if value.schema!=original.schema||value.kind!=original.kind||value.edition!=original.edition
            ||value.source!=original.source||value.release!=original.release||value.publication!=original.publication
            ||value.operation.is_nil()||value.operation==uuid::Uuid::max()||value.boot.is_nil()||value.boot==uuid::Uuid::max()
            ||serde_json::to_vec(&value)?!=bytes
            ||milvago_macos_artifact_identity::ApplicationRetirementRequest::from_bytes(bytes).is_err(){return Err(denied());}
        Ok(value.boot)
    }
    pub(super) fn witness(&self)->[u8;32]{self.witness}
    pub(super) fn historical_boot(&self)->uuid::Uuid{self.boot}
    pub(super) fn durable(&self,identity:&Identity,lease:&impl Fn()->Result<()>)->Result<()> {self.proofs.durable(identity,lease)}
    pub(super) fn close(self)->Result<()>{self.proofs.close()}
}

#[path="install_macos_service_retirement_previous.rs"]
mod previous;
pub(super) use previous::{Previous, MarkerRelease, ActivationFence};
#[path="install_macos_release_activation.rs"]
mod activation;
pub(super) use activation::{Activation, ActivatedRelease, start_activated, finish_activated};

// An owned release exchange keeps the caller's original identity and locks.
pub(super) fn perform_retained(identity:&Identity,global:&RootDirectory,budget:BootstrapBudget,
    mut observe:impl FnMut()->Result<(Account,String)>,manager:&impl Manager)->Result<()> {
    let result=(|| -> Result<()> {
        let context=Context::capture(identity,global,budget,manager)?;
        let mut proofs=Proofs::default();
        let result=run(&context,identity,global,&mut proofs,&mut observe,manager);
        let checked=context.pure(identity,global).and(proofs.check(identity));
        let closed=proofs.close().and(context.close());
        result.and(checked).and(closed)
    })();
    result.and(identity.check()).and(identity.operation().check()).and(budget.check()).map_err(|_|denied())
}
pub(super) fn perform(identity:Identity,global:RootDirectory,budget:BootstrapBudget,
    observe:impl FnMut()->Result<(Account,String)>,manager:impl Manager)->Result<()> {
    let result=perform_retained(&identity,&global,budget,observe,&manager);
    let global=global.close(); let identity=identity.finish();
    result.and(global).and(identity).and(budget.check()).map_err(|_|denied())
}

#[cfg(target_os="macos")]
pub(super) fn installed() -> Result<()> {
    let budget=BootstrapBudget::capture(std::time::Duration::from_secs(30))?;
    let result=(|| -> Result<()> {
        if unsafe{libc::getuid()}!=0 || unsafe{libc::geteuid()}!=0 { return Err(denied()); }
        let path=std::path::Path::new("/Library/Application Support/Milvago").join(crate::extension_update::EDITION);
        let public=RootDirectory::open(&path,false)?;
        let uid=crate::proxy::runtime::read_client(public.directory())?.service_uid();
        #[cfg_attr(target_os = "macos", allow(unused_mut))]
        let mut observe=|| -> Result<(Account,String)> { budget.check()?; let account=Account::installed(uid)?;
            let machine=format!("macos|{}",crate::macos::platform_uuid().ok_or_else(denied)?); budget.check()?; Ok((account,machine)) };
        let (account,machine)=observe()?;
        let identity=Identity::load_inner(public,RootDirectory::open(&path.join("installation"),true)?,
            RootDirectory::open(&path.join("installation/registration"),true)?,account,machine,None,Some(budget))?;
        perform(identity,RootDirectory::open(std::path::Path::new(crate::proxy::service_launchd::DIRECTORY),false)?,budget,observe,Native)
    })(); result.map_err(|_|denied())
}
#[cfg(target_os="macos")]
pub(super) struct Native;
#[cfg(target_os="macos")]
impl Manager for Native {
    fn boot_session(&self) -> Result<uuid::Uuid> { service_start::native_boot_session() }
    fn unregister(&self, job: Job, lease: &dyn Fn() -> Result<()>) -> Result<()> {
        crate::proxy::install_operation::unregister_service_job(job,lease)
    }
    fn service_processes_absent(&self,uid:u32,lease:&dyn Fn()->Result<()>)->Result<()> {
        native::service_processes_absent(uid,lease)
    }
}
