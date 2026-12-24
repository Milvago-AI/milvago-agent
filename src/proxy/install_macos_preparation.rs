//! Prepare one enrolled installation under its original locks and deadline.
use super::*;
use crate::proxy::policy::{BindingRef, VerifiedInputs, digest};
use crate::proxy::service_check::JobState;
use crate::proxy::tls_material::issuer::{self, Upstreams};
use preflight::bound::{self, Inspector, Launcher};
use serde::{Deserialize, Serialize};
#[path="install_macos_preparation_release.rs"]
pub(super) mod release;

const INTENT: &str = "installation-preparation.intent.json";
const COMPLETE: &str = "installation-preparation.complete.json";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    schema: u32,
    edition: String,
    release: String,
    roots: Vec<String>,
}
impl Request {
    fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.is_empty() || bytes.len() > issuer::UPSTREAM_INPUT_LIMIT { return Err(refused()); }
        let request: Self = serde_json::from_slice(bytes)?;
        if request.schema != 1 || request.edition != crate::extension_update::EDITION
            || request.release != env!("CARGO_PKG_VERSION") || request.roots.len() > 256 {
            return Err(refused());
        }
        Ok(request)
    }
}

pub(super) fn validate_request(bytes:&[u8])->Result<()>{
    let request=Request::parse(bytes)?;
    if !request.roots.is_empty(){issuer::validate_request_roots(&request.roots).map_err(|_|refused())?;}Ok(())
}

struct Plan {
    anchor: Binding,
    inputs: VerifiedInputs,
    hosts: Vec<String>,
    installation: String,
    upstreams: Option<Upstreams>,
}
impl Plan {
    fn build(source: &Source, bytes: &[u8], select: &mut impl FnMut(&VerifiedInputs) -> Result<Vec<String>>) -> Result<Self> {
        let request = Request::parse(bytes)?;
        let anchor = candidate(source, uuid::Uuid::new_v4().to_string())?;
        Self::with_anchor(source, request, anchor, select)
    }
    fn with_anchor(source: &Source, request: Request, anchor: Binding, select: &mut impl FnMut(&VerifiedInputs) -> Result<Vec<String>>) -> Result<Self> {
        let (inputs, historical) = VerifiedInputs::observe_binding(source.current_state(), BindingRef::Mac(&anchor), None)?;
        if historical { return Err(refused()); }
        let hosts = select(&inputs)?;
        crate::proxy::service_check::scope(&hosts)?;
        let installation: String = inputs.installation_digest().iter().map(|byte| format!("{byte:02x}")).collect();
        let upstreams = if hosts.is_empty() {
            if !request.roots.is_empty() { return Err(refused()); }
            None
        } else {
            let request = serde_json::to_vec(&serde_json::json!({
                "schema": request.schema, "edition": request.edition, "release": request.release,
                "installation": installation, "roots": request.roots
            }))?;
            let upstreams = Upstreams::from_request(&request, &installation).map_err(|_| refused())?;
            issuer::context(&hosts, &upstreams, &installation, source.account.uid).map_err(|_| refused())?;
            Some(upstreams)
        };
        Ok(Self { anchor, inputs, hosts, installation, upstreams })
    }
    fn check(&self, source: &Source) -> Result<()> {
        self.inputs.remaining_at(Instant::now(), milvago_browser_agent::Timestamp::now())?;
        if !self.inputs.matches_binding_authority(source.current_state(), BindingRef::Mac(&self.anchor)) {
            return Err(refused());
        }
        Ok(())
    }
}

// Reopening completed files is an observation, not a renewed manufacture grant.
// Keep this variant unable to supply the ComponentBudget required by producers.
enum PreparationBudget {
    Fresh(ComponentBudget),
    Existing { started: BootstrapBudget, policy: tls_policy::Budget },
}
impl PreparationBudget {
    fn capture(source: &Source) -> Result<Self> {
        source.check()?;
        let budget = if has_records(source)? {
            Self::Existing { started: source.operation(), policy: tls_policy::current_budget_at(source.current_state(),source.operation())? }
        } else { Self::Fresh(ComponentBudget::capture(source)?) };
        budget.check()?;
        Ok(budget)
    }
    fn check(&self) -> Result<()> {
        match self {
            Self::Fresh(budget) => budget.check(),
            Self::Existing { started, policy } => {
                started.check()?;
                policy.check()
            }
        }
    }
}

const SCHEMA: u32 = 3;
const KIND: &str = "macos-installation-preparation";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Intent {
    schema: u32,
    kind: String,
    installation: String,
    release: [u8; 32],
    source: [u8; 32],
    policy: [u8; 32],
    catalogue: [u8; 32],
    native_hosts: Vec<String>,
    upstreams: Option<[u8; 32]>,
}
#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct TlsWitnesses {
    upstreams: [[u8; 32]; 2],
    issuance: [[u8; 32]; 2],
    import: [[u8; 32]; 3],
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Completion {
    schema: u32,
    kind: String,
    intent: [u8; 32],
    anchor: [[u8; 32]; 2],
    handoff: [[u8; 32]; 4],
    maintenance: [[u8; 32]; 2],
    tls: Option<TlsWitnesses>,
    components: [[u8; 32]; 2],
    service: [u8; 32],
}

pub(super) fn has_records(source: &Source) -> Result<bool> {
    Ok(source.installation.has_entry(INTENT)? || source.installation.has_entry(COMPLETE)?)
}

pub(super) fn require_legacy(source: &Source) -> Result<()> {
    if has_records(source)? { return Err(refused()); }
    Ok(())
}

struct TlsEvidence {
    upstream_intent: Record,
    upstream_complete: Record,
    upstream: RootDirectory,
    issuance: [Record; 2],
    import: [Record; 2],
    generation: Record,
    public_tls: RootDirectory,
    installation: String,
    hosts: Vec<String>,
}
impl TlsEvidence {
    fn capture(source: &Source, intent: &Intent, expected: &TlsWitnesses) -> Result<Self> {
        let evidence=Self::capture_data(source,intent)?;
        if &evidence.witnesses()!=expected{return Err(refused());}
        evidence.check(source)?;Ok(evidence)
    }
    fn capture_data(source:&Identity,intent:&Intent)->Result<Self>{
        let root = &source.installation;
        let upstream = files::tls::child(root, "tls-upstream", true)?;
        let public_tls = files::tls::child(&source.public, "proxy-tls", false)?;
        let evidence = Self {
            upstream_intent: root.record_exact("tls-upstream.intent.json", 4096, 0o600)?,
            upstream_complete: upstream.record_exact("upstream-publication.json", 4096, 0o600)?,
            issuance: [root.record_exact("tls-issuance.intent.json", 4096, 0o600)?, root.record_exact("tls-issuance.complete.json", 4096, 0o600)?],
            import: [root.record_exact("tls-import.intent.json", 4096, 0o600)?, root.record_exact("tls-import.complete.json", 4096, 0o600)?],
            generation: public_tls.record_exact("generation.json", 4096, 0o644)?,
            upstream, public_tls,installation:intent.installation.clone(),hosts:intent.native_hosts.clone(),
        };
        let upstreams = Upstreams::read(evidence.upstream.directory(), &intent.installation).map_err(|_| refused())?;
        if Some(upstreams.commitment()) != intent.upstreams { return Err(refused()); }
        evidence.check_data(source)?;Ok(evidence)
    }
    fn witnesses(&self)->TlsWitnesses{
        TlsWitnesses {
            upstreams: [&self.upstream_intent, &self.upstream_complete].map(Record::witness),
            issuance: self.issuance.each_ref().map(Record::witness),
            import: [&self.import[0], &self.import[1], &self.generation].map(Record::witness),
        }
    }
    fn check(&self, source: &Source) -> Result<()> {
        source.check()?;self.check_data(source)?;
        let anchor=Anchor::capture(source)?;
        let result=(||{
            let current=tls_renewal::current(source,anchor.private.bytes(),&self.installation)?;
            let checked=(||{
                if self.hosts.iter().any(|host|!current.material().hosts().contains(host))
                    ||serde_json::to_vec(current.receipt())?!=self.generation.bytes(){return Err(refused());}Ok(())
            })();
            let closed=current.close();checked.and(closed)
        })();
        let closed=anchor.close();result.and(closed)?;self.check_data(source)?;source.check()
    }
    fn check_data(&self,source:&Identity)->Result<()>{
        for name in [".tls-upstream.pending", ".tls-issuer.pending", ".tls-source.pending", files::tls_renewal::PENDING, files::tls_renewal::WRITING] {
            if source.installation.has_entry(name)? { return Err(refused()); }
        }
        for name in [".proxy-tls.pending", ".proxy-tls-keys.pending", files::tls_renewal::STAGE] {
            if source.public.has_entry(name)? { return Err(refused()); }
        }
        self.upstream_intent.check_bytes(&source.installation)?;
        self.upstream_complete.check_bytes(&self.upstream)?;
        for record in self.issuance.iter().chain(&self.import) { record.check_bytes(&source.installation)?; }
        self.generation.check_bytes(&self.public_tls)
    }
    fn close(self) -> Result<()> {
        let mut closed = self.generation.close().and(self.public_tls.close());
        for record in self.issuance.into_iter().chain(self.import) { closed = closed.and(record.close()); }
        closed.and(self.upstream_intent.close()).and(self.upstream_complete.close()).and(self.upstream.close())
    }
}

pub(super) struct PreparedEvidence {
    intent: Intent,
    intent_record: Record,
    complete_record: Record,
    service: [u8; 32],
    documents: [[u8; 32]; 2],
    anchor: Anchor,
    handoff: files::Handoff,
    maintenance: files::tls_maintenance::Prepared,
    components: components::Published,
    tls: Option<TlsEvidence>,
}
enum PreparedDocuments<'a> {
    Exact,
    Renewal,
    Observed(&'a bound::Observation),
}

impl PreparedEvidence {
    fn request_plan(&self, source: &Source, bytes: &[u8], select: &mut impl FnMut(&VerifiedInputs) -> Result<Vec<String>>) -> Result<Plan> {
        let request = Request::parse(bytes)?;
        let anchor = Binding::parse(self.anchor.private.bytes(), crate::extension_update::EDITION)?;
        let plan = Plan::with_anchor(source, request, anchor, select)?;
        self.select(&plan.inputs, &mut |_| Ok(plan.hosts.clone()))?;
        if plan.upstreams.as_ref().map(Upstreams::commitment) != self.intent.upstreams { return Err(refused()); }
        Ok(plan)
    }
    pub(super) fn admit_request(&self, source: &Source, bytes: &[u8], select: &mut impl FnMut(&VerifiedInputs) -> Result<Vec<String>>) -> Result<()> {
        self.check(source)?;
        self.request_plan(source, bytes, select)?.check(source)
    }
    pub(super) fn tls_budget(&self, source: &Source) -> Result<Option<tls_renewal::Budget>> {
        self.check(source)?;
        if self.tls.is_none() { return Ok(None); }
        let current = tls_renewal::current(source, self.anchor.private.bytes(), &self.intent.installation)?;
        let budget = tls_renewal::Budget::capture_at(current.material(),source.operation());
        let closed = current.close();
        let budget = budget?; closed?;
        self.check(source)?; budget.check()?;
        Ok(Some(budget))
    }
    pub(super) fn durable(&self, source: &Source, lease: &impl Fn() -> Result<()>) -> Result<()> {
        for record in [&self.intent_record, &self.complete_record] {
            lease()?; self.check(source)?;
            record.durable(&source.installation)?;
            self.check(source)?; lease()?;
        }
        Ok(())
    }
    pub(super) fn capture(source: &Source) -> Result<Self> {
        Self::capture_inner(source, PreparedDocuments::Exact)
    }
    pub(super) fn capture_for_start(source: &Source) -> Result<Self> {
        let accepted = source.installation.has_entry(service_start::names(crate::proxy::service_launchd::Job::Agent).1)?;
        Self::capture_inner(source, if accepted { PreparedDocuments::Renewal } else { PreparedDocuments::Exact })
    }
    pub(super) fn capture_for_repair(source: &Source, observation: &bound::Observation) -> Result<Self> {
        source.runtime_binding.replacement()?.check()?;
        if !source.installation.has_entry(service_start::names(crate::proxy::service_launchd::Job::Agent).1)? {
            return Err(refused());
        }
        Self::capture_inner(source, PreparedDocuments::Observed(observation))
    }
    #[cfg(test)]
    pub(super) fn fixture_observed(source: &Source, observation: &bound::Observation) -> Result<Self> {
        Self::capture_inner(source, PreparedDocuments::Observed(observation))
    }
    fn capture_inner(source: &Source, mode: PreparedDocuments<'_>) -> Result<Self> {
        source.check()?;
        let root = &source.installation;
        let intent_record = root.record_exact(INTENT, 16384, 0o600)?;
        let complete_record = root.record_exact(COMPLETE, 16384, 0o600)?;
        let intent: Intent = serde_json::from_slice(intent_record.bytes())?;
        let complete: Completion = serde_json::from_slice(complete_record.bytes())?;
        if intent.schema != SCHEMA || complete.schema != SCHEMA || intent.kind != KIND || complete.kind != KIND
            || serde_json::to_vec(&intent)? != intent_record.bytes() || serde_json::to_vec(&complete)? != complete_record.bytes()
            || intent.release != source.runtime_binding.release_commitment() || complete.intent != intent_record.witness() {
            return Err(refused());
        }
        let anchor = Anchor::capture(source)?;
        let original = [intent.policy, intent.catalogue];
        let documents = match mode {
            PreparedDocuments::Exact => original,
            PreparedDocuments::Renewal => tls_policy::start_documents(source, original)?,
            PreparedDocuments::Observed(observation) => {
                let facts = observation.published_facts(source)?;
                let measured = [facts.policy, facts.catalogue];
                if measured != original && tls_policy::document_digests(&source.identity.state.0)? != original {
                    // Later-generation preparations can already bind a renewed snapshot.
                    // In that case retain the normal renewal rule.
                    if tls_policy::start_documents(source, original)? != measured { return Err(refused()); }
                }
                if crate::proxy::service_check::scope(&intent.native_hosts)? != facts.scope { return Err(refused()); }
                measured
            }
        };
        current_policy_matches(source, &intent, documents)?;
        if intent.source != tls_issue::source_stamp(source, anchor.private.bytes())
            || complete.anchor != [&anchor.private, &anchor.public].map(Record::witness) { return Err(refused()); }
        let handoff = files::reopen_handoff(&source.public, root, handoff_stamp(source, &anchor), source.account.uid, source.account.gid)?;
        let maintenance = tls_maintenance::reopen(source, &anchor)?;
        let components = components::reopen_prepared(source)?;
        if handoff.witnesses() != complete.handoff || maintenance.witnesses() != complete.maintenance
            || components.witnesses() != complete.components {
            return Err(refused());
        }
        let tls = match (&complete.tls, intent.native_hosts.is_empty(), intent.upstreams) {
            (Some(expected), false, Some(_)) => Some(TlsEvidence::capture(source, &intent, expected)?),
            (None, true, None) => None,
            _ => return Err(refused()),
        };
        let evidence = Self { intent, intent_record, complete_record, service: complete.service, documents, anchor, handoff, maintenance, components, tls };
        evidence.check(source)?;
        if let PreparedDocuments::Observed(observation) = mode {
            evidence.check_facts(observation.published_facts(source)?)?;
        }
        Ok(evidence)
    }
    pub(super) fn check(&self, source: &Source) -> Result<()> {
        current_policy_matches(source, &self.intent, self.documents)?;
        self.intent_record.check_bytes(&source.installation)?;
        self.complete_record.check_bytes(&source.installation)?;
        self.anchor.check(source)?;
        self.handoff.check(&source.public, &source.installation)?;
        self.maintenance.check(&source.public, &source.installation)?;
        self.components.check(source)?;
        self.tls.as_ref().map_or_else(|| tls_renewal::require_absent(source), |tls| tls.check(source))
    }
    pub(super) fn select(&self, inputs: &VerifiedInputs, select: &mut impl FnMut(&VerifiedInputs) -> Result<Vec<String>>) -> Result<Vec<String>> {
        let installation: String = inputs.installation_digest().iter().map(|byte| format!("{byte:02x}")).collect();
        if installation != self.intent.installation || [inputs.policy_digest(), inputs.catalog_digest()] != self.documents {
            return Err(refused());
        }
        let hosts = select(inputs)?;
        if hosts != self.intent.native_hosts { return Err(refused()); }
        Ok(hosts)
    }
    pub(super) fn check_facts(&self,facts:&crate::proxy::service_check::Facts)->Result<()>{
        if [facts.policy, facts.catalogue] != self.documents { return Err(refused()); }
        let mut prepared = facts.clone();
        prepared.policy = self.intent.policy;
        prepared.catalogue = self.intent.catalogue;
        if prepared.commitment()? != self.service { return Err(refused()); }
        Ok(())
    }
    pub(super) fn witness(&self)->[u8;32]{self.complete_record.witness()}
    pub(super) fn service_facts(&self) -> [u8; 32] { self.service }
    pub(super) fn close(self) -> Result<()> {
        self.intent_record.close().and(self.complete_record.close()).and(self.anchor.close()).and(self.components.close())
            .and(self.handoff.close()).and(self.maintenance.close()).and(self.tls.map(TlsEvidence::close).transpose().map(|_| ()))
    }
}

fn current_policy_matches(source:&Source,intent:&Intent,documents:[[u8;32];2])->Result<()>{
    source.check()?;if source.installation.has_entry(".tls-policy.pending")?{return Err(refused());}
    let public=source.public.public_binding()?.ok_or_else(refused)?;
    let binding=Binding::parse(public.bytes(),crate::extension_update::EDITION);let closed=public.close();let binding=binding?;closed?;
    let(inputs,historical)=VerifiedInputs::observe_binding(source.current_state(),BindingRef::Mac(&binding),None)?;
    let installation=inputs.installation_digest().iter().map(|b|format!("{b:02x}")).collect::<String>();
    if historical||installation!=intent.installation||[inputs.policy_digest(),inputs.catalog_digest()]!=documents{return Err(refused());}
    inputs.remaining_at(Instant::now(),milvago_browser_agent::Timestamp::now())?;source.check()
}

// This archive binds an old publication for retirement. It deliberately cannot
// provide VerifiedInputs, a publication budget or component/startup authority.
pub(super) struct RetirementEvidence {
    intent: Record, complete: Record, anchor: Anchor, archived_service:[u8;32],
}
// Same narrow historical checks as RetirementEvidence, at the two fixed
// archived roles under a verified predecessor pair. No policy/start authority.
pub(in crate::proxy::policy::installation) fn archived_start_data(identity:&Identity,previous:[u8;32],guard:&dyn Fn()->Result<()>)->Result<Option<([u8;32],[u8;32])>>{
    guard()?;identity.check()?;let root=&identity.installation;let names=[".release-preparation-intent.original",".release-preparation-complete.original"];
    if !root.has_entry(names[0])?&&!root.has_entry(names[1])?{return Ok(None);}
    let intent=root.record_exact(names[0],16384,0o600)?;
    let complete=match root.record_exact(names[1],16384,0o600){Ok(value)=>value,Err(error)=>return Err::<Option<([u8;32],[u8;32])>,_>(error).and(intent.close().and_then(|_|Err(refused())))};
    let anchor=Anchor::capture_identity(identity);
    let anchor=match anchor{Ok(value)=>value,Err(error)=>return Err::<Option<([u8;32],[u8;32])>,_>(error).and(intent.close().and(complete.close()).and_then(|_|Err(refused())))};
    let result=(||{
        let before:Intent=serde_json::from_slice(intent.bytes())?;let after:Completion=serde_json::from_slice(complete.bytes())?;
        if previous==[0;32]||previous==identity.runtime_binding.release_commitment()||before.schema!=SCHEMA||after.schema!=SCHEMA||before.kind!=KIND||after.kind!=KIND
            ||serde_json::to_vec(&before)?!=intent.bytes()||serde_json::to_vec(&after)?!=complete.bytes()||before.release!=previous
            ||after.intent!=files::release_preparation::original_witness(&intent,0)?||before.source!=tls_issue::source_stamp(identity,anchor.private.bytes())
            ||after.anchor!=[&anchor.private,&anchor.public].map(Record::witness)||after.service==[0;32]{return Err(refused());}
        intent.check_bytes(root)?;complete.check_bytes(root)?;anchor.check(identity)?;guard()?;
        Ok(Some((files::release_preparation::original_witness(&complete,1)?,after.service)))
    })();let closed=intent.close().and(complete.close()).and(anchor.close());let value=result?;closed?;identity.check()?;guard()?;Ok(value)
}
impl RetirementEvidence {
    pub(super) fn capture(identity: &Identity) -> Result<Option<Self>> {
        let root=&identity.installation;
        if !root.has_entry(INTENT)? && !root.has_entry(COMPLETE)? { return Ok(None); }
        identity.check()?;
        let intent=root.record_exact(INTENT,16384,0o600)?;
        let complete=root.record_exact(COMPLETE,16384,0o600)?;
        let before: Intent=serde_json::from_slice(intent.bytes())?;
        let after: Completion=serde_json::from_slice(complete.bytes())?;
        let anchor=Anchor::capture_identity(identity)?;
        if before.schema!=SCHEMA || after.schema!=SCHEMA || before.kind!=KIND || after.kind!=KIND
            || serde_json::to_vec(&before)?!=intent.bytes() || serde_json::to_vec(&after)?!=complete.bytes()
            || before.release!=identity.runtime_binding.release_commitment() || after.intent!=intent.witness()
            || before.source!=tls_issue::source_stamp(identity,anchor.private.bytes())
            || after.anchor!=[&anchor.private,&anchor.public].map(Record::witness)
            || after.service==[0;32] { return Err(refused()); }
        let value=Self{intent,complete,anchor,archived_service:after.service}; value.check(identity)?; Ok(Some(value))
    }
    pub(super) fn check(&self,identity: &Identity)->Result<()> {
        self.intent.check_bytes(&identity.installation)?;
        self.complete.check_bytes(&identity.installation)?;
        self.anchor.check(identity)
    }
    pub(super) fn witness(&self)->[u8;32] { self.complete.witness() }
    // Historical data for archiving old startup acknowledgements, never a
    // fresh service observation or an activation grant.
    pub(super) fn archived_service_facts(&self)->[u8;32]{self.archived_service}
    pub(super) fn document_digests(&self) -> Result<[[u8; 32]; 2]> {
        let intent: Intent = serde_json::from_slice(self.intent.bytes())?;
        Ok([intent.policy, intent.catalogue])
    }
    pub(super) fn check_detached(&self,public:&RootDirectory,installation:&RootDirectory)->Result<()>{
        self.intent.check_bytes(installation)?;self.complete.check_bytes(installation)?;
        self.anchor.private.check_bytes(installation)?;self.anchor.public.check_bytes(public)
    }
    pub(super) fn close(self)->Result<()> {
        self.intent.close().and(self.complete.close()).and(self.anchor.close())
    }
}

fn fresh(source: &Source) -> Result<()> {
    for name in [
        INTENT, COMPLETE, "proxy-installation.json", "service-state.intent.json",
        "service-state.prepared.json", "service-state.delegating.json", "service-state.complete.json",
    ] {
        if source.installation.has_entry(name)? { return Err(refused()); }
    }
    for name in ["anchor.json", ".anchor.pending", "state", ".state.pending"] {
        if source.public.has_entry(name)? { return Err(refused()); }
    }
    policy_unchanged(source)?;
    files::tls_maintenance::require_absent(&source.public, &source.installation)?;
    tls_renewal::require_absent(source)
}

fn policy_unchanged(source: &Source) -> Result<()> {
    // A fresh anchor can only originate from the enrolled registration state.
    // Keep a new overlay from changing what a subsequent Root reader sees.
    for name in ["tls-policy.json", ".tls-policy.pending"] {
        if source.installation.has_entry(name)? { return Err(refused()); }
    }
    Ok(())
}

pub(super) fn observe_checked(
    source: &Source, observe: &mut impl FnMut() -> Result<(Account, String)>,
    check: &impl Fn() -> Result<()>,
) -> Result<(Account, String)> {
    check()?;
    let observed = observe()?;
    if observed != (source.account, source.machine.clone()) { return Err(refused()); }
    check()?;
    Ok(observed)
}

pub(super) fn publish_jobs(
    source: Source, global: RootDirectory,
    mut select: impl FnMut(&VerifiedInputs) -> Result<Vec<String>>,
    mut observe: impl FnMut() -> Result<(Account, String)>,
    mut inspector: impl Inspector, mut launcher: impl Launcher,
    inspect: impl FnMut(&milvago_macos_artifact_identity::ExpectedInstalledBinary) -> Result<()>,
) -> Result<()> {
    let result = (|| -> Result<ComponentBudget> {
        let budget = ComponentBudget::capture(&source)?;
        let evidence = PreparedEvidence::capture(&source)?;
        let published = publish_retained(&source, &budget, &evidence, &global, &mut select, &mut observe,
            &mut inspector, &mut launcher, inspect);
        let result = published.and_then(|(publication, tls)| {
            publication.close()?;
            Ok(budget.with_tls(tls))
        });
        let closed = evidence.close();
        let budget = result?; closed?; budget.check()?;
        Ok(budget)
    })();
    let closed = global.close().and(source.finish());
    #[cfg(test)] let ack = files::fault(files::Fault::LaunchdAck);
    #[cfg(not(test))] let ack = Ok(());
    let budget = result?; closed.and(ack)?;
    budget.check()
}

pub(super) fn publish_retained(
    source: &Source, budget: &ComponentBudget, evidence: &PreparedEvidence, global: &RootDirectory,
    select: &mut impl FnMut(&VerifiedInputs) -> Result<Vec<String>>,
    observe: &mut impl FnMut() -> Result<(Account, String)>,
    inspector: &mut impl Inspector, launcher: &mut impl Launcher,
    inspect: impl FnMut(&milvago_macos_artifact_identity::ExpectedInstalledBinary) -> Result<()>,
) -> Result<(files::service_launchd::Published, Option<tls_renewal::Budget>)> {
    let lease = || phase_lease(source, Some(budget));
    lease()?; evidence.check(source)?;
    let pins = crate::proxy::runtime::read_client(source.public.directory())?;
    let (team, _, _) = pins.agent().worker_parts();
    let bundle = crate::proxy::service_jobs::Bundle::new(pins.digest(), team, source.account.uid, source.account.gid)?;
    let recovery = files::service_launchd::Recovery::capture(
        &source.public, &source.installation, global, service_launchd::stamp(source), evidence.witness(), &bundle,
    )?;
    let jobs = if recovery.is_some() { JobState::Recovering } else { JobState::Prepared };
    let check_prepared = || {
        lease()?; evidence.check(source)?;
        if let Some(recovery) = &recovery { recovery.check(&source.public, &source.installation, global)?; }
        else { components::require_undiscovered(source, global)?; }
        lease()
    };
    check_prepared()?;
    let observation = bound::verify_retained(
        source, jobs, |inputs| evidence.select(inputs, select),
        || observe_checked(source, observe, &check_prepared), inspector, launcher, &lease,
        |facts| { evidence.check_facts(facts)?; check_prepared() },
    )?;
    let tls = observation.tls_budget();
    let live = budget.with_tls(tls);
    observation.check(source)?; check_prepared()?;
    let mode = match recovery {
        Some(recovery) => files::service_launchd::Mode::Resume(recovery),
        None => files::service_launchd::Mode::Fresh(Some(evidence.witness())),
    };
    let (publication, policy) = service_launchd::publish_held(source, global, mode,
        observe, inspect, |source| { evidence.check(source)?; observation.check(source) }, &|| live.check())?;
    evidence.check(source)?; observation.check(source)?;
    publication.check_at(&source.public, &source.installation, global, &bundle)?;
    observation.close()?; policy.check()?; live.check()?;
    Ok((publication, tls))
}

pub(super) fn perform(
    source: Source, bytes: &[u8],
    mut select: impl FnMut(&VerifiedInputs) -> Result<Vec<String>>,
    mut observe: impl FnMut() -> Result<(Account, String)>,
    mut stages: impl components::Stages,
    mut inspector: impl Inspector, mut launcher: impl Launcher,
) -> Result<()> {
    let budget = PreparationBudget::capture(&source);
    let started = source.operation();
    let result = match &budget {
        Ok(PreparationBudget::Fresh(budget)) => prepare_retained(&source, budget, bytes, &mut select, &mut observe, &mut stages, &mut inspector, &mut launcher)
            .and_then(|prepared| { let tls = prepared.tls; prepared.evidence.close()?; Ok(tls) }),
        Ok(budget @ PreparationBudget::Existing { .. }) => reconcile(&source, budget, bytes, &mut select, &mut observe, &stages, &mut inspector, &mut launcher),
        Err(_) => Err(refused()),
    };
    let a = stages.close();
    let b = source.finish();
    let tls_budget = result?;
    a.and(b)?;
    started.check()?;
    budget?.check()?;
    tls_budget.map_or(Ok(()), tls_renewal::Budget::check)
}

fn reconcile(
    source: &Source, budget: &PreparationBudget, bytes: &[u8],
    select: &mut impl FnMut(&VerifiedInputs) -> Result<Vec<String>>,
    observe: &mut impl FnMut() -> Result<(Account, String)>,
    stages: &impl components::Stages, inspector: &mut impl Inspector, launcher: &mut impl Launcher,
) -> Result<Option<tls_renewal::Budget>> {
    budget.check()?;
    Request::parse(bytes)?;
    let evidence = PreparedEvidence::capture(source)?;
    let plan = evidence.request_plan(source, bytes, select)?;
    let check = || {
        budget.check()?;
        source.check()?;
        evidence.check(source)?;
        plan.check(source)?;
        stages.require_undiscovered(source)?;
        budget.check()
    };
    check()?;
    // A lost acknowledgement can follow a failed completion fsync. Reuse the
    // retained objects and close that barrier before continuing installation.
    for record in [&evidence.intent_record, &evidence.complete_record] {
        check()?;
        record.durable(&source.installation)?;
        check()?;
    }
    observe_checked(source, observe, &check)?;
    let observation = bound::verify_retained(
        source, JobState::Prepared, |inputs| evidence.select(inputs, select),
        || observe_checked(source, observe, &check), inspector, launcher, &|| budget.check(),
        |facts| { evidence.check_facts(facts)?; check() },
    )?;
    let tls = observation.tls_budget();
    observation.check(source)?;
    check()?;
    let closed = observation.close().and(evidence.close());
    closed?;
    budget.check()?;
    tls.map_or(Ok(()), tls_renewal::Budget::check)?;
    Ok(tls)
}

pub(super) struct Prepared {
    pub(super) evidence: PreparedEvidence,
    pub(super) tls: Option<tls_renewal::Budget>,
}

pub(super) fn prepare_retained(
    source: &Source, budget: &ComponentBudget, bytes: &[u8],
    select: &mut impl FnMut(&VerifiedInputs) -> Result<Vec<String>>,
    observe: &mut impl FnMut() -> Result<(Account, String)>,
    stages: &mut impl components::Stages, inspector: &mut impl Inspector, launcher: &mut impl Launcher,
) -> Result<Prepared> {
    let lease = || phase_lease(source, Some(budget));
    lease()?;
    source.check()?;
    let plan = Plan::build(source, bytes, select)?;
    components::requirements(source)?;
    observe_checked(source, observe, &lease)?;
    stages.preflight(source)?;
    stages.require_undiscovered(source)?;
    fresh(source)?;
    source.check()?;
    plan.check(source)?;
    let bytes = serde_json::to_vec(&Intent {
        schema: SCHEMA, kind: KIND.into(), installation: plan.installation.clone(),
        release: source.runtime_binding.release_commitment(),
        source: tls_issue::source_stamp(source, &serde_json::to_vec(&plan.anchor)?),
        policy: plan.inputs.policy_digest(), catalogue: plan.inputs.catalog_digest(),
        native_hosts: plan.hosts.clone(), upstreams: plan.upstreams.as_ref().map(Upstreams::commitment),
    })?;
    let intent = source.installation.create_leased(INTENT, &bytes, 0o600, &lease)?;
    let before_anchor = || {
        intent.check_bytes(&source.installation)?;
        policy_unchanged(source)?;
        plan.check(source)?;
        lease()
    };
    let anchor = super::publish_retained(source, budget, &plan.anchor, || observe_checked(source, observe, &before_anchor))?;
    let before_handoff = || {
        before_anchor()?;
        anchor.check(source)
    };
    let handoff = handoff_retained(source, budget, &anchor, || observe_checked(source, observe, &before_handoff))?;
    let before_tls = || {
        before_handoff()?;
        handoff.check(&source.public, &source.installation)
    };

    let stamp = tls_issue::source_stamp(source, anchor.private.bytes());
    let mut upstream = None;
    let mut issuance = None;
    if let Some(material) = &plan.upstreams {
        upstream = Some(files::upstreams::publish_retained(
            &source.public, &source.installation, stamp, &plan.installation, material,
            || { source.check()?; observe_checked(source, observe, &before_tls)?; source.check() }, &lease,
        )?);
        let upstream = upstream.as_ref().ok_or_else(refused)?;
        let context = issuer::context(&plan.hosts, material, &plan.installation, source.account.uid).map_err(|_| refused())?;
        let scope = digest(b"milvago.proxy.tls-issuance-scope.v1", &[
            &plan.inputs.policy_digest(), &plan.inputs.catalog_digest(), &serde_json::to_vec(&plan.hosts)?,
        ]);
        let before_issue = || { before_tls()?; upstream.check(&source.installation) };
        before_issue()?;
        issuance = Some(files::tls_issue::publish_retained(
            &source.public, &source.installation, stamp, context, scope, material.commitment(),
            source.account.uid, source.account.gid,
            || issuer::prepare(&plan.hosts, material, &plan.installation, source.account.uid, milvago_browser_agent::Timestamp::now()).map_err(|_| refused()),
            || { source.check()?; observe_checked(source, observe, &before_issue)?; source.check() }, &lease,
        )?);
        upstream.check(&source.installation)?;
    }
    let tls_budget = issuance.as_ref().map(|value| tls_renewal::Budget::capture_at(value.material(),source.operation())).transpose()?;
    let live_lease = || { lease()?; tls_budget.map_or(Ok(()), tls_renewal::Budget::check) };
    let import = if let Some(issuance) = &issuance {
        let before_import = || {
            before_tls()?;
            upstream.as_ref().ok_or_else(refused)?.check(&source.installation)?;
            issuance.check(&source.installation)?;
            live_lease()
        };
        Some(files::tls::publish_retained(
            &source.public, &source.installation, tls_import_stamp(source, anchor.private.bytes()),
            issuance.material(), source.account.uid, source.account.gid,
            || { source.check()?; observe_checked(source, observe, &before_import)?; source.check() }, &live_lease,
        )?)
    } else { None };
    let check_tls = || -> Result<()> {
        before_tls()?;
        if import.is_none() { tls_renewal::require_absent(source)?; }
        if let Some(upstream) = &upstream { upstream.check(&source.installation)?; }
        if let Some(issuance) = &issuance { issuance.check(&source.installation)?; }
        if let Some(import) = &import { import.check(&source.public, &source.installation)?; }
        live_lease()
    };
    check_tls()?;
    let maintenance = tls_maintenance::prepare_mailbox(source, &anchor, true,
        || observe_checked(source, observe, &check_tls), &live_lease)?;
    let check_ready = || {
        check_tls()?;
        maintenance.check(&source.public, &source.installation)?;
        live_lease()
    };
    let component_budget = budget.with_tls(tls_budget);
    let components = components::perform_retained(source, &component_budget, JobState::Prepared,
        || observe_checked(source, observe, &check_ready), stages)?;
    let check_outputs = || {
        source.check()?;
        check_ready()?;
        components.check(source)?;
        stages.require_undiscovered(source)?;
        live_lease()
    };
    let mut service = None;
    let observation = bound::verify_retained(
        source, JobState::Prepared,
        |inputs| {
            if inputs.installation_digest() != plan.inputs.installation_digest()
                || inputs.policy_digest() != plan.inputs.policy_digest()
                || inputs.catalog_digest() != plan.inputs.catalog_digest() {
                return Err(refused());
            }
            let hosts = select(inputs)?;
            if hosts != plan.hosts { return Err(refused()); }
            Ok(hosts)
        },
        || observe_checked(source, observe, &check_outputs), inspector, launcher, &live_lease,
        |facts| {
            check_outputs()?;
            service = Some(crate::proxy::service_check::public_digest(&serde_json::to_vec(facts)?));
            Ok(())
        },
    )?;
    let tls = match (&upstream, &issuance, &import) {
        (Some(upstream), Some(issuance), Some(import)) => Some(TlsWitnesses {
            upstreams: upstream.witnesses(), issuance: issuance.witnesses(), import: import.witnesses(),
        }),
        (None, None, None) => None,
        _ => return Err(refused()),
    };
    let bytes = serde_json::to_vec(&Completion {
        schema: SCHEMA, kind: KIND.into(), intent: intent.witness(),
        anchor: [&anchor.private, &anchor.public].map(Record::witness),
        handoff: handoff.witnesses(), maintenance: maintenance.witnesses(), tls, components: components.witnesses(),
        service: service.ok_or_else(refused)?,
    })?;
    observation.check(source)?;
    check_outputs()?;
    let completion = source.installation.create_leased(COMPLETE, &bytes, 0o600, &live_lease)?;
    check_outputs()?;
    completion.check_bytes(&source.installation)?;
    let evidence = PreparedEvidence::capture(source)?;
    if evidence.intent_record.witness() != intent.witness() || evidence.witness() != completion.witness() {
        return Err(refused());
    }
    check_outputs()?;
    completion.check_bytes(&source.installation)?;
    let result = observation.close()
        .and(components.close())
        .and(maintenance.close())
        .and(import.map(files::PublishedImport::close).transpose().map(|_| ()))
        .and(issuance.map(files::tls_issue::Issued::close).transpose().map(|_| ()))
        .and(upstream.map(files::upstreams::Published::close).transpose().map(|_| ()))
        .and(handoff.close()).and(anchor.close()).and(intent.close()).and(completion.close());
    result?;
    live_lease()?;
    evidence.check(source)?;
    Ok(Prepared { evidence, tls: tls_budget })
}

#[cfg(target_os = "macos")]
pub(super) fn installed(source: Source, bytes: &[u8], observe: impl FnMut() -> Result<(Account, String)>) -> Result<()> {
    let stages = match components::Native::open() {
        Ok(stages) => stages,
        Err(error) => return Err::<(), _>(error).and(source.finish()),
    };
    perform(source, bytes, |inputs| crate::proxy::routing_scope::RoutingScope::installed(inputs)
        .map(|scope| scope.native_tls_hosts()).map_err(|_| refused()), observe, stages, bound::Native, bound::Native)
}
