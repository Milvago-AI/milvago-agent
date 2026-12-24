//! Retain the real old quota origin while the admitted successor stays inert.
//! This preparation never selects a release, exports a key or executes code.
use super::*;
use crate::proxy::service_jobs::{Bundle,CoordinatorJob};
use serde::{Deserialize,Serialize};

const RECEIPT:&str="release-transition.handoff.json";
const LIMIT:usize=16384;
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt{
    schema:u32,operation:uuid::Uuid,admission:[u8;32],staged:[u8;32],
    enrollment:Binding,context:[u8;32],publication:[u8;32],quota:files::network_quota::Descriptor,origin:[u8;32],
}
pub(super) fn check_historical(source: &Source, record: &Record, operation: uuid::Uuid, admission: [u8; 32], staged: [u8; 32]) -> Result<()> {
    let value: Receipt = release_transition::canonical(record)?;
    if value.schema != 2 || value.operation != operation || value.admission != admission || value.staged != staged
        || Some(value.origin) != source.origin.as_ref().map(release_origin::Origin::witness) { return Err(refused()); }
    let anchor = Anchor::capture(source)?;
    let result = if serde_json::to_vec(&value.enrollment)? == serde_json::to_vec(&Binding::parse(anchor.private.bytes(), crate::extension_update::EDITION)?)? { anchor.check(source) } else { Err(refused()) };
    result.and(anchor.close())
}

pub(super) struct Prepared{
    global:RootDirectory,anchor:Anchor,preparation:Record,publication:files::service_launchd::Origin,
    bundle:Bundle,coordinator:files::network_job::Published,current:Record,record:Record,expected:Vec<u8>,origin:release_origin::Origin,
}
impl Prepared{
    pub(super) fn witness(&self)->[u8;32]{self.record.witness()}
    pub(super) fn facts(&self,source:&Source,admission:&release_transition::Admission,staged:&Record,executable:[u8;32])->Result<release_exchange::Facts>{
        self.check(source,admission,staged)?;
        Ok(release_exchange::Facts{operation:admission.operation(source)?,predecessor:source.runtime_binding.release_commitment(),
            successor:admission.successor_commitment(source)?,admission:admission.witness(source)?,staged:staged.witness(),handoff:self.witness(),
            executable,context:network_lifecycle::Context::capture(source)?.digest(),ledger:self.current.witness()})
    }
    fn expected(source:&Source,admission:&release_transition::Admission,staged:&Record,anchor:&Anchor,
        coordinator:&files::network_job::Published,global:&RootDirectory,origin:&release_origin::Origin)->Result<Vec<u8>>{
        anchor.check(source)?;staged.check_bytes(&source.installation)?;
        origin.check(source)?;
        let quota=coordinator.release_quota(source,global)?.descriptor();
        let value=Receipt{schema:2,operation:admission.operation(source)?,admission:admission.witness(source)?,staged:staged.witness(),
            enrollment:Binding::parse(anchor.private.bytes(),crate::extension_update::EDITION)?,
            context:network_lifecycle::Context::capture(source)?.digest(),publication:coordinator.witness(),quota,origin:origin.witness()};
        let bytes=serde_json::to_vec(&value)?;if bytes.len()>LIMIT{return Err(refused());}Ok(bytes)
    }
    #[cfg(target_os="macos")]
    pub(super) fn register_release_job(&self, source: &Source, admission: &release_transition::Admission, staged: &Record,
        guard: &impl Fn() -> Result<()>, pure: &impl Fn() -> Result<()>) -> Result<()> {
        use crate::proxy::{install_operation, macos::processes, service_launchd, service_release_job};
        let check = || { guard()?; self.check(source, admission, staged)?; pure() };
        let plist = files::service_launchd::release_job(&self.global, &check, pure)?;
        let path = std::path::Path::new(service_launchd::DIRECTORY).join(service_release_job::names().1);
        let authorized = || {
            check()?; plist.check_bytes(&self.global)?;
            match milvago_macos_artifact_identity::legacy_service_status(&path).map_err(|_| refused())? {
                0 | 1 => (), _ => return Err(refused()),
            }
            plist.check_bytes(&self.global)?; pure()
        };
        let deadline = source.operation().deadline;
        let result = (|| {
            authorized()?;
            if !processes::release_controller_loaded(deadline)? {
                install_operation::bootstrap_component_job(&path, &authorized)?;
            }
            authorized()?;
            if !processes::release_controller_loaded(deadline)? { return Err(refused()); }
            plist.check_bytes(&self.global)?; pure()
        })();
        result.and(plist.close())
    }
    pub(super) fn prepare(source:&Source,admission:&release_transition::Admission,staged:&Record,global:RootDirectory,
        guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>)->Result<Self>{
        Self::prepare_mode(source,admission,staged,global,guard,lease,false)
    }
    pub(super) fn reopen(source:&Source,admission:&release_transition::Admission,staged:&Record,global:RootDirectory,
        guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>)->Result<Self>{
        Self::prepare_mode(source,admission,staged,global,guard,lease,true)
    }
    fn prepare_mode(source:&Source,admission:&release_transition::Admission,staged:&Record,global:RootDirectory,
        guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>,existing:bool)->Result<Self>{
        guard()?;lease()?;global.check()?;
        if existing&&!source.installation.has_entry(RECEIPT)?{return Err(refused());}
        let anchor=Anchor::capture(source)?;
        let preparation=source.installation.record_exact("installation-preparation.complete.json",16384,0o600)?;
        let bundle=source.runtime_binding.service_jobs(source.public.directory())?;
        let publication=files::service_launchd::reopen_origin(&source.public,&source.installation,&global,
            service_launchd::stamp(source),preparation.witness(),&bundle)?;
        let peers=source.runtime_binding.lifecycle_peers()?;
        let context=network_lifecycle::Context::capture(source)?;
        let network_pins=network_coordinator::pins(&peers,context)?;
        let job=CoordinatorJob::new(&network_pins)?;
        let expected=files::network_job::Context{installation:context.digest(),release:source.runtime_binding.release_commitment(),
            preparation:preparation.witness(),publication:publication.witnesses(),job:job.commitment(),directory:global.directory().persistent_identity()?};
        let coordinator=files::network_job::reopen(&source.installation,&global,expected,&job)?;
        let current=coordinator.release_quota(source,&global)?.current(source)?;
        let origin=if existing{release_origin::Origin::load(source)?.ok_or_else(refused)?}
            else{release_origin::Origin::prepare(source,guard,lease)?};
        let expected=Self::expected(source,admission,staged,&anchor,&coordinator,&global,&origin)?;
        let check=||->Result<()>{
            guard()?;lease()?;anchor.check(source)?;preparation.check_bytes(&source.installation)?;
            publication.check(&source.public,&source.installation,&global,&bundle)?;
            coordinator.release_quota(source,&global)?.check_current(source,&current)?;
            if Self::expected(source,admission,staged,&anchor,&coordinator,&global,&origin)?!=expected{return Err(refused());}lease()
        };
        check()?;
        for record in [&anchor.private,&preparation]{check()?;record.durable(&source.installation)?;check()?;}
        anchor.public.durable(&source.public)?;check()?;
        publication.durable(&source.public,&source.installation,&check)?;check()?;
        coordinator.durable(&source.installation,&global,&check)?;check()?;
        current.durable(&source.installation)?;check()?;
        let record=if source.installation.has_entry(RECEIPT)?{source.installation.record_exact(RECEIPT,LIMIT,0o600)?}
            else{if existing{return Err(refused());}source.installation.create_leased(RECEIPT,&expected,0o600,&check)?};
        if record.bytes()!=expected{return Err(refused());}
        record.durable(&source.installation)?;check()?;record.check_bytes(&source.installation)?;
        let value=Self{global,anchor,preparation,publication,bundle,coordinator,current,record,expected,origin};
        value.check(source,admission,staged)?;guard()?;value.check(source,admission,staged)?;lease()?;Ok(value)
    }
    pub(super) fn check(&self,source:&Source,admission:&release_transition::Admission,staged:&Record)->Result<()>{
        source.check()?;admission.check(source)?;staged.check_bytes(&source.installation)?;
        self.anchor.check(source)?;self.preparation.check_bytes(&source.installation)?;
        self.publication.check(&source.public,&source.installation,&self.global,&self.bundle)?;
        self.coordinator.release_quota(source,&self.global)?.check_current(source,&self.current)?;
        self.record.check_bytes(&source.installation)?;
        let decoded:Receipt=serde_json::from_slice(self.record.bytes())?;
        if serde_json::to_vec(&decoded)?!=self.record.bytes()||self.record.bytes()!=self.expected
            ||Self::expected(source,admission,staged,&self.anchor,&self.coordinator,&self.global,&self.origin)?!=self.expected{return Err(refused());}source.check()
    }
    pub(super) fn close(self)->Result<()>{
        self.record.close().and(self.current.close()).and(self.coordinator.close()).and(self.publication.close())
            .and(self.preparation.close()).and(self.anchor.close()).and(self.global.close()).and(self.origin.close())
    }
}
