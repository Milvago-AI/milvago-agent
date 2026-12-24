//! Read-only old-parent observation across fixed runtime/bootstrap renames.
//! No active Source, current-version override, process permit or recovery loader.
use super::*;
use files::release_runtime::{self as storage,Held};
#[path="install_macos_release_parent_code.rs"]
pub(super) mod code;
#[path="install_macos_release_parent_metadata.rs"]
pub(super) mod metadata;
#[path="install_macos_release_parent_driver.rs"]
pub(super) mod driver;
#[path="install_macos_release_recovery_metadata.rs"]
pub(super) mod recovery_metadata;

#[derive(Clone,Copy,PartialEq,Eq)]
enum Phase{Captured,Prepared,Applied,Restored,Failed}
pub(super) struct View{
    code_started:std::cell::Cell<bool>,
    jobs_started:std::cell::Cell<bool>,
    components_started:std::cell::Cell<bool>,
    read_started:std::cell::Cell<bool>,
    preparation_started:std::cell::Cell<bool>,
    launchd_started:std::cell::Cell<bool>,
    final_metadata_started:std::cell::Cell<bool>,
    operation:uuid::Uuid,expected:runtime::SuccessorRequirements,
    old_runtime:Held,old_bootstrap:Held,next_runtime:Option<Held>,next_bootstrap:Option<Held>,
    intent:Option<Record>,fence:Option<Record>,locks:[File;2],
    observation:ObservationBudget,publication:runtime::PublicationBudget,budget:BootstrapBudget,
    directories:[crate::macos_file_identity::PersistentIdentity;3],records:[[u8;32];4],account:Account,machine:String,phase:Phase,
}
impl View{
    pub(super) fn capture(source:&Source,observation:ObservationBudget,publication:runtime::PublicationBudget)->Result<Self>{
        observation.check()?;publication.check()?;source.check()?;
        let admission=release_transition::Admission::open(source)?;
        let expected=admission.parent_requirements(source);let closed=admission.close();
        let(operation,expected)=expected?;closed?;
        Self::capture_pair(source,operation,expected,observation,publication)
    }
    pub(super) fn capture_pair(i:&Identity,operation:uuid::Uuid,expected:runtime::SuccessorRequirements,observation:ObservationBudget,publication:runtime::PublicationBudget)->Result<Self>{
        i.check()?;observation.check()?;publication.check()?;expected.check_binding(&i.runtime_binding)?;
        if operation.is_nil()||operation==uuid::Uuid::max()||i.initial.is_some()||i.runtime_binding.release_commitment()!=expected.previous(){return Err(refused());}
        for(parent,names)in [(&i.public,vec![crate::proxy::service_launchd::RELEASE_MUTATION,storage::RUNTIME_NEXT,storage::RUNTIME_OLD,".runtime.pending"]),
            (&i.installation,vec!["release-mutation.intent.json",storage::BOOTSTRAP_NEXT,storage::BOOTSTRAP_OLD])]{
            for name in names{if parent.has_entry(name)?{return Err(refused());}}
        }
        let old_runtime=Held::capture(&i.runtime_record,&i.public)?;
        let bootstrap=i.installation.record_exact("runtime-bootstrap.json",16384,0o600)?;
        let captured=Held::capture(&bootstrap,&i.installation);let closed=bootstrap.close();
        let old_bootstrap=captured?;closed?;
        if old_bootstrap.witness()!=i.runtime_binding.intent_witness(){return Err(refused());}
        let value=Self{code_started:std::cell::Cell::new(false),jobs_started:std::cell::Cell::new(false),components_started:std::cell::Cell::new(false),read_started:std::cell::Cell::new(false),preparation_started:std::cell::Cell::new(false),launchd_started:std::cell::Cell::new(false),final_metadata_started:std::cell::Cell::new(false),operation,expected,old_runtime,old_bootstrap,next_runtime:None,next_bootstrap:None,intent:None,fence:None,
            locks:[i._enrollment_lock.try_clone()?,i._state_lock.try_clone()?],observation,publication,budget:i.operation(),
            directories:[i.public.directory().persistent_identity()?,i.installation.directory().persistent_identity()?,i.registration.directory().persistent_identity()?],
            records:[i.provision_record.witness(),i.key_record.witness(),i.state_record.witness(),i.origin.as_ref().ok_or_else(refused)?.witness()],
            account:i.account,machine:i.machine.clone(),phase:Phase::Captured};
        value.check(i)?;i.check()?;Ok(value)
    }
    fn time(&self)->Result<()>{self.budget.check()?;self.observation.check()?;self.publication.check()?;self.expected.check()}
    fn data(&self,i:&Identity)->Result<()>{
        self.time()?;i.operation().check()?;
        if i.account!=self.account||i.machine!=self.machine||i.operation().started!=self.budget.started||i.operation().deadline!=self.budget.deadline
            ||[i.public.directory().persistent_identity()?,i.installation.directory().persistent_identity()?,i.registration.directory().persistent_identity()?]!=self.directories
            ||[i.provision_record.witness(),i.key_record.witness(),i.state_record.witness(),i.origin.as_ref().ok_or_else(refused)?.witness()]!=self.records{return Err(refused());}
        i.public.check()?;i.installation.check()?;i.registration.check()?;
        i.installation.check_lock("enrollment.lock",&self.locks[0])?;i.registration.check_lock("state.lock",&self.locks[1])?;
        i.installation.check_lock("enrollment.lock",&i._enrollment_lock)?;i.registration.check_lock("state.lock",&i._state_lock)?;
        if i.runtime_binding.release_commitment()!=self.expected.previous(){return Err(refused());}
        i.runtime_binding.check_account_records(&i.installation)?;i.runtime_binding.provision(&i.provision.0)?;
        i.provision_record.check_bytes(&i.installation)?;i.key_record.check_bytes(&i.registration)?;i.state_record.check_bytes(&i.registration)?;
        validate_identity(&i.state.0,&i.provision.0,i.account,&i.machine)?;
        i.origin.as_ref().ok_or_else(refused)?.check(i)?;
        self.old_runtime.check(&i.public)?;self.old_bootstrap.check(&i.installation)?;
        if let Some(record)=&self.next_runtime{record.check(&i.public)?;}
        if let Some(record)=&self.next_bootstrap{record.check(&i.installation)?;}
        if let Some(record)=&self.intent{record.check_bytes(&i.installation)?;}
        if let Some(record)=&self.fence{record.check_bytes(&i.public)?;}
        i.operation().check()?;self.time()
    }
    // IO guards deliberately do not reopen a locator during the child's rename.
    // Phase observations below require exact names and the captured real inodes.
    pub(super) fn check(&self,i:&Identity)->Result<()>{if self.phase==Phase::Failed{return Err(refused());}self.data(i)}
    pub(super) fn expected_runtime(&self)->Result<&[u8]>{self.time()?;Ok(self.expected.runtime())}
    pub(super) fn observe_prepared(&mut self,i:&Identity)->Result<()>{
        let phase=self.phase;self.phase=Phase::Failed;if phase!=Phase::Captured{return Err(refused());}
        self.data(i)?;self.old_runtime.at(&i.public,"runtime.json")?;self.old_bootstrap.at(&i.installation,"runtime-bootstrap.json")?;
        let(previous,current)=self.expected.requests()?;
        let expected=release_runtime::intent_bytes(self.operation,i.origin.as_ref().ok_or_else(refused)?.witness(),self.old_runtime.witness(),self.old_bootstrap.witness(),previous,current)?;
        self.intent=Some(i.installation.record_exact("release-mutation.intent.json",49152,0o600)?);
        let intent=self.intent.as_ref().ok_or_else(refused)?;if intent.bytes()!=expected{return Err(refused());}
        self.next_runtime=Some(Held::open(&i.public,storage::RUNTIME_NEXT,self.expected.runtime())?);
        self.next_bootstrap=Some(Held::open(&i.installation,storage::BOOTSTRAP_NEXT,self.expected.intent())?);
        let expected=release_runtime::fence_bytes(self.operation,intent.witness(),self.expected.previous(),self.expected.commitment())?;
        self.fence=Some(i.public.record_exact(crate::proxy::service_launchd::RELEASE_MUTATION,4096,0o644)?);
        if self.fence.as_ref().ok_or_else(refused)?.bytes()!=expected{return Err(refused());}
        self.named(i,false)?;self.phase=Phase::Prepared;Ok(())
    }
    fn named(&self,i:&Identity,applied:bool)->Result<()>{
        let runtime=self.next_runtime.as_ref().ok_or_else(refused)?;let bootstrap=self.next_bootstrap.as_ref().ok_or_else(refused)?;
        self.old_runtime.at(&i.public,if applied{storage::RUNTIME_OLD}else{"runtime.json"})?;
        self.old_bootstrap.at(&i.installation,if applied{storage::BOOTSTRAP_OLD}else{"runtime-bootstrap.json"})?;
        runtime.at(&i.public,if applied{"runtime.json"}else{storage::RUNTIME_NEXT})?;
        bootstrap.at(&i.installation,if applied{"runtime-bootstrap.json"}else{storage::BOOTSTRAP_NEXT})?;
        for(parent,name)in [(&i.public,if applied{storage::RUNTIME_NEXT}else{storage::RUNTIME_OLD}),(&i.installation,if applied{storage::BOOTSTRAP_NEXT}else{storage::BOOTSTRAP_OLD})]{
            if parent.has_entry(name)?{return Err(refused());}
        }self.data(i)
    }
    pub(super) fn observe_applied(&mut self,i:&Identity)->Result<()>{
        let phase=self.phase;self.phase=Phase::Failed;if phase!=Phase::Prepared{return Err(refused());}
        self.data(i)?;self.named(i,true)?;self.phase=Phase::Applied;Ok(())
    }
    pub(super) fn check_applied(&self,i:&Identity)->Result<()>{
        if self.phase!=Phase::Applied{return Err(refused());}self.time()?;self.named(i,true)?;self.time()
    }
    pub(super) fn observe_restored(&mut self,i:&Identity)->Result<()>{
        let phase=self.phase;self.phase=Phase::Failed;if !matches!(phase,Phase::Prepared|Phase::Applied){return Err(refused());}
        self.data(i)?;self.named(i,false)?;self.phase=Phase::Restored;Ok(())
    }
    pub(super) fn close(self)->Result<()>{
        let time=self.time();let old=self.old_runtime.close().and(self.old_bootstrap.close());
        let next=self.next_runtime.map(Held::close).transpose().and(self.next_bootstrap.map(Held::close).transpose());
        let records=self.intent.map(Record::close).transpose().and(self.fence.map(Record::close).transpose());
        let[a,b]=self.locks;let locks=files::close(a).and(files::close(b));
        time.and(old).and(next.map(|_|())).and(records.map(|_|())).and(locks).and(self.observation.check()).and(self.publication.check())
    }
}
