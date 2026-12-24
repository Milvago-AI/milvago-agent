//! Final Root startup runs only after all enrollment and state holders close.
use super::*;
use crate::proxy::{lifecycle_service::{Pins,readiness_facts},service_jobs::{Bundle,CoordinatorJob},service_launchd::Node};
use std::time::Duration;
use files::boot_epoch::{START,ACCEPTED,READY,Start,Accepted,Ready};
pub(super) trait Manager {
    fn boot_session(&self)->Result<uuid::Uuid>;
    fn observe(&self,uid:u32)->Result<(Account,String)>;
    fn inspect(&self,expected:&milvago_macos_artifact_identity::ExpectedInstalledBinary)->Result<()>;
    fn authorization(&self)->Result<service_start::Authorization>;
    fn bootstrap(&self,lease:&dyn Fn()->Result<()>)->Result<()>;
    fn readiness(&self,pins:&Pins,boot:uuid::Uuid,deadline:Instant)->Result<[u8;32]>;
}
#[path="install_macos_generation_startup.rs"]
mod generation_startup;
pub(super) use generation_startup::Replacement;
pub(super) struct Pending {
    witness:network_coordinator::ProbeWitness,global:RootDirectory,lock:files::network_job::Lock,
    old:files::service_launchd::Published,bundle:Bundle,publication:files::network_job::Published,
    records:Vec<(bool,Record)>,policy_present:bool,agent:service_artifacts::HeldAgent,
    budget:ObservationBudget,manufacture:Option<ComponentBudget>,boot:uuid::Uuid,manager:Box<dyn Manager>,
    epoch:Option<files::boot_epoch::State>,
}
impl Pending {
    pub(super) fn capture(source:&Source,global:&RootDirectory,evidence:&preparation::PreparedEvidence,
        old:files::service_launchd::Published,budget:ObservationBudget,manufacture:Option<ComponentBudget>,manager:Box<dyn Manager>)->Result<Self>{
        Self::capture_inner(source,global,evidence,old,budget,manufacture,manager,None)
    }
    fn capture_inner(source:&Source,global:&RootDirectory,evidence:&preparation::PreparedEvidence,
        old:files::service_launchd::Published,budget:ObservationBudget,manufacture:Option<ComponentBudget>,manager:Box<dyn Manager>,
        owned:Option<(files::network_job::Lock,files::network_job::Published)>)->Result<Self>{
        source.check()?;budget.check()?;if let Some(b)=manufacture{b.check()?;}
        files::coordinator_freeze::require_unfrozen(&source.installation)?;
        let witness=network_coordinator::ProbeWitness::capture(source,source.operation())?;
        let (lock,owned)=match owned{
            Some((lock,publication))=>(lock,Some(publication)),
            None=>(files::network_job::Lock::acquire(&witness.installation,&||{source.check()?;budget.check()?;manufacture.map_or(Ok(()),|b|b.check())})?,None),
        };
        lock.check_startup(&witness.installation)?;
        let global=global.reopen()?;
        let bundle=witness.binding.service_jobs(witness.public.directory())?;
        old.check_at(&witness.public,&witness.installation,&global,&bundle)?;
        let mut records=Vec::new();
        for name in ["installation-preparation.intent.json","installation-preparation.complete.json","proxy-installation.json"]{
            records.push((true,witness.installation.record_exact(name,16384,0o600)?));
        }
        if records[1].1.witness()!=evidence.witness(){return Err(refused());}
        records.push((false,witness.public.record_exact("anchor.json",4096,0o644)?));
        let policy_present=witness.installation.has_entry("tls-policy.json")?;
        if policy_present{records.push((true,files::tls_policy_record(&witness.installation,"tls-policy.json")?));}
        let[expected,_]=witness.binding.installed_binaries()?;
        let agent=service_artifacts::HeldAgent::open(witness.public.directory(),expected,source.operation())?;
        let boot=manager.boot_session()?;readiness_facts(&witness.pins,boot)?;
        let pure=||{budget.check()?;manufacture.map_or(Ok(()),|b|b.check())};
        let lease=||{source.check()?;pure()};
        let job=CoordinatorJob::new(&witness.pins)?;
        let context=files::network_job::Context{installation:witness.pins.context,release:witness.binding.release_commitment(),
            preparation:evidence.witness(),publication:old.witnesses(),job:job.commitment(),directory:global.directory().persistent_identity()?};
        let quota_seed=files::discovery_quota::Seed::capture(source)?;
        let publication=match owned{
            Some(publication)=>{publication.check_context(&witness.installation,&global,&context,&job)?;pure()?;publication},
            None=>files::network_job::publish(&witness.installation,&global,context,&job,&quota_seed,&lease,&pure)?,
        };
        let value=Self{witness,global,lock,old,bundle,publication,records,policy_present,agent,budget,manufacture,boot,manager,epoch:None};
        value.check_files()?;source.check()?;Ok(value)
    }
    fn check_files(&self)->Result<()>{
        self.budget.check()?;if let Some(b)=self.manufacture{b.check()?;}
        let w=&self.witness;w.check()?;self.lock.check_startup(&w.installation)?;
        files::coordinator_freeze::require_unfrozen(&w.installation)?;
        retirement::require_active(&w.public,&w.installation)?;
        if w.installation.has_entry("tls-policy.json")?!=self.policy_present||w.installation.has_entry(".tls-policy.pending")?{return Err(refused());}
        for(private,record)in &self.records{record.check_bytes(if *private{&w.installation}else{&w.public})?;}
        self.old.check_at(&w.public,&w.installation,&self.global,&self.bundle)?;
        self.publication.check(&w.installation,&self.global)?;
        if let Some(epoch)=&self.epoch{epoch.check(self.publication.startup_directory(&w.installation),self.publication.witness(),self.boot)?;}
        self.budget.check()?;self.manufacture.map_or(Ok(()),|b|b.check())
    }
    fn check(&self)->Result<()>{
        self.check_files()?;
        if self.manager.boot_session()?!=self.boot||self.manager.observe(self.witness.account.uid)?!=(self.witness.account,self.witness.machine.clone()){return Err(refused());}
        self.agent.revalidate(self.witness.public.directory(),|expected|self.manager.inspect(expected))?;
        self.check_files()
    }
    fn time(&self)->Result<()>{self.budget.check()?;self.manufacture.map_or(Ok(()),|b|b.check())}
    fn check_guarded(&self,extra:&dyn Fn()->Result<()>)->Result<()>{extra()?;self.check()?;extra()?;self.time()}
    fn authorize(&self,fresh:bool,extra:&dyn Fn()->Result<()>)->Result<()>{
        self.check_guarded(extra)?;
        let result=match self.manager.authorization()?{
            service_start::Authorization::Enabled=>Ok(()),
            service_start::Authorization::Unregistered if fresh=>Ok(()),_=>Err(refused()),
        };
        self.check_guarded(extra)?;result
    }
    fn run(&mut self,extra:&dyn Fn()->Result<()>)->Result<()>{
        self.check_guarded(extra)?;
        if self.epoch.is_some(){return Err(refused());}
        let parent=self.publication.startup_directory(&self.witness.installation);
        self.epoch=Some(files::boot_epoch::State::prepare(parent,self.publication.witness(),&self.witness.pins,self.boot,
            &||self.check_guarded(extra),&||self.authorize(false,extra),&||{extra()?;self.time()})?);
        self.check_guarded(extra)?;
        let epoch=self.epoch.as_ref().ok_or_else(refused)?;
        let directory=epoch.directory().reopen()?;let root=&directory;
        let facts=readiness_facts(&self.witness.pins,self.boot)?;
        let expected=serde_json::to_vec(&Start{schema:1,boot:self.boot,publication:self.publication.witness(),facts})?;
        let fresh=!root.has_entry(START)?;
        if fresh&&(root.has_entry(ACCEPTED)?||root.has_entry(READY)?){return Err(refused());}
        let may_bootstrap=fresh&&!epoch.is_reboot();
        self.authorize(may_bootstrap,extra)?;
        let intent=if fresh{epoch.begin_start()?;root.create_leased(START,&expected,0o600,&||self.check_guarded(extra))?}else{root.record_exact(START,4096,0o600)?};
        let result=(||->Result<()>{
            if intent.bytes()!=expected{return Err(refused());}
            epoch.track(&intent)?;
            intent.durable(root)?;self.authorize(may_bootstrap,extra)?;intent.check_bytes(root)?;
            let accepted_bytes=serde_json::to_vec(&Accepted{schema:1,intent:intent.witness()})?;
            let accepted=if root.has_entry(ACCEPTED)?{
                let record=root.record_exact(ACCEPTED,4096,0o600)?;
                if record.bytes()!=accepted_bytes{return Err(refused());}record.durable(root)?;Some(record)
            }else if may_bootstrap{
                // Intent is durable before the effect. Any uncertain outcome
                // leaves Pending, whose retry may only probe, never bootstrap.
                self.manager.bootstrap(&||{self.check_guarded(extra)?;intent.check_bytes(root)?;extra()?;self.time()})?;
                self.check_guarded(extra)?;intent.check_bytes(root)?;
                Some(root.create_leased(ACCEPTED,&accepted_bytes,0o600,&||self.check_guarded(extra))?)
            }else{None};
            if let Some(record)=&accepted{epoch.track(record)?;}else{epoch.without_acceptance()?;}
            let old_ready=if root.has_entry(READY)?{
                let record=root.record_exact(READY,4096,0o600)?;
                let value:Ready=serde_json::from_slice(record.bytes())?;
                if value.schema!=1||value.intent!=intent.witness()||value.facts!=facts||!valid_process(value.process)
                    ||serde_json::to_vec(&value)?!=record.bytes(){return Err(refused());}Some(record)
            }else{None};
            if let Some(record)=&old_ready{epoch.track(record)?;}
            let check_attempt=||->Result<()>{
                self.check_guarded(extra)?;intent.check_bytes(root)?;
                match &accepted{Some(record)=>record.check_bytes(root)?,None=>if root.has_entry(ACCEPTED)?{return Err(refused());}}
                if let Some(record)=&old_ready{record.check_bytes(root)?;}
                extra()?;self.time()
            };
            // Every invocation requires a fresh authenticated response. launchctl
            // success, cached ready bytes and service authorization are not it.
            let process=loop{
                self.authorize(false,extra)?;check_attempt()?;
                let now=Instant::now();let deadline=self.budget.started.deadline.min(now+Duration::from_secs(5));
                if deadline<=now{return Err(refused());}
                let response=self.manager.readiness(&self.witness.pins,self.boot,deadline);
                let timely=Instant::now()<deadline;
                check_attempt()?;
                if timely{if let Ok(process)=response{if valid_process(process){break process;}}}
                std::thread::sleep(Duration::from_millis(100));
            };
            self.authorize(false,extra)?;check_attempt()?;
            let new_ready=if old_ready.is_none(){
                Some(root.create_leased(READY,&serde_json::to_vec(&Ready{schema:1,intent:intent.witness(),facts,process})?,0o600,&check_attempt)?)
            }else{None};
            if let Some(record)=&new_ready{epoch.track(record)?;}
            let ready=old_ready.as_ref().or(new_ready.as_ref()).ok_or_else(refused)?;
            ready.check_bytes(root)?;ready.durable(root)?;
            // Approval can change during publication or the final inspection.
            // Check it again for both new and reused receipts before closing.
            let checked=check_attempt().and_then(|_|{
                if !matches!(self.manager.authorization()?,service_start::Authorization::Enabled){return Err(refused());}
                ready.check_bytes(root)
            });
            let closed=old_ready.map(Record::close).transpose().map(|_|()).and(new_ready.map(Record::close).transpose().map(|_|()))
                .and(accepted.map(Record::close).transpose().map(|_|()));
            checked.and(closed)
        })();
        result.and(intent.close()).and(directory.close())
    }
    pub(super) fn finish(self)->Result<()>{
        let budget=self.budget;let manufacture=self.manufacture;
        let(result,lock,epoch)=self.finish_retaining_lock(&||Ok(()));
        let checked=budget.check().and(manufacture.map_or(Ok(()),|b|b.check()))
            .and(epoch.as_ref().map_or(Ok(()),|s|s.check_owned()));
        let closed=epoch.map(files::boot_epoch::State::close).transpose().map(|_|());
        result.and(checked).and(closed).and(lock.close()).and(budget.check()).and(manufacture.map_or(Ok(()),|b|b.check()))
    }
    fn finish_retaining_lock(mut self,extra:&dyn Fn()->Result<()>)->(Result<()>,files::network_job::Lock,Option<files::boot_epoch::State>){
        let result=self.run(extra);let checked=self.check_files().and_then(|_|extra());
        let mut closed=self.agent.close().and(self.publication.close()).and(self.old.close());
        for(_,record)in self.records{closed=closed.and(record.close());}
        closed=closed.and(self.global.close()).and(self.witness.close());
        let epoch=self.epoch.take();
        let final_check=extra().and(self.budget.check()).and(self.manufacture.map_or(Ok(()),|b|b.check()))
            .and(epoch.as_ref().map_or(Ok(()),|s|s.check_owned()));
        let result=result.and(checked).and(closed).and(final_check).and(self.budget.check());
        (result,self.lock,epoch)
    }
}
fn valid_process(value:[u8;32])->bool{value!=[0;32]&&value!=[u8::MAX;32]}
