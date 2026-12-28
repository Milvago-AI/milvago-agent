//! Withdraw discovery files, not running jobs, Provider, trust or installed data.
use super::*;
use crate::proxy::{service_jobs::Bundle,service_launchd::Job};
use files::service_unpublish::{Slot,Stamp};
use serde::{Deserialize,Serialize};
const INTENT:&str="service-unpublish.intent.json";
const COMPLETE:&str="service-unpublish.complete.json";
const KIND:&str="macos-service-jobs-withdrawal";
const LIMIT:usize=4096;
fn denied()->Box<dyn std::error::Error+Send+Sync>{"macOS service job withdrawal requires reconciliation".into()}
struct Context {
    preparation:Option<preparation::RetirementEvidence>,origin:files::service_launchd::Origin,
    retirement:retirement::Completed,bundle:Bundle,budget:BootstrapBudget,boot:uuid::Uuid,
    parents:(crate::proxy::service_launchd::Node,crate::proxy::service_launchd::Node),
}
impl Context {
    fn capture(identity:&Identity,global:&RootDirectory,budget:BootstrapBudget,manager:&impl retirement::Manager)->Result<Self>{
        budget.check()?;identity.check()?;
        let pins=crate::proxy::runtime::read_client(identity.public.directory())?;let(team,_,_)=pins.agent().worker_parts();
        let bundle=Bundle::new(pins.digest(),team,identity.account.uid,identity.account.gid)?;
        let preparation=preparation::RetirementEvidence::capture(identity)?;
        let origin=files::service_launchd::reopen_origin(&identity.public,&identity.installation,global,service_launchd::stamp(identity),
            preparation.as_ref().map_or([0;32],preparation::RetirementEvidence::witness),&bundle)?;
        let retirement=retirement::Completed::capture(identity,origin.witnesses())?;
        let boot=manager.boot_session()?;if boot.is_nil()||boot==uuid::Uuid::max(){return Err(denied());}
        let parents=files::service_unpublish::parents(global,&identity.installation)?;
        let value=Self{preparation,origin,retirement,bundle,budget,boot,parents};value.pure(identity,global)?;Ok(value)
    }
    fn pure(&self,identity:&Identity,global:&RootDirectory)->Result<()> {
        self.budget.check()?;identity.check()?;
        identity.runtime_record.check_bytes(&identity.public)?;identity.provision_record.check_bytes(&identity.installation)?;
        identity.key_record.check_bytes(&identity.registration)?;identity.state_record.check_bytes(&identity.registration)?;
        if let Some(preparation)=&self.preparation{preparation.check(identity)?;}
        self.origin.check(&identity.public,&identity.installation,global,&self.bundle)?;
        self.retirement.check(identity)?;
        if files::service_unpublish::parents(global,&identity.installation)?!=self.parents{return Err(denied());}
        self.budget.check()
    }
    fn check(&self,identity:&Identity,global:&RootDirectory,observe:&mut impl FnMut()->Result<(Account,String)>,manager:&impl retirement::Manager)->Result<()> {
        self.pure(identity,global)?;
        if observe()? !=(identity.account,identity.machine.clone())||manager.boot_session()?!=self.boot{return Err(denied());}
        self.pure(identity,global)
    }
    fn durable(&self,identity:&Identity,global:&RootDirectory)->Result<()> {
        let lease=||self.pure(identity,global);
        self.origin.durable(&identity.public,&identity.installation,&lease)?;
        self.retirement.durable(identity,&lease)?;lease()
    }
    fn close(self)->Result<()> {self.origin.close().and(self.retirement.close()).and(self.preparation.map(preparation::RetirementEvidence::close).transpose().map(|_|()))}
}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Intent {
    schema:u32,kind:String,operation:uuid::Uuid,created_boot:uuid::Uuid,historical_retirement_boot:uuid::Uuid,
    retirement:[u8;32],publication:[[u8;32];2],parents:[crate::proxy::service_launchd::Node;2],jobs:[Stamp;2],
}
impl Intent {
    fn check(&self,context:&Context,slots:&[Slot;2])->Result<()> {
        if self.schema!=1||self.kind!=KIND||self.operation.is_nil()||self.operation==uuid::Uuid::max()
            ||self.created_boot.is_nil()||self.created_boot==uuid::Uuid::max()
            ||self.historical_retirement_boot!=context.retirement.historical_boot()
            ||self.retirement!=context.retirement.witness()||self.publication!=context.origin.witnesses()
            ||self.parents!=[context.parents.0,context.parents.1] {return Err(denied());}
        for (slot,before)in slots.iter().zip(self.jobs){slot.matches_before(before)?;}
        Ok(())
    }
}
#[derive(Serialize)]
struct Completion {schema:u32,kind:&'static str,intent:[u8;32],jobs:[crate::proxy::service_launchd::Node;2]}
struct Ledger{intent:Record,complete:Option<Record>,before:Intent}
impl Ledger {
    fn expected_complete(&self)->Result<Vec<u8>> {Ok(serde_json::to_vec(&Completion{schema:1,kind:"macos-service-jobs-withdrawn",intent:self.intent.witness(),jobs:self.before.jobs.map(Stamp::node)})?)}
    fn check(&self,identity:&Identity,context:&Context,slots:&[Slot;2])->Result<()> {
        self.records_check(identity)?;self.before.check(context,slots)?;
        if let Some(complete)=&self.complete {
            complete.check_bytes(&identity.installation)?;
            if !slots.iter().all(Slot::private)||complete.bytes()!=self.expected_complete()? {return Err(denied());}
        }
        Ok(())
    }
    fn records_check(&self,identity:&Identity)->Result<()> {
        self.intent.check_bytes(&identity.installation)?;
        match &self.complete {
            Some(complete)=>complete.check_bytes(&identity.installation),
            None=>if identity.installation.has_entry(COMPLETE)? {Err(denied())}else{Ok(())},
        }
    }
    fn durable(&self,identity:&Identity)->Result<()> {self.intent.durable(&identity.installation)?;if let Some(complete)=&self.complete{complete.durable(&identity.installation)?;}Ok(())}
    fn close(self)->Result<()> {self.intent.close().and(self.complete.map(Record::close).transpose().map(|_|()))}
}
fn check_slots(slots:&[Slot;2],identity:&Identity,global:&RootDirectory,context:&Context)->Result<()> {
    for slot in slots{slot.check(global,&identity.installation,&context.origin,&context.bundle)?;}
    if slots[0].private()&&!slots[1].private(){return Err(denied());}Ok(())
}
fn load_ledger(identity:&Identity,global:&RootDirectory,context:&Context,slots:&[Slot;2],existing:bool)->Result<Ledger>{
    let lease=||{context.pure(identity,global)?;check_slots(slots,identity,global,context)};
    lease()?;
    let intent=if existing{identity.installation.record_exact(INTENT,LIMIT,0o600)?}else{
        if identity.installation.has_entry(COMPLETE)?||slots.iter().any(Slot::private){return Err(denied());}
        let parsed=Intent{schema:1,kind:KIND.into(),operation:uuid::Uuid::new_v4(),created_boot:context.boot,
            historical_retirement_boot:context.retirement.historical_boot(),retirement:context.retirement.witness(),
            publication:context.origin.witnesses(),parents:[context.parents.0,context.parents.1],jobs:[slots[0].stamp()?,slots[1].stamp()?]};
        let bytes=serde_json::to_vec(&parsed)?;if bytes.len()>LIMIT{return Err(denied());}
        identity.installation.create_leased(INTENT,&bytes,0o600,&lease)?
    };
    let before:Intent=serde_json::from_slice(intent.bytes())?;
    if serde_json::to_vec(&before)?!=intent.bytes(){return Err(denied());}
    let complete=if identity.installation.has_entry(COMPLETE)?{Some(identity.installation.record_exact(COMPLETE,LIMIT,0o600)?)}else{None};
    let ledger=Ledger{intent,complete,before};ledger.check(identity,context,slots)?;
    ledger.durable(identity)?;lease()?;
    #[cfg(test)] files::fault(files::Fault::UnpublishIntent)?;
    Ok(ledger)
}
fn run(identity:&Identity,global:&RootDirectory,context:&Context,slots:&mut[Slot;2],ledger:&mut Ledger,
    observe:&mut impl FnMut()->Result<(Account,String)>,manager:&impl retirement::Manager)->Result<()> {
    for job in [Job::Maintenance,Job::Agent] {
        context.check(identity,global,observe,manager)?;check_slots(slots,identity,global,context)?;ledger.check(identity,context,slots)?;
        let [agent,maintenance]=slots;
        let (current,other)=match job{Job::Maintenance=>(maintenance,agent),Job::Agent=>(agent,maintenance)};
        let lease=||{context.pure(identity,global)?;ledger.records_check(identity)?;
            other.check(global,&identity.installation,&context.origin,&context.bundle)};
        current.withdraw(global,&identity.installation,&context.origin,&context.bundle,&lease)?;
        context.check(identity,global,observe,manager)?;check_slots(slots,identity,global,context)?;ledger.check(identity,context,slots)?;
    }
    context.check(identity,global,observe,manager)?;check_slots(slots,identity,global,context)?;ledger.check(identity,context,slots)?;
    if !slots.iter().all(Slot::private){return Err(denied());}
    #[cfg(test)] files::fault(files::Fault::UnpublishBeforeComplete)?;
    if ledger.complete.is_none(){
        let bytes=ledger.expected_complete()?;
        // The exclusive creator checks its own descriptor and named inode.
        // While it writes, this lease checks only the already-owned intent;
        // the pending-state absence guard applies before entering this creator.
        let complete=identity.installation.create_leased(COMPLETE,&bytes,0o600,&||{context.pure(identity,global)?;check_slots(slots,identity,global,context)?;ledger.intent.check_bytes(&identity.installation)?;ledger.before.check(context,slots)})?;
        ledger.complete=Some(complete);
    }
    ledger.durable(identity)?;
    #[cfg(test)] files::fault(files::Fault::UnpublishComplete)?;
    context.check(identity,global,observe,manager)?;check_slots(slots,identity,global,context)?;ledger.check(identity,context,slots)
}
pub(super) fn perform_retained(identity:&Identity,global:&RootDirectory,budget:BootstrapBudget,
    mut observe:impl FnMut()->Result<(Account,String)>,manager:&impl retirement::Manager)->Result<()> {
    let result=(||->Result<()>{
        let context=Context::capture(identity,global,budget,manager)?;
        let phase=(||->Result<()>{
            context.check(identity,global,&mut observe,manager)?;
            context.durable(&identity,&global)?;
            context.check(identity,global,&mut observe,manager)?;
            let existing=identity.installation.has_entry(INTENT)?;
            let mut slots=[Slot::load(Job::Agent,&global,&identity.installation,&context.origin,&context.bundle,existing)?,
                Slot::load(Job::Maintenance,&global,&identity.installation,&context.origin,&context.bundle,existing)?];
            let phase=(||->Result<()>{
                check_slots(&slots,&identity,&global,&context)?;
                let mut ledger=load_ledger(&identity,&global,&context,&slots,existing)?;
                let result=run(identity,global,&context,&mut slots,&mut ledger,&mut observe,manager);
                let checked=context.pure(&identity,&global).and(check_slots(&slots,&identity,&global,&context)).and(ledger.check(&identity,&context,&slots));
                result.and(checked).and(ledger.close())
            })();
            let [agent,maintenance]=slots;phase.and(agent.close()).and(maintenance.close())
        })();
        let checked=context.pure(&identity,&global);phase.and(checked).and(context.close())
    })();
    result.and(identity.check()).and(identity.operation().check()).and(budget.check()).map_err(|_|denied())
}
pub(super) fn perform(identity:Identity,global:RootDirectory,budget:BootstrapBudget,
    observe:impl FnMut()->Result<(Account,String)>,manager:impl retirement::Manager)->Result<()> {
    let result=perform_retained(&identity,&global,budget,observe,&manager);
    // Standalone withdrawal only. A release switch retains the browser paths.
    #[cfg(target_os="macos")]
    let result=result.and_then(|()|browser_hosts::withdraw(&identity));
    result.and(global.close()).and(identity.finish()).and(budget.check()).map_err(|_|denied())
}
#[cfg(target_os="macos")]
pub(super) fn installed()->Result<()> {
    let budget=BootstrapBudget::capture(std::time::Duration::from_secs(30))?;
    let result=(||->Result<()>{
        if unsafe{libc::getuid()}!=0||unsafe{libc::geteuid()}!=0{return Err(denied());}
        let path=std::path::Path::new("/Library/Application Support/Milvago").join(crate::extension_update::EDITION);
        let public=RootDirectory::open(&path,false)?;let uid=crate::proxy::runtime::read_client(public.directory())?.service_uid();
        #[cfg_attr(target_os = "macos", allow(unused_mut))]
        let mut observe=||->Result<(Account,String)>{budget.check()?;let account=Account::installed(uid)?;
            let machine=format!("macos|{}",crate::macos::platform_uuid().ok_or_else(denied)?);budget.check()?;Ok((account,machine))};
        let(account,machine)=observe()?;
        let identity=Identity::load_inner(public,RootDirectory::open(&path.join("installation"),true)?,RootDirectory::open(&path.join("installation/registration"),true)?,account,machine,None,Some(budget))?;
        perform(identity,RootDirectory::open(std::path::Path::new(crate::proxy::service_launchd::DIRECTORY),false)?,budget,observe,retirement::Native)
    })();result.map_err(|_|denied())
}
