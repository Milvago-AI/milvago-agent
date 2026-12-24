//! Read-only retired witnesses. They do not authorize a new publication.
use super::*;
use super::super::{network_generation as generation,network_quota};

// The Head remains the same inode/name when later archived. Binding it here
// also makes a restarted freeze reject a same-byte replacement selector.
pub(in crate::proxy::policy::installation) fn generation_commitment(publication:[u8;32],head:[u8;32],file:&Record)->Result<[u8;32]>{
    Ok(crate::proxy::policy::digest(b"milvago.macos.coordinator-generation-freeze.v2",&[
        &publication,&head,&serde_json::to_vec(&generation::FileWitness::of(file))?]))
}

fn proof(directory:&RootDirectory,origin:[u8;32],global:Node,file:&Record,expected_fence:[u8;32],expected_observed:[u8;32])->Result<(Vec<Record>,bool,bool)>{
    let fence=directory.record_exact(FENCE,4096,0o600)?;
    let data:Fence=serde_json::from_slice(fence.bytes())?;
    if data.schema!=1||!uuid(data.operation)||data.origin!=origin||data.global!=global
        ||data.installation!=Node::of_file(&directory.file)?||!data.before.stable(Stamp::of(file))
        ||serde_json::to_vec(&data)?!=fence.bytes()||fence.witness()!=expected_fence{return Err(refused());}
    let observed=directory.record_exact(DONE,4096,0o600)?;let data:Observed=serde_json::from_slice(observed.bytes())?;
    if data.schema!=1||data.fence!=fence.witness()||!uuid(data.boot)||!digest(data.processes)
        ||serde_json::to_vec(&data)?!=observed.bytes()||observed.witness()!=expected_observed{return Err(refused());}
    let stop=if directory.has_entry(STOP)?{Some(directory.record_exact(STOP,4096,0o600)?)}else{None};
    let accepted=if directory.has_entry(ACCEPTED)?{Some(directory.record_exact(ACCEPTED,4096,0o600)?)}else{None};
    if let Some(record)=&stop{let data:Stop=serde_json::from_slice(record.bytes())?;
        if data.schema!=1||data.fence!=fence.witness()||!uuid(data.boot)||serde_json::to_vec(&data)?!=record.bytes(){return Err(refused());}}
    if let Some(record)=&accepted{
        if record.bytes()!=serde_json::to_vec(&Accepted{schema:1,stop:stop.as_ref().ok_or_else(refused)?.witness()})?{return Err(refused());}
    }
    let present=(stop.is_some(),accepted.is_some());
    let mut records=vec![fence,observed];records.extend(stop);records.extend(accepted);
    #[cfg(test)] CAPTURE_HOOK.with(|hook|{if let Some(run)=hook.borrow_mut().take(){run();}});
    Ok((records,present.0,present.1))
}
#[cfg(test)]
std::thread_local!{static CAPTURE_HOOK:std::cell::RefCell<Option<Box<dyn FnOnce()>>>=const{std::cell::RefCell::new(None)};}
#[cfg(test)]
pub(in crate::proxy::policy::installation) fn history_capture_hook(run:impl FnOnce()+'static){CAPTURE_HOOK.with(|hook|{assert!(hook.borrow().is_none());*hook.borrow_mut()=Some(Box::new(run));});}

pub(in crate::proxy::policy::installation) struct LegacyHistory{directory:RootDirectory,records:Vec<Record>,stop:bool,accepted:bool}
impl LegacyHistory{
    pub(in crate::proxy::policy::installation) fn open(root:&RootDirectory,plan:&generation::Plan,quota:&network_quota::QuotaOrigin)->Result<Self>{
        let generation::Predecessor::Legacy{origin,freeze,observed}=&plan.predecessor else{return Err(refused());};
        plan.validate()?;quota.check(root)?;let directory=root.reopen()?;
        let intent=directory.record_exact("network-job.intent.json",4096,0o600)?;
        let prepared=directory.record_exact("network-job.prepared.json",4096,0o600)?;
        let receipt=directory.record_exact("network-job.published.json",4096,0o600)?;
        let file=directory.record_exact(ARCHIVE,crate::proxy::service_jobs::LIMIT,0o644)?;
        let (context,schema,marker)=if let Ok(value)=serde_json::from_slice::<LegacyIntent>(intent.bytes()){
            if value.schema!=1||!uuid(value.operation)||serde_json::to_vec(&value)?!=intent.bytes(){return Err(refused());}
            let generation::QuotaPlan::Initialize{initialization,legacy,freeze:bound}=&plan.quota else{return Err(refused());};
            if legacy!=origin||bound!=freeze||!quota.matches_initialization(initialization,*origin,*freeze,plan.context.installation)?{return Err(refused());}
            (value.context,1,[0;32])
        }else{
            let value:Intent=serde_json::from_slice(intent.bytes())?;
            if value.schema!=2||!uuid(value.operation)||value.quota.id()!=value.operation||serde_json::to_vec(&value)?!=intent.bytes()
                ||!quota.matches_legacy(&intent,&value.quota)?{return Err(refused());}
            (value.context,2,quota.marker_witness())
        };
        let(previous_context,previous_pins)=plan.predecessor_scope();
        let old=CoordinatorJob::legacy(previous_pins)?;let current=CoordinatorJob::new(previous_pins)?;
        let job=if context.job==old.commitment(){old}else if schema==2&&context.job==current.commitment(){current}else{return Err(refused());};
        let mut expected=previous_context.clone();expected.job=job.commitment();
        if context!=expected||file.bytes()!=job.bytes(){return Err(refused());}
        let witness=if schema==1{
            let value:LegacyPrepared=serde_json::from_slice(prepared.bytes())?;
            if value.schema!=1||value.intent!=intent.witness()||serde_json::to_vec(&value)?!=prepared.bytes(){return Err(refused());}value.file
        }else{
            let value:Prepared=serde_json::from_slice(prepared.bytes())?;
            if value.schema!=2||value.intent!=intent.witness()||value.quota!=marker||serde_json::to_vec(&value)?!=prepared.bytes(){return Err(refused());}value.file
        };
        if witness!=Witness::of(&file)||receipt.bytes()!=serde_json::to_vec(&Receipt{schema:1,prepared:prepared.witness(),job:context.job})?{return Err(refused());}
        let key=crate::proxy::policy::digest(b"milvago.macos.coordinator-freeze-origin.v1",&[&intent.witness(),&prepared.witness(),&receipt.witness(),&marker,&serde_json::to_vec(&witness)?,job.bytes()]);
        if key!=*origin{return Err(refused());}
        let(mut records,stop,accepted)=proof(&directory,key,context.directory,&file,*freeze,*observed)?;
        records.extend([intent,prepared,receipt,file]);
        let value=Self{stop,accepted,directory,records};value.check(root)?;quota.check(root)?;Ok(value)
    }
    pub(in crate::proxy::policy::installation) fn check(&self,root:&RootDirectory)->Result<()>{
        root.check()?;self.directory.check()?;
        if root.directory().object_identity()?!=self.directory.directory().object_identity()?
            ||self.directory.has_entry(STOP)?!=self.stop||self.directory.has_entry(ACCEPTED)?!=self.accepted{return Err(refused());}
        for record in &self.records{record.check_bytes(&self.directory)?;}Ok(())
    }
    pub(in crate::proxy::policy::installation) fn close(self)->Result<()>{
        let mut result=Ok(());for record in self.records{result=result.and(record.close());}result.and(self.directory.close())
    }
}

pub(in crate::proxy::policy::installation) struct GenerationHistory{directory:RootDirectory,records:Vec<Record>,stop:bool,accepted:bool}
impl GenerationHistory{
    pub(in crate::proxy::policy::installation) fn open(selection:&generation::Selection,freeze:[u8;32],observed:[u8;32])->Result<Self>{
        let directory=selection.directory().reopen()?;let file=directory.record_exact(ARCHIVE,crate::proxy::service_jobs::LIMIT,0o644)?;
        selection.check_archive(&file)?;
        let origin=generation_commitment(selection.witness(),selection.head_witness(),&file)?;
        let(mut records,stop,accepted)=proof(&directory,origin,selection.plan().context.directory,&file,freeze,observed)?;records.push(file);
        let value=Self{stop,accepted,directory,records};value.check()?;Ok(value)
    }
    pub(in crate::proxy::policy::installation) fn check(&self)->Result<()>{
        self.directory.check()?;if self.directory.has_entry(STOP)?!=self.stop||self.directory.has_entry(ACCEPTED)?!=self.accepted{return Err(refused());}
        for record in &self.records{record.check_bytes(&self.directory)?;}Ok(())
    }
    pub(in crate::proxy::policy::installation) fn snapshot(&self)->Result<[u8;32]>{
        self.check()?;
        let directory=generation::directory_snapshot(&self.directory)?;
        let records=self.records.iter().map(generation::record_snapshot).collect::<Result<Vec<_>>>()?;
        let result=crate::proxy::policy::digest(b"milvago.macos.generation-retirement-snapshot.v1",&[
            &directory,&serde_json::to_vec(&(self.stop,self.accepted,records))?]);
        self.check()?;if generation::directory_snapshot(&self.directory)?!=directory{return Err(refused());}Ok(result)
    }
    pub(in crate::proxy::policy::installation) fn close(self)->Result<()>{
        let mut result=Ok(());for record in self.records{result=result.and(record.close());}result.and(self.directory.close())
    }
}

// Synthetic historical records only; no native stop observation is inferred.
#[cfg(test)]
pub(in crate::proxy::policy::installation) fn generation_freeze_fixture(selection:&generation::Selection,global:&RootDirectory,file:&Record)->Result<([u8;32],[u8;32])>{
    let directory=selection.directory();let before=Stamp::of(file);
    let origin=generation_commitment(selection.witness(),selection.head_witness(),file)?;
    let fence=directory.create_leased(FENCE,&serde_json::to_vec(&Fence{schema:1,operation:uuid::Uuid::new_v4(),origin,before,
        global:selection.plan().context.directory,installation:Node::of_file(&directory.file)?})?,0o600,&||Ok(()))?;
    std::fs::rename(global.path.join(file.name),directory.path.join(ARCHIVE))?;
    let observed=directory.create_leased(DONE,&serde_json::to_vec(&Observed{schema:1,fence:fence.witness(),boot:uuid::Uuid::new_v4(),processes:[7;32]})?,0o600,&||Ok(()))?;
    let result=(fence.witness(),observed.witness());fence.close()?;observed.close()?;Ok(result)
}
