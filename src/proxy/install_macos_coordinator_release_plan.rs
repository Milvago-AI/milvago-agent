//! Durable plan data for the live owner and later independent readers.
//! A canonical journal is not a publication, clock or recovery permit.
use super::*;
use super::super::super::network_generation::Plan;
pub(in crate::proxy::policy::installation) const NAME:&str="release-coordinator-plan.json";
const LIMIT:usize=16384;
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Document{schema:u32,kind:String,edition:String,operation:uuid::Uuid,previous:[u8;32],current:[u8;32],plan:Plan}
fn bytes(operation:uuid::Uuid,previous:[u8;32],current:[u8;32],plan:&Plan)->Result<Vec<u8>>{
    plan.validate()?;let edge=plan.release.as_ref().ok_or_else(refused)?;
    if !uuid(operation)||!digest(previous)||!digest(current)||previous==current||edge.operation!=operation
        ||edge.previous.release!=previous||plan.context.release!=current{return Err(refused());}
    let raw=serde_json::to_vec(&Document{schema:1,kind:"macos-release-coordinator-plan".into(),edition:crate::extension_update::EDITION.into(),operation,previous,current,plan:plan.clone()})?;
    if raw.len()>LIMIT{return Err(refused());}Ok(raw)
}
pub(in crate::proxy::policy::installation) struct ObservedPlan{
    record:Record,operation:uuid::Uuid,previous:[u8;32],current:[u8;32],plan:Plan,
}
impl ObservedPlan{
    pub(super) fn create(root:&RootDirectory,operation:uuid::Uuid,previous:[u8;32],current:[u8;32],plan:Plan,guard:&dyn Fn()->Result<()>,lease:&dyn Fn()->Result<()>)->Result<Self>{
        root.check()?;guard()?;lease()?;if !root.private{return Err(refused());}
        let raw=bytes(operation,previous,current,&plan)?;
        let record=root.create_leased(NAME,&raw,0o600,&||{guard()?;lease()})?;
        Ok(Self{record,operation,previous,current,plan})
    }
    pub(in crate::proxy::policy::installation) fn open(root:&RootDirectory,operation:uuid::Uuid,previous:[u8;32],current:[u8;32],guard:&dyn Fn()->Result<()>,lease:&dyn Fn()->Result<()>)->Result<Self>{
        root.check()?;guard()?;lease()?;if !root.private{return Err(refused());}
        let record=root.record_exact(NAME,LIMIT,0o600)?;
        let parsed=(||{let document:Document=serde_json::from_slice(record.bytes())?;
            if record.bytes()!=bytes(operation,previous,current,&document.plan)?{return Err(refused());}Ok(document.plan)})();
        let plan=match parsed{Ok(plan)=>plan,Err(error)=>return Err::<(),_>(error).and(record.close()).and_then(|_|Err(refused()))};
        let value=Self{record,operation,previous,current,plan};
        let result=value.check(root).and_then(|_|{guard()?;lease()?;value.check(root)});
        match result{Ok(())=>Ok(value),Err(error)=>Err::<(),_>(error).and(value.close(root)).and_then(|_|Err(refused()))}
    }
    pub(in crate::proxy::policy::installation) fn check(&self,root:&RootDirectory)->Result<()>{
        root.check()?;if !root.private||self.record.name!=NAME{return Err(refused());}
        self.record.check_bytes(root)?;
        if self.record.bytes()!=bytes(self.operation,self.previous,self.current,&self.plan)?{return Err(refused());}Ok(())
    }
    pub(super) fn durable(&self,root:&RootDirectory)->Result<()>{self.check(root)?;self.record.durable(root)?;self.check(root)}
    // Expected data only. Admission must independently retain and validate the
    // signed pair, original frozen journal and current service/file proofs.
    pub(in crate::proxy::policy::installation) fn plan(&self)->&Plan{&self.plan}
    pub(in crate::proxy::policy::installation) fn witness(&self,root:&RootDirectory)->Result<[u8;32]>{
        self.check(root)?;let hash=crate::proxy::policy::digest(b"milvago.macos.coordinator-release-plan.v1",&[&serde_json::to_vec(&self.plan)?]);self.check(root)?;Ok(hash)
    }
    pub(in crate::proxy::policy::installation) fn close(self,root:&RootDirectory)->Result<()>{let checked=self.check(root);checked.and(self.record.close())}
}
