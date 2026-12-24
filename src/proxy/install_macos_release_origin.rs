//! Retain the authenticated installation context independently of current code.
//! This private record contains public signed requirements and witnesses only.
use super::*;
use serde::{Deserialize,Serialize};
pub(super) const NAME:&str="release-origin.json";
pub(super) const LIMIT:usize=32768;
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Snapshot{
    account:[u32;2],anchors:[[u8;32];2],directories:[crate::macos_file_identity::PersistentIdentity;3],
    machine:String,records:[uuid::Uuid;2],registration:[[u8;32];3],release:String,schema:u32,
}
#[cfg(test)]
pub(super) fn canonical_for_test(value:serde_json::Value)->Result<Vec<u8>>{
    Ok(serde_json::to_vec(&serde_json::from_value::<Snapshot>(value)?)?)
}
pub(super) struct Origin{
    record:Record,anchors:[Record;2],snapshot:Snapshot,runtime:Vec<u8>,release:runtime::VerifiedOriginRelease,
}
impl Origin{
    fn anchors(identity:&Identity)->Result<[Record;2]>{
        let private=identity.installation.private_binding()?.ok_or_else(refused)?;
        let public=identity.public.public_binding()?.ok_or_else(refused)?;
        if private.bytes()!=public.bytes()||identity.public.pending_binding()?.is_some(){return Err(refused());}Ok([private,public])
    }
    fn snapshot(identity:&Identity,anchors:&[Record;2],release:Vec<u8>)->Result<Snapshot>{
        Ok(Snapshot{account:[identity.account.uid,identity.account.gid],anchors:[anchors[0].witness(),anchors[1].witness()],
            directories:[identity.public.directory().persistent_identity()?,identity.installation.directory().persistent_identity()?,identity.registration.directory().persistent_identity()?],
            machine:identity.machine.clone(),records:[identity.account.user_record,identity.account.group_record],
            registration:[identity.provision_record.witness(),identity.key_record.witness(),identity.state_record.witness()],release:String::from_utf8(release)?,schema:1})
    }
    pub(super) fn load(identity:&Identity)->Result<Option<Self>>{
        if !identity.installation.has_entry(NAME)?{return Ok(None);}
        if identity.installation.has_entry(".release-origin.pending")?{return Err(refused());}
        let record=identity.installation.record_exact(NAME,LIMIT,0o600)?;
        let snapshot:Snapshot=serde_json::from_slice(record.bytes())?;
        if snapshot.schema!=1||serde_json::to_vec(&snapshot)?!=record.bytes(){return Err(refused());}
        let release=identity.runtime_binding.origin(snapshot.release.as_bytes())?;
        let runtime=release.runtime(identity.account.uid)?;let anchors=Self::anchors(identity)?;
        let value=Self{record,anchors,snapshot,runtime,release};value.check(identity)?;Ok(Some(value))
    }
    pub(super) fn prepare(identity:&Identity,guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>)->Result<Self>{
        guard()?;lease()?;
        if let Some(original)=&identity.origin{
            original.check(identity)?;original.record.durable(&identity.installation)?;lease()?;
            let value=Self::load(identity)?.ok_or_else(refused)?;
            if value.witness()!=original.witness(){return Err(refused());}guard()?;value.check(identity)?;lease()?;return Ok(value);
        }
        if identity.installation.has_entry(NAME)?{return Err(refused());}
        let anchors=Self::anchors(identity)?;
        let bytes=serde_json::to_vec(&Self::snapshot(identity,&anchors,identity.runtime_binding.origin_request()?)?)?;
        let[a,b]=anchors;let a=a.close();let b=b.close();a.and(b)?;
        if bytes.len()>LIMIT{return Err(refused());}guard()?;lease()?;
        let record=files::release_origin::publish(&identity.installation,&bytes,guard,lease)?;
        if record.bytes()!=bytes{return Err(refused());}record.durable(&identity.installation)?;record.close()?;
        let value=Self::load(identity)?.ok_or_else(refused)?;
        if value.record.bytes()!=bytes{return Err(refused());}guard()?;value.check(identity)?;lease()?;Ok(value)
    }
    pub(super) fn check(&self,identity:&Identity)->Result<()>{
        identity.operation().check()?;self.record.check_bytes(&identity.installation)?;
        if identity.installation.has_entry(".release-origin.pending")?{return Err(refused());}
        self.anchors[0].check_bytes(&identity.installation)?;self.anchors[1].check_bytes(&identity.public)?;
        if self.anchors[0].bytes()!=self.anchors[1].bytes()||identity.public.pending_binding()?.is_some(){return Err(refused());}
        let current=Self::snapshot(identity,&self.anchors,self.snapshot.release.as_bytes().to_vec())?;
        if serde_json::to_vec(&current)?!=self.record.bytes(){return Err(refused());}
        identity.runtime_binding.check_origin(&self.release)?;identity.operation().check()
    }
    pub(super) fn runtime(&self)->&[u8]{&self.runtime}
    pub(super) fn version(&self)->&str{self.release.version()}
    pub(super) fn commitment(&self)->[u8;32]{self.release.commitment()}
    pub(super) fn witness(&self)->[u8;32]{self.record.witness()}
    pub(super) fn close(self)->Result<()>{
        let record=self.record.close();let[a,b]=self.anchors;let a=a.close();let b=b.close();record.and(a).and(b)
    }
}
