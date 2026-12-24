//! Exact sealed history captured after retirement, before the mutation starts.
//! This reader cannot publish a lifecycle request or authorize activation.
use super::*;
use super::super::super::runtime;
use crate::proxy::service_launchd::Node;
pub(in crate::proxy::policy::installation) struct ParentLifecycle{
    old:Node,modified:[i64;2],bytes:Vec<u8>,previous:Context,history:Lifecycle,
    operation:uuid::Uuid,boot:uuid::Uuid,started:super::super::super::BootstrapBudget,next:Option<Record>,attempted:bool,
}
impl ParentLifecycle{
    pub(in crate::proxy::policy::installation) fn capture(i:&Identity,operation:uuid::Uuid,boot:uuid::Uuid,guard:&dyn Fn()->Result<()>)->Result<Self>{
        guard()?;i.check()?;if operation.is_nil()||operation==uuid::Uuid::max(){return Err(refused());}
        let original=Replacement::capture(i,guard,guard)?.ok_or_else(refused)?;
        original.history.require_retirement_observed(original.previous,boot)?;
        let value=Self{old:original.old.persistent,modified:[original.old.metadata.mtime(),original.old.metadata.mtime_nsec()],bytes:original.old.bytes().to_vec(),previous:original.previous,history:original.history.clone(),operation,boot,started:i.operation(),next:None,attempted:false};
        original.close(&i.installation)?;i.check()?;guard()?;Ok(value)
    }
    fn original(&self,i:&Identity,guard:&dyn Fn()->Result<()>)->Result<Record>{
        guard()?;self.started.check()?;i.installation.check()?;
        for name in [NEXT,".network-lifecycle.pending"]{if i.installation.has_entry(name)?{return Err(refused());}}
        let r=i.installation.record_exact(ORIGINAL,LIMIT,0o600)?;
        let checked=if r.persistent==self.old&&[r.metadata.mtime(),r.metadata.mtime_nsec()]==self.modified&&r.bytes()==self.bytes{r.check_bytes(&i.installation)}else{Err(refused())};
        if let Err(error)=checked{return Err::<(),_>(error).and(r.close()).and_then(|_|Err(refused()));}
        guard()?;self.started.check()?;Ok(r)
    }
    fn expected(&self,i:&Identity,future:&runtime::ProspectiveRuntime<'_>)->Result<Vec<u8>>{
        let current=Context::prospective(i,future)?;
        self.history.release_successor(self.previous,current,self.operation,self.boot)?.encode(current)
    }
    pub(in crate::proxy::policy::installation) fn observe(&mut self,i:&Identity,future:&runtime::ProspectiveRuntime<'_>,guard:&dyn Fn()->Result<()>)->Result<()>{
        if self.attempted{return Err(refused());}self.attempted=true;
        let old=self.original(i,guard)?;old.close()?;let r=i.installation.record_exact(CURRENT,LIMIT,0o600)?;self.next=Some(r);self.witness(i,future,guard).map(|_|())
    }
    pub(in crate::proxy::policy::installation) fn witness(&self,i:&Identity,future:&runtime::ProspectiveRuntime<'_>,guard:&dyn Fn()->Result<()>)->Result<[u8;32]>{
        let old=self.original(i,guard)?;let next=self.next.as_ref().ok_or_else(refused);
        let result=(||{let next=next?;next.check_bytes(&i.installation)?;if next.bytes()!=self.expected(i,future)?{return Err(refused());}guard()?;self.started.check()?;Ok(crate::proxy::policy::digest(b"milvago.macos.lifecycle-release-files.v1",&[&old.witness(),&next.witness()]))})();
        let closed=old.close();let value=result?;closed?;guard()?;self.started.check()?;Ok(value)
    }
    pub(in crate::proxy::policy::installation) fn close(self)->Result<()>{let closed=self.next.map(Record::close).transpose().map(|_|());closed.and(self.started.check())}
}
