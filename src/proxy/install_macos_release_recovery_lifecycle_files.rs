//! Read an already transferred sealed history. This cannot publish a request.
use super::*;
use super::super::super::runtime::RecoveryLayoutData;
pub(in crate::proxy::policy::installation) struct RecoveredLifecycle{old:Record,current:Record}
impl RecoveredLifecycle{
    pub(in crate::proxy::policy::installation) fn open(i:&Identity,data:&RecoveryLayoutData,guard:&dyn Fn()->Result<()>)->Result<Self>{
        guard()?;i.check()?;let old=i.installation.record_exact(ORIGINAL,LIMIT,0o600)?;
        let current=match i.installation.record_exact(CURRENT,LIMIT,0o600){Ok(r)=>r,Err(error)=>return Err::<(),_>(error).and(old.close()).and_then(|_|Err(refused()))};
        let value=Self{old,current};match value.check(i,data,guard){Ok(())=>Ok(value),Err(error)=>Err::<(),_>(error).and(value.close()).and_then(|_|Err(refused()))}
    }
    pub(in crate::proxy::policy::installation) fn check(&self,i:&Identity,data:&RecoveryLayoutData,guard:&dyn Fn()->Result<()>)->Result<()>{
        guard()?;i.check()?;for name in [NEXT,".network-lifecycle.pending"]{if i.installation.has_entry(name)?{return Err(refused());}}
        self.old.check_bytes(&i.installation)?;self.current.check_bytes(&i.installation)?;let context=Context::capture(i)?;
        if context.digest()!=data.lifecycle_contexts[1]||data.pair.1!=i.runtime_binding.release_commitment(){return Err(refused());}
        super::super::super::network_lifecycle::verify_release_history_bytes(self.old.bytes(),self.current.bytes(),data.lifecycle_contexts[0],context,data.operation)?;
        guard()?;self.old.check_bytes(&i.installation)?;self.current.check_bytes(&i.installation)?;
        for name in [NEXT,".network-lifecycle.pending"]{if i.installation.has_entry(name)?{return Err(refused());}}i.check()
    }
    pub(in crate::proxy::policy::installation) fn witness(&self,i:&Identity,data:&RecoveryLayoutData,guard:&dyn Fn()->Result<()>)->Result<[u8;32]>{
        self.check(i,data,guard)?;let value=crate::proxy::policy::digest(b"milvago.macos.lifecycle-release-files.v1",&[&self.old.witness(),&self.current.witness()]);self.check(i,data,guard)?;Ok(value)
    }
    pub(in crate::proxy::policy::installation) fn close(self)->Result<()>{self.old.close().and(self.current.close())}
}
