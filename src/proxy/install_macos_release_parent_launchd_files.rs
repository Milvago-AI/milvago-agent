//! Closed publication/archive roles retained before Go and read after mutation.
//! No path, descriptor, startup or activation authority escapes this module.
use super::*;
use super::super::super::release_start;
use super::super::super::super::{runtime,service_start};
struct Snapshot{node:Node,modified:[i64;2],bytes:Vec<u8>,witness:[u8;32]}
impl Snapshot{
    fn of(r:&Record)->Self{Self{node:r.persistent,modified:[r.metadata.mtime(),r.metadata.mtime_nsec()],bytes:r.bytes().to_vec(),witness:r.witness()}}
    fn matches(&self,r:&Record)->Result<()>{
        if r.persistent!=self.node||[r.metadata.mtime(),r.metadata.mtime_nsec()]!=self.modified||r.bytes()!=self.bytes{return Err(refused());}Ok(())
    }
}
pub(in crate::proxy::policy::installation) struct ParentPublication{
    global:RootDirectory,directory:Node,old:Vec<(usize,Snapshot)>,starts:Vec<Snapshot>,publication:[[u8;32];2],preparation:[u8;32],
    operation:uuid::Uuid,started:BootstrapBudget,next:Option<Vec<(usize,Record)>>,
}
impl ParentPublication{
    pub(in crate::proxy::policy::installation) fn capture(i:&Identity,global:RootDirectory,operation:uuid::Uuid,guard:&dyn Fn()->Result<()>)->Result<Self>{
        guard()?;i.check()?;if operation.is_nil()||operation==uuid::Uuid::max(){return Err(refused());}
        let original=Replacement::capture(i,global,guard,guard)?;
        let publication=original.original_witnesses(&i.public,&i.installation)?;
        let (records,preparation)=service_start::archive::capture(i,publication,guard)?;
        let starts=records.iter().map(|(_,r)|Snapshot::of(r)).collect();
        let mut closed=Ok(());for(_,r)in records{closed=closed.and(r.close());}closed?;
        let global=original.global.reopen()?;let directory=original.directory;let old=original.old.iter().map(|(n,r)|(*n,Snapshot::of(r))).collect();
        let closed=original.close(&i.public,&i.installation);closed?;i.check()?;guard()?;
        Ok(Self{global,directory,old,starts,publication,preparation,operation,started:i.operation(),next:None})
    }
    fn parent<'a>(&'a self,i:&'a Identity,n:usize)->Result<&'a RootDirectory>{match n{0|3|5=>Ok(&i.installation),1|2=>Ok(&self.global),4=>Ok(&i.public),_=>Err(refused())}}
    fn read(&self,i:&Identity,n:usize,old:bool)->Result<Record>{
        let(current,_,original)=names(n)?;self.parent(i,n)?.record_exact(if old{original}else{current},crate::proxy::service_jobs::LIMIT,mode(n))
    }
    fn originals(&self,i:&Identity,guard:&dyn Fn()->Result<()>)->Result<()>{
        guard()?;self.started.check()?;i.public.check()?;i.installation.check()?;
        if check(&self.global)?!=self.directory||i.public.private||!i.installation.private{return Err(refused());}
        for n in 0..6{
            guard()?;let(_,next,old)=names(n)?;let root=self.parent(i,n)?;
            if root.has_entry(next)?{return Err(refused());}
            if let Some((_,snapshot))=self.old.iter().find(|(index,_)|*index==n){
                let r=self.read(i,n,true)?;let checked=snapshot.matches(&r).and(r.check_bytes(root));checked.and(r.close())?;
            }else if root.has_entry(old)?{return Err(refused());}
        }
        absent(&i.public,&[STAGE])?;for(stage,_)in service_launchd::names(){absent(&self.global,&[stage])?;}
        for n in 0..4{
            guard()?;if i.installation.has_entry(release_start::CURRENT[n])?{return Err(refused());}
            let name=release_start::ORIGINAL[n];
            if let Some(snapshot)=self.starts.get(n){let r=i.installation.record_exact(name,4096,0o600)?;let checked=snapshot.matches(&r).and(r.check_bytes(&i.installation));checked.and(r.close())?;}
            else if i.installation.has_entry(name)?{return Err(refused());}
        }self.started.check()?;guard()
    }
    fn verify(&self,i:&Identity,future:&runtime::ProspectiveRuntime<'_>,preparation:[u8;32],guard:&dyn Fn()->Result<()>)->Result<()>{
        self.originals(i,guard)?;let next=self.next.as_ref().ok_or_else(refused)?;if next.len()!=6{return Err(refused());}
        let get=|n|next.iter().find(|(index,_)|*index==n).map(|(_,r)|r).ok_or_else(refused);
        let bundle=crate::proxy::service_jobs::Bundle::prospective(future,i.account.uid,i.account.gid)?;
        let source=super::super::super::super::service_launchd::prospective_stamp(i,future)?;
        for(index,bytes)in expected_data(&i.public,source,self.operation,preparation,self.directory,&bundle,&get)?{
            guard()?;let record=get(index)?;record.check_bytes(self.parent(i,index)?)?;
            if record.bytes()!=bytes{return Err(refused());}
        }self.originals(i,guard)
    }
    pub(in crate::proxy::policy::installation) fn observe(&mut self,i:&Identity,future:&runtime::ProspectiveRuntime<'_>,preparation:[u8;32],guard:&dyn Fn()->Result<()>)->Result<()>{
        if self.next.is_some(){return Err(refused());}self.originals(i,guard)?;let mut records=Vec::new();
        for n in 0..6{
            let result=(||{guard()?;self.read(i,n,false)})();
            match result{Ok(r)=>records.push((n,r)),Err(error)=>{let mut closed=Ok(());for(_,r)in records{closed=closed.and(r.close());}return Err::<(),_>(error).and(closed);}}
        }
        self.next=Some(records);self.verify(i,future,preparation,guard)
    }
    pub(in crate::proxy::policy::installation) fn check(&self,i:&Identity,future:&runtime::ProspectiveRuntime<'_>,preparation:[u8;32],guard:&dyn Fn()->Result<()>)->Result<()>{self.verify(i,future,preparation,guard)}
    pub(in crate::proxy::policy::installation) fn witnesses(&self,i:&Identity,future:&runtime::ProspectiveRuntime<'_>,preparation:[u8;32],guard:&dyn Fn()->Result<()>)->Result<([[u8;32];2],[u8;32])>{
        self.verify(i,future,preparation,guard)?;let next=self.next.as_ref().ok_or_else(refused)?;
        let witness=|index|next.iter().find(|(n,_)|*n==index).map(|(_,r)|r.witness()).ok_or_else(refused);
        let mut archived=Vec::new();
        for n in 0..self.starts.len(){let r=i.installation.record_exact(release_start::ORIGINAL[n],4096,0o600)?;let checked=self.starts[n].matches(&r);archived.push(r.witness());checked.and(r.close())?;}
        let captured=self.starts.iter().map(|s|s.witness).collect::<Vec<_>>();
        let archive=release_start::archive_digest(self.operation,self.publication,self.preparation,&captured,&archived)?;
        let value=([witness(0)?,witness(4)?],archive);self.verify(i,future,preparation,guard)?;Ok(value)
    }
    pub(in crate::proxy::policy::installation) fn close(mut self)->Result<()>{
        let mut closed=Ok(());for(_,r)in self.next.take().into_iter().flatten(){closed=closed.and(r.close());}
        closed.and(self.global.close()).and(self.started.check())
    }
}
