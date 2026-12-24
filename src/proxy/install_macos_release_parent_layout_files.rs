//! Read-only parent layout preimages and exact successor metadata. No producer,
//! delegation, data access or reconstructed active runtime is provided here.
use super::*;
use super::replacement::{NEXT,ORIGINAL,NEXT_PUBLIC,ORIGINAL_PUBLIC};
use super::super::super::{BootstrapBudget,ProspectiveRuntime,RetainedRuntime};

#[derive(Clone)]
struct Snapshot{node:Node,bytes:Vec<u8>}
impl Snapshot{
    fn read(parent:&RootDirectory,name:&'static str)->Result<Self>{
        let record=parent.record_exact(name,layout::LIMIT,if parent.private{0o600}else{0o644})?;
        let checked=record.check_bytes(parent);let value=Self{node:record.persistent,bytes:record.bytes().to_vec()};
        checked.and(record.close())?;Ok(value)
    }
    fn at(&self,parent:&RootDirectory,name:&'static str)->Result<()>{
        let actual=Self::read(parent,name)?;if actual.node!=self.node||actual.bytes!=self.bytes{return Err(refused());}Ok(())
    }
}
#[derive(Clone,Copy,PartialEq,Eq)]enum Phase{Captured,Observed,Failed}
pub(in crate::proxy::policy::installation) struct Captured{
    kind:Kind,uid:u32,value:Receipt,roots:[Node;2],old:[Snapshot;5],expected:[Vec<u8>;5],next:Option<[Snapshot;5]>,started:BootstrapBudget,phase:std::cell::Cell<Phase>,
}
impl Captured{
    // Reconstruct the same read-only observation after the original owners
    // closed. Current receipt parsing remains compiled-current. The old receipt
    // must be exactly its signed-pair projection over the SAME delegated nodes.
    pub(in crate::proxy::policy::installation) fn recover(public:&RootDirectory,installation:&RootDirectory,kind:Kind,uid:u32,gid:u32,identity:Option<[u8;32]>,sources:[[u8;32];2],previous_release:&str,pins:[[u8;32];2],started:BootstrapBudget,guard:&dyn Fn()->Result<()>,lease:&dyn Fn()->Result<()>)->Result<Self>{
        guard()?;lease()?;started.check()?;public.check()?;installation.check()?;
        if public.private||!installation.private||sources.contains(&[0;32])||pins.contains(&[0;32])||previous_release.is_empty()||previous_release.len()>128||previous_release==env!("CARGO_PKG_VERSION"){return Err(refused());}
        let name=kind.name(uid);let root=sub(public,&name,false)?;
        let journal=match if kind==Kind::Service{installation.reopen()}else{sub(installation,&name,true)}{Ok(value)=>value,Err(error)=>return Err::<(),_>(error).and(root.close()).and_then(|_|Err(refused()))};
        let built:Result<Self>=(||{
            if public.has_entry(&kind.stage(uid))?||root.has_entry(NEXT_PUBLIC)?{return Err(refused());}
            for n in NEXT{if journal.has_entry(n)?{return Err(refused());}}
            let mut old=Vec::new();let mut next=Vec::new();
            for n in ORIGINAL{guard()?;lease()?;old.push(Snapshot::read(&journal,n)?);}old.push(Snapshot::read(&root,ORIGINAL_PUBLIC)?);
            for n in kind.records(){guard()?;lease()?;next.push(Snapshot::read(&journal,n)?);}next.push(Snapshot::read(&root,layout::RECEIPT)?);
            let old:[Snapshot;5]=old.try_into().map_err(|_|refused())?;let next:[Snapshot;5]=next.try_into().map_err(|_|refused())?;
            let current=Receipt::parse_for(&next[4].bytes,pins[1],uid,gid,kind,identity)?;
            let value=Receipt{schema:2,edition:crate::extension_update::EDITION.into(),release:previous_release.into(),runtime:pins[0],uid,gid,nodes:current.nodes.clone(),identity};
            if serde_json::to_vec(&value)?!=old[4].bytes{return Err(refused());}
            let mut expected=Vec::new();
            let prior:Prepared=serde_json::from_slice(&old[1].bytes)?;
            if prior.schema!=2||!prior.stage.is_valid()||prior.receipt.nodes.contains(&prior.stage){return Err(refused());}
            for(index,receipt)in [&value,&current].into_iter().enumerate(){
                let intent=serde_json::to_vec(&Intent{schema:1,edition:crate::extension_update::EDITION.into(),release:receipt.release.clone(),source:sources[index],runtime:pins[index],uid,gid,identity})?;
                let receipt:Receipt=serde_json::from_slice(if index==0{&old[4].bytes}else{&next[4].bytes})?;
                let prepared=serde_json::to_vec(&Prepared{schema:2,intent:super::super::super::super::digest(b"milvago.macos.service-layout-intent.v1",&[&intent]),stage:prior.stage,receipt})?;
                let records=if index==0{&old}else{&next};
                if records[0].bytes!=intent||records[1..4].iter().any(|r|r.bytes!=prepared){return Err(refused());}
                if index==1{expected=vec![intent,prepared.clone(),prepared.clone(),prepared,records[4].bytes.clone()];}
            }
            let result=Self{kind,uid,value,roots:[root.directory().persistent_identity()?,journal.directory().persistent_identity()?],old,expected:expected.try_into().map_err(|_|refused())?,next:Some(next),started,phase:std::cell::Cell::new(Phase::Observed)};
            result.tree(&root)?;result.current(&root,&journal,false)?;guard()?;lease()?;started.check()?;Ok(result)
        })();
        let closed=journal.close().and(root.close());let value=built?;closed?;value.check(public,installation,guard,lease)?;Ok(value)
    }
    fn directories<T>(&self,public:&RootDirectory,installation:&RootDirectory,run:impl FnOnce(&RootDirectory,&RootDirectory)->Result<T>)->Result<T>{
        self.started.check()?;public.check()?;installation.check()?;
        if public.private||!installation.private||public.has_entry(&self.kind.stage(self.uid))?{return Err(refused());}
        let name=self.kind.name(self.uid);let root=sub(public,&name,false)?;
        let journal=match if self.kind==Kind::Service{installation.reopen()}else{sub(installation,&name,true)}{
            Ok(value)=>value,Err(error)=>return Err::<(),_>(error).and(root.close()).and_then(|_|Err(refused())),
        };
        let result=(||{
            if [root.directory().persistent_identity()?,journal.directory().persistent_identity()?]!=self.roots{return Err(refused());}
            let value=run(&root,&journal)?;self.started.check()?;Ok(value)
        })();let closed=journal.close().and(root.close());let value=result?;closed?;self.started.check()?;Ok(value)
    }
    fn tree(&self,root:&RootDirectory)->Result<()>{let tree=Tree::scan(root.reopen()?,&self.value,false,self.kind)?;tree.close()}
    fn no_pending(&self,root:&RootDirectory,journal:&RootDirectory)->Result<()>{
        if root.has_entry(NEXT_PUBLIC)?{return Err(refused());}
        for name in NEXT{if journal.has_entry(name)?{return Err(refused());}}Ok(())
    }
    pub(in crate::proxy::policy::installation) fn capture(public:&RootDirectory,installation:&RootDirectory,kind:Kind,uid:u32,gid:u32,identity:Option<[u8;32]>,sources:[[u8;32];2],old_runtime:&[u8],retained:&RetainedRuntime<'_>,future:&ProspectiveRuntime<'_>,started:BootstrapBudget,guard:&dyn Fn()->Result<()>,lease:&dyn Fn()->Result<()>)->Result<Self>{
        guard()?;lease()?;started.check()?;public.check()?;installation.check()?;
        if public.private||!installation.private||sources.contains(&[0;32]){return Err(refused());}
        let name=kind.name(uid);let root=sub(public,&name,false)?;
        let journal=match if kind==Kind::Service{installation.reopen()}else{sub(installation,&name,true)}{
            Ok(value)=>value,Err(error)=>return Err::<(),_>(error).and(root.close()).and_then(|_|Err(refused())),
        };
        let result=(||{
            guard()?;lease()?;
            if public.has_entry(&kind.stage(uid))?||root.has_entry(NEXT_PUBLIC)?||root.has_entry(ORIGINAL_PUBLIC)?{return Err(refused());}
            for n in NEXT.into_iter().chain(ORIGINAL){if journal.has_entry(n)?{return Err(refused());}}
            let names=kind.records();let mut records=Vec::with_capacity(5);
            for n in names{guard()?;lease()?;records.push(Snapshot::read(&journal,n)?);}
            records.push(Snapshot::read(&root,layout::RECEIPT)?);let old:[Snapshot;5]=records.try_into().map_err(|_|refused())?;
            let previous=crate::proxy::runtime::bound_client_bytes(old_runtime,retained).map_err(|_|refused())?;
            let intent=serde_json::to_vec(&Intent{schema:1,edition:crate::extension_update::EDITION.into(),release:retained.version_for(old_runtime)?.into(),source:sources[0],runtime:previous.digest(),uid,gid,identity})?;
            if old[0].bytes!=intent||old[1].bytes!=old[2].bytes||old[1].bytes!=old[3].bytes{return Err(refused());}
            let prepared:Prepared=serde_json::from_slice(&old[1].bytes)?;
            if prepared.schema!=2||prepared.intent!=super::super::super::super::digest(b"milvago.macos.service-layout-intent.v1",&[&intent])||!prepared.stage.is_valid()||prepared.receipt.nodes.contains(&prepared.stage)||serde_json::to_vec(&prepared)?!=old[1].bytes||serde_json::to_vec(&prepared.receipt)?!=old[4].bytes{return Err(refused());}
            let value=Receipt::parse_retained(&old[4].bytes,old_runtime,retained,uid,gid,kind,identity)?;
            let pins=crate::proxy::runtime::prospective_client_bytes(future.bytes(),future).map_err(|_|refused())?;
            if kind==Kind::Service&&pins.service_uid()!=uid{return Err(refused());}
            let current=Receipt{schema:2,edition:crate::extension_update::EDITION.into(),release:future.version_for(future.bytes())?.into(),runtime:pins.digest(),uid,gid,nodes:value.nodes.clone(),identity};
            let public_bytes=serde_json::to_vec(&current)?;Receipt::parse_prospective(&public_bytes,future,uid,gid,kind,identity)?;
            let intent=serde_json::to_vec(&Intent{schema:1,edition:crate::extension_update::EDITION.into(),release:future.version_for(future.bytes())?.into(),source:sources[1],runtime:pins.digest(),uid,gid,identity})?;
            let prepared=serde_json::to_vec(&Prepared{schema:2,intent:super::super::super::super::digest(b"milvago.macos.service-layout-intent.v1",&[&intent]),stage:prepared.stage,receipt:current})?;
            let result=Self{kind,uid,value,roots:[root.directory().persistent_identity()?,journal.directory().persistent_identity()?],old,expected:[intent,prepared.clone(),prepared.clone(),prepared,public_bytes],next:None,started,phase:std::cell::Cell::new(Phase::Captured)};
            result.tree(&root)?;for(index,n)in names.into_iter().enumerate(){result.old[index].at(&journal,n)?;}result.old[4].at(&root,layout::RECEIPT)?;
            guard()?;lease()?;started.check()?;Ok(result)
        })();let closed=journal.close().and(root.close());let value=result?;closed?;guard()?;lease()?;started.check()?;Ok(value)
    }
    fn current(&self,root:&RootDirectory,journal:&RootDirectory,capture:bool)->Result<[Snapshot;5]>{
        self.no_pending(root,journal)?;
        for(index,n)in ORIGINAL.into_iter().enumerate(){self.old[index].at(journal,n)?;}self.old[4].at(root,ORIGINAL_PUBLIC)?;
        let mut next=Vec::with_capacity(5);
        for(index,n)in self.kind.records().into_iter().enumerate(){let value=Snapshot::read(journal,n)?;if value.bytes!=self.expected[index]{return Err(refused());}next.push(value);}
        let value=Snapshot::read(root,layout::RECEIPT)?;if value.bytes!=self.expected[4]{return Err(refused());}next.push(value);
        let next:[Snapshot;5]=next.try_into().map_err(|_|refused())?;
        if !capture{
            let original=self.next.as_ref().ok_or_else(refused)?;
            if next.iter().zip(original).any(|(a,b)|a.node!=b.node||a.bytes!=b.bytes){return Err(refused());}
        }
        self.tree(root)?;self.started.check()?;Ok(next)
    }
    pub(in crate::proxy::policy::installation) fn observe(&mut self,public:&RootDirectory,installation:&RootDirectory,guard:&dyn Fn()->Result<()>,lease:&dyn Fn()->Result<()>)->Result<()>{
        let phase=self.phase.replace(Phase::Failed);if phase!=Phase::Captured{return Err(refused());}
        let next=self.directories(public,installation,|root,journal|{guard()?;lease()?;let next=self.current(root,journal,true)?;guard()?;lease()?;Ok(next)})?;
        self.next=Some(next);self.phase.set(Phase::Observed);self.check(public,installation,guard,lease)
    }
    pub(in crate::proxy::policy::installation) fn check(&self,public:&RootDirectory,installation:&RootDirectory,guard:&dyn Fn()->Result<()>,lease:&dyn Fn()->Result<()>)->Result<()>{
        if self.phase.get()!=Phase::Observed{return Err(refused());}
        let result=self.directories(public,installation,|root,journal|{guard()?;lease()?;self.current(root,journal,false)?;guard()?;lease()});if result.is_err(){self.phase.set(Phase::Failed);}result
    }
    pub(in crate::proxy::policy::installation) fn witness(&self,public:&RootDirectory,installation:&RootDirectory,guard:&dyn Fn()->Result<()>,lease:&dyn Fn()->Result<()>)->Result<[u8;32]>{
        self.check(public,installation,guard,lease)?;let mut bytes=serde_json::to_vec(&self.value)?;
        for record in self.old.iter().chain(self.next.as_ref().ok_or_else(refused)?){bytes.extend_from_slice(&serde_json::to_vec(&record.node)?);bytes.extend_from_slice(&super::super::super::super::digest(b"milvago.macos.layout-record.v1",&[&record.bytes]));}
        let value=super::super::super::super::digest(b"milvago.macos.release-parent-layout.v1",&[&bytes]);self.check(public,installation,guard,lease)?;Ok(value)
    }
    pub(in crate::proxy::policy::installation) fn close(self,public:&RootDirectory,installation:&RootDirectory,guard:&dyn Fn()->Result<()>,lease:&dyn Fn()->Result<()>)->Result<()>{self.check(public,installation,guard,lease)}
}
