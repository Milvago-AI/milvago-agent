//! The quota's immutable origin is independent of a coordinator publication.
//! A new publication must retain these original files, not mint a new budget.
use super::*;
use serde::{Deserialize,Serialize};

#[derive(Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::proxy::policy::installation) struct Descriptor{
    schema:u32,kind:Kind,intent:[u8;32],marker:[u8;32],initialization:discovery_quota::Initialization,
    #[serde(default,skip_serializing_if="Option::is_none")]
    anchor:Option<AnchorBinding>,
}
#[derive(Clone,Copy,Serialize,Deserialize,PartialEq,Eq)]
#[serde(rename_all="snake_case")]
enum Kind{LegacyV2,DedicatedV1}
#[derive(Clone,Serialize,Deserialize,PartialEq,Eq)]#[serde(deny_unknown_fields)]
struct AnchorBinding{legacy:[u8;32],freeze:[u8;32],context:[u8;32]}
#[derive(Serialize,Deserialize)]#[serde(deny_unknown_fields)]
struct Anchor{schema:u32,binding:AnchorBinding,initialization:discovery_quota::Initialization}
const ANCHOR:&str="network-quota.intent.json";
impl Descriptor{
    pub(in crate::proxy::policy::installation) fn validate(&self)->Result<()>{
        if self.schema!=1||self.intent==[0;32]||self.intent==[u8::MAX;32]||self.marker==[0;32]||self.marker==[u8::MAX;32]
            ||self.initialization.id().is_nil()||self.initialization.id()==uuid::Uuid::max()
            ||(self.kind==Kind::DedicatedV1)!=self.anchor.is_some(){return Err(refused());}
        if let Some(a)=&self.anchor{if [&a.legacy,&a.freeze,&a.context].iter().any(|v|**v==[0;32]||**v==[u8::MAX;32]){return Err(refused());}}Ok(())
    }
}

/// The first release of a legacy installation can stop before either the
/// initial ledger or its marker exists. Keep every observed file open until
/// the original planned initialization is complete.
pub(in crate::proxy::policy::installation) struct PartialQuota {
    anchor:Option<Record>,current:Option<Record>,
}
impl Anchor {
    fn new(initial:&discovery_quota::Initialization,legacy:[u8;32],freeze:[u8;32],context:[u8;32])->Self{
        Self{schema:1,binding:AnchorBinding{legacy,freeze,context},initialization:initial.clone()}
    }
}
impl PartialQuota {
    pub(in crate::proxy::policy::installation) fn empty(root:&RootDirectory)->Result<Self> {
        Self::unstarted(root)?;
        Ok(Self { anchor: None, current: None })
    }
    pub(in crate::proxy::policy::installation) fn unstarted(root:&RootDirectory)->Result<()> {
        if root.has_entry(ANCHOR)? { return Err(refused()); }
        discovery_quota::absent(root)
    }
    pub(in crate::proxy::policy::installation) fn capture(root:&RootDirectory,plan:&super::network_generation::Plan)->Result<Self> {
        let read=|name,limit|->Result<Option<Record>>{
            if root.has_entry(name)?{Ok(Some(root.record_exact(name,limit,0o600)?))}else{Ok(None)}
        };
        let value=Self{anchor:read(ANCHOR,16384)?,current:read(discovery_quota::CURRENT,discovery_quota::LIMIT)?};
        value.check(root,plan)?;Ok(value)
    }
    fn expected(plan:&super::network_generation::Plan)->Result<(Vec<u8>,&discovery_quota::Initialization)> {
        let super::network_generation::QuotaPlan::Initialize{initialization,legacy,freeze}=&plan.quota else{return Err(refused());};
        let anchor=Anchor::new(initialization,*legacy,*freeze,plan.context.installation);
        Ok((serde_json::to_vec(&anchor)?,initialization))
    }
    pub(in crate::proxy::policy::installation) fn check(&self,root:&RootDirectory,plan:&super::network_generation::Plan)->Result<()> {
        let (anchor,initial)=Self::expected(plan)?;
        discovery_quota::clear_stage(root)?;
        if root.has_entry(discovery_quota::MARKER)? || self.current.is_some() && self.anchor.is_none(){return Err(refused());}
        for (name,record,bytes) in [(ANCHOR,&self.anchor,anchor),(discovery_quota::CURRENT,&self.current,initial.bytes()?)]{
            if root.has_entry(name)?!=record.is_some(){return Err(refused());}
            if let Some(record)=record{record.check_bytes(root)?;if record.bytes()!=bytes{return Err(refused());}}
        }
        Ok(())
    }
    pub(in crate::proxy::policy::installation) fn finish(self,identity:&super::super::Identity,plan:&super::network_generation::Plan,
        lease:&impl Fn()->Result<()>,admit:&impl Fn()->Result<()>)->Result<(QuotaOrigin,Record)> {
        let root=&identity.installation;
        let (anchor_bytes,initial)=Self::expected(plan)?;
        initial.check(&discovery_quota::Seed::capture(identity)?,initial.id())?;
        self.check(root,plan)?;
        let valid=||{lease()?;discovery_quota::clear_stage(root)};
        let write=|old:Option<Record>,name,bytes:&[u8],check:&dyn Fn()->Result<()>|->Result<Record>{
            valid()?;check()?;
            let record=match old{
                Some(record)=>record,
                None=>{admit()?;root.create_leased(name,bytes,0o600,&||{valid()?;check()})?},
            };
            record.check_bytes(root)?;if record.bytes()!=bytes{return Err(refused());}
            record.durable(root)?;valid()?;check()?;Ok(record)
        };
        let unmarked=||{if root.has_entry(discovery_quota::MARKER)?{return Err(refused());}Ok(())};
        let anchor=write(self.anchor,ANCHOR,&anchor_bytes,&||{
            unmarked()?;if root.has_entry(discovery_quota::CURRENT)?!=self.current.is_some(){return Err(refused());}
            if let Some(record)=&self.current{record.check_bytes(root)?;}Ok(())
        })?;
        let current=write(self.current,discovery_quota::CURRENT,&initial.bytes()?,&||{unmarked()?;anchor.check_bytes(root)})?;
        let marker=write(None,discovery_quota::MARKER,&discovery_quota::marker_bytes(initial,&anchor)?,&||{anchor.check_bytes(root)?;current.check_bytes(root)})?;
        let quota=plan.open_quota(root)?;
        if quota.intent.witness()!=anchor.witness() || quota.marker.witness()!=marker.witness(){return Err(refused());}
        quota.check_current(identity,&current)?;anchor.close().and(marker.close()).and(valid())?;
        Ok((quota,current))
    }
    pub(in crate::proxy::policy::installation) fn close(self)->Result<()>{
        self.anchor.map(Record::close).transpose().and(self.current.map(Record::close).transpose()).map(|_|())
    }
}

pub(in crate::proxy::policy::installation) struct QuotaOrigin{
    intent:Record,marker:Record,descriptor:Descriptor,
}
impl QuotaOrigin{
    pub(in crate::proxy::policy::installation) fn legacy(root:&RootDirectory,intent:&Record,
        initialization:discovery_quota::Initialization,marker:Record)->Result<Self>{
        intent.check_bytes(root)?;marker.check_bytes(root)?;
        let retained=root.record_exact("network-job.intent.json",4096,0o600)?;
        if retained.witness()!=intent.witness(){return Err(refused());}
        let expected=discovery_quota::marker(root,&initialization,&retained)?;
        if expected.witness()!=marker.witness(){return Err(refused());}expected.close()?;
        let descriptor=Descriptor{schema:1,kind:Kind::LegacyV2,intent:retained.witness(),marker:marker.witness(),initialization,anchor:None};
        let value=Self{intent:retained,marker,descriptor};value.check(root)?;Ok(value)
    }
    pub(in crate::proxy::policy::installation) fn open(root:&RootDirectory,descriptor:Descriptor)->Result<Self>{
        descriptor.validate()?;
        let intent=root.record_exact(match descriptor.kind{Kind::LegacyV2=>"network-job.intent.json",Kind::DedicatedV1=>ANCHOR},16384,0o600)?;
        if descriptor.kind==Kind::DedicatedV1{
            let data:Anchor=serde_json::from_slice(intent.bytes())?;
            if data.schema!=1||Some(&data.binding)!=descriptor.anchor.as_ref()||serde_json::to_vec(&data.initialization)?!=serde_json::to_vec(&descriptor.initialization)?
                ||serde_json::to_vec(&data)?!=intent.bytes(){return Err(refused());}
        }
        let marker=discovery_quota::marker(root,&descriptor.initialization,&intent)?;
        let value=Self{intent,marker,descriptor};value.check(root)?;Ok(value)
    }
    pub(in crate::proxy::policy::installation) fn descriptor(&self)->Descriptor{self.descriptor.clone()}
    pub(in crate::proxy::policy::installation) fn matches_legacy(&self,intent:&Record,initial:&discovery_quota::Initialization)->Result<bool>{
        Ok(self.descriptor.kind==Kind::LegacyV2&&self.descriptor.intent==intent.witness()
            &&serde_json::to_vec(&self.descriptor.initialization)?==serde_json::to_vec(initial)?)
    }
    pub(in crate::proxy::policy::installation) fn matches_initialization(&self,initial:&discovery_quota::Initialization,legacy:[u8;32],freeze:[u8;32],context:[u8;32])->Result<bool>{
        Ok(self.descriptor.kind==Kind::DedicatedV1&&self.descriptor.anchor==Some(AnchorBinding{legacy,freeze,context})
            &&serde_json::to_vec(&self.descriptor.initialization)?==serde_json::to_vec(initial)?)
    }
    pub(in crate::proxy::policy::installation) fn initialized(root:&RootDirectory,initial:discovery_quota::Initialization,
        legacy:[u8;32],freeze:[u8;32],context:[u8;32])->Result<Self>{
        let intent=root.record_exact(ANCHOR,16384,0o600)?;
        let marker=discovery_quota::marker(root,&initial,&intent)?;
        let descriptor=Descriptor{schema:1,kind:Kind::DedicatedV1,intent:intent.witness(),marker:marker.witness(),initialization:initial,
            anchor:Some(AnchorBinding{legacy,freeze,context})};
        intent.close()?;marker.close()?;Self::open(root,descriptor)
    }
    pub(in crate::proxy::policy::installation) fn initialize(root:&RootDirectory,seed:&discovery_quota::Seed<'_>,initial:&discovery_quota::Initialization,
        legacy:[u8;32],freeze:[u8;32],context:[u8;32],may_initialize:&impl Fn()->Result<bool>,lease:&impl Fn()->Result<()>)->Result<Self>{
        initial.check(seed,initial.id())?;lease()?;
        let data=Anchor::new(initial,legacy,freeze,context);
        let bytes=serde_json::to_vec(&data)?;
        let anchor=if root.has_entry(ANCHOR)?{root.record_exact(ANCHOR,16384,0o600)?}else{
            if !may_initialize()?{return Err(refused());}discovery_quota::absent(root)?;
            root.create_leased(ANCHOR,&bytes,0o600,lease)?
        };
        if anchor.bytes()!=bytes{return Err(refused());}
        anchor.durable(root)?;lease()?;
        #[cfg(test)]fault(Fault::GenerationQuotaAnchor)?;
        let marker=discovery_quota::initialize(root,seed,initial,&anchor,may_initialize,&||{lease()?;anchor.check_bytes(root)})?;
        let descriptor=Descriptor{schema:1,kind:Kind::DedicatedV1,intent:anchor.witness(),marker:marker.witness(),initialization:initial.clone(),anchor:Some(data.binding)};
        let value=Self{intent:anchor,marker,descriptor};value.check(root)?;lease()?;value.check(root)?;Ok(value)
    }
    pub(in crate::proxy::policy::installation) fn marker_witness(&self)->[u8;32]{self.marker.witness()}
    pub(in crate::proxy::policy::installation) fn check_seed(&self,seed:&discovery_quota::Seed<'_>)->Result<()>{
        self.descriptor.initialization.check(seed,self.descriptor.initialization.id())
    }
    pub(in crate::proxy::policy::installation) fn durable(&self,root:&RootDirectory,lease:&impl Fn()->Result<()>)->Result<()>{
        for record in [&self.intent,&self.marker]{lease()?;self.check(root)?;record.durable(root)?;self.check(root)?;lease()?;}Ok(())
    }
    pub(in crate::proxy::policy::installation) fn current(&self,identity:&super::super::Identity)->Result<Record>{
        self.check(&identity.installation)?;
        let current=identity.installation.record_exact(discovery_quota::CURRENT,discovery_quota::LIMIT,0o600)?;
        self.check_current(identity,&current)?;Ok(current)
    }
    pub(in crate::proxy::policy::installation) fn check_current(&self,identity:&super::super::Identity,current:&Record)->Result<()>{
        identity.check()?;self.check(&identity.installation)?;
        let seed=discovery_quota::Seed::capture(identity)?;
        discovery_quota::check_current(&identity.installation,&seed,&self.descriptor.initialization,current)?;
        self.check(&identity.installation)?;identity.check()
    }
    pub(in crate::proxy::policy::installation) fn recover<'a>(&self,identity:&super::super::Identity,clock:&'a impl discovery_quota::Clock,
        guard:&impl Fn()->Result<()>,witness:&impl Fn()->Result<()>,pure:&impl Fn()->Result<()>)->Result<discovery_quota::Recovery<'a>>{
        let root=&identity.installation;guard()?;witness()?;self.check(root)?;
        let seed=discovery_quota::Seed::capture(identity)?;self.check_seed(&seed)?;
        discovery_quota::recover_only(root,&seed,&self.descriptor.initialization,&self.intent,&self.marker,&identity.state.0,clock,guard,&||{witness()?;self.check(root)},pure)
    }
    pub(in crate::proxy::policy::installation) fn check(&self,root:&RootDirectory)->Result<()>{
        root.check()?;
        self.descriptor.validate()?;
        if !root.private||self.intent.witness()!=self.descriptor.intent||self.marker.witness()!=self.descriptor.marker{return Err(refused());}
        self.intent.check_bytes(root)?;self.marker.check_bytes(root)
    }
    pub(in crate::proxy::policy::installation) fn consume<'a,T>(&self,identity:&super::super::Identity,
        envelope:&crate::Envelope,clock:&'a impl discovery_quota::Clock,acquire:bool,
        guard:&impl Fn()->Result<()>,witness:&impl Fn()->Result<()>,pure:&'a impl Fn()->Result<()>,
        scan:impl FnOnce(&crate::discovery::Policy,&dyn Fn()->Result<()>)->Result<T>)->Result<discovery_quota::PendingOutcome<'a,T>>{
        let root=&identity.installation;guard()?;witness()?;self.check(root)?;
        let seed=discovery_quota::Seed::capture(identity)?;
        self.descriptor.initialization.check(&seed,self.descriptor.initialization.id())?;
        let original=||{witness()?;self.check(root)};
        discovery_quota::consume(root,&seed,&self.descriptor.initialization,&self.intent,&self.marker,&identity.state.0,envelope,clock,acquire,guard,&original,pure,scan)
    }
    pub(in crate::proxy::policy::installation) fn close(self)->Result<()>{self.intent.close().and(self.marker.close())}
}
