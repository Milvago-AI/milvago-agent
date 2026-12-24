//! Read the actual frozen predecessor and independent signed-pair target data.
//! A verified cold decision can finish archiving and select its receipted head.
use super::*;
use super::super::super::super::runtime::RecoveryLayoutData;
use super::super::super::network_generation::{ReleaseEdge,QuotaPlan};
use super::super::super::network_quota::{PartialQuota,QuotaOrigin};
use super::super::super::network_generation::{GenerationRequest,PendingHead,VerifiedSelection};
pub(in crate::proxy::policy::installation) struct RecoveredCoordinator{
    global:RootDirectory,journal:Journal,plan:ObservedPlan,edge:ReleaseEdge,
    contexts:[network_job::Context;2],pins:[Pins;2],seed:discovery_quota::RetainedSeed,
    partial_quota:Option<PartialQuota>,quota:Option<QuotaOrigin>,quota_state:Option<Record>,
    requested:Option<GenerationRequest>,pending:Option<PendingHead>, published:Option<(VerifiedSelection,Record)>,
}
impl RecoveredCoordinator{
    pub(in crate::proxy::policy::installation) fn open(i:&Identity,global:RootDirectory,data:&RecoveryLayoutData,contexts:[network_job::Context;2],pins:[Pins;2],guard:&dyn Fn()->Result<()>)->Result<Self>{
        guard()?;i.check()?;
        let journal=Journal::reopen_release_original(i,&global,contexts[0].clone(),&pins[0])?;
        let plan=match ObservedPlan::open(&i.installation,data.operation,data.pair.0,data.pair.1,guard,guard){Ok(value)=>value,Err(error)=>return Err::<(),_>(error).and(journal.close()).and(global.close()).and_then(|_|Err(refused()))};
        let previous=journal.origin.context.clone();let lineage=crate::proxy::policy::digest(b"milvago.macos.coordinator-release-edge.v1",&[data.operation.as_bytes(),&basis(i)?,&data.pair.0,&data.pair.1,&serde_json::to_vec(&previous)?,&serde_json::to_vec(&pins[0])?]);
        let edge=ReleaseEdge{operation:data.operation,previous,pins:pins[0].clone(),lineage};let seed=discovery_quota::RetainedSeed::capture(i)?;
        let mut value=Self{global,journal,plan,edge,contexts,pins,seed,partial_quota:None,quota:None,quota_state:None,requested:None,pending:None,published:None};
        let result=(||{
            value.original(i,data,guard)?;
            if let QuotaPlan::Existing{source}=&value.plan.plan().quota{value.quota=Some(QuotaOrigin::open(&i.installation,source.clone())?);value.quota_state=Some(value.quota.as_ref().ok_or_else(refused)?.current(i)?);}
            value.check(i,data,guard)
        })();match result{Ok(())=>Ok(value),Err(error)=>Err::<(),_>(error).and(value.close(i)).and_then(|_|Err(refused()))}
    }
    pub(in crate::proxy::policy::installation) fn open_published(i:&Identity,global:RootDirectory,data:&RecoveryLayoutData,contexts:[network_job::Context;2],pins:[Pins;2],guard:&dyn Fn()->Result<()>)->Result<Self>{
        Self::open_job(i,global,data,contexts,pins,guard,false)
    }
    pub(in crate::proxy::policy::installation) fn open_pending(i:&Identity,global:RootDirectory,data:&RecoveryLayoutData,contexts:[network_job::Context;2],pins:[Pins;2],guard:&dyn Fn()->Result<()>)->Result<Self>{
        Self::open_job(i,global,data,contexts,pins,guard,true)
    }
    fn open_job(i:&Identity,global:RootDirectory,data:&RecoveryLayoutData,contexts:[network_job::Context;2],pins:[Pins;2],guard:&dyn Fn()->Result<()>,staged:bool)->Result<Self>{
        guard()?;i.check()?;
        let root = &i.installation;
        let plan = ObservedPlan::open(root,data.operation,data.pair.0,data.pair.1,guard,guard)?;
        let requested = if staged { GenerationRequest::before_intent(root,plan.plan())? } else { None };
        let initializing = matches!(&plan.plan().quota,QuotaPlan::Initialize{..});
        let partial_quota=if requested.is_none() && staged && initializing && !root.has_entry(discovery_quota::MARKER)? {
            Some(PartialQuota::capture(root,plan.plan())?)
        }else{None};
        let quota=if partial_quota.is_some() || requested.is_some() && initializing {None}else{Some(plan.plan().open_quota(root)?)};
        let (pending,published) = if requested.is_some() {
            (None,None)
        } else if staged {
            (Some(PendingHead::open(root,&global,plan.plan(),quota.as_ref())?),None)
        } else {
            let selected = VerifiedSelection::open(root)?;
            if serde_json::to_vec(selected.plan())? != serde_json::to_vec(plan.plan())? { return Err(refused()); }
            let job = global.record_exact(CoordinatorJob::names().1,crate::proxy::service_jobs::LIMIT,0o644)?;
            selected.check_file(root,&global,&job)?;
            (None,Some((selected,job)))
        };
        let journal=Journal::reopen_release_published(i,&global,plan.plan(),contexts[0].clone(),&pins[0])?;
        let previous=journal.origin.context.clone();let lineage=crate::proxy::policy::digest(b"milvago.macos.coordinator-release-edge.v1",&[data.operation.as_bytes(),&basis(i)?,&data.pair.0,&data.pair.1,&serde_json::to_vec(&previous)?,&serde_json::to_vec(&pins[0])?]);
        let edge=ReleaseEdge{operation:data.operation,previous,pins:pins[0].clone(),lineage};let seed=discovery_quota::RetainedSeed::capture(i)?;
        let quota_state=quota.as_ref().map(|quota|quota.current(i)).transpose()?;
        let value=Self{global,journal,plan,edge,contexts,pins,seed,partial_quota,quota,quota_state,requested,pending,published};
        match value.check(i,data,guard){Ok(())=>Ok(value),Err(error)=>Err::<(),_>(error).and(value.close(i)).and_then(|_|Err(refused()))}
    }
    fn frozen(&self,i:&Identity,data:&RecoveryLayoutData,guard:&dyn Fn()->Result<()>)->Result<()>{
        guard()?;i.check()?;self.global.check()?;let root=&i.installation;
        if self.global.private||Node::of_file(&self.global.file)?!=self.contexts[0].directory||self.contexts[0].directory!=self.contexts[1].directory
            ||self.contexts[0].release!=data.pair.0||self.contexts[1].release!=data.pair.1||self.contexts[1].release!=i.runtime_binding.release_commitment()
            ||self.edge.operation!=data.operation{return Err(refused());}
        for n in 0..2{self.pins[n].validate()?;if self.pins[n].context!=data.lifecycle_contexts[n]||serde_json::to_vec(&self.pins[n])?!=data.lifecycle_pins[n]{return Err(refused());}}
        let mut previous=self.contexts[0].clone();previous.job=self.journal.origin.job.commitment();
        if self.journal.origin.context!=previous||self.edge.previous!=previous{return Err(refused());}
        self.journal.check_frozen_data(root)?;self.plan.check(root)?;
        self.journal.validate_target_data(root,self.plan.plan(),&self.contexts[1],&self.pins[1],Some(&self.edge),&|initial,id|self.seed.check_initialization(initial,id),guard)?;
        Ok(())
    }
    fn original(&self,i:&Identity,data:&RecoveryLayoutData,guard:&dyn Fn()->Result<()>)->Result<()>{
        self.frozen(i,data,guard)?;
        let root=&i.installation;
        if let Some(requested) = &self.requested {
            requested.check(root,self.plan.plan())?;
        }
        if self.pending.is_none() && self.global.has_entry(CoordinatorJob::names().0)?{return Err(refused());}
        if let Some((selected,job))=&self.published{
            selected.check_file(root,&self.global,job)?;
            if serde_json::to_vec(selected.plan())?!=serde_json::to_vec(self.plan.plan())?{return Err(refused());}
        }else if let Some(pending)=&self.pending{
            pending.check(root,&self.global,self.quota.as_ref())?;
        }else if self.global.has_entry(CoordinatorJob::names().1)?{return Err(refused());}
        Ok(())
    }
    fn check_missing_quota(&self,root:&RootDirectory)->Result<()>{
        match (&self.partial_quota,&self.pending){
            (Some(partial),Some(_))=>partial.check(root,self.plan.plan()),
            (None,None)=>PartialQuota::unstarted(root),
            _=>Err(refused()),
        }
    }
    pub(in crate::proxy::policy::installation) fn check(&self,i:&Identity,data:&RecoveryLayoutData,guard:&dyn Fn()->Result<()>)->Result<()>{
        self.original(i,data,guard)?;let root=&i.installation;
        match(&self.plan.plan().quota,&self.quota,&self.quota_state){
            (QuotaPlan::Initialize{..},None,None)if self.published.is_none()=>self.check_missing_quota(root)?,
            (QuotaPlan::Initialize{initialization,legacy,freeze},Some(quota),Some(state))if self.published.is_some()||self.pending.is_some()=>{
                if !quota.matches_initialization(initialization,*legacy,*freeze,self.contexts[1].installation)?{return Err(refused());}quota.check_current(i,state)?;
            },
            (QuotaPlan::Existing{..},Some(quota),Some(state))=>{quota.check_current(i,state)?;},
            _=>return Err(refused()),
        }
        guard()?;self.original(i,data,&||Ok(()))?;
        match(&self.quota,&self.quota_state){(Some(quota),Some(state))=>quota.check_current(i,state)?,(None,None)=>self.check_missing_quota(root)?,_=>return Err(refused())}i.check()
    }
    pub(in crate::proxy::policy::installation) fn witness(&self,i:&Identity,data:&RecoveryLayoutData,guard:&dyn Fn()->Result<()>)->Result<[u8;32]>{
        self.check(i,data,guard)?;if matches!(self.plan.plan().quota,QuotaPlan::Existing{..})&&self.quota_state.is_none(){return Err(refused());}
        let value=self.plan.witness(&i.installation)?;self.check(i,data,guard)?;Ok(value)
    }
    pub(in crate::proxy::policy::installation) fn published_witness(&self,i:&Identity,data:&RecoveryLayoutData,decision:[u8;32],guard:&dyn Fn()->Result<()>)->Result<[u8;32]>{
        self.check(i,data,guard)?;if decision==[0;32]{return Err(refused());}let(selected,_)=self.published.as_ref().ok_or_else(refused)?;
        let value=crate::proxy::policy::digest(b"milvago.macos.decided-coordinator-publication.v1",&[&decision,&selected.witness()]);self.check(i,data,guard)?;Ok(value)
    }
    pub(in crate::proxy::policy::installation) fn promote_head(&mut self,i:&Identity,data:&RecoveryLayoutData,
        decision:&super::super::super::release_commit::Decision,facts:&super::super::super::release_commit::Facts,
        guard:&impl Fn()->Result<()>,pure:&impl Fn()->Result<()>,retired:&impl Fn()->Result<()>)->Result<()> {
        decision.check(&i.installation)?;
        if !decision.matches(facts) || facts.operation!=data.operation || (facts.previous,facts.current)!=data.pair
            || facts.roots!=super::super::super::release_commit::roots(i)? || facts.coordinator!=self.witness(i,data,pure)? { return Err(refused()); }
        self.check(i,data,pure)?;
        if self.pending.is_none() {
            let root = &i.installation;
            let requested = self.requested.take();
            let original = || {
                guard()?;
                decision.check(root)?;
                i.check()?;
                self.plan.check(root)?;
                self.journal.check_frozen_data(root)?;
                match (&self.quota, &self.quota_state) {
                    (Some(quota), Some(state)) => quota.check_current(i,state)?,
                    (None, None) => PartialQuota::unstarted(root)?,
                    _ => return Err(refused()),
                }
                pure()
            };
            retired()?;
            self.check(i,data,pure)?;
            self.journal.make_durable(root,&original,pure)?;
            let pending = PendingHead::begin(root,&self.global,self.plan.plan(),requested,&original,pure)?;
            if self.quota.is_none() {
                self.partial_quota = Some(PartialQuota::empty(root)?);
            }
            self.pending = Some(pending);
            self.check(i,data,pure)?;
        }
        if let Some(partial)=self.partial_quota.take(){
            let pending=self.pending.as_ref().ok_or_else(refused)?;
            let root=&i.installation;
            let retained=||{
                guard()?;decision.check(root)?;i.check()?;
                self.frozen(i,data,pure)?;pending.check(root,&self.global,None)?;pure()
            };
            let before=||{retained()?;partial.check(root,self.plan.plan())};
            self.journal.make_durable(root,&before,pure)?;
            pending.sync_before_quota(root,&self.global,&before,pure)?;
            let (quota,state)=partial.finish(i,self.plan.plan(),&retained,retired)?;
            self.quota=Some(quota);self.quota_state=Some(state);
            self.check(i,data,pure)?;
        }
        let pending = self.pending.take().ok_or_else(refused)?;
        let quota = self.quota.as_ref().ok_or_else(refused)?;
        let state = self.quota_state.as_ref().ok_or_else(refused)?;
        let root = &i.installation;
        let retained = || {
            guard()?;
            decision.check(root)?;
            i.check()?;
            self.plan.check(root)?;
            quota.check_current(i,state)?;
            pure()
        };
        let frozen = |journal: &Journal| {
            retained()?;
            journal.check_frozen_data(root)?;
            journal.validate_target_data(root,self.plan.plan(),&self.contexts[1],&self.pins[1],Some(&self.edge),
                &|initial,id|self.seed.check_initialization(initial,id),pure)?;
            pure()
        };
        self.journal.make_durable(root,&|| frozen(&self.journal),pure)?;
        self.published = Some(pending.promote(i,&self.global,quota,&mut self.journal,&retained,&frozen,pure,retired)?);
        self.check(i,data,pure)
    }
    pub(in crate::proxy::policy::installation) fn is_published(&self)->bool{self.published.is_some()}
    pub(in crate::proxy::policy::installation) fn close(self,i:&Identity)->Result<()>{
        let state=self.quota_state.map(Record::close).transpose().map(|_|());let quota=self.quota.map(QuotaOrigin::close).transpose().map(|_|());
        let published=self.published.map(|(s,j)|s.close().and(j.close())).transpose().map(|_|());
        let pending=self.pending.map(PendingHead::close).transpose().map(|_|());
        let requested=self.requested.map(GenerationRequest::close).transpose();
        self.partial_quota.map(PartialQuota::close).transpose().and(requested).and(state).and(quota).and(pending).and(published).and(self.plan.close(&i.installation)).and(self.journal.close()).and(self.global.close())
    }
}
