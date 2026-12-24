//! Retain every already journaled publication file before resuming effects.
use super::*;

pub(in crate::proxy::policy::installation) struct PendingPublication{
    stage:Staging,prepared:Option<Record>,published:Option<Record>,file:Option<Record>,head:Option<HeadSelection>,
    repair:Option<selection::RepairSelection>,
}
fn head_bytes(stage:&Staging,published:&Record)->Result<Vec<u8>>{
    let reference=Reference{id:stage.plan.id,sequence:stage.plan.sequence,directory:Node::of_file(&stage.directory.file)?,published:published.witness()};
    Ok(serde_json::to_vec(&Head{schema:1,store:stage.store.node()?,generation:reference,request:stage.request.witness()})?)
}
fn check_head(root:&RootDirectory,stage:&Staging,published:Option<&Record>,head:Option<&HeadSelection>,repair:Option<&selection::RepairSelection>)->Result<()>{
    match (head,repair){
        (Some(head),None)=>{
            let published=published.ok_or_else(refused)?;head.check(root,&stage.directory,published)?;
            if head.head().name!=CURRENT_STAGE||head.head().bytes()!=head_bytes(stage,published)?{return Err(refused());}
        },
        (None,Some(repair))=>{let published=published.ok_or_else(refused)?;repair.check(root,&stage.directory,published,&head_bytes(stage,published)?)?;},
        (None,None)=>if root.has_entry(CURRENT_STAGE)?||stage.directory.has_entry(selection::RECEIPT)?||stage.directory.has_entry(selection::REPAIR)?{return Err(refused());},
        _=>return Err(refused()),
    }Ok(())
}
fn check_previous(root:&RootDirectory,plan:&Plan)->Result<()>{
    if root.has_entry(CURRENT)?{
        let Predecessor::Generation{head,..}=&plan.predecessor else{return Err(refused());};
        let current=root.record_exact(CURRENT,LIMIT,0o600)?;
        let matches=current.witness()==*head;current.close()?;if !matches{return Err(refused());}
    }Ok(())
}
impl PendingPublication{
    fn capture_data(root:&RootDirectory,global:&RootDirectory)->Result<Self>{
        let stage=Staging::reopen(root)?;
        let prepared=if stage.directory.has_entry(PREPARED)?{Some(stage.directory.record_exact(PREPARED,LIMIT,0o600)?)}else{None};
        let published=if stage.directory.has_entry(PUBLISHED)?{Some(stage.directory.record_exact(PUBLISHED,LIMIT,0o600)?)}else{None};
        let(first,last)=crate::proxy::service_jobs::CoordinatorJob::names();
        let present=(global.has_entry(first)?,global.has_entry(last)?);
        let file=match present{(true,false)=>Some(global.record_exact(first,crate::proxy::service_jobs::LIMIT,0o644)?),
            (false,true)=>Some(global.record_exact(last,crate::proxy::service_jobs::LIMIT,0o644)?),(false,false)=>None,_=>return Err(refused())};
        let value=Self{stage,prepared,published,file,head:None,repair:None};value.check_core(root,global)?;Ok(value)
    }
    pub(in crate::proxy::policy::installation) fn capture(root:&RootDirectory,global:&RootDirectory)->Result<Self>{
        let mut value=Self::capture_data(root,global)?;
        if root.has_entry(CURRENT_STAGE)?{
            let published=value.published.as_ref().ok_or_else(refused)?;
            value.head=Some(HeadSelection::reopen(root,&value.stage.directory,published,&head_bytes(&value.stage,published)?)?);
        }
        value.check(root,global)?;Ok(value)
    }
    pub(in crate::proxy::policy::installation) fn capture_repair(root:&RootDirectory,global:&RootDirectory)->Result<Self>{
        let mut value=Self::capture_data(root,global)?;let published=value.published.as_ref().ok_or_else(refused)?;
        let bytes=head_bytes(&value.stage,published)?;
        if value.stage.directory.has_entry(selection::RECEIPT)?{
            value.head=Some(HeadSelection::reopen(root,&value.stage.directory,published,&bytes)?);
            if !value.head.as_ref().is_some_and(HeadSelection::repaired){return Err(refused());}
        }else{
            let previous=match &value.stage.plan.predecessor{Predecessor::Generation{head,..}=>Some(*head),_=>None};
            value.repair=Some(selection::RepairSelection::capture(root,&value.stage.directory,published,&bytes,previous)?);
        }
        value.check(root,global)?;Ok(value)
    }
    pub(in crate::proxy::policy::installation) fn plan(&self)->&Plan{&self.stage.plan}
    pub(in crate::proxy::policy::installation) fn check(&self,root:&RootDirectory,global:&RootDirectory)->Result<()>{
        self.check_core(root,global)?;check_head(root,&self.stage,self.published.as_ref(),self.head.as_ref(),self.repair.as_ref())
    }
    fn check_core(&self,root:&RootDirectory,global:&RootDirectory)->Result<()>{
        self.stage.check(root)?;global.check()?;check_previous(root,&self.stage.plan)?;
        if global.private||Node::of_file(&global.file)?!=self.stage.plan.context.directory{return Err(refused());}
        if self.stage.directory.has_entry(PREPARED)?!=self.prepared.is_some()||self.stage.directory.has_entry(PUBLISHED)?!=self.published.is_some(){return Err(refused());}
        let(first,last)=crate::proxy::service_jobs::CoordinatorJob::names();
        for name in [first,last]{if global.has_entry(name)?!=self.file.as_ref().is_some_and(|f|f.name==name){return Err(refused());}}
        match (&self.prepared,&self.file){
            (Some(record),Some(file))=>{
                record.check_bytes(&self.stage.directory)?;file.check_bytes(global)?;let data:Prepared=canonical(record)?;
                if data.schema!=1||data.intent!=self.stage.intent.witness()||data.file!=FileWitness::of(file)||!digest(data.quota)
                    ||file.bytes()!=crate::proxy::service_jobs::CoordinatorJob::new(&self.stage.plan.pins)?.bytes(){return Err(refused());}
                if let Some(published)=&self.published{
                    published.check_bytes(&self.stage.directory)?;let value:Published=canonical(published)?;
                    if value.schema!=2||value.intent!=data.intent||value.prepared!=record.witness()||value.quota!=data.quota||file.name!=last{return Err(refused());}
                }
            },
            (None,None)=>if self.published.is_some(){return Err(refused());},
            _=>return Err(refused()),
        }
        Ok(())
    }
    fn check_quota(&self,root:&RootDirectory,global:&RootDirectory,quota:&network_quota::QuotaOrigin)->Result<()>{
        self.check(root,global)?;quota.check(root)?;
        if !self.stage.plan.matches_quota(quota)?{return Err(refused());}
        if let Some(prepared)=&self.prepared{
            if canonical::<Prepared>(prepared)?.quota!=quota.marker_witness(){return Err(refused());}
        }Ok(())
    }
    fn make_durable(&self,root:&RootDirectory,global:&RootDirectory,lease:&impl Fn()->Result<()>,pure:&impl Fn()->Result<()>)->Result<()>{
        lease()?;self.check(root,global)?;
        self.stage.store.record.durable(root)?;sync(&self.stage.store.directory.file)?;sync(&self.stage.directory.file)?;
        self.check(root,global)?;pure()?;
        let records=std::iter::once((&self.stage.request,if self.stage.request_archived{&self.stage.directory}else{root}))
            .chain(std::iter::once((&self.stage.intent,&self.stage.directory)))
            .chain(self.prepared.iter().chain(self.published.iter()).map(|r|(r,&self.stage.directory)))
            .chain(self.file.iter().map(|r|(r,global)));
        for(record,parent)in records{
            lease()?;self.check(root,global)?;record.durable(parent)?;self.check(root,global)?;pure()?;
        }
        if let Some(head)=&self.head{
            head.make_durable(root,&self.stage.directory,self.published.as_ref().ok_or_else(refused)?,&||{lease()?;self.check(root,global)?;pure()},pure)?;
        }
        if let Some(repair)=&self.repair{
            let published=self.published.as_ref().ok_or_else(refused)?;
            repair.make_durable(root,&self.stage.directory,published,&head_bytes(&self.stage,published)?,&||{lease()?;self.check(root,global)?;pure()},pure)?;
        }self.check(root,global)?;pure()
    }
    pub(in crate::proxy::policy::installation) fn resume<'a>(mut self,identity:&super::super::super::super::Identity,global:&RootDirectory,
        journal:&mut coordinator_freeze::Journal,clock:&'a impl discovery_quota::Clock,lease:&impl Fn()->Result<()>,
        pure:impl Fn()->Result<()>+'a)->Result<PreparedGeneration<'a>>{
        let root=&identity.installation;self.check(root,global)?;journal.validate_successor(identity,self.plan())?;
        let plan=self.stage.plan.clone();
        let source=||{lease()?;identity.check()?;journal.check_frozen_data(root)?;self.check(root,global)?;pure()};
        journal.make_durable(root,&source,&pure)?;
        let quota=match &plan.quota{
            QuotaPlan::Existing{..}=>plan.open_quota(root)?,
            QuotaPlan::Initialize{initialization,legacy,freeze}=>{
                if root.has_entry(discovery_quota::MARKER)?{plan.open_quota(root)?}else{
                    if self.file.is_some()||self.prepared.is_some()||self.published.is_some(){return Err(refused());}
                    self.make_durable(root,global,&source,&pure)?;
                    let seed=discovery_quota::Seed::capture(identity)?;
                    let may_initialize=||->Result<bool>{source()?;let absent=self.file.is_none();pure()?;Ok(absent)};
                    network_quota::QuotaOrigin::initialize(root,&seed,initialization,*legacy,*freeze,plan.context.installation,&may_initialize,&source)?
                }
            },
        };
        self.check_quota(root,global,&quota)?;
        self.make_durable(root,global,&||{source()?;self.check_quota(root,global,&quota)?;pure()},&pure)?;
        let current=quota.recover(identity,clock,&source,&||self.check_quota(root,global,&quota),&pure)?;
        source()?;self.check_quota(root,global,&quota)?;current.check(root)?;
        if let Some(repair)=self.repair.take(){
            let published=self.published.as_ref().ok_or_else(refused)?;
            let retained=||{lease()?;identity.check()?;journal.check_frozen_data(root)?;self.check_core(root,global)?;quota.check(root)?;current.check(root)?;pure()};
            self.head=Some(repair.bind(root,&self.stage.directory,published,&head_bytes(&self.stage,published)?,&retained,&pure)?);
            self.check_quota(root,global,&quota)?;current.check(root)?;pure()?;
        }
        let Self{stage,prepared,published,file,head,repair:_}=self;
        let retained=||{lease()?;identity.check()?;journal.check_frozen_data(root)?;check_previous(root,&plan)?;current.check(root)?;quota.check(root)?;pure()};
        let(mut candidate,file)=match (prepared,file){
            (Some(prepared),Some(file))=>(Candidate{stage,prepared,published},file),
            (None,None)=>{
                if published.is_some()||head.is_some(){return Err(refused());}
                let fresh=||{retained()?;stage.check(root)?;check_head(root,&stage,None,None,None)?;if stage.directory.has_entry(PUBLISHED)?{return Err(refused());}pure()};
                let job=crate::proxy::service_jobs::CoordinatorJob::new(&plan.pins)?;
                let file=network_job::entry(global,&job,&fresh)?;
                let scope=stage.directory.reopen()?;
                let prepare_guard=||{retained()?;scope.check()?;if root.has_entry(CURRENT_STAGE)?||scope.has_entry(selection::RECEIPT)?||scope.has_entry(PUBLISHED)?{return Err(refused());}pure()};
                let candidate=stage.prepare(root,global,&file,&quota,&prepare_guard,&pure)?;scope.close()?;(candidate,file)
            },_=>return Err(refused()),
        };
        candidate.check(root,global,&file,&quota)?;check_head(root,&candidate.stage,candidate.published.as_ref(),head.as_ref(),None)?;
        let guard=||{retained()?;candidate.check_records(root,&quota)?;check_head(root,&candidate.stage,candidate.published.as_ref(),head.as_ref(),None)?;pure()};
        let file=if file.name==crate::proxy::service_jobs::CoordinatorJob::names().0{network_job::promote(global,file,&guard,&pure)?}else{file};
        guard()?;
        if candidate.published.is_some(){
            guard()?;candidate.check(root,global,&file,&quota)?;
        }else{
            if head.is_some(){return Err(refused());}
            let scope=candidate.stage.directory.reopen()?;
            let publication_guard=||{retained()?;scope.check()?;if root.has_entry(CURRENT_STAGE)?||scope.has_entry(selection::RECEIPT)?{return Err(refused());}pure()};
            candidate.published(root,global,&file,&quota,&publication_guard,&pure)?;scope.close()?;
        }
        check_head(root,&candidate.stage,candidate.published.as_ref(),head.as_ref(),None)?;
        let selected=candidate.select_retired_owned(identity,global,&file,&quota,journal,head,&||{
            lease()?;identity.check()?;current.check(root)?;quota.check(root)?;pure()
        },&pure)?;
        let published=network_job::Published::from_generation(root,global,selected,file)?;
        lease()?;identity.check()?;journal.check_frozen_data(root)?;current.check(root)?;published.check(root,global)?;
        quota.close()?;current.check(root)?;pure()?;
        Ok(PreparedGeneration{published,current,pure:Box::new(pure)})
    }
    pub(in crate::proxy::policy::installation) fn close(self)->Result<()>{
        self.prepared.map(Record::close).transpose().map(|_|()).and(self.published.map(Record::close).transpose().map(|_|()))
            .and(self.file.map(Record::close).transpose().map(|_|())).and(self.head.map(HeadSelection::close).transpose().map(|_|())).and(self.stage.close())
            .and(self.repair.map(selection::RepairSelection::close).transpose().map(|_|()))
    }
}

/// A coordinator job bound to its preparation record and durable release decision.
/// A staged selector must already carry its own receipt to resume here.
pub(in crate::proxy::policy::installation) struct PendingHead { publication: PendingPublication }

impl PendingHead {
    pub(in crate::proxy::policy::installation) fn begin(root: &RootDirectory, global: &RootDirectory, plan: &Plan,
        requested: Option<GenerationRequest>,
        lease: &impl Fn() -> Result<()>, pure: &impl Fn() -> Result<()>) -> Result<Self> {
        let (staged, installed) = crate::proxy::service_jobs::CoordinatorJob::names();
        let original = || {
            lease()?;
            if global.private || Node::of_file(&global.file)? != plan.context.directory || global.has_entry(staged)?
                || global.has_entry(installed)? || root.has_entry(CURRENT_STAGE)?
                || root.has_entry(CURRENT)? != matches!(plan.predecessor, Predecessor::Generation { .. }) {
                return Err(refused());
            }
            check_previous(root, plan)?;
            pure()
        };
        original()?;
        let stage = if let Some(requested) = requested {
            Staging::begin_requested(root,requested,plan.clone(),&original,pure)?
        } else {
            if root.has_entry(REQUEST)? { return Err(refused()); }
            let store = match plan.predecessor {
                Predecessor::Generation { .. } => Store::open(root)?,
                Predecessor::Legacy { .. } => Store::create(root, &original, pure)?,
            };
            if store.directory.has_entry(&plan.id.to_string())? { return Err(refused()); }
            Staging::begin(root,store,plan.clone(),&original,pure)?
        };
        let publication = PendingPublication { stage, prepared: None, published: None, file: None, head: None, repair: None };
        publication.check(root, global)?;
        Ok(Self { publication })
    }

    pub(in crate::proxy::policy::installation) fn open(root: &RootDirectory, global: &RootDirectory, plan: &Plan, quota: Option<&network_quota::QuotaOrigin>) -> Result<Self> {
        let value = Self { publication: PendingPublication::capture(root, global)? };
        let checked = (|| {
            if serde_json::to_vec(value.publication.plan())? != serde_json::to_vec(plan)? { return Err(refused()); }
            value.check(root, global, quota)
        })();
        if let Err(error) = checked { value.close()?; return Err(error); }
        Ok(value)
    }
    pub(in crate::proxy::policy::installation) fn check(&self, root: &RootDirectory, global: &RootDirectory, quota: Option<&network_quota::QuotaOrigin>) -> Result<()> {
        let pending = &self.publication;
        // The producer moves the request before it archives a generation head.
        if (!pending.stage.request_archived && matches!(&pending.stage.plan.predecessor, Predecessor::Generation { .. })
            && !root.has_entry(CURRENT)?) || (pending.head.is_none() && pending.stage.request_archived)
            || pending.repair.is_some() { return Err(refused()); }
        coordinator_freeze::require_scope_unfrozen(&pending.stage.directory)?;
        match quota {
            Some(quota)=>pending.check_quota(root,global,quota),
            None if pending.prepared.is_none() && pending.file.is_none() && matches!(pending.plan().quota,QuotaPlan::Initialize{..})=>pending.check(root,global),
            None=>Err(refused()),
        }
    }
    pub(in crate::proxy::policy::installation) fn sync_before_quota(&self,root:&RootDirectory,global:&RootDirectory,
        lease:&impl Fn()->Result<()>,pure:&impl Fn()->Result<()>)->Result<()>{
        self.check(root,global,None)?;
        self.publication.make_durable(root,global,lease,pure)
    }
    pub(in crate::proxy::policy::installation) fn promote(self, identity: &super::super::super::super::Identity,
        global: &RootDirectory, quota: &network_quota::QuotaOrigin, journal: &mut coordinator_freeze::Journal,
        guard: &impl Fn() -> Result<()>, frozen: &impl Fn(&coordinator_freeze::Journal) -> Result<()>,
        pure: &impl Fn() -> Result<()>, admit: &impl Fn() -> Result<()>) -> Result<(VerifiedSelection, Record)> {
        let root = &identity.installation;
        self.check(root, global, Some(quota))?;
        self.publication.make_durable(root,global,&|| { frozen(journal)?; self.check(root,global,Some(quota)) },pure)?;
        let PendingPublication { stage, prepared, published, file, head, .. } = self.publication;
        let (mut candidate,file) = match (prepared,file) {
            (Some(prepared),Some(file))=>(Candidate{stage,prepared,published},file),
            (None,None) if published.is_none() && head.is_none()=>{
                let scope=stage.directory.reopen()?;
                let plan=stage.plan.clone();
                let (_,installed)=crate::proxy::service_jobs::CoordinatorJob::names();
                let original=||{
                    frozen(journal)?;
                    coordinator_freeze::require_scope_unfrozen(&scope)?;
                    if root.has_entry(CURRENT_STAGE)? || !root.has_entry(REQUEST)? || global.has_entry(installed)?
                        || scope.has_entry(PUBLISHED)? || scope.has_entry(selection::RECEIPT)? || scope.has_entry(selection::REPAIR)?
                        || (matches!(&plan.predecessor,Predecessor::Generation{..}) && !root.has_entry(CURRENT)?) {return Err(refused());}
                    check_previous(root,&plan)?;pure()
                };
                let job=crate::proxy::service_jobs::CoordinatorJob::new(&plan.pins)?;
                admit()?;
                let file=network_job::entry(global,&job,&||{
                    original()?;stage.check(root)?;if scope.has_entry(PREPARED)?{return Err(refused());}pure()
                })?;
                admit()?;original()?;file.check_bytes(global)?;
                let candidate=stage.prepare(root,global,&file,quota,&original,pure)?;
                scope.close()?;(candidate,file)
            },
            _=>return Err(refused()),
        };
        let (file, mut selection) = match head {
            Some(selection) => (file, selection),
            None => candidate.finish_prepared_job(root,global,file,quota,&|| frozen(journal),pure,admit)?,
        };
        let check_candidate = |candidate: &Candidate| {
            guard()?;
            if global.has_entry(crate::proxy::service_jobs::CoordinatorJob::names().0)? { return Err(refused()); }
            coordinator_freeze::require_scope_unfrozen(&candidate.stage.directory)?;
            candidate.check(root, global, &file, quota)?;
            pure()
        };
        if !candidate.stage.request_archived {
            admit()?;
            // Keep the original descriptor in the candidate while the exclusive
            // move rechecks the full receipt and the named request.
            let mut request = root.record_exact(REQUEST, LIMIT, 0o600)?;
            if request.witness() != candidate.stage.request.witness() { return Err(refused()); }
            move_same_name(root, &candidate.stage.directory, &mut request, &|| {
                frozen(journal)?;
                check_candidate(&candidate)?;
                check_previous(root, &candidate.stage.plan)?;
                selection.check(root, &candidate.stage.directory, candidate.published.as_ref().ok_or_else(refused)?)
            }, pure)?;
            std::mem::replace(&mut candidate.stage.request, request).close()?;
            candidate.stage.request_archived = true;
        }
        if root.has_entry(CURRENT)? {
            admit()?;
            frozen(journal)?;
            check_previous(root, &candidate.stage.plan)?;
            let transition = HeadTransition { identity, candidate: &candidate, global, file: &file, quota, selection: &selection };
            journal.archive_selected_head(root, &transition, &|| check_candidate(&candidate), pure)?;
        }
        let retained = || { frozen(journal)?; check_candidate(&candidate) };
        let published = candidate.published.as_ref().ok_or_else(refused)?;
        selection.promote_after(root, &candidate.stage.directory, published, &retained, pure, admit)?;
        let selected = VerifiedSelection::open(root)?;
        retained()?;
        selected.check_file(root, global, &file)?;
        if selected.head_witness() != selection.head().witness() || selected.selection_witness() != Some(selection.receipt_witness()) {
            return Err(refused());
        }
        candidate.close().and(selection.close()).and(pure())?;
        Ok((selected, file))
    }
    pub(in crate::proxy::policy::installation) fn close(self) -> Result<()> { self.publication.close() }
}

impl Candidate {
    fn finish_prepared_job(&mut self, root:&RootDirectory, global:&RootDirectory, file:Record,
        quota:&network_quota::QuotaOrigin, frozen:&impl Fn()->Result<()>, pure:&impl Fn()->Result<()>,
        admit:&impl Fn()->Result<()>) -> Result<(Record,HeadSelection)> {
        let (staged, installed) = crate::proxy::service_jobs::CoordinatorJob::names();
        let scope = self.stage.directory.reopen()?;
        let plan = self.stage.plan.clone();
        let original = || {
            frozen()?;
            coordinator_freeze::require_scope_unfrozen(&scope)?;
            if !root.has_entry(REQUEST)? || (matches!(&plan.predecessor,Predecessor::Generation{..}) && !root.has_entry(CURRENT)?) {
                return Err(refused());
            }
            check_previous(root,&plan)?;
            pure()
        };
        let unselected = || {
            original()?;
            if root.has_entry(CURRENT_STAGE)? || scope.has_entry(selection::RECEIPT)? || scope.has_entry(selection::REPAIR)? {
                return Err(refused());
            }
            pure()
        };
        unselected()?;
        let file = if file.name == staged {
            admit()?;
            network_job::promote(global,file,&|| {
                unselected()?;
                self.check_records(root,quota)?;
                pure()
            },pure)?
        } else { file };
        if file.name != installed { return Err(refused()); }
        let public_job = || {
            if global.has_entry(staged)? { return Err(refused()); }
            file.check_bytes(global)?;
            pure()
        };
        if self.published.is_none() {
            admit()?;
            self.published(root,global,&file,quota,&|| { unselected()?; public_job() },pure)?;
        }
        unselected()?;
        let published = self.published.as_ref().ok_or_else(refused)?;
        let bytes = head_bytes(&self.stage,published)?;
        let selection = HeadSelection::create_after(root,&scope,published,&bytes,&|| {
            original()?;
            public_job()?;
            self.check(root,global,&file,quota)?;
            pure()
        },pure,admit)?;
        scope.close()?;
        Ok((file,selection))
    }
}
