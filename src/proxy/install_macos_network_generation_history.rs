//! Runtime selection retains original fingerprints without an unbounded FD set.
use super::*;
use super::super::coordinator_freeze::{GenerationHistory,LegacyHistory};

pub(in crate::proxy::policy::installation) struct VerifiedSelection{
    current:Selection,ancestors:Vec<Ancestor>,base:LegacyHistory,quota:network_quota::QuotaOrigin,
}
struct Ancestor{reference:Reference,head:[u8;32],freeze:[u8;32],observed:[u8;32],snapshot:[u8;32]}
fn snapshot(previous:&Selection,frozen:&GenerationHistory,root:&RootDirectory)->Result<[u8;32]>{
    Ok(crate::proxy::policy::digest(b"milvago.macos.generation-ancestor-snapshot.v1",&[&previous.snapshot(root)?,&frozen.snapshot()?]))
}
impl VerifiedSelection{
    pub(in crate::proxy::policy::installation) fn open(root:&RootDirectory)->Result<Self>{
        let value=Self::load(root)?;value.check(root)?;Ok(value)
    }
    fn load(root:&RootDirectory)->Result<Self>{
        Self::load_selection(root,Selection::open(root)?)
    }
    fn load_selection(root:&RootDirectory,current:Selection)->Result<Self>{
        let quota=current.plan.open_quota(root)?;
        let mut plan=current.plan.clone();let mut ancestors=Vec::new();let mut seen=std::collections::HashSet::new();seen.insert(plan.id);
        loop{
            let Predecessor::Generation{reference,head,freeze,observed}=plan.predecessor.clone() else{break;};
            if ancestors.len()>=255||!seen.insert(reference.id){return Err(refused());}
            let previous=Selection::history_from(root,&current.store,reference,head)?;
            let(context,pins)=plan.predecessor_scope();let mut expected=context.clone();expected.job=previous.plan.context.job;
            if !previous.head_archived||previous.plan.context!=expected||previous.plan.sequence.checked_add(1)!=Some(plan.sequence)
                ||serde_json::to_vec(&previous.plan.pins)?!=serde_json::to_vec(pins)?||!previous.plan.matches_quota(&quota)?{return Err(refused());}
            let frozen=GenerationHistory::open(&previous,freeze,observed)?;
            let original=snapshot(&previous,&frozen,root)?;plan=previous.plan.clone();
            previous.close()?;frozen.close()?;
            ancestors.push(Ancestor{reference,head,freeze,observed,snapshot:original});
        }
        if plan.sequence!=1||ancestors.len()+1!=current.plan.sequence as usize{return Err(refused());}
        let base=LegacyHistory::open(root,&plan,&quota)?;
        let value=Self{current,ancestors,base,quota};value.check_records(root)?;Ok(value)
    }
    pub(in crate::proxy::policy::installation) fn check(&self,root:&RootDirectory)->Result<()>{
        self.current.check(root)?;self.check_records(root)?;self.current.check(root)?;
        super::super::coordinator_freeze::require_scope_unfrozen(self.current.directory())
    }
    fn check_records(&self,root:&RootDirectory)->Result<()>{
        self.current.check_data(root)?;self.quota.check(root)?;self.base.check(root)?;
        for ancestor in &self.ancestors{
            let previous=Selection::history_from(root,&self.current.store,ancestor.reference,ancestor.head)?;
            let frozen=GenerationHistory::open(&previous,ancestor.freeze,ancestor.observed)?;
            let original=snapshot(&previous,&frozen,root)?;
            let closed=previous.close().and(frozen.close());
            if original!=ancestor.snapshot{return Err(refused());}closed?;
        }
        self.current.check_data(root)?;self.quota.check(root)?;self.base.check(root)?;
        Ok(())
    }
    pub(in crate::proxy::policy::installation) fn check_file(&self,root:&RootDirectory,global:&RootDirectory,file:&Record)->Result<()>{
        self.check(root)?;self.current.check_file(root,global,file)
    }
    pub(in crate::proxy::policy::installation) fn plan(&self)->&Plan{self.current.plan()}
    pub(in crate::proxy::policy::installation) fn directory(&self)->&RootDirectory{self.current.directory()}
    pub(in crate::proxy::policy::installation) fn witness(&self)->[u8;32]{self.current.witness()}
    pub(in crate::proxy::policy::installation) fn head_witness(&self)->[u8;32]{self.current.head_witness()}
    pub(in crate::proxy::policy::installation) fn selection_witness(&self)->Option<[u8;32]>{self.current.selection_witness()}
    pub(in crate::proxy::policy::installation) fn repaired(&self)->bool{self.current.repaired()}
    pub(in crate::proxy::policy::installation) fn quota(&self)->&network_quota::QuotaOrigin{&self.quota}
    pub(in crate::proxy::policy::installation) fn make_durable(&self,root:&RootDirectory,lease:&impl Fn()->Result<()>,pure:&impl Fn()->Result<()>)->Result<()>{
        self.check(root)?;
        self.current.make_durable(root,&||{lease()?;self.check(root)?;pure()},pure)?;
        self.check(root)?;pure()
    }
    pub(in crate::proxy::policy::installation) fn close(self)->Result<()>{
        self.current.close().and(self.base.close()).and(self.quota.close())
    }
}

// Administrative retirement retains the same ancestry but validates its own
// in-progress freeze journal separately. It is never used by ordinary gates.
pub(in crate::proxy::policy::installation) struct RetiringSelection(VerifiedSelection);
impl RetiringSelection{
    pub(in crate::proxy::policy::installation) fn open(root:&RootDirectory)->Result<Self>{Ok(Self(VerifiedSelection::load(root)?))}
    pub(in crate::proxy::policy::installation) fn history(root:&RootDirectory,reference:Reference,head:[u8;32])->Result<Self>{
        let selected=Selection::history(root,reference,head)?;
        let value=Self(VerifiedSelection::load_selection(root,selected)?);value.check_during_publication(root)?;Ok(value)
    }
    pub(in crate::proxy::policy::installation) fn check(&self,root:&RootDirectory)->Result<()>{self.0.current.check(root)?;self.0.check_records(root)?;self.0.current.check(root)}
    pub(in crate::proxy::policy::installation) fn check_during_publication(&self,root:&RootDirectory)->Result<()>{self.0.check_records(root)}
    pub(in crate::proxy::policy::installation) fn make_durable(&self,root:&RootDirectory,lease:&impl Fn()->Result<()>,pure:&impl Fn()->Result<()>)->Result<()>{
        self.check_during_publication(root)?;
        self.0.current.make_durable(root,&||{lease()?;self.check_during_publication(root)?;pure()},pure)?;
        self.check_during_publication(root)?;pure()
    }
    pub(in crate::proxy::policy::installation) fn directory(&self)->&RootDirectory{self.0.directory()}
    pub(in crate::proxy::policy::installation) fn plan(&self)->&Plan{self.0.plan()}
    pub(in crate::proxy::policy::installation) fn quota(&self)->&network_quota::QuotaOrigin{self.0.quota()}
    pub(in crate::proxy::policy::installation) fn witness(&self)->[u8;32]{self.0.witness()}
    pub(in crate::proxy::policy::installation) fn reference(&self)->Reference{self.0.current.reference()}
    pub(in crate::proxy::policy::installation) fn head_witness(&self)->[u8;32]{self.0.current.head_witness()}
    pub(in crate::proxy::policy::installation) fn check_file(&self,root:&RootDirectory,global:&RootDirectory,file:&Record)->Result<()>{self.check(root)?;self.0.current.check_file(root,global,file)}
    pub(in crate::proxy::policy::installation) fn check_archive(&self,root:&RootDirectory,file:&Record)->Result<()>{self.check(root)?;self.0.current.check_archive(file)}
    pub(in crate::proxy::policy::installation) fn check_retired_archive(&self,root:&RootDirectory,file:&Record)->Result<()>{self.check_during_publication(root)?;self.0.current.check_archive(file)}
    pub(in crate::proxy::policy::installation) fn archive_head(&mut self,root:&RootDirectory,lease:&impl Fn()->Result<()>,pure:&impl Fn()->Result<()>)->Result<()>{
        self.check_during_publication(root)?;lease()?;self.check_during_publication(root)?;
        if self.0.current.head_archived{if root.has_entry(CURRENT)?{return Err(refused());}return Ok(());}
        let current=&self.0.current;
        if current.directory.has_entry(CURRENT)?||root.file.metadata()?.dev()!=current.directory.file.metadata()?.dev(){return Err(refused());}
        let before=FileWitness::of(&current.head);pure()?;
        #[cfg(target_os="macos")]
        let status=unsafe{libc::renameatx_np(root.file.as_raw_fd(),c"network-generation.current.json".as_ptr(),current.directory.file.as_raw_fd(),c"network-generation.current.json".as_ptr(),libc::RENAME_EXCL)};
        #[cfg(all(test,target_os="linux"))]
        let status=unsafe{libc::renameat2(root.file.as_raw_fd(),c"network-generation.current.json".as_ptr(),current.directory.file.as_raw_fd(),c"network-generation.current.json".as_ptr(),libc::RENAME_NOREPLACE)};
        #[cfg(not(any(target_os="macos",all(test,target_os="linux"))))]let status=-1;
        if status!=0{return Err(std::io::Error::last_os_error().into());}
        let current=&mut self.0.current;current.head.metadata=protected_unix::acl_metadata(&current.head.file)?;current.head_archived=true;
        if FileWitness::of(&current.head)!=before||root.has_entry(CURRENT)?{return Err(refused());}
        sync(&root.file)?;current.head.durable(&current.directory)?;
        self.check_during_publication(root)?;lease()?;self.check_during_publication(root)?;pure()
    }
    pub(in crate::proxy::policy::installation) fn close(self)->Result<()>{self.0.close()}
}
