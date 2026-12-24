//! Read-only historical-parent identity under an actual applied mutation fence.
//! The signed previous release cannot become a Binding, Source or execution permit.
use super::*;
use super::super::{files,release_origin,release_runtime};
use std::cell::Cell;
const NAMES:[(&str,usize,bool);7]=[
    (files::release_runtime::BOOTSTRAP_OLD,16384,true),("runtime-bootstrap.json",16384,true),
    (files::release_runtime::RUNTIME_OLD,16384,false),("runtime.json",16384,false),
    ("release-mutation.intent.json",49152,true),(crate::proxy::service_launchd::RELEASE_MUTATION,4096,false),
    (release_origin::NAME,release_origin::LIMIT,true),
];
pub(in crate::proxy::policy::installation) struct AppliedReadParent{
    records:[Record;7],previous:VerifiedRuntimeRelease,current:VerifiedRuntimeRelease,
    operation:uuid::Uuid,pair:([u8;32],[u8;32]),account:Account,machine:String,
    roots:[crate::macos_file_identity::PersistentIdentity;2],failed:Cell<bool>,inspected:Cell<bool>,
}
impl AppliedReadParent{
    pub(in crate::proxy::policy::installation) fn capture(public:&RootDirectory,installation:&RootDirectory,operation:uuid::Uuid,pair:([u8;32],[u8;32]),guard:&impl Fn()->Result<()>)->Result<Self>{
        guard()?;files::release_runtime::parent_read_roots(public,installation)?;
        if operation.is_nil()||operation==uuid::Uuid::max()||pair.0==pair.1||[pair.0,pair.1].contains(&[0;32]){return Err(refused());}
        let mut records=Vec::new();
        let captured:Result<()>=(||{for(name,limit,private)in NAMES{
            guard()?;let root=if private{installation}else{public};let record=root.record_exact(name,limit,if private{0o600}else{0o644})?;records.push(record);records.last().ok_or_else(refused)?.check_bytes(root)?;
        }Ok(())})();
        if let Err(error)=captured{let mut closed=Ok(());for r in records{closed=closed.and(r.close());}return closed.and(Err(error));}
        let records:[Record;7]=records.try_into().map_err(|_|refused())?;
        let build:Result<_>=(||{
            let old:Intent=serde_json::from_slice(records[0].bytes())?;let current:Intent=serde_json::from_slice(records[1].bytes())?;
            let(previous,current)=VerifiedRuntimeRelease::predecessor(old.release_request.as_bytes(),current.release_request.as_bytes())?.parts();
            let account=old.account.account();account.validate()?;
            Ok((previous,current,account,old.machine))
        })();
        let(previous,current,account,machine)=match build{Ok(value)=>value,Err(error)=>{let mut closed=Ok(());for r in records{closed=closed.and(r.close());}return closed.and(Err(error));}};
        let roots=[public.directory().persistent_identity()?,installation.directory().persistent_identity()?];
        let value=Self{records,previous,current,operation,pair,account,machine,roots,failed:Cell::new(false),inspected:Cell::new(false)};
        match value.check(public,installation,operation,pair,guard){Ok(())=>Ok(value),Err(error)=>{let closed=value.close_records();closed.and(Err(error))}}
    }
    fn data(&self,public:&RootDirectory,installation:&RootDirectory,operation:uuid::Uuid,pair:([u8;32],[u8;32]),guard:&impl Fn()->Result<()>)->Result<()>{
        guard()?;self.current.fresh()?;files::release_runtime::parent_read_roots(public,installation)?;
        if operation!=self.operation||pair!=self.pair
            ||[public.directory().persistent_identity()?,installation.directory().persistent_identity()?]!=self.roots
            ||pair!=(self.previous.commitment(),self.current.commitment()){return Err(refused());}
        for(root,name)in [(public,files::release_runtime::RUNTIME_NEXT),(public,".runtime.pending"),(installation,files::release_runtime::BOOTSTRAP_NEXT),(installation,".release-origin.pending")]{if root.has_entry(name)?{return Err(refused());}}
        for(record,(_,_,private))in self.records.iter().zip(NAMES){guard()?;record.check_bytes(if private{installation}else{public})?;}
        let old:Intent=serde_json::from_slice(self.records[0].bytes())?;
        if bound_intent(&self.previous,self.account,&self.machine,old.account_creation)?!=self.records[0].bytes()
            ||bound_intent(&self.current,self.account,&self.machine,old.account_creation)?!=self.records[1].bytes()
            ||self.previous.runtime(self.account.uid)?!=self.records[2].bytes()||self.current.runtime(self.account.uid)?!=self.records[3].bytes(){return Err(refused());}
        let intent=release_runtime::intent_bytes(self.operation,self.records[6].witness(),files::release_runtime::original_witness(&self.records[2])?,files::release_runtime::original_witness(&self.records[0])?,&self.previous.encoded()?,self.current.encoded()?)?;
        if intent!=self.records[4].bytes()||release_runtime::fence_bytes(self.operation,self.records[4].witness(),pair.0,pair.1)?!=self.records[5].bytes(){return Err(refused());}
        self.current.fresh()?;guard()
    }
    pub(in crate::proxy::policy::installation) fn check(&self,public:&RootDirectory,installation:&RootDirectory,operation:uuid::Uuid,pair:([u8;32],[u8;32]),guard:&impl Fn()->Result<()>)->Result<()>{
        if self.failed.get(){return Err(refused());}let value=self.data(public,installation,operation,pair,guard);if value.is_err(){self.failed.set(true);}value
    }
    fn inspect_with(&self,public:&RootDirectory,installation:&RootDirectory,operation:uuid::Uuid,pair:([u8;32],[u8;32]),inspect:&impl Fn(&crate::proxy::peer::MacPeerPolicy)->Result<()>,guard:&impl Fn()->Result<()>)->Result<()>{
        if self.failed.replace(true)||self.inspected.replace(true){return Err(refused());}
        self.data(public,installation,operation,pair,guard)?;let peers=self.previous.lifecycle_peers()?;inspect(peers.agent())?;self.data(public,installation,operation,pair,guard)?;
        self.failed.set(false);self.check(public,installation,operation,pair,guard)
    }
    #[cfg(target_os="macos")]
    pub(in crate::proxy::policy::installation) fn inspect_native(&self,public:&RootDirectory,installation:&RootDirectory,operation:uuid::Uuid,pair:([u8;32],[u8;32]),channel:&crate::proxy::service_check::Channel,deadline:Instant,guard:&impl Fn()->Result<()>)->Result<()>{
        self.inspect_with(public,installation,operation,pair,&|policy|{channel.inspect_root_parent(policy,deadline)?;Ok(())},guard)
    }
    #[cfg(test)]
    pub(in crate::proxy::policy::installation) fn fixture_inspect(&self,public:&RootDirectory,installation:&RootDirectory,operation:uuid::Uuid,pair:([u8;32],[u8;32]),inspect:&impl Fn(&crate::proxy::peer::MacPeerPolicy)->Result<()>,guard:&impl Fn()->Result<()>)->Result<()>{self.inspect_with(public,installation,operation,pair,inspect,guard)}
    fn close_records(self)->Result<()>{let mut result=Ok(());for record in self.records{result=result.and(record.close());}result}
    pub(in crate::proxy::policy::installation) fn close(self,public:&RootDirectory,installation:&RootDirectory,operation:uuid::Uuid,pair:([u8;32],[u8;32]),guard:&impl Fn()->Result<()>)->Result<()>{
        let checked=if self.inspected.get(){self.check(public,installation,operation,pair,guard)}else{Err(refused())};
        let Self{records,current,..}=self;let mut closed=Ok(());for record in records{closed=closed.and(record.close());}
        checked.and(closed).and(current.fresh()).and(guard())
    }
}

/// Filesystem facts from a fresh administrative recovery, never a complete
/// commit observation, active Source, old live caller or execution permit.
#[derive(Clone,Debug,PartialEq,Eq)]
pub(in crate::proxy::policy::installation) struct RecoveryRuntimeFacts{
    pub(in crate::proxy::policy::installation) operation:uuid::Uuid,
    pub(in crate::proxy::policy::installation) roots:[crate::macos_file_identity::PersistentIdentity;3],
    pub(in crate::proxy::policy::installation) previous:[u8;32],pub(in crate::proxy::policy::installation) current:[u8;32],
    pub(in crate::proxy::policy::installation) intent:[u8;32],pub(in crate::proxy::policy::installation) fence:[u8;32],pub(in crate::proxy::policy::installation) origin:[u8;32],
    pub(in crate::proxy::policy::installation) original_runtime:[u8;32],pub(in crate::proxy::policy::installation) original_bootstrap:[u8;32],
    pub(in crate::proxy::policy::installation) runtime:[u8;32],pub(in crate::proxy::policy::installation) bootstrap:[u8;32],
}
/// Recovery uses new exclusive descriptions, not a revived inherited owner.
/// Reuse signed/file validation while keeping the old-parent inspection path
/// separate: this type has no conversion to AppliedReadParent or Binding.
pub(in crate::proxy::policy::installation) struct RecoveryRuntime{
    data:AppliedReadParent,roots:[crate::macos_file_identity::PersistentIdentity;3],records:[[u8;32];4],
    budget:super::super::BootstrapBudget,publication:BinaryPublicationBudget,failed:Cell<bool>,code_started:Cell<bool>,
}
// Signed-pair layout data, never a historical Binding, client policy or permit.
pub(in crate::proxy::policy::installation) struct RecoveryLayoutData{
    pub(in crate::proxy::policy::installation) operation:uuid::Uuid,
    pub(in crate::proxy::policy::installation) pair:([u8;32],[u8;32]),
    pub(in crate::proxy::policy::installation) previous_release:String,
    pub(in crate::proxy::policy::installation) runtimes:[Vec<u8>;2],
    pub(in crate::proxy::policy::installation) pins:[[u8;32];2],
    pub(in crate::proxy::policy::installation) lifecycle_contexts:[[u8;32];2],
    pub(in crate::proxy::policy::installation) lifecycle_pins:[Vec<u8>;2],
}
impl RecoveryRuntime{
    // Bounded inner reads retain the original clocks and external continuity
    // guard. Full signed/file checks bracket their complete observation phase.
    pub(in crate::proxy::policy::installation) fn lease(&self,guard:&impl Fn()->Result<()>)->Result<()>{
        if self.failed.get()||!self.code_started.get(){return Err(refused());}
        let result=(||{self.budget.check()?;self.publication.check()?;guard()?;self.budget.check()?;self.publication.check()})();
        if result.is_err(){self.failed.set(true);}result
    }
    fn roots(i:&super::super::Identity)->Result<[crate::macos_file_identity::PersistentIdentity;3]>{
        Ok([i.public.directory().persistent_identity()?,i.installation.directory().persistent_identity()?,i.registration.directory().persistent_identity()?])
    }
    fn records(i:&super::super::Identity)->Result<[[u8;32];4]>{
        Ok([i.provision_record.witness(),i.key_record.witness(),i.state_record.witness(),i.origin.as_ref().ok_or_else(refused)?.witness()])
    }
    pub(in crate::proxy::policy::installation) fn capture(i:&super::super::Identity,guard:&impl Fn()->Result<()>)->Result<Self>{
        guard()?;i.check()?;
        if !i.recovery||i.withdrawn||i.initial.is_some()||i.runtime_binding.version()!=env!("CARGO_PKG_VERSION"){return Err(refused());}
        let publication=i.runtime_binding.binary_publication_budget(i.operation())?;
        let fence=i.public.record_exact(crate::proxy::service_launchd::RELEASE_MUTATION,4096,0o644)?;
        let captured=(||{
            let(operation,pair)=release_runtime::fence_scope(fence.bytes())?;
            let data=AppliedReadParent::capture(&i.public,&i.installation,operation,pair,&||{i.check()?;guard()})?;
            let checked=fence.check_bytes(&i.public).and_then(|_|if data.records[5].witness()==fence.witness(){Ok(())}else{Err(refused())});
            if let Err(error)=checked{return Err::<(),_>(error).and(data.close_records()).and_then(|_|Err(refused()));}Ok(data)
        })();
        let closed=fence.close();let data=captured?;
        if let Err(error)=closed{return Err::<(),_>(error).and(data.close_records()).and_then(|_|Err(refused()));}
        let built:Result<_>=(||Ok((Self::roots(i)?,Self::records(i)?)))();
        let(roots,records)=match built{Ok(value)=>value,Err(error)=>return Err::<(),_>(error).and(data.close_records()).and_then(|_|Err(refused()))};
        let value=Self{data,roots,records,budget:i.operation(),publication,failed:Cell::new(false),code_started:Cell::new(false)};
        match value.check(i,guard){Ok(())=>Ok(value),Err(error)=>Err::<(),_>(error).and(value.close(i,guard)).and_then(|_|Err(refused()))}
    }
    fn check_inner(&self,i:&super::super::Identity,guard:&impl Fn()->Result<()>)->Result<()>{
        self.budget.check()?;self.publication.check()?;guard()?;i.check()?;
        if !i.recovery||i.withdrawn||i.initial.is_some()||i.runtime_binding.version()!=env!("CARGO_PKG_VERSION")
            ||i.operation().started!=self.budget.started||i.operation().deadline!=self.budget.deadline
            ||Self::roots(i)?!=self.roots||Self::records(i)?!=self.records
            ||i.account!=self.data.account||i.machine!=self.data.machine
            ||i.runtime_binding.release_commitment()!=self.data.pair.1
            ||i.runtime_record.witness()!=self.data.records[3].witness()||i.runtime_binding.intent_witness()!=self.data.records[1].witness()
            ||self.records[3]!=self.data.records[6].witness()||i.runtime_binding.origin_request()?!=self.data.current.encoded()?{return Err(refused());}
        self.data.check(&i.public,&i.installation,self.data.operation,self.data.pair,guard)?;i.check()?;guard()?;self.budget.check()?;self.publication.check()
    }
    pub(in crate::proxy::policy::installation) fn check(&self,i:&super::super::Identity,guard:&impl Fn()->Result<()>)->Result<()>{
        if self.failed.get(){return Err(refused());}let result=self.check_inner(i,guard);if result.is_err(){self.failed.set(true);}result
    }
    pub(in crate::proxy::policy::installation) fn facts(&self,i:&super::super::Identity,guard:&impl Fn()->Result<()>)->Result<RecoveryRuntimeFacts>{
        self.check(i,guard)?;let r=&self.data.records;
        let value=RecoveryRuntimeFacts{operation:self.data.operation,roots:self.roots,previous:self.data.pair.0,current:self.data.pair.1,
            intent:r[4].witness(),fence:r[5].witness(),origin:r[6].witness(),original_runtime:r[2].witness(),original_bootstrap:r[0].witness(),runtime:r[3].witness(),bootstrap:r[1].witness()};
        self.check(i,guard)?;Ok(value)
    }
    pub(in crate::proxy::policy::installation) fn begin_code(&self,i:&super::super::Identity,guard:&impl Fn()->Result<()>)->Result<RecoveryRuntimeFacts>{
        if self.code_started.replace(true){self.failed.set(true);return Err(refused());}self.facts(i,guard)
    }
    pub(in crate::proxy::policy::installation) fn check_code(&self,i:&super::super::Identity,expected:&RecoveryRuntimeFacts,guard:&impl Fn()->Result<()>)->Result<()>{
        let result=(||{if !self.code_started.get()||&self.facts(i,guard)?!=expected{return Err(refused());}Ok(())})();
        if result.is_err(){self.failed.set(true);}result
    }
    pub(in crate::proxy::policy::installation) fn layout_data(&self,i:&super::super::Identity,expected:&RecoveryRuntimeFacts,guard:&impl Fn()->Result<()>)->Result<RecoveryLayoutData>{
        self.check_code(i,expected,guard)?;
        let previous_release=self.data.previous.version().to_string();
        let runtimes=[self.data.records[2].bytes().to_vec(),self.data.records[3].bytes().to_vec()];
        let pins=[crate::proxy::runtime::layout_metadata_digest(&runtimes[0],&previous_release,i.account.uid).map_err(|_|refused())?,
            crate::proxy::runtime::bound_client_bytes(&runtimes[1],&i.runtime_binding.retained()).map_err(|_|refused())?.digest()];
        let lifecycle_contexts=[super::super::network_lifecycle::historical_context_digest(i,self.data.pair.0,&runtimes[0])?,super::super::network_lifecycle::Context::capture(i)?.digest()];
        let lifecycle_pins=[serde_json::to_vec(&super::lifecycle_pins(&self.data.previous.lifecycle_peers()?,lifecycle_contexts[0])?)?,serde_json::to_vec(&super::lifecycle_pins(&self.data.current.lifecycle_peers()?,lifecycle_contexts[1])?)?];
        let value=RecoveryLayoutData{operation:self.data.operation,pair:self.data.pair,previous_release,runtimes,pins,lifecycle_contexts,lifecycle_pins};
        self.check_code(i,expected,guard)?;Ok(value)
    }
    pub(in crate::proxy::policy::installation) fn close(self,i:&super::super::Identity,guard:&impl Fn()->Result<()>)->Result<()>{
        let checked=self.check(i,guard);let budget=self.budget;let publication=self.publication;let closed=self.data.close_records();
        checked.and(closed).and(i.check()).and(guard()).and(budget.check()).and(publication.check())
    }
}
