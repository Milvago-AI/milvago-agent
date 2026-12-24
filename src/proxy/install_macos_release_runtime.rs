//! Fenced runtime/bootstrap replacement within a live owned mutation role.
//! Retained code replacement cannot start jobs, clear its fence or resume a
//! closed transaction. Journals and returned Identity remain administrative data.
use super::*;
use files::release_runtime as storage;
use serde::Serialize;
const INTENT:&str="release-mutation.intent.json";
const FENCE:&str=crate::proxy::service_launchd::RELEASE_MUTATION;
#[derive(Serialize)]
struct Intent{schema:u32,operation:uuid::Uuid,origin:[u8;32],runtime:[u8;32],bootstrap:[u8;32],previous:String,current:String}
#[derive(serde::Deserialize,Serialize)]
#[serde(deny_unknown_fields)]
struct Fence{schema:u32,operation:uuid::Uuid,intent:[u8;32],previous:[u8;32],current:[u8;32]}
pub(super) fn intent_bytes(operation:uuid::Uuid,origin:[u8;32],runtime:[u8;32],bootstrap:[u8;32],previous:&[u8],current:Vec<u8>)->Result<Vec<u8>>{
    Ok(serde_json::to_vec(&Intent{schema:1,operation,origin,runtime,bootstrap,previous:String::from_utf8(previous.to_vec())?,current:String::from_utf8(current)?})?)
}
pub(super) fn fence_bytes(operation:uuid::Uuid,intent:[u8;32],previous:[u8;32],current:[u8;32])->Result<Vec<u8>>{
    Ok(serde_json::to_vec(&Fence{schema:1,operation,intent,previous,current})?)
}
// A locator only. Authentication requires the actual signed runtime pair,
// original files, Root context and locks; parsed fence bytes grant no permit.
pub(super) fn fence_scope(bytes:&[u8])->Result<(uuid::Uuid,([u8;32],[u8;32]))>{
    if bytes.is_empty()||bytes.len()>4096{return Err(refused());}
    let value:Fence=serde_json::from_slice(bytes)?;
    if value.schema!=1||value.operation.is_nil()||value.operation==uuid::Uuid::max()||value.previous==value.current
        ||[value.intent,value.previous,value.current].iter().any(|v|*v==[0;32]||*v==[u8::MAX;32])
        ||fence_bytes(value.operation,value.intent,value.previous,value.current)?!=bytes{return Err(refused());}
    Ok((value.operation,(value.previous,value.current)))
}
#[derive(Clone,Copy,PartialEq,Eq)]
enum State{Fenced,Applied,Decided,Restored,Failed}
pub(super) struct RuntimeSwap{
    decision:Option<files::release_commit::Decision>,decision_started:bool,coordinator_started:bool,
    lifecycle:Option<files::release_lifecycle::Replacement>,
    identity:Identity,replacement:runtime::Replacement,publication:runtime::PublicationBudget,
    original_runtime:Record,next_runtime:Record,original_bootstrap:Record,next_bootstrap:Record,
    intent:Record,fence:Record,previous_binding:Option<runtime::Binding>,binaries:Option<files::binaries::Replacement>,review:Option<files::review_bundle::Replacement>,application:Option<files::application_bundle::Replacement>,
    profiles:files::review_profiles::Inventory,layouts:Vec<(files::service_layout::Replacement,Option<crate::proxy::review_user::Identity>)>,jobs:Option<files::service_jobs::Replacement>,components:Option<files::components::Replacement>,service:Option<preflight::release::bound::Observation>,preparation:Option<files::release_preparation::Replacement>,launchd:Option<files::service_launchd::release::Replacement>,starts:Option<files::release_start::Archive>,coordinator:Option<files::coordinator_freeze::release::Retained>,coordinator_publication:Option<files::network_job::Published>,state:State,operation:uuid::Uuid,
}
impl RuntimeSwap{
    pub(super) fn prepare(identity:Identity,operation:uuid::Uuid,guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>)->Result<Self>{
        Self::prepare_internal(identity,operation,None,guard,lease)
    }
    pub(super) fn prepare_with_launchd(identity:Identity,operation:uuid::Uuid,global:RootDirectory,guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>)->Result<Self>{
        Self::prepare_internal(identity,operation,Some(global),guard,lease)
    }
    fn prepare_internal(identity:Identity,operation:uuid::Uuid,global:Option<RootDirectory>,guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>)->Result<Self>{
        guard()?;lease()?;identity.check()?;
        if operation.is_nil()||operation==uuid::Uuid::max(){return Err(refused());}
        let origin=identity.origin.as_ref().ok_or_else(refused)?;origin.check(&identity)?;
        let replacement=identity.runtime_binding.replacement()?;let publication=replacement.budget(identity.operation())?;
        let pure=||{lease()?;identity.operation().check()?;publication.check()?;replacement.check()};
        let live=||{guard()?;identity.check()?;pure()};
        let lifecycle=files::release_lifecycle::Replacement::capture(&identity,&live,&pure)?;
        let profiles=files::review_profiles::Inventory::capture(&identity.public,&identity.installation,identity.account.uid,&pure)?;
        live()?;
        let components=files::components::Replacement::capture(&identity,&live,&pure)?;
        let preparation=files::release_preparation::Replacement::capture(&identity,&live,&pure)?;
        let launchd=global.map(|global|files::service_launchd::release::Replacement::capture(&identity,global,&live,&pure)).transpose()?;
        let starts=launchd.as_ref().map(|global|files::release_start::Archive::capture(&identity,global,operation,&live,&pure)).transpose()?;
        let coordinator=if let Some(launchd)=&launchd{
            let global=launchd.original_directory(&identity.public,&identity.installation)?;
            if files::coordinator_freeze::release::present(&identity.installation,&global)?{
                Some(files::coordinator_freeze::release::Retained::capture(&identity,&replacement,publication,global,operation,&live,&pure)?)
            }else{global.close()?;None}
        }else{None};
        live()?;
        for(parent,names)in [(&identity.public,vec![FENCE,storage::RUNTIME_NEXT,storage::RUNTIME_OLD,".runtime.pending"]),
            (&identity.installation,vec![INTENT,storage::BOOTSTRAP_NEXT,storage::BOOTSTRAP_OLD,files::release_commit::NAME,files::release_commit::STAGE])]{
            for name in names{if parent.has_entry(name)?{return Err(refused());}}
        }
        let original_runtime=identity.public.record_exact("runtime.json",16384,0o644)?;
        let original_bootstrap=identity.installation.record_exact("runtime-bootstrap.json",16384,0o600)?;
        if original_runtime.witness()!=identity.runtime_record.witness()||original_bootstrap.witness()!=identity.runtime_binding.intent_witness(){return Err(refused());}
        let(previous,current)=replacement.requests()?;
        let bytes=intent_bytes(operation,origin.witness(),original_runtime.witness(),original_bootstrap.witness(),previous,current)?;
        live()?;let intent=identity.installation.create_leased(INTENT,&bytes,0o600,&pure)?;intent.durable(&identity.installation)?;live()?;
        let next_bootstrap=identity.installation.create_leased(storage::BOOTSTRAP_NEXT,replacement.intent(),0o600,&pure)?;live()?;
        let next_runtime=identity.public.create_leased(storage::RUNTIME_NEXT,replacement.runtime(),0o644,&pure)?;live()?;
        for(record,parent)in [(&original_runtime,&identity.public),(&original_bootstrap,&identity.installation),(&next_runtime,&identity.public),(&next_bootstrap,&identity.installation),(&intent,&identity.installation)]{
            record.check_bytes(parent)?;record.durable(parent)?;live()?;
        }
        let bytes=fence_bytes(operation,intent.witness(),replacement.previous(),replacement.commitment())?;
        let fence=identity.public.create_leased(FENCE,&bytes,0o644,&pure)?;fence.durable(&identity.public)?;live()?;
        let value=Self{decision:None,decision_started:false,coordinator_started:false,lifecycle,identity,replacement,publication,original_runtime,next_runtime,original_bootstrap,next_bootstrap,intent,fence,profiles,previous_binding:None,binaries:None,review:None,application:None,layouts:Vec::new(),jobs:None,components:Some(components),service:None,preparation:Some(preparation),launchd,starts,coordinator,coordinator_publication:None,state:State::Fenced,operation};
        value.data()?;guard()?;value.data()?;value.pure(lease)?;Ok(value)
    }
    fn pure(&self,lease:&impl Fn()->Result<()>)->Result<()>{
        lease()?;self.identity.operation().check()?;self.publication.check()?;self.replacement.check()
    }
    // During the two fixed replacements the old named runtime/intent may be
    // absent. Check original enrollment data and every owned file description;
    // never turn this into a general Identity loader or active Source bypass.
    fn data(&self)->Result<()>{
        let i=&self.identity;i.operation().check()?;i.public.check()?;i.installation.check()?;i.registration.check()?;
        i.installation.check_lock("enrollment.lock",&i._enrollment_lock)?;i.registration.check_lock("state.lock",&i._state_lock)?;
        i.provision_record.check_bytes(&i.installation)?;i.key_record.check_bytes(&i.registration)?;i.state_record.check_bytes(&i.registration)?;
        i.runtime_binding.provision(&i.provision.0)?;validate_identity(&i.state.0,&i.provision.0,i.account,&i.machine)?;
        i.origin.as_ref().ok_or_else(refused)?.check(i)?;
        self.profiles.check(&i.public,&i.installation,&||i.operation().check())?;
        self.intent.check_bytes(&i.installation)?;self.fence.check_bytes(&i.public)?;
        for(record,parent)in [(&self.original_runtime,&i.public),(&self.next_runtime,&i.public),(&self.original_bootstrap,&i.installation),(&self.next_bootstrap,&i.installation)]{record.check_bytes(parent)?;}
        if let Some(binaries)=&self.binaries{binaries.check(&i.public,&i.installation)?;}
        if let Some(review)=&self.review{review.check(&i.public,&i.installation)?;}
        if let Some(application)=&self.application{application.check(&i.public,&i.installation)?;}
        for(layout,_)in &self.layouts{layout.check()?;}
        if let Some(jobs)=&self.jobs{jobs.check(&i.public,&i.installation)?;}
        if let Some(components)=&self.components{components.check(&i.installation)?;}
        if let Some(service)=&self.service{service.check(i,&||i.operation().check())?;}
        if let Some(preparation)=&self.preparation{preparation.check(&i.installation)?;}
        if let Some(launchd)=&self.launchd{launchd.check(&i.public,&i.installation)?;}
        if let Some(starts)=&self.starts{starts.check(&i.installation)?;}
        if let Some(coordinator)=&self.coordinator{coordinator.check(&i.installation)?;}
        if let Some(published)=&self.coordinator_publication{self.coordinator.as_ref().ok_or_else(refused)?.check_publication(i,published)?;}
        if let Some(lifecycle)=&self.lifecycle{lifecycle.check(&i.installation)?;}
        if let Some(decision)=&self.decision{decision.check(&i.installation)?;}
        i.operation().check()
    }
    fn move_runtime(&mut self,next:bool,to:&'static str,guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>)->Result<()>{
        self.data()?;guard()?;self.data()?;self.pure(lease)?;
        let pure=||{lease()?;self.identity.operation().check()?;self.publication.check()?;self.replacement.check()};
        let record=if next{&mut self.next_runtime}else{&mut self.original_runtime};
        storage::move_record(&self.identity.public,record,to,&pure)?;
        self.data()?;guard()?;self.data()?;self.pure(lease)
    }
    fn move_bootstrap(&mut self,next:bool,to:&'static str,guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>)->Result<()>{
        self.data()?;guard()?;self.data()?;self.pure(lease)?;
        let pure=||{lease()?;self.identity.operation().check()?;self.publication.check()?;self.replacement.check()};
        let record=if next{&mut self.next_bootstrap}else{&mut self.original_bootstrap};
        storage::move_record(&self.identity.installation,record,to,&pure)?;
        self.data()?;guard()?;self.data()?;self.pure(lease)
    }
    pub(super) fn apply(&mut self,guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>)->Result<()>{
        if self.state!=State::Fenced{return Err(refused());}self.state=State::Failed;
        self.move_bootstrap(false,storage::BOOTSTRAP_OLD,guard,lease)?;
        self.move_bootstrap(true,"runtime-bootstrap.json",guard,lease)?;
        self.move_runtime(false,storage::RUNTIME_OLD,guard,lease)?;
        self.move_runtime(true,"runtime.json",guard,lease)?;
        let current=self.identity.public.record_exact("runtime.json",16384,0o644)?;
        if current.witness()!=self.next_runtime.witness(){return Err(refused());}
        let binding=runtime::Binding::load(&self.identity.installation,current.bytes(),self.identity.account,&self.identity.machine)?;
        if binding.release_commitment()!=self.replacement.commitment()||binding.intent_witness()!=self.next_bootstrap.witness(){return Err(refused());}
        let old_runtime=std::mem::replace(&mut self.identity.runtime_record,current);
        self.previous_binding=Some(std::mem::replace(&mut self.identity.runtime_binding,binding));old_runtime.close()?;
        self.identity.check()?;guard()?;self.identity.check()?;self.data()?;self.pure(lease)?;self.state=State::Applied;Ok(())
    }
    pub(super) fn rollback(&mut self,guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>)->Result<()>{
        if self.decision_started||self.decision.is_some()||self.identity.installation.has_entry(files::release_commit::NAME)?||self.identity.installation.has_entry(files::release_commit::STAGE)?{return Err(refused());}
        if self.coordinator.as_ref().is_some_and(|v|!v.rollback_allowed()){return Err(refused());}
        if !matches!(self.state,State::Applied|State::Failed){return Err(refused());}self.state=State::Failed;
        if let Some(mut lifecycle)=self.lifecycle.take(){
            let checked=||{guard()?;self.data()?;self.pure(lease)};
            let result=lifecycle.rollback(&self.identity.installation,&checked,&||self.pure(lease));self.lifecycle=Some(lifecycle);result?;
        }
        if let Some(mut starts)=self.starts.take(){
            let checked=||{guard()?;self.data()?;self.pure(lease)};
            let result=starts.rollback(&self.identity.installation,&checked,&||self.pure(lease));self.starts=Some(starts);result?;
        }
        if let Some(mut launchd)=self.launchd.take(){
            let checked=||{guard()?;self.data()?;self.pure(lease)};
            let result=launchd.rollback(&self.identity,&checked,&||self.pure(lease));self.launchd=Some(launchd);result?;
        }
        if let Some(mut preparation)=self.preparation.take(){
            let checked=||{guard()?;self.data()?;self.pure(lease)};
            let result=preparation.rollback(&self.identity.installation,&checked,&||self.pure(lease));self.preparation=Some(preparation);result?;
        }
        if let Some(service)=self.service.take(){service.close()?;}
        if let Some(mut components)=self.components.take(){
            let checked=||{guard()?;self.data()?;self.pure(lease)};
            let result=components.rollback(&self.identity.installation,&checked,&||self.pure(lease));self.components=Some(components);result?;
        }
        if let Some(mut jobs)=self.jobs.take(){
            let checked=||{guard()?;self.data()?;self.pure(lease)};
            let result=jobs.rollback(&self.identity.public,&self.identity.installation,&checked,&||self.pure(lease));self.jobs=Some(jobs);result?;
        }
        let mut layouts=std::mem::take(&mut self.layouts);
        let restored:Result<()>=(||{for index in (0..layouts.len()).rev(){
            let(before,tail)=layouts.split_at_mut(index);let(current,after)=tail.split_first_mut().ok_or_else(refused)?;
            let checked=||{guard()?;self.data()?;for(l,_)in before.iter().chain(after.iter()){l.check()?;}self.pure(lease)};
            current.0.rollback(&checked,&||self.pure(lease))?;
        }Ok(())})();self.layouts=layouts;restored?;
        if let Some(mut application)=self.application.take(){
            let checked=||{guard()?;self.data()?;self.pure(lease)};
            let result=application.rollback(&self.identity.public,&self.identity.installation,&checked,&||self.pure(lease));
            self.application=Some(application);result?;
        }
        if let Some(mut review)=self.review.take(){
            let checked=||{guard()?;self.data()?;self.pure(lease)};
            let result=review.rollback(&self.identity.public,&self.identity.installation,&checked,&||self.pure(lease));
            self.review=Some(review);result?;
        }
        if let Some(mut binaries)=self.binaries.take(){
            // A previous rollback may already have moved the named runtime.
            // The fenced retained record set covers this interval; the ordinary
            // Identity check resumes only after all original names are restored.
            let checked=||{guard()?;self.data()?;self.pure(lease)};
            let result=binaries.rollback(&self.identity.public,&self.identity.installation,&checked,&||self.pure(lease));
            self.binaries=Some(binaries);result?;
        }
        if storage::name(&self.next_runtime)=="runtime.json"{self.move_runtime(true,storage::RUNTIME_NEXT,guard,lease)?;}
        if storage::name(&self.original_runtime)==storage::RUNTIME_OLD{self.move_runtime(false,"runtime.json",guard,lease)?;}
        if storage::name(&self.next_bootstrap)=="runtime-bootstrap.json"{self.move_bootstrap(true,storage::BOOTSTRAP_NEXT,guard,lease)?;}
        if storage::name(&self.original_bootstrap)==storage::BOOTSTRAP_OLD{self.move_bootstrap(false,"runtime-bootstrap.json",guard,lease)?;}
        let current=self.identity.public.record_exact("runtime.json",16384,0o644)?;
        if current.witness()!=self.original_runtime.witness(){return Err(refused());}
        let old_runtime=std::mem::replace(&mut self.identity.runtime_record,current);let a=old_runtime.close();
        if let Some(original)=self.previous_binding.as_mut(){original.refresh_restored_intent(&self.identity.installation)?;}
        let b=if let Some(original)=self.previous_binding.take(){std::mem::replace(&mut self.identity.runtime_binding,original).close()}
            else{self.identity.runtime_binding.refresh_restored_intent(&self.identity.installation)};
        a.and(b)?;self.identity.check()?;guard()?;self.identity.check()?;self.data()?;self.pure(lease)?;self.state=State::Restored;Ok(())
    }
    pub(super) fn identity(&self)->Result<&Identity>{
        if !matches!(self.state,State::Applied|State::Decided|State::Restored){return Err(refused());}self.data()?;self.identity.check()?;self.publication.check()?;self.replacement.check()?;Ok(&self.identity)
    }
    pub(super) fn prepare_binaries(&mut self,tree:&files::release_store::Tree<'_>,inspect_old:&impl Fn(&milvago_macos_artifact_identity::ExpectedInstalledBinary)->Result<()>,guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>)->Result<()>{
        if self.state!=State::Applied||self.binaries.is_some(){return Err(refused());}
        let result=(||{
            let i=self.identity()?;let old=self.previous_binding.as_ref().ok_or_else(refused)?.installed_binaries()?;
            let expected=i.runtime_binding.installed_binaries()?;let input=tree.binary_input(&i.installation,self.operation,expected)?;
            let checked=||{guard()?;self.data()?;i.check()?;self.pure(lease)};
            for e in &old{inspect_old(e)?;checked()?;}
            let stamp=super::super::digest(b"milvago.macos.release-binaries-source.v1",&[&i.runtime_binding.release_commitment(),i.runtime_record.bytes(),i.provision_record.bytes(),i.state_record.bytes(),i.account.user_record.as_bytes(),i.account.group_record.as_bytes(),i.machine.as_bytes()]);
            let binary=files::binaries::Replacement::prepare(&i.public,&i.installation,stamp,old,&input,i.operation(),&checked,&||self.pure(lease))?;
            checked()?;Ok(binary)
        })();
        match result{Ok(binary)=>{self.binaries=Some(binary);Ok(())},Err(error)=>{self.state=State::Failed;Err(error)}}
    }
    pub(super) fn apply_binaries(&mut self,inspect_new:&impl Fn(&milvago_macos_artifact_identity::ExpectedInstalledBinary)->Result<()>,guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>)->Result<()>{
        if self.state!=State::Applied{return Err(refused());}
        let mut binary=self.binaries.take().ok_or_else(refused)?;
        let checked=||{guard()?;self.data()?;self.identity.check()?;self.pure(lease)};
        let result=binary.apply(&self.identity.public,&self.identity.installation,&checked,&||self.pure(lease),inspect_new);
        self.binaries=Some(binary);if result.is_err(){self.state=State::Failed;}result
    }
    pub(super) fn prepare_review<I:review_bundle::Input>(&mut self,tree:&files::release_store::Tree<'_>,incoming:impl FnOnce(&milvago_macos_artifact_identity::ExpectedInstalledReview,&milvago_macos_artifact_identity::ReleaseLocation)->Result<I>,
        inspect_old:&impl Fn(&milvago_macos_artifact_identity::ExpectedInstalledReview)->Result<()>,guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>)->Result<()>{
        if self.state!=State::Applied||self.review.is_some()||!self.binaries.as_ref().is_some_and(|b|b.applied()){return Err(refused());}
        let result=(||{
            let i=self.identity()?;let old=self.previous_binding.as_ref().ok_or_else(refused)?.installed_review()?;let expected=i.runtime_binding.installed_review()?;
            let parts=tree.review_parts(&i.installation,self.operation,&expected)?;
            let location=milvago_macos_artifact_identity::ReleaseLocation::new(&self.operation.to_string(),milvago_macos_artifact_identity::ReleaseStage::Staging).map_err(|_|refused())?;
            let checked=||{guard()?;self.data()?;i.check()?;tree.check()?;self.pure(lease)};
            inspect_old(&old)?;checked()?;
            let mut input=incoming(&expected,&location)?;
            let prepared=(||{
                checked()?;input.check()?;if input.parts()!=parts{return Err(refused());}
                let stamp=super::super::digest(b"milvago.macos.release-review-source.v1",&[&i.runtime_binding.release_commitment(),i.runtime_record.bytes(),i.provision_record.bytes(),i.state_record.bytes(),i.account.user_record.as_bytes(),i.account.group_record.as_bytes(),i.machine.as_bytes()]);
                let review=files::review_bundle::Replacement::prepare(&i.public,&i.installation,stamp,&old,&mut input,parts,i.operation(),&checked,&||self.pure(lease))?;
                checked()?;review.check(&i.public,&i.installation)?;Ok(review)
            })();
            let closed=input.close();
            match (prepared,closed){(Err(error),_)|(_,Err(error))=>Err(error),(Ok(review),Ok(()))=>{
                checked()?;review.check(&i.public,&i.installation)?;self.pure(lease)?;Ok(review)
            }}
        })();
        match result{Ok(review)=>{self.review=Some(review);Ok(())},Err(error)=>{self.state=State::Failed;Err(error)}}
    }
    pub(super) fn apply_review(&mut self,inspect_new:&impl Fn(&milvago_macos_artifact_identity::ExpectedInstalledReview)->Result<()>,guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>)->Result<()>{
        if self.state!=State::Applied{return Err(refused());}let mut review=self.review.take().ok_or_else(refused)?;
        let result=(||{let expected=self.identity.runtime_binding.installed_review()?;
            let checked=||{guard()?;self.data()?;self.identity.check()?;self.pure(lease)};
            review.apply(&self.identity.public,&self.identity.installation,&checked,&||self.pure(lease),&||inspect_new(&expected))
        })();
        self.review=Some(review);if result.is_err(){self.state=State::Failed;}result
    }
    pub(super) fn prepare_application<I:application_bundle::Input>(&mut self,tree:&files::release_store::Tree<'_>,parent:files::application_bundle::Applications,
        incoming:impl FnOnce(&milvago_macos_artifact_identity::ExpectedInstalledApplication,&milvago_macos_artifact_identity::ReleaseLocation)->Result<I>,
        inspect_old:&impl Fn(&milvago_macos_artifact_identity::ExpectedInstalledApplication)->Result<()>,staged:&impl Fn(&milvago_macos_artifact_identity::ExpectedInstalledApplication)->Result<()>,guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>)->Result<()>{
        if self.state!=State::Applied||self.application.is_some()||!self.review.as_ref().is_some_and(|r|r.applied()){return Err::<(),_>(refused()).and(parent.close());}
        let result=(||{
            let i=self.identity()?;let previous=self.previous_binding.as_ref().ok_or_else(refused)?;let old=previous.installed_application()?;let expected=i.runtime_binding.installed_application()?;
            let parts=tree.application_parts(&i.installation,self.operation,&expected)?;
            let location=milvago_macos_artifact_identity::ReleaseLocation::new(&self.operation.to_string(),milvago_macos_artifact_identity::ReleaseStage::Staging).map_err(|_|refused())?;
            let checked=||{guard()?;self.data()?;i.check()?;tree.check()?;self.pure(lease)};
            inspect_old(&old)?;checked()?;
            let stamp=|binding:&runtime::Binding,bytes:&[u8]|super::super::digest(b"milvago.macos.application-bundle-source.v1",&[&binding.release_commitment(),bytes,i.provision_record.bytes(),i.state_record.bytes(),i.account.user_record.as_bytes(),i.account.group_record.as_bytes(),i.machine.as_bytes()]);
            let old_context=previous.application_expected_input(stamp(previous,self.original_runtime.bytes()))?;
            let source=stamp(&i.runtime_binding,i.runtime_record.bytes());let context=i.runtime_binding.application_expected_input(source)?;
            let mut input=incoming(&expected,&location)?;
            let prepared=(||{
                checked()?;input.check()?;if input.parts()!=parts{return Err(refused());}
                let application=files::application_bundle::Replacement::prepare(parent,&i.public,&i.installation,source,&old,&expected,old_context,context,&mut input,parts,i.operation(),&checked,&||self.pure(lease),&||staged(&expected))?;
                checked()?;application.check(&i.public,&i.installation)?;Ok(application)
            })();let closed=input.close();
            match(prepared,closed){(Err(error),_)|(_,Err(error))=>Err(error),(Ok(application),Ok(()))=>{checked()?;application.check(&i.public,&i.installation)?;self.pure(lease)?;Ok(application)}}
        })();
        match result{Ok(application)=>{self.application=Some(application);Ok(())},Err(error)=>{self.state=State::Failed;Err(error)}}
    }
    pub(super) fn apply_application(&mut self,inspect_new:&impl Fn(&milvago_macos_artifact_identity::ExpectedInstalledApplication)->Result<()>,guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>)->Result<()>{
        if self.state!=State::Applied{return Err(refused());}let mut application=self.application.take().ok_or_else(refused)?;
        let result=(||{let expected=self.identity.runtime_binding.installed_application()?;
            let checked=||{guard()?;self.data()?;self.identity.check()?;self.pure(lease)};
            application.apply(&self.identity.public,&self.identity.installation,&checked,&||self.pure(lease),&||inspect_new(&expected))
        })();self.application=Some(application);if result.is_err(){self.state=State::Failed;}result
    }
    pub(super) fn prepare_service_metadata(&mut self,guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>)->Result<()>{self.prepare_layout_metadata(None,guard,lease)}
    #[cfg(target_os="macos")]
    pub(super) fn replace_code_native(&mut self,tree:&files::release_store::Tree<'_>,guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>)->Result<()>{
        use milvago_macos_artifact_identity as native;
        fn review(e:&native::ExpectedInstalledReview)->Result<()>{
            let mut held=native::inspect_installed_review(e).map_err(|_|refused())?;
            let result=(||{if !held.matches(e){return Err(refused());}held.check().map_err(|_|refused())?;held.revalidate().map_err(|_|refused())?;held.check().map_err(|_|refused())})();
            result.and(held.close().map_err(|_|refused()))
        }
        fn application(e:&native::ExpectedInstalledApplication)->Result<()>{
            let mut held=native::inspect_installed_application(e).map_err(|_|refused())?;
            let result=(||{if !held.matches(e){return Err(refused());}held.check().map_err(|_|refused())?;held.revalidate().map_err(|_|refused())?;held.check().map_err(|_|refused())})();
            result.and(held.close().map_err(|_|refused()))
        }
        fn staged(e:&native::ExpectedInstalledApplication)->Result<()>{
            let mut held=native::inspect_replacement_application(e).map_err(|_|refused())?;
            let result=(||{if !held.matches(e){return Err(refused());}held.check().map_err(|_|refused())?;held.revalidate().map_err(|_|refused())?;held.check().map_err(|_|refused())})();
            result.and(held.close().map_err(|_|refused()))
        }
        if self.state!=State::Applied{return Err(refused());}guard()?;self.data()?;self.pure(lease)?;
        let mut parent=Some(files::application_bundle::Applications::installed()?);
        let result=(||{
            self.prepare_binaries(tree,&service_artifacts::native,guard,lease)?;
            self.apply_binaries(&service_artifacts::native,guard,lease)?;
            self.prepare_review(tree,|e,l|{
                let held=native::inspect_release_review(e,l).map_err(|_|refused())?;
                if !held.matches(e,l){return Err::<(),_>(refused()).and(held.close().map_err(|_|refused())).and_then(|_|Err(refused()));}Ok(held)
            },&review,guard,lease)?;
            self.apply_review(&review,guard,lease)?;
            self.prepare_application(tree,parent.take().ok_or_else(refused)?,|e,l|{
                let held=native::inspect_release_application(e,l).map_err(|_|refused())?;
                if !held.matches(e,l){return Err::<(),_>(refused()).and(held.close().map_err(|_|refused())).and_then(|_|Err(refused()));}Ok(held)
            },&application,&staged,guard,lease)?;
            self.apply_application(&application,guard,lease)?;
            self.data()?;guard()?;self.pure(lease)
        })();let closed=parent.map(files::application_bundle::Applications::close).transpose().map(|_|());
        let result=result.and(closed).and(guard()).and(self.pure(lease));
        if result.is_err(){self.state=State::Failed;}result
    }
    pub(super) fn prepare_all_review_metadata(&mut self,observe:&impl Fn(u32)->Result<crate::proxy::review_user::Identity>,guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>)->Result<()>{
        if self.state!=State::Applied||self.layouts.iter().any(|(_,target)|target.is_some()){return Err(refused());}
        self.data()?;self.pure(lease)?;
        let uids=self.profiles.uids().collect::<Vec<_>>();
        for uid in uids{
            guard()?;self.data()?;self.pure(lease)?;
            let target=observe(uid)?;
            if target.uid()!=uid{self.state=State::Failed;return Err(refused());}
            self.prepare_review_metadata(target,observe,guard,lease)?;
        }
        self.data()?;self.pure(lease)
    }
    #[cfg(target_os="macos")]
    pub(super) fn prepare_metadata_native(&mut self,guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>)->Result<()>{
        if self.state!=State::Applied{return Err(refused());}
        let result=(||{
            guard()?;self.data()?;self.pure(lease)?;let boot=service_start::native_boot_session()?;
            let observe=|uid|->Result<crate::proxy::review_user::Identity>{Ok(crate::proxy::review_user::observe(uid)?)};
            self.prepare_service_metadata(guard,lease)?;
            self.prepare_all_review_metadata(&observe,guard,lease)?;
            self.apply_layout_metadata(&observe,guard,lease)?;
            self.prepare_job_metadata(guard,lease)?;self.apply_job_metadata(guard,lease)?;
            self.prepare_component_metadata(guard,lease)?;self.apply_component_metadata(guard,lease)?;
            self.observe_service_native(guard,lease)?;
            self.prepare_preparation_metadata(guard,lease)?;self.apply_preparation_metadata(guard,lease)?;
            self.prepare_launchd_metadata(guard,lease)?;self.apply_launchd_metadata(guard,lease)?;
            self.archive_start_records(guard,lease)?;self.prepare_coordinator_metadata(guard,lease)?;
            self.prepare_lifecycle_metadata(boot,guard,lease)?;self.apply_lifecycle_metadata(guard,lease)?;
            if service_start::native_boot_session()?!=boot{return Err(refused());}
            self.commit_facts(guard,lease)?;self.data()?;guard()?;self.pure(lease)
        })();if result.is_err(){self.state=State::Failed;}result
    }
    fn metadata_complete(&self)->Result<()>{
        use crate::proxy::service_layout::Kind;
        if !self.layouts.iter().any(|(layout,_)|layout.kind_uid()==(Kind::Service,self.identity.account.uid)){return Err(refused());}
        let selected=self.layouts.iter().filter_map(|(_,target)|target.as_ref().map(|target|target.uid())).collect::<std::collections::BTreeSet<_>>();
        if selected.into_iter().ne(self.profiles.uids()){return Err(refused());}Ok(())
    }
    pub(super) fn prepare_review_metadata(&mut self,target:crate::proxy::review_user::Identity,observe:&impl Fn(u32)->Result<crate::proxy::review_user::Identity>,guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>)->Result<()>{
        if !self.profiles.uids().any(|uid|uid==target.uid()){return Err(refused());}
        let checked=||{guard()?;if observe(target.uid())?!=target{return Err(refused());}Ok(())};
        self.prepare_layout_metadata(Some(target.clone()),&checked,lease)
    }
    fn prepare_layout_metadata(&mut self,target:Option<crate::proxy::review_user::Identity>,guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>)->Result<()>{
        use crate::proxy::service_layout::Kind;
        if self.state!=State::Applied||self.jobs.is_some()||!self.application.as_ref().is_some_and(|a|a.applied()){return Err(refused());}
        let(kind,uid,gid,identity)=target.as_ref().map_or((Kind::Service,self.identity.account.uid,self.identity.account.gid,None),|t|(Kind::Review,t.uid(),t.gid(),Some(t.digest())));
        if self.layouts.iter().any(|(l,_)|l.kind_uid()==(kind,uid)){return Err(refused());}
        let result=(||{
            let i=self.identity()?;let previous=self.previous_binding.as_ref().ok_or_else(refused)?;let current=i.runtime_binding.client_data()?.digest();
            let stamp=|binding:&runtime::Binding,bytes:&[u8]|match &target{None=>super::super::digest(b"milvago.macos.service-layout-source.v1",&[bytes,i.provision_record.bytes(),i.state_record.bytes(),i.account.user_record.as_bytes(),i.account.group_record.as_bytes(),i.machine.as_bytes()]),
                Some(t)=>super::super::digest(b"milvago.macos.review-layout-source.v2",&[&binding.release_commitment(),bytes,i.provision_record.bytes(),i.state_record.bytes(),i.account.user_record.as_bytes(),i.account.group_record.as_bytes(),i.machine.as_bytes(),&t.digest()])};
            let sources=[stamp(previous,self.original_runtime.bytes()),stamp(&i.runtime_binding,i.runtime_record.bytes())];
            let checked=||{guard()?;self.data()?;i.check()?;self.pure(lease)};
            files::service_layout::Replacement::prepare(&i.public,&i.installation,kind,uid,gid,identity,sources,self.original_runtime.bytes(),&previous.retained(),current,i.operation(),&checked,&||self.pure(lease))
        })();
        match result{Ok(layout)=>{self.layouts.push((layout,target));Ok(())},Err(error)=>{self.state=State::Failed;Err(error)}}
    }
    pub(super) fn apply_layout_metadata(&mut self,observe:&impl Fn(u32)->Result<crate::proxy::review_user::Identity>,guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>)->Result<()>{
        if self.state!=State::Applied||self.layouts.is_empty(){return Err(refused());}
        self.metadata_complete()?;
        let mut layouts=std::mem::take(&mut self.layouts);let targets=layouts.iter().filter_map(|(_,t)|t.clone()).collect::<Vec<_>>();
        let result:Result<()>=(||{for index in 0..layouts.len(){
            let(before,tail)=layouts.split_at_mut(index);let(current,after)=tail.split_first_mut().ok_or_else(refused)?;
            let checked=||{guard()?;for t in &targets{if observe(t.uid())?!=*t{return Err(refused());}}self.data()?;self.identity.check()?;for(l,_)in before.iter().chain(after.iter()){l.check()?;}self.pure(lease)};
            current.0.apply(&checked,&||self.pure(lease))?;
        }Ok(())})();self.layouts=layouts;if result.is_err(){self.state=State::Failed;}result
    }
    pub(super) fn prepare_job_metadata(&mut self,guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>)->Result<()>{
        if self.state!=State::Applied||self.jobs.is_some()||!self.layouts.iter().any(|(l,_)|l.kind_uid()==(crate::proxy::service_layout::Kind::Service,self.identity.account.uid))||self.layouts.iter().any(|(l,_)|!l.applied()){return Err(refused());}
        self.metadata_complete()?;
        let result=(||{let i=self.identity()?;let previous=self.previous_binding.as_ref().ok_or_else(refused)?;
            let stamp=|binding:&runtime::Binding,bytes:&[u8]|super::super::digest(b"milvago.macos.service-jobs-source.v2",&[&binding.release_commitment(),bytes,i.provision_record.bytes(),i.state_record.bytes(),i.account.user_record.as_bytes(),i.account.group_record.as_bytes(),i.machine.as_bytes()]);
            let checked=||{guard()?;self.data()?;i.check()?;self.pure(lease)};
            files::service_jobs::Replacement::prepare(&i.public,&i.installation,[stamp(previous,self.original_runtime.bytes()),stamp(&i.runtime_binding,i.runtime_record.bytes())],previous.service_jobs_data()?,i.runtime_binding.service_jobs_data()?,i.operation(),&checked,&||self.pure(lease))
        })();match result{Ok(jobs)=>{self.jobs=Some(jobs);Ok(())},Err(error)=>{self.state=State::Failed;Err(error)}}
    }
    pub(super) fn apply_job_metadata(&mut self,guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>)->Result<()>{
        if self.state!=State::Applied{return Err(refused());}let mut jobs=self.jobs.take().ok_or_else(refused)?;
        let checked=||{guard()?;self.data()?;self.identity.check()?;self.pure(lease)};
        let result=jobs.apply(&self.identity.public,&self.identity.installation,&checked,&||self.pure(lease));self.jobs=Some(jobs);if result.is_err(){self.state=State::Failed;}result
    }
    pub(super) fn prepare_component_metadata(&mut self,guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>)->Result<()>{
        if self.state!=State::Applied||!self.jobs.as_ref().is_some_and(|v|v.applied()){return Err(refused());}self.metadata_complete()?;
        let mut components=self.components.take().ok_or_else(refused)?;
        let result=(||{self.identity()?;let checked=||{guard()?;self.data()?;self.identity.check()?;self.pure(lease)};
            components.prepare(&self.identity,self.operation,&checked,&||self.pure(lease))})();self.components=Some(components);if result.is_err(){self.state=State::Failed;}result
    }
    pub(super) fn apply_component_metadata(&mut self,guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>)->Result<()>{
        if self.state!=State::Applied||!self.jobs.as_ref().is_some_and(|v|v.applied()){return Err(refused());}
        let mut components=self.components.take().ok_or_else(refused)?;
        let checked=||{guard()?;self.data()?;self.identity.check()?;self.pure(lease)};
        let result=components.apply(&self.identity,&checked,&||self.pure(lease));self.components=Some(components);if result.is_err(){self.state=State::Failed;}result
    }
    pub(super) fn observe_service(&mut self,select:impl FnOnce(&crate::proxy::policy::VerifiedInputs)->Result<Vec<String>>,observe:impl FnMut()->Result<(Account,String)>,launcher:&mut impl preflight::release::bound::Launcher,guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>)->Result<()>{
        if self.state!=State::Applied||self.service.is_some()||!self.binaries.as_ref().is_some_and(|v|v.applied())
            ||!self.review.as_ref().is_some_and(|v|v.applied())||!self.application.as_ref().is_some_and(|v|v.applied())
            ||!self.jobs.as_ref().is_some_and(|v|v.applied())||!self.components.as_ref().is_some_and(|v|v.applied()){return Err(refused());}
        self.metadata_complete()?;
        let result=(||{
            self.identity()?;
            let checked=||{guard()?;self.data()?;self.identity.check()?;self.pure(lease)};
            preflight::release::bound::verify(&self.identity,select,observe,launcher,&checked,&||{guard()?;self.pure(lease)})
        })();
        match result{Ok(value)=>{self.service=Some(value);let checked=self.data().and_then(|_|self.pure(lease));if checked.is_err(){self.state=State::Failed;}checked},Err(error)=>{self.state=State::Failed;Err(error)}}
    }
    #[cfg(target_os="macos")]
    pub(super) fn observe_service_native(&mut self,guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>)->Result<()>{
        let uid=self.identity.account.uid;
        self.observe_service(|inputs|crate::proxy::routing_scope::RoutingScope::installed(inputs).map(|scope|scope.native_tls_hosts()).map_err(|_|refused()),
            ||Ok((Account::installed(uid)?,format!("macos|{}",crate::macos::platform_uuid().ok_or_else(refused)?))),&mut preflight::release::bound::Native(crate::proxy::install_operation::ReleaseReader::Mutator),guard,lease)
    }
    pub(super) fn service_facts(&self,guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>)->Result<[u8;32]>{
        if !matches!(self.state,State::Applied|State::Decided){return Err(refused());}
        guard()?;self.data()?;self.pure(lease)?;
        let facts=self.service.as_ref().ok_or_else(refused)?.facts(&self.identity,&||{guard()?;self.pure(lease)})?.commitment()?;
        self.data()?;guard()?;self.pure(lease)?;Ok(facts)
    }
    pub(super) fn prepare_preparation_metadata(&mut self,guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>)->Result<()>{
        if self.state!=State::Applied||self.service.is_none(){return Err(refused());}
        let mut preparation=self.preparation.take().ok_or_else(refused)?;
        let result=(||{
            let observation=self.service.as_ref().ok_or_else(refused)?;
            let checked=||{guard()?;self.data()?;self.identity.check()?;self.pure(lease)};
            preparation.prepare(&self.identity,observation,&checked,&||self.pure(lease))
        })();self.preparation=Some(preparation);if result.is_err(){self.state=State::Failed;}result
    }
    pub(super) fn apply_preparation_metadata(&mut self,guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>)->Result<()>{
        if self.state!=State::Applied{return Err(refused());}
        let mut preparation=self.preparation.take().ok_or_else(refused)?;
        let result=(||{
            let observation=self.service.as_ref().ok_or_else(refused)?;
            let checked=||{guard()?;self.data()?;self.identity.check()?;self.pure(lease)};
            preparation.apply(&self.identity,observation,&checked,&||self.pure(lease))
        })();self.preparation=Some(preparation);if result.is_err(){self.state=State::Failed;}result
    }
    pub(super) fn preparation_witness(&self,guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>)->Result<[u8;32]>{
        if !matches!(self.state,State::Applied|State::Decided){return Err(refused());}guard()?;self.data()?;self.pure(lease)?;
        let result=self.preparation.as_ref().ok_or_else(refused)?.witness(&self.identity,self.service.as_ref().ok_or_else(refused)?,&||self.pure(lease))?;
        self.data()?;guard()?;self.pure(lease)?;Ok(result)
    }
    pub(super) fn prepare_launchd_metadata(&mut self,guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>)->Result<()>{
        if self.state!=State::Applied{return Err(refused());}
        let mut launchd=self.launchd.take().ok_or_else(refused)?;
        let result=(||{
            let observation=self.service.as_ref().ok_or_else(refused)?;let preparation=self.preparation.as_ref().ok_or_else(refused)?;
            let checked=||{guard()?;self.data()?;self.identity.check()?;self.pure(lease)};
            launchd.prepare(&self.identity,observation,preparation,self.operation,&checked,&||self.pure(lease))
        })();self.launchd=Some(launchd);if result.is_err(){self.state=State::Failed;}result
    }
    pub(super) fn apply_launchd_metadata(&mut self,guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>)->Result<()>{
        if self.state!=State::Applied{return Err(refused());}
        let mut launchd=self.launchd.take().ok_or_else(refused)?;
        let result=(||{
            let observation=self.service.as_ref().ok_or_else(refused)?;let preparation=self.preparation.as_ref().ok_or_else(refused)?;
            let checked=||{guard()?;self.data()?;self.identity.check()?;self.pure(lease)};
            launchd.apply(&self.identity,observation,preparation,&checked,&||self.pure(lease))
        })();self.launchd=Some(launchd);if result.is_err(){self.state=State::Failed;}result
    }
    pub(super) fn launchd_witnesses(&self,guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>)->Result<[[u8;32];2]>{
        if !matches!(self.state,State::Applied|State::Decided){return Err(refused());}guard()?;self.data()?;self.pure(lease)?;
        let result=self.launchd.as_ref().ok_or_else(refused)?.witnesses(&self.identity,self.service.as_ref().ok_or_else(refused)?,self.preparation.as_ref().ok_or_else(refused)?,&||self.pure(lease))?;
        self.data()?;guard()?;self.pure(lease)?;Ok(result)
    }
    pub(super) fn archive_start_records(&mut self,guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>)->Result<()>{
        if self.state!=State::Applied{return Err(refused());}self.launchd_witnesses(guard,lease)?;
        let mut starts=self.starts.take().ok_or_else(refused)?;
        let checked=||{guard()?;self.data()?;self.identity.check()?;self.pure(lease)};
        let result=starts.apply(&self.identity.installation,&checked,&||self.pure(lease));
        self.starts=Some(starts);if result.is_err(){self.state=State::Failed;}result
    }
    pub(super) fn start_archive_witness(&self,guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>)->Result<[u8;32]>{
        if !matches!(self.state,State::Applied|State::Decided){return Err(refused());}self.launchd_witnesses(guard,lease)?;
        let value=self.starts.as_ref().ok_or_else(refused)?.witness(&self.identity.installation,&||self.pure(lease))?;
        self.data()?;guard()?;self.pure(lease)?;Ok(value)
    }
    pub(super) fn prepare_coordinator_metadata(&mut self,guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>)->Result<()>{
        if self.state!=State::Applied{return Err(refused());}self.start_archive_witness(guard,lease)?;
        let mut coordinator=self.coordinator.take().ok_or_else(refused)?;
        let result=(||{
            let checked=||{guard()?;self.data()?;self.identity.check()?;self.pure(lease)};
            coordinator.prepare(&self.identity,self.service.as_ref().ok_or_else(refused)?,self.preparation.as_ref().ok_or_else(refused)?,self.launchd.as_ref().ok_or_else(refused)?,self.starts.as_ref().ok_or_else(refused)?,&checked,&||self.pure(lease))
        })();self.coordinator=Some(coordinator);if result.is_err(){self.state=State::Failed;}result
    }
    pub(super) fn coordinator_plan_witness(&self,guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>)->Result<[u8;32]>{
        if !matches!(self.state,State::Applied|State::Decided){return Err(refused());}self.start_archive_witness(guard,lease)?;
        let value=self.coordinator.as_ref().ok_or_else(refused)?.witness(&self.identity,self.service.as_ref().ok_or_else(refused)?,self.preparation.as_ref().ok_or_else(refused)?,self.launchd.as_ref().ok_or_else(refused)?,self.starts.as_ref().ok_or_else(refused)?,&||self.pure(lease))?;
        self.data()?;guard()?;self.pure(lease)?;Ok(value)
    }
    pub(super) fn prepare_lifecycle_metadata(&mut self,boot:uuid::Uuid,guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>)->Result<()>{
        if self.state!=State::Applied{return Err(refused());}
        if self.coordinator.is_some(){self.coordinator_plan_witness(guard,lease)?;}
        let mut lifecycle=self.lifecycle.take().ok_or_else(refused)?;
        let result=lifecycle.prepare(&self.identity,self.operation,boot,&||{guard()?;self.data()?;self.identity.check()?;self.pure(lease)},&||self.pure(lease));
        self.lifecycle=Some(lifecycle);if result.is_err(){self.state=State::Failed;}result
    }
    pub(super) fn apply_lifecycle_metadata(&mut self,guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>)->Result<()>{
        if self.state!=State::Applied{return Err(refused());}
        if self.coordinator.is_some(){self.coordinator_plan_witness(guard,lease)?;}
        let mut lifecycle=self.lifecycle.take().ok_or_else(refused)?;
        let result=lifecycle.apply(&self.identity,&||{guard()?;self.data()?;self.identity.check()?;self.pure(lease)},&||self.pure(lease));
        self.lifecycle=Some(lifecycle);if result.is_err(){self.state=State::Failed;}result
    }
    pub(super) fn lifecycle_witness(&self,guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>)->Result<[u8;32]>{
        if !matches!(self.state,State::Applied|State::Decided){return Err(refused());}guard()?;self.data()?;self.pure(lease)?;
        let value=self.lifecycle.as_ref().ok_or_else(refused)?.witness(&self.identity,&||self.pure(lease))?;
        self.data()?;guard()?;self.pure(lease)?;Ok(value)
    }
    fn commit_facts(&self,guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>)->Result<files::release_commit::Facts>{
        if !matches!(self.state,State::Applied|State::Decided){return Err(refused());}
        let value=files::release_commit::Facts{operation:self.operation,roots:files::release_commit::roots(self.identity()?)?,
            previous:self.replacement.previous(),current:self.replacement.commitment(),intent:self.intent.witness(),fence:self.fence.witness(),
            origin:self.identity.origin.as_ref().ok_or_else(refused)?.witness(),original_runtime:self.original_runtime.witness(),original_bootstrap:self.original_bootstrap.witness(),
            runtime:self.next_runtime.witness(),bootstrap:self.next_bootstrap.witness(),service:self.service_facts(guard,lease)?,preparation:self.preparation_witness(guard,lease)?,
            publication:self.launchd_witnesses(guard,lease)?,starts:self.start_archive_witness(guard,lease)?,coordinator:self.coordinator_plan_witness(guard,lease)?,lifecycle:self.lifecycle_witness(guard,lease)?};
        self.data()?;guard()?;self.pure(lease)?;Ok(value)
    }
    pub(super) fn record_commit(&mut self,guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>)->Result<()>{
        if self.state!=State::Applied||self.decision_started||self.decision.is_some(){return Err(refused());}
        let facts=self.commit_facts(guard,lease)?;
        // An I/O error can follow publication. Only explicit recovery may
        // reconcile it; this live owner must never guess that rollback is safe.
        self.decision_started=true;
        let checked=||{if self.commit_facts(guard,lease)?!=facts{return Err(refused());}self.pure(lease)};
        let result=files::release_commit::Decision::create(&self.identity.installation,facts.clone(),&checked,&||self.pure(lease));
        match result{
            Ok(value)=>{self.decision=Some(value);self.state=State::Decided;let result=self.decision_witness(guard,lease).map(|_|());if result.is_err(){self.state=State::Failed;}result},
            Err(error)=>{self.state=State::Failed;Err(error)},
        }
    }
    pub(super) fn decision_witness(&self,guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>)->Result<[u8;32]>{
        if self.state!=State::Decided||!self.decision_started{return Err(refused());}
        let facts=self.commit_facts(guard,lease)?;let decision=self.decision.as_ref().ok_or_else(refused)?;
        if !decision.matches(&facts){return Err(refused());}let witness=decision.witness(&self.identity.installation)?;
        self.data()?;guard()?;self.pure(lease)?;Ok(witness)
    }
    #[cfg(test)]
    pub(super) fn fixture_commit_facts(&self,guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>)->Result<files::release_commit::Facts>{self.commit_facts(guard,lease)}
    pub(super) fn publish_coordinator(&mut self,clock:&impl files::discovery_quota::Clock,guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>)->Result<()>{
        if self.state!=State::Decided||self.coordinator_started||self.coordinator_publication.is_some(){return Err(refused());}
        // A caller cannot erase a failed live attempt by restoring its guard.
        // Once committed, errors belong to explicit forward recovery.
        self.coordinator_started=true;
        let result=(||{
            self.decision_witness(guard,lease)?;let facts=self.commit_facts(guard,lease)?;
            let mut coordinator=self.coordinator.take().ok_or_else(refused)?;
            let result=(||{
                let checked=||{guard()?;self.data()?;self.identity.check()?;self.pure(lease)};
                coordinator.publish_decided(&self.identity,self.service.as_ref().ok_or_else(refused)?,self.preparation.as_ref().ok_or_else(refused)?,self.launchd.as_ref().ok_or_else(refused)?,self.starts.as_ref().ok_or_else(refused)?,
                    self.decision.as_ref().ok_or_else(refused)?,&facts,clock,&checked,&||self.pure(lease))
            })();self.coordinator=Some(coordinator);
            self.coordinator_publication=Some(result?);
            self.coordinator_publication_witness(guard,lease).map(|_|())
        })();if result.is_err(){self.state=State::Failed;}result
    }
    pub(super) fn coordinator_publication_witness(&self,guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>)->Result<[u8;32]>{
        if self.state!=State::Decided||!self.coordinator_started{return Err(refused());}
        let decision=self.decision_witness(guard,lease)?;
        let published=self.coordinator_publication.as_ref().ok_or_else(refused)?;
        self.coordinator.as_ref().ok_or_else(refused)?.check_publication(&self.identity,published)?;
        let witness=super::super::digest(b"milvago.macos.decided-coordinator-publication.v1",&[&decision,&published.witness()]);
        self.data()?;guard()?;self.pure(lease)?;Ok(witness)
    }
    #[cfg(target_os="macos")]
    pub(super) fn publish_coordinator_native(&mut self,guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>)->Result<()>{
        self.publish_coordinator(&files::discovery_quota::NativeClock,guard,lease)
    }
    // Tests of the lower publication primitive keep an explicit bypass. The
    // production path above always requires the held durable decision.
    #[cfg(test)]
    pub(super) fn fixture_publish_coordinator(&mut self,clock:&impl files::discovery_quota::Clock,guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>)->Result<()>{
        if self.state!=State::Applied||self.coordinator_publication.is_some(){return Err(refused());}self.coordinator_plan_witness(guard,lease)?;
        let mut coordinator=self.coordinator.take().ok_or_else(refused)?;
        let result=(||{
            let checked=||{guard()?;self.data()?;self.identity.check()?;self.pure(lease)};
            coordinator.publish(&self.identity,self.service.as_ref().ok_or_else(refused)?,self.preparation.as_ref().ok_or_else(refused)?,self.launchd.as_ref().ok_or_else(refused)?,self.starts.as_ref().ok_or_else(refused)?,clock,&checked,&||self.pure(lease))
        })();self.coordinator=Some(coordinator);
        match result{Ok(value)=>{self.coordinator_publication=Some(value);self.data()?;guard()?;self.pure(lease)},Err(error)=>{self.state=State::Failed;Err(error)}}
    }
    #[cfg(test)]
    pub(super) fn fixture_coordinator_plan(&self)->Result<files::network_generation::Plan>{self.coordinator.as_ref().ok_or_else(refused)?.fixture_plan()}
    #[cfg(test)]
    pub(super) fn fixture_validate_coordinator(&self,plan:&files::network_generation::Plan,ordinary:bool)->Result<()>{
        self.coordinator.as_ref().ok_or_else(refused)?.fixture_validate(&self.identity,self.service.as_ref().ok_or_else(refused)?,self.preparation.as_ref().ok_or_else(refused)?,self.launchd.as_ref().ok_or_else(refused)?,self.starts.as_ref().ok_or_else(refused)?,plan,ordinary)
    }
    pub(super) fn close(self)->Result<()>{
        let data=self.data();let operation=self.identity.operation();
        let decision=self.decision.map(|v|v.close(&self.identity.installation)).transpose().map(|_|());
        let lifecycle=self.lifecycle.map(|v|v.close(&self.identity.installation)).transpose().map(|_|());
        let service=self.service.map(|v|v.close()).transpose().map(|_|());
        let preparation=self.preparation.map(|v|v.close(&self.identity.installation)).transpose().map(|_|());
        let launchd=self.launchd.map(|v|v.close(&self.identity.public,&self.identity.installation)).transpose().map(|_|());
        let starts=self.starts.map(|v|v.close(&self.identity.installation)).transpose().map(|_|());
        let coordinator=self.coordinator.map(|v|v.close(&self.identity.installation)).transpose().map(|_|());
        let coordinator_publication=self.coordinator_publication.map(|v|v.close()).transpose().map(|_|());
        let binaries=self.binaries.map(|v|v.close(&self.identity.public,&self.identity.installation)).transpose().map(|_|());
        let review=self.review.map(|v|v.close(&self.identity.public,&self.identity.installation)).transpose().map(|_|());
        let application=self.application.map(|v|v.close(&self.identity.public,&self.identity.installation)).transpose().map(|_|());
        let jobs=self.jobs.map(|v|v.close(&self.identity.public,&self.identity.installation)).transpose().map(|_|());
        let components=self.components.map(|v|v.close(&self.identity.installation)).transpose().map(|_|());
        let mut layouts=Ok(());for(l,_)in self.layouts{layouts=layouts.and(l.close());}
        let original=self.original_runtime.close().and(self.original_bootstrap.close());
        let next=self.next_runtime.close().and(self.next_bootstrap.close());let records=self.intent.close().and(self.fence.close());
        let previous=self.previous_binding.map(runtime::Binding::close).transpose().map(|_|());let identity=self.identity.finish();
        data.and(decision).and(lifecycle).and(service).and(preparation).and(launchd).and(starts).and(coordinator).and(coordinator_publication).and(binaries).and(review).and(application).and(jobs).and(components).and(layouts).and(original).and(next).and(records).and(previous).and(identity).and(operation.check()).and(self.publication.check())
    }
}
