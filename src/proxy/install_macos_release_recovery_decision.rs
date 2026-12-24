//! A retained choice is checked against independently reconstructed immutable
//! observations. Neither this object nor its hashes authorize activation.
use super::*;
use files::release_commit::{Decision,Facts};
pub(in crate::proxy::policy::installation) struct Decided<'d,'s,'r,'c,'p,'a>{
    metadata:&'d FinalMetadata<'s,'r,'c,'p,'a>,decision:Option<Decision>,facts:Facts,failed:Cell<bool>,
}
fn reconstruct<O:code::Observation>(metadata:&FinalMetadata<'_,'_,'_,'_,'_>,code:&code::Recovered<'_,O>,guard:&impl Fn()->Result<()>)->Result<Facts>{
    let publications=metadata.publications;let ready=publications.ready;let context=&ready.catalog.prepared.context;let i=context.identity();let pulse=||metadata.lease(code,guard);
    pulse()?;let runtime=context.recovery_facts(code,&pulse)?;
    let service=ready.read.as_ref().ok_or_else(refused)?.facts(i,&pulse)?.commitment()?;let preparation=ready.preparation.as_ref().ok_or_else(refused)?[1].witness();
    let(publication,starts)=publications.files.as_ref().ok_or_else(refused)?.witnesses(i,&ready.catalog.data,preparation,&pulse)?;
    let coordinator=metadata.coordinator.as_ref().ok_or_else(refused)?.witness(i,&ready.catalog.data,&pulse)?;
    let lifecycle=metadata.lifecycle.as_ref().ok_or_else(refused)?.witness(i,&ready.catalog.data,&pulse)?;
    pulse()?;Ok(Facts{operation:runtime.operation,roots:runtime.roots,previous:runtime.previous,current:runtime.current,intent:runtime.intent,fence:runtime.fence,origin:runtime.origin,
        original_runtime:runtime.original_runtime,original_bootstrap:runtime.original_bootstrap,runtime:runtime.runtime,bootstrap:runtime.bootstrap,service,preparation,publication,starts,coordinator,lifecycle})
}
impl<'d,'s,'r,'c,'p,'a> Decided<'d,'s,'r,'c,'p,'a>{
    pub(in crate::proxy::policy::installation) fn prepare_activation<O: code::Observation>(
        &self, code: &mut code::Recovered<'_, O>, users: &impl Fn(u32) -> Result<User>,
        retired: &impl Fn() -> Result<()>, guard: &impl Fn() -> Result<()>, global: RootDirectory,
    ) -> Result<retirement::MarkerRelease> {
        let result = (|| {
            let (decision, published) = self.witnesses(code, users, guard)?;
            let publication = published.ok_or_else(refused)?;
            let publications = self.metadata.publications;
            let ready = publications.ready;
            let identity = ready.identity();
            let data = &ready.catalog.data;
            let lease = || self.metadata.lease(code, guard);
            let preparation = ready.preparation.as_ref().ok_or_else(refused)?[1].witness();
            let (previous_jobs, _, _, _) = publications.files.as_ref().ok_or_else(refused)?
                .network_data(identity, data, preparation, &lease)?;
            let mut services = retirement::Previous::open(identity, data, previous_jobs)?;
            let pure = || self.metadata.lease(code, &|| Ok(()));
            let authority = || self.check(code, users, guard);
            let quiescent = || { retired()?; authority() };
            let write = (|| {
                quiescent()?;
                services.check(identity)?;
                let archive = services.prepare_directory(identity, &authority, &pure)?;
                let (service_records, service_marker) = services.records(identity)?;
                // A legacy activation already in progress keeps its original
                // checkpoint. A new transaction pins its actual backup files
                // while the signed code and metadata witnesses are still held.
                let root = &identity.installation;
                let present = (root.has_entry(files::release_origin::ACTIVATION)?, root.has_entry(files::release_origin::ACTIVATION_STAGE)?);
                let name = match present {
                    (true, true) => return Err(refused()), (true, false) => Some(files::release_origin::ACTIVATION),
                    (false, true) => Some(files::release_origin::ACTIVATION_STAGE), (false, false) => None,
                };
                let prior = name.map(|name| -> Result<retirement::Activation> {
                    let record = root.record_exact(name, 4096, 0o600)?;
                    let parsed = serde_json::from_slice(record.bytes())?;
                    record.check_bytes(root)?; record.close()?; Ok(parsed)
                }).transpose()?;
                // Use the retained transaction lease for individual reads and
                // fsyncs. The full decision is checked around the entire set
                // and again by the publisher before it commits the checkpoint.
                let metadata = if prior.as_ref().is_none_or(|v| v.metadata.is_some()) {
                    Some(files::release_metadata_history::Index::capture(identity, &global, self.facts.operation, &lease, &pure)?)
                } else { None };
                let code_archive = if prior.as_ref().is_none_or(|v| v.code.is_some()) {
                    Some(files::release_code_history::Index::capture(identity, self.facts.operation, &lease, &pure)?)
                } else { None };
                let layouts = if prior.as_ref().is_none_or(|v| v.layouts.is_some()) {
                    Some(files::release_layout_history::Index::capture(identity, self.facts.operation, &lease, &pure)?)
                } else { None };
                let expected = serde_json::to_vec(&retirement::Activation {
                    schema: 2, edition: crate::extension_update::EDITION.into(), operation: self.facts.operation,
                    previous: self.facts.previous, current: self.facts.current, decision, publication,
                    fence: self.facts.fence, archive, metadata, code: code_archive, layouts, service_records, service_marker, provider_marker: services.provider_witness(),
                })?;
                let check = || { authority()?; services.check(identity)?; pure() };
                let record = files::release_origin::activation(&identity.installation, &expected, &check, &pure)?;
                let checked = quiescent().and_then(|()| services.archive_receipts(identity, &record, &quiescent, &pure));
                if let Err(error) = checked { record.close()?; return Err(error); }
                Ok(record)
            })();
            let record = match write { Ok(value) => value, Err(error) => { services.close()?; return Err(error); } };
            pure()?;
            retirement::MarkerRelease::capture(identity, services, record, global, decision, publication, self.facts.fence, preparation)
        })();
        self.latch(result)
    }
    fn latch<T>(&self,result:Result<T>)->Result<T>{if result.is_err(){self.failed.set(true);}result}
    pub(in crate::proxy::policy::installation) fn open<O:code::Observation>(metadata:&'d FinalMetadata<'s,'r,'c,'p,'a>,code:&mut code::Recovered<'_,O>,users:&impl Fn(u32)->Result<User>,guard:&impl Fn()->Result<()>)->Result<Self>{
        if metadata.decision_started.replace(true){metadata.failed.set(true);return Err(refused());}
        let result=(||{
            metadata.lease(code,guard)?;let facts=reconstruct(metadata,code,guard)?;let i=metadata.publications.ready.catalog.prepared.context.identity();
            let decision=Decision::open(&i.installation,facts.clone(),&||metadata.lease(code,guard),&||metadata.lease(code,guard))?;Ok((decision,facts))
        })();let(decision,facts)=match result{Ok(value)=>value,Err(error)=>{metadata.failed.set(true);return Err(error);}};
        let value=Self{metadata,decision:Some(decision),facts,failed:Cell::new(false)};let ready=metadata.publications.ready;
        let checked=ready.catalog.prepared.context.revalidate(code,&||ready.budget(guard)).and_then(|_|value.check(code,users,guard));
        match checked{Ok(())=>Ok(value),Err(error)=>Err::<(),_>(error).and(value.close(code,users,guard)).and_then(|_|Err(refused()))}
    }
    pub(in crate::proxy::policy::installation) fn check<O:code::Observation>(&self,code:&code::Recovered<'_,O>,users:&impl Fn(u32)->Result<User>,guard:&impl Fn()->Result<()>)->Result<()>{
        if self.failed.get(){return Err(refused());}
        let result=(||{
            // All inputs are retained immutable observations. Checking their
            // actual objects preserves the reconstructed facts without nesting
            // the complete validation tree at each individual file read.
            self.metadata.check(code,users,guard)?;let ready=self.metadata.publications.ready;let i=ready.catalog.prepared.context.identity();let decision=self.decision.as_ref().ok_or_else(refused)?;
            if !decision.matches(&self.facts){return Err(refused());}decision.check(&i.installation)?;ready.original.remaining()?;ready.read.as_ref().ok_or_else(refused)?.check_deadlines()
        })();self.latch(result)
    }
    pub(in crate::proxy::policy::installation) fn witness<O:code::Observation>(&self,code:&mut code::Recovered<'_,O>,users:&impl Fn(u32)->Result<User>,guard:&impl Fn()->Result<()>)->Result<[u8;32]>{
        let result=(||{
            let ready=self.metadata.publications.ready;ready.catalog.prepared.context.revalidate(code,&||ready.budget(guard))?;self.check(code,users,guard)?;
            let value=self.decision.as_ref().ok_or_else(refused)?.witness(&ready.catalog.prepared.context.identity().installation)?;
            ready.original.remaining()?;ready.read.as_ref().ok_or_else(refused)?.check_deadlines()?;Ok(value)
        })();self.latch(result)
    }
    pub(in crate::proxy::policy::installation) fn publication_witness<O:code::Observation>(&self,code:&mut code::Recovered<'_,O>,users:&impl Fn(u32)->Result<User>,guard:&impl Fn()->Result<()>)->Result<[u8;32]>{
        let result=(||{
            let decision=self.witness(code,users,guard)?;let ready=self.metadata.publications.ready;
            let value=self.metadata.coordinator.as_ref().ok_or_else(refused)?.published_witness(ready.catalog.prepared.context.identity(),&ready.catalog.data,decision,&||self.metadata.lease(code,&||Ok(())))?;
            ready.original.remaining()?;ready.read.as_ref().ok_or_else(refused)?.check_deadlines()?;Ok(value)
        })();self.latch(result)
    }
    pub(in crate::proxy::policy::installation) fn witnesses<O:code::Observation>(&self,code:&mut code::Recovered<'_,O>,users:&impl Fn(u32)->Result<User>,guard:&impl Fn()->Result<()>)->Result<([u8;32],Option<[u8;32]>)>{
        let result=(||{
            let decision=self.witness(code,users,guard)?;let ready=self.metadata.publications.ready;let coordinator=self.metadata.coordinator.as_ref().ok_or_else(refused)?;
            let publication=if coordinator.is_published(){Some(coordinator.published_witness(ready.catalog.prepared.context.identity(),&ready.catalog.data,decision,&||self.metadata.lease(code,&||Ok(())))?)}else{None};
            ready.original.remaining()?;ready.read.as_ref().ok_or_else(refused)?.check_deadlines()?;Ok((decision,publication))
        })();self.latch(result)
    }
    pub(in crate::proxy::policy::installation) fn close<O:code::Observation>(mut self,code:&mut code::Recovered<'_,O>,users:&impl Fn(u32)->Result<User>,guard:&impl Fn()->Result<()>)->Result<()>{
        let checked=self.check(code,users,guard);let ready=self.metadata.publications.ready;let closed=self.decision.take().map(|d|d.close(&ready.catalog.prepared.context.identity().installation)).transpose().map(|_|());
        let final_check=(||{ready.catalog.prepared.context.revalidate(code,&||ready.budget(guard))?;self.metadata.check(code,users,guard)?;ready.original.remaining()?;ready.read.as_ref().ok_or_else(refused)?.check_deadlines()})();checked.and(closed).and(final_check)
    }
}

impl FinalMetadata<'_, '_, '_, '_, '_> {
    pub(in crate::proxy::policy::installation) fn finish_pending_head<O:code::Observation>(
        &mut self, code: &mut code::Recovered<'_,O>, users: &impl Fn(u32)->Result<User>,
        guard: &impl Fn()->Result<()>, retired: &impl Fn()->Result<()>,
    ) -> Result<()> {
        let mut held = Decided::open(self,code,users,guard)?;
        let witness = held.witness(code,users,guard)?;
        // Transfer the same open decision to the writer while all other
        // observations, both installation locks, and the original clocks live.
        let record = held.decision.take().ok_or_else(refused)?;
        let facts = held.facts;
        let publications = self.publications;
        let ready = publications.ready;
        let identity = ready.identity();
        let result = (|| {
            self.check(code,users,guard)?;
            let lifecycle = self.lifecycle.as_ref().ok_or_else(refused)?;
            let pure = || publications.lease(code,guard);
            let retained = || {
                pure()?;
                record.check(&identity.installation)?;
                lifecycle.check(identity,&ready.catalog.data,&pure)?;
                pure()
            };
            let admit = || {
                publications.check(code,users,guard)?;
                retired()?;
                publications.check(code,users,guard)?;
                retained()
            };
            self.coordinator.as_mut().ok_or_else(refused)?.promote_head(identity,&ready.catalog.data,&record,&facts,&retained,&pure,&admit)?;
            self.check(code,users,guard)?;
            if reconstruct(self,code,guard)? != facts || record.witness(&identity.installation)? != witness { return Err(refused()); }
            self.coordinator.as_ref().ok_or_else(refused)?.published_witness(identity,&ready.catalog.data,witness,&pure)?;
            ready.catalog.prepared.context.revalidate(code,guard)?;
            self.check(code,users,guard)
        })();
        let checked = result.and(record.close(&identity.installation)).and(guard());
        self.latch(checked)
    }
}
