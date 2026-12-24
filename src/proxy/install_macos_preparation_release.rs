//! The retained update can rebind preparation data only from an actual current
//! service observation. The resulting records still confer no activation.
use super::*;
use preflight::release::bound::Observation;

pub(in crate::proxy::policy::installation) fn intent_data(identity:&Identity,observation:&Observation,lease:&dyn Fn()->Result<()>)->Result<Vec<u8>>{
    let check=||{lease()?;observation.check(identity,&||lease())};check()?;
    let value=intent_data_for(identity,observation.facts(identity,&||lease())?,observation.native_hosts(),identity.runtime_binding.release_commitment(),&check)?;
    check()?;Ok(value)
}
fn intent_data_for(identity:&Identity,facts:&crate::proxy::service_check::Facts,hosts:&[String],release:[u8;32],check:&dyn Fn()->Result<()>)->Result<Vec<u8>>{
    check()?;let anchor=Anchor::capture_identity(identity)?;
    let result:Result<Vec<u8>>=(||{
        let installation=facts.installation.iter().map(|b|format!("{b:02x}")).collect::<String>();
        let upstreams=if hosts.is_empty(){None}else{
            let root=files::tls::child(&identity.installation,"tls-upstream",true)?;
            let read=Upstreams::read(root.directory(),&installation).map_err(|_|refused());let closed=root.close();let value=read?;closed?;Some(value.commitment())
        };
        let bytes=serde_json::to_vec(&Intent{schema:SCHEMA,kind:KIND.into(),installation,release,
            source:tls_issue::source_stamp(identity,anchor.private.bytes()),policy:facts.policy,catalogue:facts.catalogue,native_hosts:hosts.to_vec(),upstreams})?;
        anchor.check(identity)?;check()?;Ok(bytes)
    })();let closed=anchor.close();let bytes=result?;closed?;check()?;Ok(bytes)
}

pub(in crate::proxy::policy::installation) fn complete_data(identity:&Identity,observation:&Observation,intent:&Record,lease:&dyn Fn()->Result<()>)->Result<Vec<u8>>{
    let check=||{lease()?;observation.check(identity,&||lease())};check()?;intent.check_bytes(&identity.installation)?;
    if intent.bytes()!=intent_data(identity,observation,lease)?{return Err(refused());}
    let value=complete_data_for(identity,observation.facts(identity,&||lease())?,intent,&|a,b|components::verify_record_data(identity,a,b,&||lease()),&check)?;
    check()?;Ok(value)
}
fn complete_data_for(identity:&Identity,facts:&crate::proxy::service_check::Facts,intent:&Record,components_check:&dyn Fn(&Record,&Record)->Result<()>,check:&dyn Fn()->Result<()>)->Result<Vec<u8>>{
    check()?;intent.check_bytes(&identity.installation)?;let value:Intent=serde_json::from_slice(intent.bytes())?;
    let anchor=Anchor::capture_identity(identity)?;
    let handoff=files::reopen_handoff(&identity.public,&identity.installation,handoff_stamp(identity,&anchor),identity.account.uid,identity.account.gid)?;
    let maintenance=tls_maintenance::reopen(identity,&anchor)?;
    let components=[identity.installation.record_exact(files::components::INTENT,16384,0o600)?,identity.installation.record_exact(files::components::COMPLETE,16384,0o600)?];
    let tls=if value.native_hosts.is_empty(){None}else{Some(TlsEvidence::capture_data(identity,&value)?)};
    let result:Result<Vec<u8>>=(||{
        components_check(&components[0],&components[1])?;
        handoff.check(&identity.public,&identity.installation)?;maintenance.check(&identity.public,&identity.installation)?;
        if let Some(tls)=&tls{tls.check_data(identity)?;}check()?;
        let bytes=serde_json::to_vec(&Completion{schema:SCHEMA,kind:KIND.into(),intent:intent.preparation_intent_witness()?,
            anchor:[&anchor.private,&anchor.public].map(Record::witness),handoff:handoff.witnesses(),maintenance:maintenance.witnesses(),
            tls:tls.as_ref().map(TlsEvidence::witnesses),components:components.each_ref().map(Record::witness),service:facts.commitment()?})?;
        intent.check_bytes(&identity.installation)?;check()?;Ok(bytes)
    })();
    let a=tls.map(TlsEvidence::close).transpose().map(|_|());let b=components.into_iter().map(Record::close).fold(Ok(()),|closed,result|closed.and(result));
    let c=maintenance.close();let d=handoff.close();let e=anchor.close();let bytes=result?;a.and(b).and(c).and(d).and(e)?;check()?;Ok(bytes)
}
pub(in crate::proxy::policy::installation) fn prospective_intent_data<O:release_parent::code::Observation>(identity:&Identity,future:&runtime::ProspectiveRuntime<'_>,service:&release_parent::metadata::ParentService<'_>,view:&release_parent::View,code:&release_parent::code::Retained<'_,O>,guard:&impl Fn()->Result<()>)->Result<Vec<u8>>{
    let check=||{guard()?;service.check(identity,view,code,guard)};check()?;
    let(previous,current)=future.release_pair()?;let facts=service.facts(identity,view,code,guard)?;
    if future.bytes()!=view.expected_runtime()?||previous!=identity.runtime_binding.release_commitment()||facts.runtime!=crate::proxy::service_check::public_digest(future.bytes()){return Err(refused());}
    let bytes=intent_data_for(identity,facts,service.native_hosts(identity,view,code,guard)?,current,&check)?;check()?;Ok(bytes)
}
// Pure expected bytes only. The parent observer supplies its already verified
// prospective component guard; this function grants no observation or authority.
pub(in crate::proxy::policy::installation) fn prospective_complete_data<O:release_parent::code::Observation>(identity:&Identity,future:&runtime::ProspectiveRuntime<'_>,service:&release_parent::metadata::ParentService<'_>,view:&release_parent::View,code:&release_parent::code::Retained<'_,O>,intent:&Record,guard:&impl Fn()->Result<()>)->Result<Vec<u8>>{
    let check=||{guard()?;service.check(identity,view,code,guard)};check()?;intent.check_bytes(&identity.installation)?;
    if intent.bytes()!=prospective_intent_data(identity,future,service,view,code,guard)?{return Err(refused());}
    let bytes=complete_data_for(identity,service.facts(identity,view,code,guard)?,intent,&|a,b|{a.check_bytes(&identity.installation)?;b.check_bytes(&identity.installation)?;check()},&check)?;check()?;Ok(bytes)
}

pub(in crate::proxy::policy::installation) fn verify_data(identity:&Identity,observation:&Observation,intent:&Record,complete:&Record,lease:&dyn Fn()->Result<()>)->Result<()>{
    let lease=||lease();intent.check_bytes(&identity.installation)?;complete.check_bytes(&identity.installation)?;
    if complete.bytes()!=complete_data(identity,observation,intent,&lease)?{return Err(refused());}
    intent.check_bytes(&identity.installation)?;complete.check_bytes(&identity.installation)?;observation.check(identity,&lease)
}
