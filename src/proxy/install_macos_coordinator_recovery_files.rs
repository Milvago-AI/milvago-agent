//! Reopen only the predecessor named by an existing successor plan.
use super::*;
use super::super::network_generation::{Plan,Predecessor,RetiringSelection};

impl Origin{
    fn retired_for_plan(identity:&super::super::super::Identity,plan:&Plan)->Result<Self>{
        Self::retired_for_expected(identity,plan,plan.context.clone(),&plan.pins)
    }
    fn retired_for_expected(identity:&super::super::super::Identity,plan:&Plan,expected:network_job::Context,pins:&Pins)->Result<Self>{
        let root=&identity.installation;identity.check()?;plan.validate()?;
        let seed=discovery_quota::Seed::capture(identity)?;
        let value=match &plan.predecessor{
            Predecessor::Legacy{origin,..}=>{
                let file=root.record_exact(ARCHIVE,crate::proxy::service_jobs::LIMIT,0o644)?;
                let value=Self::read_legacy(root,expected.clone(),pins,&seed,file,true)?;
                if value.key!=*origin{return Err(refused());}value
            },
            Predecessor::Generation{reference,head,..}=>{
                let selected=RetiringSelection::history(root,*reference,*head)?;
                let mut expected=expected.clone();expected.job=selected.plan().context.job;
                if selected.plan().context!=expected||serde_json::to_vec(&selected.plan().pins)?!=serde_json::to_vec(pins)?{return Err(refused());}
                selected.quota().check_seed(&seed)?;
                let file=selected.directory().record_exact(ARCHIVE,crate::proxy::service_jobs::LIMIT,0o644)?;
                selected.check_retired_archive(root,&file)?;
                let job=CoordinatorJob::new(pins)?;
                let key=generation_commitment(selected.witness(),selected.head_witness(),&file)?;
                Self{evidence:Evidence::Generation(selected),file,directory:expected.directory,context:expected,private:true,job,key}
            },
        };
        value.check_archived(root)?;identity.check()?;Ok(value)
    }
}
impl Journal{
    // The caller first retains the actual newly selected generation and checks
    // its complete plan. The old scope is independently derived from signed data.
    pub(super) fn reopen_release_published(identity:&super::super::super::Identity,global:&RootDirectory,plan:&Plan,expected:network_job::Context,pins:&Pins)->Result<Self>{
        identity.check()?;global.check()?;if global.private||expected.directory!=Node::of_file(&global.file)?{return Err(refused());}
        let root=&identity.installation;let origin=Origin::retired_for_expected(identity,plan,expected,pins)?;let scope=origin.scope(root).reopen()?;
        let fence=scope.record_exact(FENCE,4096,0o600)?;
        let stop=if scope.has_entry(STOP)?{Some(scope.record_exact(STOP,4096,0o600)?)}else{None};
        let accepted=if scope.has_entry(ACCEPTED)?{Some(scope.record_exact(ACCEPTED,4096,0o600)?)}else{None};
        let observed=Some(scope.record_exact(DONE,4096,0o600)?);let value=Self{origin,scope,fence,stop,accepted,observed};value.check_frozen_data(root)?;identity.check()?;global.check()?;Ok(value)
    }
    // Reopen the actually selected frozen original, before consulting the new
    // plan. Parsed history cannot choose an older generation or reset quota.
    pub(super) fn reopen_release_original(identity:&super::super::super::Identity,global:&RootDirectory,expected:network_job::Context,pins:&Pins)->Result<Self>{
        identity.check()?;global.check()?;let root=&identity.installation;let seed=discovery_quota::Seed::capture(identity)?;
        let origin=Origin::open(root,global,expected,pins,&seed)?;if !origin.private{return Err(refused());}
        let scope=origin.scope(root).reopen()?;let fence=scope.record_exact(FENCE,4096,0o600)?;
        let stop=if scope.has_entry(STOP)?{Some(scope.record_exact(STOP,4096,0o600)?)}else{None};
        let accepted=if scope.has_entry(ACCEPTED)?{Some(scope.record_exact(ACCEPTED,4096,0o600)?)}else{None};
        let observed=Some(scope.record_exact(DONE,4096,0o600)?);let value=Self{origin,scope,fence,stop,accepted,observed};value.check_frozen_data(root)?;identity.check()?;global.check()?;Ok(value)
    }
    pub(in crate::proxy::policy::installation) fn reopen_frozen(identity:&super::super::super::Identity,global:&RootDirectory,plan:&Plan)->Result<Self>{
        identity.check()?;global.check()?;
        if global.private||plan.context.directory!=Node::of_file(&global.file)?{return Err(refused());}
        let root=&identity.installation;let origin=Origin::retired_for_plan(identity,plan)?;
        let scope=origin.scope(root).reopen()?;
        let fence=scope.record_exact(FENCE,4096,0o600)?;
        let stop=if scope.has_entry(STOP)?{Some(scope.record_exact(STOP,4096,0o600)?)}else{None};
        let accepted=if scope.has_entry(ACCEPTED)?{Some(scope.record_exact(ACCEPTED,4096,0o600)?)}else{None};
        let observed=Some(scope.record_exact(DONE,4096,0o600)?);
        let value=Self{origin,scope,fence,stop,accepted,observed};
        value.validate_successor(identity,plan)?;global.check()?;value.check_frozen_data(root)?;Ok(value)
    }
}
