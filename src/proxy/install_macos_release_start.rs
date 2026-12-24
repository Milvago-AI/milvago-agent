//! Authenticate historical startup records without repeating bootstrap or
//! converting an old acknowledgement into current readiness.
use super::*;
// Fixed archived prefix only. Historical acknowledgements are checked as data,
// never as a fresh health response, process identity or startup permission.
pub(in crate::proxy::policy::installation) fn verify_archived(root:&RootDirectory,records:&[Record],publication:[[u8;32];2],preparation:[u8;32],facts:[u8;32],guard:&dyn Fn()->Result<()>)->Result<()>{
    guard()?;root.check()?;if !root.is_private()||records.len()>4||publication.contains(&[0;32]){return Err(refused());}
    if records.is_empty(){return Ok(());}if preparation==[0;32]||facts==[0;32]{return Err(refused());}
    let first:serde_json::Value=serde_json::from_slice(records[0].bytes())?;let boot=uuid::Uuid::parse_str(first.get("boot").and_then(serde_json::Value::as_str).ok_or_else(refused)?)?;
    if boot.is_nil()||boot==uuid::Uuid::max(){return Err(refused());}
    for(index,record)in records.iter().enumerate(){
        guard()?;record.check_bytes(root)?;let job=if index<2{Job::Agent}else{Job::Maintenance};
        if index%2==0{
            let expected=serde_json::to_vec(&Intent{schema:1,boot,job,preparation,publication})?;if record.bytes()!=expected{return Err(refused());}
        }else{
            let intent=files::release_start::original_witness(&records[index-1],index-1)?;
            if record.bytes()!=serde_json::to_vec(&Acceptance{schema:1,intent})?{
                let value:ReadinessAcceptance=serde_json::from_slice(record.bytes())?;
                if job!=Job::Agent||value.schema!=2||value.intent!=intent||value.facts!=facts||value.process==[0;32]||serde_json::to_vec(&value)?!=record.bytes(){return Err(refused());}
            }
        }
        files::release_start::original_witness(record,index)?;record.check_bytes(root)?;
    }root.check()?;guard()
}

pub(in crate::proxy::policy::installation) fn capture(identity:&Identity,publication:[[u8;32];2],lease:&dyn Fn()->Result<()>)->Result<(Vec<(usize,Record)>,[u8;32])>{
    lease()?;identity.check()?;
    if publication.iter().any(|v|*v==[0;32]){return Err(refused());}
    let root=&identity.installation;
    let names=[names(Job::Agent).0,names(Job::Agent).1,names(Job::Maintenance).0,names(Job::Maintenance).1];
    let mut count=0;let mut absent=false;
    for name in names{let present=root.has_entry(name)?;if present&&absent{return Err(refused());}if present{count+=1;}else{absent=true;}}
    let evidence=preparation::RetirementEvidence::capture(identity)?;
    let preparation=evidence.as_ref().map_or([0;32],preparation::RetirementEvidence::witness);
    let facts=evidence.as_ref().map_or([0;32],preparation::RetirementEvidence::archived_service_facts);
    let result:Result<Vec<(usize,Record)>>=(||{
        if count==0{return Ok(Vec::new());}
        if preparation==[0;32]||facts==[0;32]{return Err(refused());}
        let first=root.record_exact(names[0],4096,0o600)?;
        // Only the boot is read from the document. All other fields are
        // reconstructed from the retained authenticated installation records.
        let value:serde_json::Value=serde_json::from_slice(first.bytes())?;
        let boot=uuid::Uuid::parse_str(value.get("boot").and_then(serde_json::Value::as_str).ok_or_else(refused)?)?;
        if boot.is_nil()||boot==uuid::Uuid::max(){return Err(refused());}
        let mut records=Vec::new();
        for job in Job::ALL{
            lease()?;identity.check()?;
            let bytes=serde_json::to_vec(&Intent{schema:1,boot,job,preparation,publication})?;
            let attempt=Attempt::reopen(root,job,&bytes,facts)?;
            let index=job.index()*2;
            match attempt{
                Attempt::Fresh=>{},
                Attempt::Pending(intent)=>records.push((index,intent)),
                Attempt::Accepted(Accepted{intent,accepted})=>records.extend([(index,intent),(index+1,accepted)]),
            }
        }
        first.check_bytes(root)?;first.close()?;
        if records.len()!=count||records.iter().enumerate().any(|(n,(i,_))|n!=*i){return Err(refused());}
        for(_,r)in &records{r.check_bytes(root)?;}
        Ok(records)
    })();
    let checked=evidence.as_ref().map(|e|e.check(identity)).transpose().map(|_|());
    let closed=evidence.map(preparation::RetirementEvidence::close).transpose().map(|_|());
    let records=result?;checked.and(closed)?;identity.check()?;lease()?;Ok((records,preparation))
}
