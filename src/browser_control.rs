use crate::{Result, shadow::ShadowPolicy};
use milvago_browser_engine::dlp;
use serde_json::{Value,json};
use std::collections::{BTreeMap,BTreeSet};

// One canonical hex digit per original domain avoids repeating target pairs in
// three arrays. Unsupported broker domains retain their requirements; this is
// not availability and an inspection-only rule must never become a block.
const INSPECTION:u8=1;
const CONTROL:u8=2;
const LEGACY:u8=4;
const BROKER_UNSUPPORTED:u8=8;

/// Indices address the unchanged redacted service/domain arrays, never caller
/// input. Requirements confer neither request custody nor OS identity.
pub(super) fn safari(policy:&ShadowPolicy)->Result<Value>{
    let config=&policy.config;
    let services=config["services"].as_array().filter(|items|items.len()<=128).ok_or("browser service projection bound")?;
    let mut needs=vec![dlp::TransmissionRequirements{inspection:false,control:false};services.len()];
    if let Some(raw)=config.get("dlp"){
        let policy:dlp::Policy=serde_json::from_value(raw.clone())?;
        let signed=config["dlp_context"].as_object().ok_or("browser signed context required")?;
        let mut base=BTreeMap::new();
        for key in ["device_id","organization_id","group_id"]{
            base.insert(key.to_owned(),signed.get(key).and_then(Value::as_str).ok_or("browser signed context field")?.to_owned());
        }
        base.insert("channel".into(),"browser".into());base.insert("tool".into(),"safari".into());
        let mut queries=Vec::new();let mut indices=Vec::new();
        for (index,service) in services.iter().enumerate(){
            if service["enabled"]!=true {continue;}
            let id=service["id"].as_str().filter(|id|crate::detection::identifier(id)).ok_or("browser DLP service identity required")?;
            let mut facts=base.clone();facts.insert("provider".into(),id.into());queries.push(facts);indices.push(index);
        }
        for (index,required) in indices.into_iter().zip(dlp::requirements_for_facts(&policy,&queries).map_err(std::io::Error::other)?){
            needs[index]=required;
        }
    }
    let protection=&config["protection"];
    let keywords=protection["keywords"].as_array().is_some_and(|items|!items.is_empty());
    let blocking_keywords=keywords&&["exact","unicode","fuzzy"].iter().any(|tier|protection[*tier]=="block");
    let legacy=config["dlp_legacy_disabled"]!=true&&(protection["block_uploads"]==true||config["privacy"]["enabled"]==true||blocking_keywords);
    // Match shadow::service's first enabled exact-domain selection. Building the
    // ownership index once avoids a quadratic lookup for large domain lists.
    let mut owners=BTreeMap::new();
    for (index,service) in services.iter().enumerate().filter(|(_,s)|s["enabled"]==true){
        for domain in service["domains"].as_array().into_iter().flatten().filter_map(Value::as_str){
            owners.entry(domain).or_insert(index);
        }
    }
    let mut targets=Vec::new();let mut content_services=Vec::new();
    let mut dlp_services=Vec::new();let mut inspection_services=Vec::new();
    for (index,service) in services.iter().enumerate().filter(|(_,s)|s["enabled"]==true){
        let need=&needs[index];if !legacy&&!need.inspection&&!need.control {continue;}
        let mut seen=BTreeSet::new();let mut flags=String::new();let mut any=false;
        for domain in service["domains"].as_array().ok_or("browser service domains required")?{
            let domain=domain.as_str().ok_or("browser domain string required")?;
            let mut bits=0;
            if owners.get(domain)==Some(&index)&&seen.insert(domain){
                if need.inspection {bits|=INSPECTION;}
                if need.control {bits|=CONTROL;}
                if legacy {bits|=LEGACY;}
                // shadow::service and event_v2 accept canonical domains <=100
                // bytes; a wider catalogue entry cannot acquire broker custody.
                if !crate::domain_ok(domain)||domain.len()>100 {bits|=BROKER_UNSUPPORTED;}
                any=true;
            }
            flags.push(char::from(b"0123456789abcdef"[bits as usize]));
        }
        if any {
            targets.push(json!([index,flags]));
            if legacy||need.control {content_services.push(index);}
            if need.control {dlp_services.push(index);}
            if need.inspection {inspection_services.push(index);}
        }
    }
    let mut projection=json!({"schema":1,"tool":"safari","request_custody":false,
        "content_services":content_services,"dlp_services":dlp_services,
        "dlp_inspection_services":inspection_services,"target_flags":targets});
    // Only a build able to inspect for Safari may let the extension open a site.
    if cfg!(all(feature="safari-page-control",feature="hybrid-channel")){projection["page_control"]=json!(true);}
    Ok(projection)
}
