use super::*;
use serde_json::json;
fn fixture()->(State,Binding){
    let(state,_,_,_)=crate::proxy::policy::tests::fixture();
    let binding=Binding{schema:1,platform:"macos".into(),enrollment:Enrollment{version:1,edition:crate::extension_update::EDITION.into(),
        installation_id:"22222222-2222-4222-8222-222222222222".into(),agent_uid:1000,agent_gid:1001,device_id:state.device_id.clone(),
        origin:crate::installation_binding::origin(&state.server_url).unwrap(),organization_anchor:state.public_key.clone()}};(state,binding)
}
fn mutate(envelope:&mut crate::Envelope,change:impl FnOnce(&mut serde_json::Value)){
    let mut value=crate::proxy::policy::tests::decoded(envelope);change(&mut value);*envelope=crate::proxy::policy::tests::signed(&value);
}
#[test]fn proxy_tls_policy_export_contains_only_signed_documents_and_data_binding(){
    let(state,binding)=fixture();let bytes=export(&state,&binding).unwrap();let value:serde_json::Value=serde_json::from_slice(&bytes).unwrap();
    assert_eq!(value.as_object().unwrap().keys().map(String::as_str).collect::<std::collections::BTreeSet<_>>(),std::collections::BTreeSet::from(["schema","edition","release","installation","policy","catalogue"]));
    assert!(!bytes.windows(state.credential.len()).any(|v|v==state.credential.as_bytes()));assert_eq!(parse_request(&bytes).unwrap().policy.payload,state.shadow_policy.as_ref().unwrap().payload);
}
#[test]fn proxy_tls_policy_request_is_closed_canonical_and_bounded(){
    let(state,binding)=fixture();let bytes=export(&state,&binding).unwrap();
    for change in [b" ".as_slice(),b"{}".as_slice()]{let mut data=bytes.clone();data.extend_from_slice(change);assert!(parse_request(&data).is_err());}
    let mut value:serde_json::Value=serde_json::from_slice(&bytes).unwrap();value["approved"]=json!(true);assert!(parse_request(&serde_json::to_vec(&value).unwrap()).is_err());
    assert!(parse_request(&[]).is_err());assert!(parse_request(&vec![b' ';INPUT_LIMIT+1]).is_err());
}
#[test]fn proxy_tls_policy_binding_cannot_change_edition_release_or_installation(){
    for field in ["edition","release","installation"]{let(state,binding)=fixture();let mut value=request(&state,&binding).unwrap();match field{"edition"=>value.edition="other".into(),"release"=>value.release="0.0.0".into(),_=>value.installation="ff".repeat(32)}assert!(projection(&value,&state,&binding,false).is_err());}
}
#[test]fn proxy_tls_policy_recipient_is_checked_after_real_signature_verification(){
    let(state,binding)=fixture();let mut value=request(&state,&binding).unwrap();mutate(&mut value.policy,|v|v["config"]["dlp_context"]["device_id"]=json!("33333333-3333-4333-8333-333333333333"));assert!(projection(&value,&state,&binding,false).is_err());
}
#[test]fn proxy_tls_policy_unsigned_binary_and_corrupt_envelopes_refuse(){
    for kind in 0..4{let(state,binding)=fixture();let mut value=request(&state,&binding).unwrap();match kind{0=>value.policy.payload=STANDARD.encode(b"\x89PNG\r\n"),1=>value.catalogue.payload=STANDARD.encode(b"\x89PNG\r\n"),2=>value.policy.signature=STANDARD.encode([0;64]),_=>value.catalogue.signature=STANDARD.encode([0;64])}assert!(projection(&value,&state,&binding,false).is_err());}
}
#[test]fn proxy_tls_policy_expired_documents_can_only_supply_comparative_floors(){
    let(state,binding)=fixture();let mut value=request(&state,&binding).unwrap();mutate(&mut value.policy,|v|{v["issued_at"]=json!(milvago_browser_agent::Timestamp::now()-time::Duration::minutes(20));v["expires_at"]=json!(milvago_browser_agent::Timestamp::now()-time::Duration::minutes(10));});
    assert!(projection(&value,&state,&binding,true).is_ok());assert!(projection(&value,&state,&binding,false).is_err());
}
#[test]fn proxy_tls_policy_future_and_excess_lifetime_documents_refuse(){
    for kind in 0..3{let(state,binding)=fixture();let mut value=request(&state,&binding).unwrap();if kind==2{mutate(&mut value.catalogue,|v|v["expires_at"]=json!(milvago_browser_agent::Timestamp::now()+time::Duration::days(8)));}else{mutate(&mut value.policy,|v|{if kind==0{v["issued_at"]=json!(milvago_browser_agent::Timestamp::now()+time::Duration::minutes(2));}else{v["expires_at"]=json!(milvago_browser_agent::Timestamp::now()+time::Duration::minutes(16));}});}assert!(projection(&value,&state,&binding,false).is_err());}
}
#[test]fn proxy_tls_policy_revision_rollback_is_refused_by_existing_verifiers(){
    for policy in [false,true]{let(state,binding)=fixture();let mut value=request(&state,&binding).unwrap();mutate(if policy{&mut value.policy}else{&mut value.catalogue},|v|v["revision"]=json!(1));assert!(projection(&value,&state,&binding,false).is_err());}
}
#[test]fn proxy_tls_policy_same_revision_semantic_change_is_not_a_refresh(){
    let(state,binding)=fixture();let old=request(&state,&binding).unwrap();let(_,floor)=projection(&old,&state,&binding,false).unwrap();let mut next=request(&state,&binding).unwrap();
    mutate(&mut next.policy,|v|v["config"]["dlp"]["inspection"]=json!(false));let(_,next)=projection(&next,&state,&binding,false).unwrap();assert!(floor.admits(&next).is_err());
}
#[test]fn proxy_tls_policy_issue_time_and_same_issue_expiry_cannot_move_backwards(){
    let(state,binding)=fixture();let old=request(&state,&binding).unwrap();let(_,floor)=projection(&old,&state,&binding,false).unwrap();
    let mut next=request(&state,&binding).unwrap();mutate(&mut next.policy,|v|v["issued_at"]=json!(floor.policy_issued-time::Duration::seconds(1)));let(_,next)=projection(&next,&state,&binding,false).unwrap();assert!(floor.admits(&next).is_err());
    let mut next=request(&state,&binding).unwrap();mutate(&mut next.policy,|v|v["expires_at"]=json!(floor.policy_expires-time::Duration::seconds(1)));let(_,next)=projection(&next,&state,&binding,false).unwrap();assert!(floor.admits(&next).is_err());
}
#[test]fn proxy_tls_policy_same_content_newer_issue_is_a_valid_refresh(){
    let(state,binding)=fixture();let old=request(&state,&binding).unwrap();let(_,floor)=projection(&old,&state,&binding,false).unwrap();let mut next=request(&state,&binding).unwrap();
    mutate(&mut next.policy,|v|{v["issued_at"]=json!(floor.policy_issued+time::Duration::seconds(1));v["expires_at"]=json!(floor.policy_expires+time::Duration::seconds(1));});
    let(projected,next_floor)=projection(&next,&state,&binding,false).unwrap();floor.admits(&next_floor).unwrap();assert_eq!(projected.0.shadow_revision,state.shadow_revision);
}
#[test]fn proxy_tls_policy_projection_preserves_identity_without_copying_operational_state(){
    let(mut state,binding)=fixture();state.shadow_online=true;state.policy=state.shadow_policy.clone();
    let value=request(&state,&binding).unwrap();let(projected,_)=projection(&value,&state,&binding,false).unwrap();assert_eq!(projected.0.credential,state.credential);assert_eq!(projected.0.device_id,state.device_id);assert_eq!(projected.0.authorization_generation,state.authorization_generation);
    assert!(!projected.0.shadow_online&&projected.0.policy.is_none()&&projected.0.machine.is_none()&&projected.0.proxy_authority_floor.is_none());
}
