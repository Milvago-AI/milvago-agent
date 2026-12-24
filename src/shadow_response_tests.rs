use crate::shadow::{ShadowPolicy,browser_event};
use milvago_browser_agent::Timestamp;
use serde_json::{Value,json};

fn policy(version:u32,dlp:bool,legacy_disabled:bool)->ShadowPolicy{
    let now=Timestamp::now();
    let mut config=json!({"collection":{"enabled":true,"store_content":true},
        "services":[{"id":"chatgpt","domains":["chatgpt.com"],"enabled":true,"mode":"observe"}],
        "protection":{"keywords":[],"block_uploads":false},
        "privacy":{"enabled":true,"review":false,"types":["email"],"custom_rules":[]},
        "classification":{"browser":["email"]}});
    if dlp{config["dlp_legacy_disabled"]=json!(legacy_disabled);config["dlp"]=json!({"schema_version":1,"domain":"endpoint","inspection":true,"native_inspection":false,"journal":true,"detectors":[],"rules":[{
        "id":"fixture","revision":1,"name":"Synthetic replace","mode":"active","priority":1,"condition":{"op":"true"},"scope":{"op":"true"},
        "consequence":{"action":"replace","value":"fixture-secret","replacement":"fixture-redacted","ignore_case":false,"whole_word":false},"review":false,"message":""}]});}
    ShadowPolicy{version,revision:7,issued_at:now,expires_at:now+time::Duration::minutes(10),capabilities:vec![],config}
}
fn event(kind:&str,text:Value)->Value{
    let mut v=json!({"kind":kind,"provider":"chatgpt.com","source":"browser","tool":"chrome","action":"observed","characters":20,"labels":[]});
    v[if kind=="prompt"{"prompt"}else{"response"}]=text;v
}

#[test]fn browser_response_v4_text_is_not_evaluated_as_prompt_but_prompt_still_is(){
    let p=policy(4,true,true);let text="fixture-secret qa@example.test";
    let response=browser_event(&p,1,event("response",json!(text))).unwrap();
    assert_eq!(response.response.as_deref(),Some(text));assert!(response.dlp.is_none());assert_eq!(response.action,"observed");
    let prompt=browser_event(&p,1,event("prompt",json!(text))).unwrap();
    assert_eq!(prompt.prompt.as_deref(),Some("fixture-redacted qa@example.test"));
}
#[test]fn browser_response_dlp_failure_does_not_refuse_assistant_collection(){
    let mut p=policy(4,true,true);p.config["dlp"]=json!({"image":"synthetic-invalid-DLP-policy"});
    let response=browser_event(&p,1,event("response",json!("fixture-secret"))).unwrap();
    assert_eq!(response.response.as_deref(),Some("fixture-secret"));assert!(response.dlp.is_none());
    assert!(browser_event(&p,1,event("prompt",json!("fixture-secret"))).is_err());
}
#[test]fn browser_response_legacy_v2_and_v3_storage_privacy_remains_enabled(){
    for version in [2,3]{
        let p=policy(version,false,false);let response=browser_event(&p,1,event("response",json!("qa@example.test"))).unwrap();
        assert_eq!(response.response.as_deref(),Some("[EMAIL]"));assert!(response.labels.contains(&"email".to_string()));assert!(response.dlp.is_none());
    }
}
#[test]fn browser_response_v4_explicit_legacy_privacy_does_not_run_canonical_dlp(){
    let p=policy(4,true,false);let response=browser_event(&p,1,event("response",json!("fixture-secret qa@example.test"))).unwrap();
    assert_eq!(response.response.as_deref(),Some("fixture-secret [EMAIL]"));assert!(response.dlp.is_none());
}
#[test]fn browser_response_consent_type_and_reserved_trace_validation_are_preserved(){
    let mut p=policy(4,true,true);p.config["collection"]["store_content"]=json!(false);
    let response=browser_event(&p,1,event("response",json!("fixture-secret"))).unwrap();assert!(response.response.is_none());
    assert!(browser_event(&p,1,event("response",json!({"image":"synthetic"}))).is_err());
    let mut forged=event("response",json!("fixture-secret"));forged["dlp"]=json!(null);assert!(browser_event(&p,1,forged).is_err());
    p.config["collection"]["enabled"]=json!(false);assert!(browser_event(&p,1,event("response",json!("fixture-secret"))).is_err());
}
