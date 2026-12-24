use milvago_proxy_inspection::{self as inspection,dlp,Field,Schema,JsonRoute,JsonInput};
use milvago_proxy_core::Decision;
use serde_json::json;
use std::{collections::BTreeMap,time::{Duration,Instant}};
fn policy(effect:serde_json::Value)->dlp::Policy {
    serde_json::from_value(json!({"schema_version":1,"domain":"endpoint","inspection":true,"native_inspection":true,"journal":false,"detectors":[],"rules":[{
        "id":"fixture","revision":1,"name":"Synthetic","mode":"active","priority":1,
        "condition":{"op":"contains","field":"prompt","value":"secret","ignore_case":false,"whole_word":false},"scope":{"op":"true"},"consequence":effect,"review":false,"message":""
    }]})).unwrap()
}
fn facts()->BTreeMap<String,String>{BTreeMap::from([("channel".into(),"native".into()),("tool".into(),"native-test".into()),("provider".into(),"synthetic".into())])}
fn route()->JsonRoute {
    JsonRoute::new("synthetic".into(),"ai.example.test".into(),"POST".into(),"/send".into(),Schema::Object(vec![
        Field{name:"input".into(),required:true,schema:Schema::Array(Box::new(Schema::Text))},
    ])).unwrap().with_inspected_headers(vec![Field{name:"x-synthetic-note".into(),required:false,schema:Schema::Text}]).unwrap()
}
fn run(body:&[u8],policy:&dlp::Policy,headers:&[(&str,&str)])->Result<inspection::ReadOnlyInspection,inspection::Error>{
    inspection::inspect_json_readonly(JsonInput{host:"ai.example.test",method:"POST",target:"/send",body,headers},policy,&facts(),&route(),Instant::now()+Duration::from_secs(2))
}
#[test]
fn readonly_complete_unit_blocks_and_keeps_harmless_original_bytes(){
    let policy=policy(json!({"action":"block"}));let headers=[("content-type","application/json")];
    assert_eq!(run(br#"{"input":["ordinary","secret"]}"#,&policy,&headers).unwrap().decision(),Decision::Block);
    let body=br#"{ "input" : ["ordinary"] }"#;let before=body.to_vec();let output=run(body,&policy,&headers).unwrap();
    assert_eq!(output.decision(),Decision::Allow);assert_eq!(output.action(),"observe");assert_eq!(body.as_slice(),before.as_slice());
}
#[test]
fn readonly_unit_preserves_cross_value_boolean_semantics(){
    let contains=|value|json!({"op":"contains","field":"prompt","value":value,"ignore_case":false,"whole_word":false});
    let mut policy=policy(json!({"action":"block"}));let headers=[("content-type","application/json")];let body=br#"{"input":["alpha","beta"]}"#;
    policy.rules[0].condition=serde_json::from_value(json!({"op":"all","children":[contains("alpha"),contains("beta")]})).unwrap();
    assert_eq!(run(body,&policy,&headers).unwrap().decision(),Decision::Block);
    for op in ["one","not"] {
        policy.rules[0].condition=serde_json::from_value(if op=="not"{json!({"op":"all","children":[contains("alpha"),{"op":"not","child":contains("beta")} ]})}else{json!({"op":"one","children":[contains("alpha"),contains("beta")]})}).unwrap();
        assert_eq!(run(body,&policy,&headers).unwrap().decision(),Decision::Allow);
    }
}
#[test]
fn readonly_transform_and_confirmation_never_allow_the_original(){
    let body=br#"{"input":["secret"]}"#;let before=body.to_vec();let headers=[("content-type","application/json")];
    let mut policy=policy(json!({"action":"replace","value":"secret","replacement":"safe","ignore_case":false,"whole_word":false}));
    for review in [false,true] {
        policy.rules[0].review=review;let result=run(body,&policy,&headers).unwrap();
        assert_eq!(result.decision(),Decision::Block);assert_eq!(body.as_slice(),before.as_slice());
        assert!(result.into_decisions().iter().all(|item|item.outcome!="prepared"));
    }
}
#[test]
fn readonly_schema_and_selected_headers_close_uninspected_variants(){
    let policy=policy(json!({"action":"block"}));
    assert_eq!(run(br#"{"input":["ordinary"]}"#,&policy,&[("content-type","application/json"),("x-synthetic-note","secret")]).unwrap().decision(),Decision::Block);
    for body in [br#"{"input":[{"image":"secret"}]}"#.as_slice(),br#"{"input":["ordinary"],"extra":"secret"}"#,br#"{"input":["ordinary"],"input":["secret"]}"#] {
        assert!(run(body,&policy,&[("content-type","application/json")]).is_err());
    }
    for headers in [vec![("content-type","application/json"),("content-encoding","identity")],vec![("content-type","application/json"),("x-synthetic-note","a"),("X-Synthetic-Note","b")],vec![("content-type","application/json"),("x-synthetic-note","bad\r\nvalue")]] {
        assert!(run(br#"{"input":["ordinary"]}"#,&policy,&headers).is_err());
    }
}
#[test]
fn readonly_consent_route_facts_and_original_deadline_remain_required(){
    let mut policy=policy(json!({"action":"block"}));let headers=[("content-type","application/json")];let body=br#"{"input":["ordinary"]}"#;
    for permission in [0,1] {
        if permission==0{policy.inspection=false;}else{policy.native_inspection=false;}
        assert!(matches!(run(body,&policy,&headers),Err(inspection::Error::InspectionDisabled)));
        policy.inspection=true;policy.native_inspection=true;
    }
    let input=||JsonInput{host:"ai.example.test",method:"POST",target:"/send",body,headers:&headers};
    assert!(inspection::inspect_json_readonly(input(),&policy,&facts(),&route(),Instant::now()).is_err());
    let mut wrong=facts();wrong.insert("provider".into(),"other".into());
    assert!(matches!(inspection::inspect_json_readonly(input(),&policy,&wrong,&route(),Instant::now()+Duration::from_secs(2)),Err(inspection::Error::Route)));
    assert!(matches!(inspection::inspect_json_readonly(JsonInput{target:"/other",..input()},&policy,&facts(),&route(),Instant::now()+Duration::from_secs(2)),Err(inspection::Error::Route)));
    for field in ["channel","tool"] {
        let mut wrong=facts();wrong.remove(field);
        assert!(matches!(inspection::inspect_json_readonly(input(),&policy,&wrong,&route(),Instant::now()+Duration::from_secs(2)),Err(inspection::Error::Policy)));
    }
}
