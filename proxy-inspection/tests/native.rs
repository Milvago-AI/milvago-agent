use milvago_proxy_core::{Context,Decision,Failure,Request,Scope};
use milvago_proxy_inspection::{dlp::*,inspect_json,Error,Field,JsonRoute,Schema,Snapshot};
use std::{collections::BTreeMap,time::{Duration,Instant}};

fn context()->Context{Context::new([1;32],[2;32],[3;32],"uid:1000".into(),[4;32],[5;32],7,8).unwrap()}
fn facts()->BTreeMap<String,String>{BTreeMap::from([
    ("channel".into(),"native".into()),("tool".into(),"synthetic-tool".into()),("provider".into(),"synthetic".into()),
])}
fn rule(effect:Effect)->Rule{Rule{application:None,id:"fixture.native".into(),revision:1,name:"Synthetic rule".into(),
    mode:Mode::Active,priority:1,condition:Expr::Contains{field:"prompt".into(),value:"restricted".into(),ignore_case:false,whole_word:false},
    scope:Expr::True,consequence:effect,review:false,message:"Synthetic message".into()}}
fn policy(rules:Vec<Rule>)->Policy{Policy{schema_version:1,domain:Domain::Endpoint,inspection:true,native_inspection:true,
    journal:false,detectors:vec![],rules}}
fn snapshot(rules:Vec<Rule>)->Snapshot{Snapshot::new_native(context(),policy(rules),facts()).unwrap()}
fn replacement()->Rule{rule(Effect::Replace{value:"restricted".into(),replacement:"safe".into(),ignore_case:false,whole_word:false})}
fn raw(body:&[u8],extra:&str)->Vec<u8>{
    let mut bytes=format!("POST /send HTTP/1.1\r\nHost: ai.example.invalid\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{extra}\r\n",body.len()).into_bytes();
    bytes.extend_from_slice(body);bytes
}
fn inspect(body:&[u8],snapshot:&Snapshot,extra:&str)->Result<milvago_proxy_inspection::Inspection,Error>{
    let scope=Scope::new(["ai.example.invalid".into()]).unwrap();
    let request=Request::parse(&scope,"ai.example.invalid",raw(body,extra)).unwrap();
    let route=JsonRoute::new("synthetic".into(),"ai.example.invalid".into(),"POST".into(),"/send".into(),Schema::Object(vec![
        Field{name:"prompt".into(),required:false,schema:Schema::Text},
        Field{name:"parts".into(),required:false,schema:Schema::Array(Box::new(Schema::Text))},
    ])).unwrap();
    inspect_json(request,snapshot,&route,Instant::now()+Duration::from_secs(10))
}
fn send(inspection:milvago_proxy_inspection::Inspection)->Result<Vec<u8>,Failure>{
    let mut permit=inspection.into_pending().decide(&context(),Instant::now(),false)?;
    let mut bytes=vec![];permit.forward(&context(),Instant::now(),&mut bytes)?;Ok(bytes)
}

#[test]
fn native_snapshot_requires_both_inspection_switches_without_retention(){
    let base=policy(vec![rule(Effect::Block)]);
    assert!(!base.journal);
    assert_eq!(send(inspect(br#"{"prompt":"restricted"}"#,&snapshot(base.rules.clone()),"").unwrap()),Err(Failure::Blocked));
    for (inspection,native_inspection) in [(false,false),(false,true),(true,false)]{
        let mut candidate=base.clone();candidate.inspection=inspection;candidate.native_inspection=native_inspection;
        assert!(matches!(Snapshot::new_native(context(),candidate,facts()),Err(Error::InspectionDisabled)));
    }
}

#[test]
fn native_and_browser_snapshot_constructors_cannot_change_each_others_channel(){
    assert!(matches!(Snapshot::new(context(),policy(vec![]),facts()),Err(Error::Policy)));
    let mut browser=facts();browser.insert("channel".into(),"browser".into());browser.insert("tool".into(),"safari".into());
    assert!(Snapshot::new(context(),policy(vec![]),browser.clone()).is_ok());
    assert!(matches!(Snapshot::new_native(context(),policy(vec![]),browser),Err(Error::Policy)));
}

#[test]
fn native_facts_refuse_browser_names_malformed_tools_and_extra_claims(){
    assert!(Snapshot::new_native(context(),policy(vec![]),facts()).is_ok());
    for tool in ["chrome","chromium","edge","brave","vivaldi","arc","firefox","safari","","Synthetic","synthetic/tool","synthetic tool","é","\0","../synthetic"]{
        let mut candidate=facts();candidate.insert("tool".into(),tool.into());
        assert!(matches!(Snapshot::new_native(context(),policy(vec![]),candidate),Err(Error::Policy)));
    }
    for (key,value) in [("tool","a".repeat(65)),("provider",String::new()),("group_id","\nsynthetic".into()),("model","a".repeat(257)),("pid","123".into())]{
        let mut candidate=facts();candidate.insert(key.into(),value);
        assert!(matches!(Snapshot::new_native(context(),policy(vec![]),candidate),Err(Error::Policy)));
    }
}

#[test]
fn native_contextual_scope_evaluates_all_texts_as_one_unit(){
    let mut combined=rule(Effect::Block);
    combined.condition=Expr::All{children:["alpha","beta"].into_iter().map(|value|Expr::Contains{field:"prompt".into(),value:value.into(),ignore_case:false,whole_word:false}).collect()};
    combined.scope=Expr::All{children:vec![Expr::Eq{field:"channel".into(),value:"native".into()},Expr::Eq{field:"tool".into(),value:"synthetic-tool".into()}]};
    let snapshot=snapshot(vec![combined]);
    assert_eq!(send(inspect(br#"{"parts":["alpha","beta"]}"#,&snapshot,"").unwrap()),Err(Failure::Blocked));
    assert!(send(inspect(br#"{"parts":["alpha"]}"#,&snapshot,"").unwrap()).is_ok());
}

#[test]
fn native_request_headers_and_json_cannot_replace_adapter_facts_or_text(){
    let snapshot=snapshot(vec![rule(Effect::Block)]);
    assert_eq!(send(inspect(br#"{"prompt":"restricted"}"#,&snapshot,"X-Tool: safari\r\nX-Channel: browser\r\n").unwrap()),Err(Failure::Blocked));
    for body in [br#"{"prompt":"restricted","channel":"browser"}"#.as_slice(),br#"{"prompt":"restricted","tool":"safari"}"#,
        br#"{"prompt":{"image":"data:image/png;base64,synthetic"}}"#,br#"{"prompt":null}"#,br#"{"prompt":["restricted"]}"#]{
        assert!(matches!(inspect(body,&snapshot,""),Err(Error::Json)));
    }
}

#[test]
fn native_transformation_without_review_rebuilds_only_verified_bytes(){
    let snapshot=snapshot(vec![replacement()]);
    let output=inspect(br#"{"parts":["restricted","ordinary"]}"#,&snapshot,"").unwrap();assert!(output.transformed());
    let bytes=send(output).unwrap();
    assert!(!String::from_utf8_lossy(&bytes).contains("restricted"));
    let parsed=Request::parse(&Scope::new(["ai.example.invalid".into()]).unwrap(),"ai.example.invalid",bytes).unwrap();
    assert_eq!(parsed.body(),br#"{"parts":["safe","ordinary"]}"#);
}

#[test]
fn native_transformation_review_never_creates_a_confirmation_or_permit(){
    let mut reviewed=replacement();reviewed.review=true;
    let snapshot=snapshot(vec![reviewed]);
    assert!(matches!(inspect(br#"{"prompt":"restricted"}"#,&snapshot,""),Err(Error::ReviewUnavailable)));
}

#[test]
fn native_unmatched_or_browser_only_review_does_not_disable_other_transfers(){
    for channel in ["browser","native"]{
        let mut reviewed=replacement();reviewed.review=true;reviewed.scope=Expr::Eq{field:"channel".into(),value:channel.into()};
        let snapshot=snapshot(vec![reviewed]);
        let body=if channel=="browser"{br#"{"prompt":"restricted"}"#.as_slice()}else{br#"{"prompt":"ordinary"}"#};
        assert_eq!(send(inspect(body,&snapshot,"").unwrap()).unwrap(),raw(body,""));
    }
}

#[test]
fn native_warning_and_unknown_prevention_scope_cannot_forward(){
    let mut unknown=rule(Effect::Block);unknown.scope=Expr::Eq{field:"model".into(),value:"synthetic-model".into()};
    for candidate in [rule(Effect::Warn),unknown]{
        let snapshot=snapshot(vec![candidate]);
        let output=inspect(br#"{"prompt":"restricted"}"#,&snapshot,"").unwrap();
        assert_eq!(output.decision(),Decision::Block);assert_eq!(send(output),Err(Failure::Blocked));
    }
}

#[test]
fn native_review_snapshot_prepares_warning_without_creating_approval(){
    let snapshot=Snapshot::new_native_review(context(),policy(vec![rule(Effect::Warn)]),facts()).unwrap();
    let output=inspect(br#"{"prompt":"restricted"}"#,&snapshot,"").unwrap();
    assert_eq!(output.decision(),Decision::Confirm);assert!(!output.transformed());
    assert_eq!(output.review_preview().unwrap().texts(),["restricted"]);
    assert_eq!(send(output),Err(Failure::ConfirmationRequired));
}

#[test]
fn native_review_snapshot_binds_only_final_transformed_preview(){
    let mut reviewed=replacement();reviewed.review=true;
    let snapshot=Snapshot::new_native_review(context(),policy(vec![reviewed]),facts()).unwrap();
    let output=inspect(br#"{"parts":["restricted","ordinary"]}"#,&snapshot,"").unwrap();
    assert_eq!(output.decision(),Decision::Confirm);assert!(output.transformed());
    assert_eq!(output.review_preview().unwrap().texts(),["safe","ordinary"]);
    assert_eq!(send(output),Err(Failure::ConfirmationRequired));
}

#[test]
fn native_review_snapshot_keeps_consent_and_channel_requirements(){
    let base=policy(vec![rule(Effect::Warn)]);
    for (inspect,native) in [(false,false),(true,false),(false,true)]{
        let mut disabled=base.clone();disabled.inspection=inspect;disabled.native_inspection=native;
        assert!(matches!(Snapshot::new_native_review(context(),disabled,facts()),Err(Error::InspectionDisabled)));
    }
    for tool in ["chrome","safari","","../synthetic"]{
        let mut bad=facts();bad.insert("tool".into(),tool.into());
        assert!(matches!(Snapshot::new_native_review(context(),base.clone(),bad),Err(Error::Policy)));
    }
    let mut bad=facts();bad.insert("channel".into(),"browser".into());
    assert!(matches!(Snapshot::new_native_review(context(),base,bad),Err(Error::Policy)));
}

#[test]
fn native_review_snapshot_cannot_be_enabled_by_extra_facts_or_body_claims(){
    let policy=policy(vec![rule(Effect::Warn)]);let mut claimed=facts();claimed.insert("native_review".into(),"true".into());
    assert!(matches!(Snapshot::new_native_review(context(),policy.clone(),claimed),Err(Error::Policy)));
    let snapshot=Snapshot::new_native_review(context(),policy,facts()).unwrap();
    for body in [br#"{"prompt":"restricted","native_review":true}"#.as_slice(),br#"{"prompt":{"image":"synthetic"}}"#]{
        assert!(matches!(inspect(body,&snapshot,""),Err(Error::Json)));
    }
}

#[test]
fn native_review_snapshot_preserves_block_priority_and_original_deadline(){
    let mut blocked=rule(Effect::Block);blocked.id="block".into();
    let snapshot=Snapshot::new_native_review(context(),policy(vec![rule(Effect::Warn),blocked]),facts()).unwrap();
    assert_eq!(send(inspect(br#"{"prompt":"restricted"}"#,&snapshot,"").unwrap()),Err(Failure::Blocked));
    let scope=Scope::new(["ai.example.invalid".into()]).unwrap();
    let request=Request::parse(&scope,"ai.example.invalid",raw(br#"{"prompt":"ordinary"}"#,"")).unwrap();
    let route=JsonRoute::new("synthetic".into(),"ai.example.invalid".into(),"POST".into(),"/send".into(),Schema::Object(vec![Field{name:"prompt".into(),required:true,schema:Schema::Text}])).unwrap();
    assert!(inspect_json(request,&snapshot,&route,Instant::now()).is_err());
}
