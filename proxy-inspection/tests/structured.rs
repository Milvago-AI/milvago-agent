use milvago_proxy_core::{Context, Decision, Failure, Request, Scope};
use milvago_proxy_inspection::{dlp::*, inspect_json, Error, Field, JsonData, JsonRoute, Schema, Snapshot};
use std::{collections::BTreeMap, time::{Duration, Instant}};

fn context() -> Context { Context::new([1;32],[2;32],[3;32],"uid:1000".into(),[4;32],[5;32],7,8).unwrap() }
fn contains(value: &str) -> Expr { Expr::Contains { field:"prompt".into(), value:value.into(), ignore_case:false, whole_word:false } }
fn snapshot(condition: Expr, consequence: Effect) -> Snapshot {
    snapshot_with_detectors(condition, consequence, vec![])
}
fn snapshot_with_detectors(condition: Expr, consequence: Effect, detectors: Vec<Detector>) -> Snapshot {
    let policy = Policy { schema_version:1, domain:Domain::Endpoint, inspection:true, native_inspection:true, journal:false, detectors,
        rules:vec![Rule { application:None, id:"fixture".into(), revision:1, name:"Synthetic".into(), mode:Mode::Active, priority:1,
            condition, scope:Expr::True, consequence, review:false, message:"".into() }] };
    Snapshot::new_native(context(), policy, BTreeMap::from([("channel".into(),"native".into()),("tool".into(),"synthetic".into()),
        ("provider".into(),"synthetic".into())])).unwrap()
}
fn field(name: &str, schema: Schema) -> Field { Field { name:name.into(), required:true, schema } }
fn metadata(value: &JsonData) -> bool { value.object().is_some_and(|fields| fields.iter().all(|(name, _)| ["id","count","description"].contains(&name.as_str()))) }
fn route() -> JsonRoute {
    JsonRoute::new("synthetic".into(),"ai.example.invalid".into(),"POST".into(),"/send".into(),Schema::Object(vec![
        field("prompt",Schema::Text), field("id",Schema::Protected(Box::new(Schema::Text))),
        field("data",Schema::JsonString(Box::new(Schema::CheckedJson(metadata)))),
    ])).unwrap()
}
fn request(body: &[u8]) -> Request {
    request_headers(body, "")
}
fn request_headers(body: &[u8], headers: &str) -> Request {
    let mut wire = format!("POST /send HTTP/1.1\r\nHost: ai.example.invalid\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{headers}\r\n",body.len()).into_bytes();wire.extend_from_slice(body);
    Request::parse(&Scope::new(["ai.example.invalid".into()]).unwrap(),"ai.example.invalid",wire).unwrap()
}
fn body(prompt: &str, id: &str, data: serde_json::Value) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({"prompt":prompt,"id":id,"data":serde_json::to_string(&data).unwrap()})).unwrap()
}
fn inspect(raw: &[u8], policy: &Snapshot) -> Result<milvago_proxy_inspection::Inspection, Error> {
    inspect_json(request(raw),policy,&route(),Instant::now()+Duration::from_secs(2))
}
#[test]
fn structural_text_dynamic_keys_and_decimal_values_participate_in_real_dlp() {
    for raw in [body("ordinary","restricted",serde_json::json!({})),body("ordinary","id",serde_json::json!({"description":"restricted"})),
        body("ordinary","id",serde_json::json!({"description":{"restricted":"ordinary"}}))] {
        let output = inspect(&raw,&snapshot(contains("restricted"),Effect::Block)).unwrap();
        assert_eq!(output.decision(),Decision::Block);assert!(matches!(output.into_pending().decide(&context(),Instant::now(),false),Err(Failure::Blocked)));
    }
    let raw = br#"{"prompt":"ordinary","id":"id","data":"{\"count\":27303}"}"#;
    assert_eq!(inspect(raw,&snapshot(contains("27303"),Effect::Block)).unwrap().decision(),Decision::Block);
    let raw = br#"{"prompt":"ordinary","id":"id","data":"{\"count\":2.7303e4}"}"#;
    assert!(matches!(inspect(raw,&snapshot(contains("27303"),Effect::Block)),Err(Error::Json)));
}
#[test]
fn inner_and_outer_texts_share_contextual_boolean_conditions() {
    let condition = Expr::All { children:vec![contains("alpha"),contains("beta")] };
    let raw = body("alpha","id",serde_json::json!({"description":"beta"}));
    assert_eq!(inspect(&raw,&snapshot(condition,Effect::Block)).unwrap().decision(),Decision::Block);
    let condition = Expr::All { children:vec![contains("alpha"),Expr::Not { child:Box::new(contains("beta")) }] };
    assert_eq!(inspect(&raw,&snapshot(condition,Effect::Block)).unwrap().decision(),Decision::Allow);
}
#[test]
fn replacement_cannot_rename_structural_data_or_release_its_original_bytes() {
    let effect = Effect::Replace { value:"restricted".into(),replacement:"safe".into(),ignore_case:false,whole_word:false };
    for raw in [body("ordinary","restricted",serde_json::json!({})),body("ordinary","id",serde_json::json!({"description":"restricted"}))] {
        assert!(matches!(inspect(&raw,&snapshot(contains("restricted"),effect.clone())),Err(Error::Transformation)));
    }
    let raw = body("ordinary","id",serde_json::json!({"unknown":"restricted"}));
    assert!(matches!(inspect(&raw,&snapshot(contains("restricted"),Effect::Block)),Err(Error::Json)));
}
#[test]
fn prompt_replacement_preserves_protected_data_precision_and_single_use_custody() {
    let raw = br#"{"prompt":"restricted","id":"id","data":"{\"count\":12345678901234567890,\"description\":\"ordinary\"}"}"#;
    let effect = Effect::Replace { value:"restricted".into(),replacement:"safe\n\"value".into(),ignore_case:false,whole_word:false };
    let output = inspect(raw,&snapshot(contains("restricted"),effect)).unwrap();assert!(output.transformed());
    let mut permit = output.into_pending().decide(&context(),Instant::now(),false).unwrap();let mut wire = Vec::new();
    permit.forward(&context(),Instant::now(),&mut wire).unwrap();assert_eq!(permit.forward(&context(),Instant::now(),&mut wire),Err(Failure::AlreadyUsed));
    let parsed = Request::parse(&Scope::new(["ai.example.invalid".into()]).unwrap(),"ai.example.invalid",wire).unwrap();
    let value:serde_json::Value = serde_json::from_slice(parsed.body()).unwrap();assert_eq!(value["prompt"],"safe\n\"value");
    assert_eq!(value["data"],r#"{"count":12345678901234567890,"description":"ordinary"}"#);
    assert_eq!(parsed.header("content-length"),Some(parsed.body().len().to_string().as_str()));
}

#[test]
fn numeric_aliases_cannot_change_the_occurrence_count_of_a_negated_detector() {
    let condition = Expr::Not { child:Box::new(Expr::Matches { field:"prompt".into(),detector:"literal".into(),minimum:2 }) };
    let detector = Detector { id:"literal".into(),name:"Synthetic".into(),definition:DetectorKind::Literal {
        value:"1".into(),ignore_case:false,whole_word:false,unicode:false } };
    let policy = snapshot_with_detectors(condition,Effect::Block,vec![detector]);
    let raw = br#"{"prompt":"ordinary","id":"id","data":"{\"count\":1}"}"#;
    assert_eq!(inspect(raw,&policy).unwrap().decision(),Decision::Block);
    for number in ["1e0","1.0","0.1e1","0.10e1"] {
        let raw = format!(r#"{{"prompt":"ordinary","id":"id","data":"{{\"count\":{number}}}"}}"#);
        assert!(matches!(inspect(raw.as_bytes(),&policy),Err(Error::Json)),"alias {number}");
    }
}

fn header_route() -> JsonRoute {
    route().with_inspected_headers(vec![field("x-fixture-id",Schema::Text),
        field("x-fixture-json",Schema::JsonString(Box::new(Schema::CheckedJson(metadata))))]).unwrap()
}
#[test]
fn inspected_headers_and_body_form_the_same_canonical_boolean_unit() {
    let raw = body("alpha","id",serde_json::json!({}));
    let req = request_headers(&raw,"X-Fixture-ID: ordinary\r\nX-Fixture-JSON: {\"description\":\"\\u0062eta\"}\r\n");
    let policy = snapshot(Expr::All { children:vec![contains("alpha"),contains("beta")] },Effect::Block);
    let output = inspect_json(req,&policy,&header_route(),Instant::now()+Duration::from_secs(2)).unwrap();
    assert_eq!(output.decision(),Decision::Block);
    let req = request(&raw);
    assert!(matches!(inspect_json(req,&policy,&header_route(),Instant::now()+Duration::from_secs(2)),Err(Error::Json)));
}
#[test]
fn header_transformations_refuse_the_complete_transfer_while_body_rewrites_preserve_headers() {
    let effect = Effect::Replace { value:"restricted".into(),replacement:"safe".into(),ignore_case:false,whole_word:false };
    let policy = snapshot(contains("restricted"),effect);
    for headers in ["X-Fixture-ID: restricted\r\nX-Fixture-JSON: {}\r\n",
        "X-Fixture-ID: ordinary\r\nX-Fixture-JSON: {\"description\":\"restricted\"}\r\n"] {
        let req = request_headers(&body("ordinary","id",serde_json::json!({})),headers);
        assert!(matches!(inspect_json(req,&policy,&header_route(),Instant::now()+Duration::from_secs(2)),Err(Error::Transformation)));
    }
    let req = request_headers(&body("restricted","id",serde_json::json!({})),"X-Fixture-ID: ordinary\r\nX-Fixture-JSON: {}\r\n");
    let output = inspect_json(req,&policy,&header_route(),Instant::now()+Duration::from_secs(2)).unwrap();assert!(output.transformed());
    let mut permit = output.into_pending().decide(&context(),Instant::now(),false).unwrap();let mut wire = Vec::new();
    permit.forward(&context(),Instant::now(),&mut wire).unwrap();
    let req = Request::parse(&Scope::new(["ai.example.invalid".into()]).unwrap(),"ai.example.invalid",wire).unwrap();
    assert_eq!(req.header("x-fixture-id"),Some("ordinary"));assert_eq!(req.header("x-fixture-json"),Some("{}"));
    assert_eq!(serde_json::from_slice::<serde_json::Value>(req.body()).unwrap()["prompt"],"safe");
}
