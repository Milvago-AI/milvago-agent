use milvago_proxy_core::{Context, Failure, Request, Scope};
use milvago_proxy_inspection::{dlp::*, inspect_json, Error, Field, JsonRoute, Schema, Snapshot};
use std::{collections::BTreeMap, time::{Duration, Instant}};

fn context(seed: u8) -> Context {
    Context::new([seed; 32], [2; 32], [3; 32], "uid:1000".into(), [4; 32], [5; 32], 7, 8).unwrap()
}
fn policy(rules: Vec<Rule>) -> Policy {
    Policy { schema_version: 1, domain: Domain::Endpoint, inspection: true, native_inspection: false,
        journal: false, detectors: vec![], rules }
}
fn rule(effect: Effect) -> Rule {
    Rule { application: None, id: "fixture.rule".into(), revision: 1, name: "Synthetic rule".into(),
        mode: Mode::Active, priority: 1, condition: contains("restricted"), scope: Expr::True,
        consequence: effect, review: false, message: "Synthetic confirmation".into() }
}
fn contains(value: &str) -> Expr {
    Expr::Contains { field: "prompt".into(), value: value.into(), ignore_case: false, whole_word: false }
}
fn facts() -> BTreeMap<String, String> {
    BTreeMap::from([("channel".into(), "browser".into()), ("tool".into(), "safari".into()), ("provider".into(), "synthetic".into())])
}
fn snapshot(rules: Vec<Rule>) -> Snapshot { Snapshot::new(context(1), policy(rules), facts()).unwrap() }
fn field(name: &str, schema: Schema, required: bool) -> Field { Field { name: name.into(), schema, required } }
fn schema() -> Schema {
    Schema::Object(vec![field("prompt", Schema::Text, false),
        field("messages", Schema::Array(Box::new(Schema::Object(vec![field("text", Schema::Text, true)]))), false),
        field("model", Schema::Choice(vec!["synthetic-v1".into()]), false), field("number", Schema::Number, false),
        field("stream", Schema::Boolean, false), field("empty", Schema::Null, false)])
}
fn route() -> JsonRoute { JsonRoute::new("synthetic".into(), "ai.example.invalid".into(), "POST".into(), "/send".into(), schema()).unwrap() }
fn raw(body: &[u8], headers: &str) -> Vec<u8> {
    let mut wire = format!("POST /send HTTP/1.1\r\nHost: ai.example.invalid\r\nContent-Length: {}\r\n{headers}\r\n", body.len()).into_bytes();
    wire.extend_from_slice(body); wire
}
fn request(body: &[u8], headers: &str) -> Request {
    Request::parse(&Scope::new(["ai.example.invalid".into()]).unwrap(), "ai.example.invalid", raw(body, headers)).unwrap()
}
fn end() -> Instant { Instant::now() + Duration::from_secs(10) }
fn inspect(body: &[u8], snapshot: &Snapshot) -> Result<milvago_proxy_inspection::Inspection, Error> {
    inspect_json(request(body, "Content-Type: application/json\r\n"), snapshot, &route(), end())
}
fn send(inspection: milvago_proxy_inspection::Inspection, confirmed: bool) -> Result<Vec<u8>, Failure> {
    let mut permit = inspection.into_pending().decide(&context(1), Instant::now(), confirmed)?;
    let mut bytes = Vec::new(); permit.forward(&context(1), Instant::now(), &mut bytes)?; Ok(bytes)
}

#[test]
fn allowed_json_is_forwarded_byte_for_byte() {
    let body = br#"{ "prompt": "ordinary", "number": 12345678901234567890 }"#;
    let inspection = inspect(body, &snapshot(vec![rule(Effect::Block)])).unwrap();
    assert!(!inspection.transformed());
    assert!(inspection.decisions().is_empty());
    assert_eq!(send(inspection, false).unwrap(), raw(body, "Content-Type: application/json\r\n"));
}

#[test]
fn block_uses_the_real_engine_and_never_produces_a_permit() {
    let inspection = inspect(br#"{"prompt":"restricted"}"#, &snapshot(vec![rule(Effect::Block)])).unwrap();
    assert_eq!(inspection.decisions()[0].rule_id, "fixture.rule");
    assert_eq!(inspection.decisions()[0].outcome, "blocked");
    assert_eq!(send(inspection, true), Err(Failure::Blocked));
}

#[test]
fn contextual_rules_see_all_text_values_as_one_unit() {
    let mut combined = rule(Effect::Block);
    combined.condition = Expr::All { children: vec![contains("alpha"), contains("beta")] };
    let s = snapshot(vec![combined]);
    assert_eq!(send(inspect(br#"{"messages":[{"text":"alpha"},{"text":"beta"}]}"#, &s).unwrap(), false), Err(Failure::Blocked));
    assert!(send(inspect(br#"{"messages":[{"text":"alpha"}]}"#, &s).unwrap(), false).is_ok());
    let mut contextual = rule(Effect::Block);
    contextual.condition = Expr::All { children: vec![contains("alpha"), Expr::Not { child: Box::new(contains("beta")) }] };
    let s = snapshot(vec![contextual]);
    assert!(send(inspect(br#"{"messages":[{"text":"alpha"},{"text":"beta"}]}"#, &s).unwrap(), false).is_ok());
}

#[test]
fn warning_requires_confirmation_for_the_exact_transfer() {
    let s = snapshot(vec![rule(Effect::Warn)]);
    let body = br#"{"prompt":"restricted"}"#;
    assert_eq!(send(inspect(body, &s).unwrap(), false), Err(Failure::ConfirmationRequired));
    let mut permit = inspect(body, &s).unwrap().into_pending().decide(&context(1), Instant::now(), true).unwrap();
    let mut out = Vec::new(); permit.forward(&context(1), Instant::now(), &mut out).unwrap();
    assert_eq!(out, raw(body, "Content-Type: application/json\r\n"));
    assert_eq!(permit.forward(&context(1), Instant::now(), &mut out), Err(Failure::AlreadyUsed));
}

#[test]
fn replacement_reframes_the_final_body_without_rounding_numbers_or_touching_metadata() {
    let s = snapshot(vec![rule(Effect::Replace { value: "restricted".into(), replacement: "safe\n\"value".into(), ignore_case: false, whole_word: false })]);
    let body = br#"{"prompt":"restricted","number":1.2345678901234567890123456789e300,"model":"synthetic-v1","stream":true,"empty":null}"#;
    let inspection = inspect(body, &s).unwrap(); assert!(inspection.transformed());
    let out = send(inspection, false).unwrap();
    let req = Request::parse(&Scope::new(["ai.example.invalid".into()]).unwrap(), "ai.example.invalid", out).unwrap();
    assert_eq!(req.header("content-length"), Some(req.body().len().to_string().as_str()));
    assert_eq!(req.body(), br#"{"prompt":"safe\n\"value","number":1.2345678901234567890123456789e300,"model":"synthetic-v1","stream":true,"empty":null}"#);
}

#[test]
fn masks_use_the_engines_final_marker_aware_verification() {
    let mut p = policy(vec![rule(Effect::Mask { detector: "sensitive".into(), label: "restricted".into() })]);
    p.detectors.push(Detector { id: "sensitive".into(), name: "Synthetic literal".into(), definition: DetectorKind::Literal { value: "restricted".into(), ignore_case: false, whole_word: false, unicode: false } });
    let s = Snapshot::new(context(1), p, facts()).unwrap();
    let out = send(inspect(br#"{"prompt":"restricted"}"#, &s).unwrap(), false).unwrap();
    assert!(out.ends_with(br#"{"prompt":"[restricted]"}"#));
    assert!(!String::from_utf8(out).unwrap().contains("[[restricted]]"));
}

#[test]
fn transformation_review_cannot_release_the_original_text() {
    let mut r = rule(Effect::Replace { value: "restricted".into(), replacement: "safe".into(), ignore_case: false, whole_word: false }); r.review = true;
    let s = snapshot(vec![r]); let body = br#"{"prompt":"restricted"}"#;
    assert_eq!(send(inspect(body, &s).unwrap(), false), Err(Failure::ConfirmationRequired));
    assert!(send(inspect(body, &s).unwrap(), true).unwrap().ends_with(br#"{"prompt":"safe"}"#));
}

#[test]
fn a_later_block_overrides_warning_and_transformation() {
    let mut block = rule(Effect::Block); block.id = "fixture.block".into(); block.priority = 9;
    let s = snapshot(vec![rule(Effect::Warn), block]);
    assert_eq!(send(inspect(br#"{"prompt":"restricted"}"#, &s).unwrap(), true), Err(Failure::Blocked));
}

#[test]
fn decoded_duplicate_keys_are_rejected_at_every_level() {
    for body in [br#"{"prompt":"safe","prompt":"restricted"}"#.as_slice(),
        br#"{"prompt":"safe","\u0070rompt":"restricted"}"#,
        br#"{"messages":[{"text":"safe","text":"restricted"}]}"#] {
        assert!(matches!(inspect(body, &snapshot(vec![])), Err(Error::Json)));
    }
}

#[test]
fn images_objects_null_and_arrays_cannot_substitute_for_text() {
    for value in ["null", "true", "42", "[]", "{}", r#"{"image":"data:image/png;base64,synthetic"}"#] {
        assert!(matches!(inspect(format!("{{\"prompt\":{value}}}").as_bytes(), &snapshot(vec![])), Err(Error::Json)));
    }
    for body in [br#"{"prompt":"safe","extra":"restricted"}"#.as_slice(), br#"{"model":"only-metadata"}"#, br#"{"prompt":"safe"}{}"#, b"{\"prompt\":\"\xff\"}"] {
        assert!(matches!(inspect(body, &snapshot(vec![])), Err(Error::Json)));
    }
}

#[test]
fn compressed_partial_and_non_json_bodies_never_get_approved() {
    let s = snapshot(vec![]); let body = br#"{"prompt":"safe"}"#;
    for headers in ["", "Content-Type: image/png\r\n", "Content-Type: text/plain\r\n", "Content-Type: application/json; charset=iso-8859-1\r\n", "Content-Type: application/json\r\nContent-Encoding: gzip\r\n", "Content-Type: application/json\r\nContent-Range: bytes 0-1/8\r\n"] {
        assert!(inspect_json(request(body, headers), &s, &route(), end()).is_err());
    }
}

#[test]
fn route_matching_never_accepts_a_query_suffix_different_host_or_method() {
    let s = snapshot(vec![]);
    for (host, method, target) in [("other.example.invalid", "POST", "/send"), ("ai.example.invalid", "PUT", "/send"), ("ai.example.invalid", "POST", "/send?q=1")] {
        let bytes = format!("{method} {target} HTTP/1.1\r\nHost: {host}\r\n\r\n").into_bytes();
        let req = Request::parse(&Scope::new([host.into()]).unwrap(), host, bytes).unwrap();
        assert!(matches!(inspect_json(req, &s, &route(), end()), Err(Error::Route)));
    }
}

#[test]
fn identity_facts_are_not_accepted_from_the_body_or_an_untrusted_channel() {
    assert!(matches!(inspect(br#"{"prompt":"safe","device_id":"forged"}"#, &snapshot(vec![])), Err(Error::Json)));
    for (key, value) in [("channel", "native"), ("tool", "claimed-browser"), ("provider", ""), ("organization_id", "bad\nidentity")] {
        let mut f = facts(); f.insert(key.into(), value.into());
        assert!(Snapshot::new(context(1), policy(vec![]), f).is_err());
    }
}

#[test]
fn disabled_or_invalid_policy_never_starts_inspection() {
    let mut p = policy(vec![]); p.inspection = false;
    assert!(matches!(Snapshot::new(context(1), p, facts()), Err(Error::InspectionDisabled)));
    let mut p = policy(vec![]); p.schema_version = 99;
    assert!(matches!(Snapshot::new(context(1), p, facts()), Err(Error::Policy)));
}

#[test]
fn changed_authority_and_expiry_prevent_final_writing() {
    let s = snapshot(vec![]);
    let req = request(br#"{"prompt":"safe"}"#, "Content-Type: application/json\r\n");
    assert!(matches!(inspect_json(req, &s, &route(), Instant::now()), Err(Error::Custody(Failure::Expired))));
    let mut permit = inspect(br#"{"prompt":"safe"}"#, &s).unwrap().into_pending().decide(&context(1), Instant::now(), false).unwrap();
    let mut out = Vec::new();
    assert_eq!(permit.forward(&context(9), Instant::now(), &mut out), Err(Failure::ContextChanged));
    assert!(out.is_empty());
    assert_eq!(permit.forward(&context(1), Instant::now(), &mut out), Err(Failure::AlreadyUsed));
}

#[test]
fn integrity_headers_close_transformations_instead_of_being_silently_removed() {
    let s = snapshot(vec![rule(Effect::Replace { value: "restricted".into(), replacement: "safe".into(), ignore_case: false, whole_word: false })]);
    for name in ["Digest", "Content-MD5", "Signature", "Signature-Input", "Content-Digest", "Repr-Digest"] {
        let headers = format!("Content-Type: application/json\r\n{name}: synthetic\r\n");
        assert!(matches!(inspect_json(request(br#"{"prompt":"restricted"}"#, &headers), &s, &route(), end()), Err(Error::Transformation)));
        assert!(inspect_json(request(br#"{"prompt":"ordinary"}"#, &headers), &s, &route(), end()).is_ok());
    }
}

#[test]
fn simulation_keeps_the_original_request_unchanged() {
    let mut r = rule(Effect::Block); r.mode = Mode::Simulation;
    let s = snapshot(vec![r]); let body = br#"{"prompt":"restricted"}"#;
    let inspected = inspect(body, &s).unwrap(); assert_eq!(inspected.decisions()[0].outcome, "simulated");
    assert_eq!(send(inspected, false).unwrap(), raw(body, "Content-Type: application/json\r\n"));
}

#[test]
fn large_units_are_not_approved_as_independent_small_fragments() {
    let text = "x".repeat(48 * 1024);
    let body = serde_json::to_vec(&serde_json::json!({"messages":[{"text":text},{"text":"restricted"}]})).unwrap();
    assert_eq!(send(inspect(&body, &snapshot(vec![rule(Effect::Block)])).unwrap(), false), Err(Failure::Blocked));
    let items = (0..2049).map(|_| serde_json::json!({"text":""})).collect::<Vec<_>>();
    let body = serde_json::to_vec(&serde_json::json!({"messages":items})).unwrap();
    assert!(matches!(inspect(&body, &snapshot(vec![])), Err(Error::Json)));
}

#[test]
fn malformed_route_schemas_are_rejected_before_decoding() {
    let invalid = Schema::Object(vec![field("prompt", Schema::Text, true), field("prompt", Schema::Text, false)]);
    assert!(JsonRoute::new("synthetic".into(), "ai.example.invalid".into(), "POST".into(), "/send".into(), invalid).is_err());
    let mut deep = Schema::Text; for _ in 0..18 { deep = Schema::Array(Box::new(deep)); }
    assert!(JsonRoute::new("synthetic".into(), "ai.example.invalid".into(), "POST".into(), "/send".into(), deep).is_err());
    assert!(JsonRoute::new("synthetic".into(), "ai.example.invalid".into(), "POST".into(), "/send\r\nInjected: yes".into(), schema()).is_err());
}

#[test]
fn protocol_metadata_cannot_become_an_uninspected_text_channel() {
    let s = snapshot(vec![rule(Effect::Block)]);
    for value in ["restricted", "synthetic-v1.restricted", "SYNTHETIC-V1"] {
        let body = serde_json::to_vec(&serde_json::json!({"prompt":"ordinary","model":value})).unwrap();
        assert!(matches!(inspect(&body, &s), Err(Error::Json)));
    }
    assert!(inspect(br#"{"prompt":"ordinary","model":"synthetic-v1"}"#, &s).is_ok());
}

#[test]
fn route_provider_cannot_be_evaluated_under_another_providers_facts() {
    let mut supplied = facts(); supplied.insert("provider".into(), "other".into());
    let s = Snapshot::new(context(1), policy(vec![rule(Effect::Block)]), supplied).unwrap();
    assert!(matches!(inspect(br#"{"prompt":"restricted"}"#, &s), Err(Error::Route)));
}

#[test]
fn private_review_preview_contains_all_final_texts_and_the_exact_route_host(){
    let s=snapshot(vec![rule(Effect::Warn)]);
    let body=br#"{"prompt":"restricted\n\"<tag>\"","messages":[{"text":"second"},{"text":"\u00e9\u0000"}],"model":"synthetic-v1"}"#;
    let inspection=inspect(body,&s).unwrap();let preview=inspection.review_preview().unwrap();
    assert_eq!(preview.host(),"ai.example.invalid");assert_eq!(preview.texts(),["restricted\n\"<tag>\"","second","é\0"]);
    assert_eq!(inspection.reason(),"Synthetic confirmation");assert!(!inspection.transformed());
    assert!(send(inspection,false).is_err());
}

#[test]
fn private_review_preview_matches_reencoded_transformed_bytes_without_original_text(){
    let mut r=rule(Effect::Replace{value:"restricted".into(),replacement:"safe\n\"value".into(),ignore_case:false,whole_word:false});r.review=true;
    let inspection=inspect(br#"{"messages":[{"text":"restricted"},{"text":"ordinary"}]}"#,&snapshot(vec![r])).unwrap();
    assert!(inspection.transformed());let preview=inspection.review_preview().unwrap();assert_eq!(preview.texts(),["safe\n\"value","ordinary"]);
    let values=preview.texts().to_vec();let wire=send(inspection,true).unwrap();
    let request=Request::parse(&Scope::new(["ai.example.invalid".into()]).unwrap(),"ai.example.invalid",wire).unwrap();
    let body:serde_json::Value=serde_json::from_slice(request.body()).unwrap();
    let actual:Vec<_>=body["messages"].as_array().unwrap().iter().map(|item|item["text"].as_str().unwrap()).collect();
    assert_eq!(actual,values);assert!(!String::from_utf8(request.body().to_vec()).unwrap().contains("restricted"));
}

#[test]
fn private_review_preview_is_absent_for_allow_block_and_unreviewed_transformation(){
    for r in [rule(Effect::Observe),rule(Effect::Block),rule(Effect::Replace{value:"restricted".into(),replacement:"safe".into(),ignore_case:false,whole_word:false})]{
        assert!(inspect(br#"{"prompt":"restricted"}"#,&snapshot(vec![r])).unwrap().review_preview().is_none());
    }
    let mut block=rule(Effect::Block);block.id="fixture.block".into();
    assert!(inspect(br#"{"prompt":"restricted"}"#,&snapshot(vec![rule(Effect::Warn),block])).unwrap().review_preview().is_none());
}

#[test]
fn private_review_preview_keeps_large_complete_units_without_truncation(){
    let values:Vec<_>=(0..128).map(|index|format!("restricted:{index}:{}","x".repeat(512))).collect();
    let body=serde_json::to_vec(&serde_json::json!({"messages":values.iter().map(|value|serde_json::json!({"text":value})).collect::<Vec<_>>()})).unwrap();
    let inspection=inspect(&body,&snapshot(vec![rule(Effect::Warn)])).unwrap();
    assert!(values.iter().map(String::len).sum::<usize>()>MAX_TEXT);assert_eq!(inspection.review_preview().unwrap().texts(),values);
    assert!(send(inspection,false).is_err());
}


#[test]
fn protocol_capture_admission_preserves_optout_without_a_fake_dlp_decision(){
    use milvago_proxy_inspection::admit_json_for_capture;
    let body=br#"{ "prompt":"restricted", "model":"synthetic-v1" }"#;
    assert_eq!(send(inspect(body,&snapshot(vec![rule(Effect::Block)])).unwrap(),false),Err(Failure::Blocked));
    let mut disabled=policy(vec![rule(Effect::Block)]);disabled.inspection=false;
    assert!(matches!(Snapshot::new(context(1),disabled,facts()),Err(Error::InspectionDisabled)));
    let(output,captured)=admit_json_for_capture(request(body,"Content-Type: application/json\r\n"),&context(1),&route(),end(),|body|body.to_vec()).unwrap();
    assert_eq!(captured,body);assert!(output.decisions().is_empty());assert_eq!(output.reason(),"protocol_admission");assert!(!output.transformed());
    let mut permit=output.into_pending().decide(&context(1),Instant::now(),false).unwrap();let mut sent=Vec::new();
    permit.forward(&context(1),Instant::now(),&mut sent).unwrap();assert_eq!(sent,raw(body,"Content-Type: application/json\r\n"));
    assert_eq!(permit.forward(&context(1),Instant::now(),&mut sent),Err(Failure::AlreadyUsed));assert_eq!(sent,raw(body,"Content-Type: application/json\r\n"));
}
#[test]
fn body_capture_uses_the_final_transformed_body_and_cannot_release_a_blocked_request(){
    use milvago_proxy_inspection::inspect_json_with_body;
    let body=br#"{ "prompt":"restricted", "number":1.25e3 }"#;
    let s=snapshot(vec![rule(Effect::Replace{value:"restricted".into(),replacement:"safe".into(),ignore_case:false,whole_word:false})]);
    let(output,captured)=inspect_json_with_body(request(body,"Content-Type: application/json\r\nAuthorization: Bearer synthetic\r\n"),&s,&route(),end(),|body|body.to_vec()).unwrap();
    assert!(output.transformed());let wire=send(output,false).unwrap();let parsed=Request::parse(&Scope::new(["ai.example.invalid".into()]).unwrap(),"ai.example.invalid",wire).unwrap();
    assert_eq!(captured,parsed.body());assert_eq!(captured,br#"{"prompt":"safe","number":1.25e3}"#);assert_eq!(parsed.header("authorization"),Some("Bearer synthetic"));
    let(output,captured)=inspect_json_with_body(request(body,"Content-Type: application/json\r\n"),&snapshot(vec![rule(Effect::Block)]),&route(),end(),|body|body.to_vec()).unwrap();
    assert_eq!(captured,body);assert_eq!(send(output,true),Err(Failure::Blocked));
}
#[test]
fn protocol_and_inspected_capture_reject_unqualified_bodies_before_the_callback(){
    use milvago_proxy_inspection::{admit_json_for_capture,inspect_json_with_body};use std::cell::Cell;
    for body in [br#"{"prompt":{"image":"synthetic"}}"#.as_slice(),br#"{"prompt":"first","prompt":"second"}"#.as_slice(),
        br#"{"prompt":"ordinary","model":"unqualified"}"#.as_slice(),br#"{"unknown":"text"}"#.as_slice(),br#"{"prompt":42}"#.as_slice(),b"{\"prompt\":\"\xff\"}".as_slice()]{
        let calls=Cell::new(0);let capture=|_:&[u8]|calls.set(calls.get()+1);
        assert!(admit_json_for_capture(request(body,"Content-Type: application/json\r\n"),&context(1),&route(),end(),capture).is_err());
        assert!(inspect_json_with_body(request(body,"Content-Type: application/json\r\n"),&snapshot(vec![]),&route(),end(),capture).is_err());assert_eq!(calls.get(),0);
    }
}
#[test]
fn protocol_capture_keeps_context_deadline_media_and_route_custody(){
    use milvago_proxy_inspection::admit_json_for_capture;use std::cell::Cell;
    let body=br#"{"prompt":"ordinary"}"#;let calls=Cell::new(0);
    for headers in ["Content-Type: image/png\r\n","Content-Type: application/json\r\nContent-Encoding: gzip\r\n"]{
        assert!(admit_json_for_capture(request(body,headers),&context(1),&route(),end(),|_|calls.set(calls.get()+1)).is_err());
    }
    assert!(admit_json_for_capture(request(body,"Content-Type: application/json\r\n"),&context(1),&route(),Instant::now(),|_|calls.set(calls.get()+1)).is_err());
    let wrong=JsonRoute::new("synthetic".into(),"ai.example.invalid".into(),"POST".into(),"/other".into(),schema()).unwrap();
    assert!(admit_json_for_capture(request(body,"Content-Type: application/json\r\n"),&context(1),&wrong,end(),|_|calls.set(calls.get()+1)).is_err());assert_eq!(calls.get(),0);
    let(output,())=admit_json_for_capture(request(body,"Content-Type: application/json\r\n"),&context(1),&route(),end(),|_|()).unwrap();
    assert!(matches!(output.into_pending().decide(&context(9),Instant::now(),false),Err(Failure::ContextChanged)));
}


#[test]
fn provisional_capture_is_destroyed_when_its_callback_outlives_custody(){
    use milvago_proxy_inspection::{admit_json_for_capture,inspect_json_with_body};use std::{cell::Cell,rc::Rc};
    struct Witness(Rc<Cell<usize>>);
    impl Drop for Witness{fn drop(&mut self){self.0.set(self.0.get()+1);}}
    for inspected in [false,true]{
        let dropped=Rc::new(Cell::new(0));let called=Cell::new(0);let until=Instant::now()+Duration::from_millis(250);
        let capture=|_:&[u8]|{
            called.set(called.get()+1);let held=Witness(dropped.clone());
            std::thread::sleep(until.saturating_duration_since(Instant::now())+Duration::from_millis(1));held
        };
        let input=request(br#"{"prompt":"ordinary"}"#,"Content-Type: application/json\r\n");
        let result=if inspected{inspect_json_with_body(input,&snapshot(vec![]),&route(),until,capture)}
            else{admit_json_for_capture(input,&context(1),&route(),until,capture)};
        assert!(matches!(result,Err(Error::Custody(Failure::Expired))));assert_eq!(called.get(),1);assert_eq!(dropped.get(),1);
    }
}
