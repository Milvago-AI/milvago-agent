use super::*;

#[test]
fn proxy_network_lifecycle_service_authentication_has_no_app_or_root_permission(){
    let value=request(Kind::ServiceAuthenticate);assert_eq!(value.caller_role(),Some(CallerRole::ServiceAgent));
    let bytes=value.bytes().unwrap();assert_eq!(Request::parse(&bytes).unwrap().kind(),Kind::ServiceAuthenticate);
    let reply=value.reply(pins(),Outcome::ServiceAuthenticated{uid:1000}).unwrap();
    let bytes=reply.bytes(&value).unwrap();assert_eq!(Reply::parse(&bytes,&value).unwrap().outcome,Outcome::ServiceAuthenticated{uid:1000});
    assert!(reply.wire().is_err());
    for kind in [Kind::Authenticate,Kind::RootAuthenticate,Kind::RootReadiness,Kind::Activate,Kind::Retire,Kind::Status]{assert!(reply.check(&request(kind)).is_err());}
    for outcome in [Outcome::Authenticated,Outcome::RootAuthenticated,Outcome::Idle{retiring:false},Outcome::RootReady{boot:boot()},Outcome::Granted{operation:NetworkOperation::Activation,ticket:ticket(),boot:boot(),retiring:false}]{assert!(value.response(pins(),outcome).is_err());}
    for op in 0..16{if let Ok(action)=AppAction::decode(frame(op,uuid::Uuid::nil())){assert!(matches!(action,AppAction::Activate|AppAction::Retire|AppAction::Status));}}
}
#[test]
fn proxy_network_lifecycle_service_authentication_rejects_hostile_fields_and_uid_values(){
    let value=request(Kind::ServiceAuthenticate);
    for uid in [0,i32::MAX as u32+1,u32::MAX]{assert!(value.reply(pins(),Outcome::ServiceAuthenticated{uid}).is_err());}
    for uid in [1,1000,i32::MAX as u32]{value.reply(pins(),Outcome::ServiceAuthenticated{uid}).unwrap();}
    let bytes=value.bytes().unwrap();let text=String::from_utf8(bytes.clone()).unwrap();
    for bytes in [b"\x89PNG\r\n".to_vec(),text.replacen("{","{\"uid\":1000,",1).into_bytes(),text.replacen("{","{\"pid\":1000,",1).into_bytes(),text.replace("\"ticket\":null",&format!("\"ticket\":\"{}\"",ticket())).into_bytes()]{assert!(Request::parse(&bytes).is_err());}
    let mut bad=value.clone();bad.ticket=Some(ticket());assert!(bad.bytes().is_err());
    let mut bad=value.clone();bad.readiness=Some([7;32]);assert!(bad.bytes().is_err());
    assert!(value.reply_with_window(pins(),Outcome::ServiceAuthenticated{uid:1000},Some(window())).is_err());
}
#[test]
fn proxy_network_lifecycle_service_authentication_reply_binds_full_private_request(){
    let value=request(Kind::ServiceAuthenticate);let reply=value.reply(pins(),Outcome::ServiceAuthenticated{uid:1000}).unwrap();
    let mut other=value.clone();other.audit=Some([8;8]);assert!(reply.check(&other).is_err());
    let mut other=value.clone();other.nonce=[9;32];assert!(reply.check(&other).is_err());
    let mut other=value.clone();other.kind=Kind::Authenticate;assert!(reply.check(&other).is_err());
    let delivery=reply.delivery(Instant::now(),SystemTime::now(),None).unwrap();assert!(delivery.wire().is_err());
    assert!(delivery.readiness_boot().is_err());
}
fn pins()->Pins{Pins{team:"AAAAAAAAAA".into(),edition:crate::extension_update::EDITION.into(),agent:[7;20],app:[12;20],context:[6;32]}}
fn ticket()->uuid::Uuid{uuid::Uuid::from_bytes([3;16])}
fn boot()->uuid::Uuid{uuid::Uuid::from_bytes([4;16])}
fn window()->ActiveWindow{ActiveWindow::new(milvago_browser_agent::Timestamp::now()+time::Duration::seconds(30),Duration::from_secs(30)).unwrap()}
impl Request{
    fn response(&self,pins:Pins,outcome:Outcome)->Result<Reply>{
        let active=matches!(outcome,Outcome::Granted{operation:NetworkOperation::Activation,..}|Outcome::Validated{operation:NetworkOperation::Activation,..}).then(window);
        self.reply_with_window(pins,outcome,active)
    }
}
fn request(kind:Kind)->Request{Request::fixture(kind,(kind!=Kind::Describe).then_some([7;8]),matches!(kind,Kind::Activate|Kind::Retire|Kind::Settle|Kind::Validate|Kind::ObserveRetirement).then_some(ticket()))}
fn frame(op:u32,ticket:uuid::Uuid)->[u32;8]{let mut words=[MAGIC,1,op,0,0,0,0,0];for(i,b)in ticket.as_bytes().chunks_exact(4).enumerate(){words[3+i]=u32::from_be_bytes(b.try_into().unwrap());}words}

#[test]
fn proxy_network_lifecycle_external_actions_are_closed(){
    for(op,action)in [(1,AppAction::Activate),(2,AppAction::Retire),(3,AppAction::Status)]{assert_eq!(AppAction::decode(frame(op,uuid::Uuid::nil())).unwrap(),action);}
    assert_eq!(AppAction::decode(frame(4,ticket())).unwrap(),AppAction::Settle(ticket()));
    assert_eq!(AppAction::decode(frame(5,ticket())).unwrap(),AppAction::Validate(ticket()));
    assert_eq!(AppAction::decode(frame(6,ticket())).unwrap(),AppAction::ObserveRetirement(ticket()));
    for op in [0,7,u32::MAX]{assert!(AppAction::decode(frame(op,ticket())).is_err());}
}
#[test]
fn proxy_network_lifecycle_external_hostile_fields_refuse(){
    let valid=frame(1,uuid::Uuid::nil());
    for(index,value)in [(0,0x89504e47),(1,0),(1,2),(7,501)]{let mut bad=valid;bad[index]=value;assert!(AppAction::decode(bad).is_err());}
    for op in 1..=3{assert!(AppAction::decode(frame(op,ticket())).is_err());}
    for op in 4..=6{for bad in [uuid::Uuid::nil(),uuid::Uuid::max()]{assert!(AppAction::decode(frame(op,bad)).is_err());}}
}
#[test]
fn proxy_network_lifecycle_private_requests_roundtrip_exactly(){
    for kind in [Kind::Describe,Kind::Authenticate,Kind::Activate,Kind::Retire,Kind::Status,Kind::Settle,Kind::Validate,Kind::ObserveRetirement]{
        let value=request(kind);let bytes=value.bytes().unwrap();let parsed=Request::parse(&bytes).unwrap();
        assert_eq!(parsed.kind(),kind);assert_eq!(parsed.bytes().unwrap(),bytes);
        assert_eq!(parsed.audit().is_ok(),kind!=Kind::Describe);
    }
}
#[test]
fn proxy_network_lifecycle_private_identity_and_nonce_sentinels_refuse(){
    for kind in [Kind::Describe,Kind::Authenticate,Kind::Activate,Kind::Retire,Kind::Status,Kind::Settle,Kind::Validate,Kind::ObserveRetirement]{
        let value=request(kind);let mut bad=value.clone();bad.nonce=[0;32];assert!(bad.bytes().is_err());
        let mut bad=value.clone();bad.schema=2;assert!(bad.bytes().is_err());
        let mut bad=value.clone();bad.audit=if value.audit.is_some(){None}else{Some([7;8])};assert!(bad.bytes().is_err());
        let mut bad=value.clone();bad.ticket=if value.ticket.is_some(){None}else{Some(ticket())};assert!(bad.bytes().is_err());
    }
    for audit in [[0;8],[u32::MAX;8]]{assert!(Request::fixture(Kind::Status,Some(audit),None).bytes().is_err());}
    for bad in [uuid::Uuid::nil(),uuid::Uuid::max()]{assert!(Request::fixture(Kind::Activate,Some([7;8]),Some(bad)).bytes().is_err());}
}
#[test]
fn proxy_network_lifecycle_private_hostile_json_refuses(){
    let value=request(Kind::Status);let bytes=value.bytes().unwrap();let text=String::from_utf8(bytes.clone()).unwrap();
    for bad in [b"\x89PNG\r\n".to_vec(),vec![b'x';LIMIT+1],b"null".to_vec(),b"[]".to_vec(),[bytes.clone(),b"\n".to_vec()].concat(),
        text.replacen("{","{\"uid\":0,",1).into_bytes(),text.replacen("{","{\"schema\":1,",1).into_bytes(),text.replace("\"schema\":1","\"schema\":\"1\"").into_bytes()]{assert!(Request::parse(&bad).is_err());}
}
#[test]
fn proxy_network_lifecycle_pins_are_one_exact_edition_and_role(){
    let value=pins();value.validate().unwrap();assert_eq!(value.service_name().unwrap(),format!("AAAAAAAAAA.ai.milvago.{}.network-lifecycle",crate::extension_update::EDITION));
    assert_eq!(value.agent_policy().unwrap().worker_parts().2,&[[7;20]]);assert_eq!(value.app_policy().unwrap().worker_parts().2,&[[12;20]]);
    for part in 0..7{let mut bad=value.clone();match part{0=>bad.edition="other".into(),1=>bad.team="*".into(),2=>bad.team="aaaaaaaaaa".into(),3=>bad.agent=[0;20],4=>bad.app=bad.agent,5=>bad.context=[0;32],_=>bad.edition=if value.edition=="community"{"commercial"}else{"community"}.into()};assert!(bad.validate().is_err());}
}
#[test]
fn proxy_network_lifecycle_reply_binds_exact_request_not_just_nonce(){
    let value=request(Kind::Status);let reply=value.response(pins(),Outcome::Idle{retiring:false}).unwrap();let bytes=reply.bytes(&value).unwrap();
    assert_eq!(Reply::parse(&bytes,&value).unwrap().outcome,reply.outcome);
    let other=request(Kind::Status);assert!(Reply::parse(&bytes,&other).is_err());
    let mut other=value.clone();other.audit=Some([8;8]);assert!(reply.check(&other).is_err());
    let mut other=value.clone();other.kind=Kind::Authenticate;assert!(reply.check(&other).is_err());
    let mut bad=reply.clone();bad.request=[0;32];assert!(bad.check(&value).is_err());
    let mut bad=bytes;bad.push(b' ');assert!(Reply::parse(&bad,&value).is_err());
    let value=request(Kind::Activate);let outcome=Outcome::Granted{operation:NetworkOperation::Activation,ticket:ticket(),boot:boot(),retiring:false};
    assert!(value.reply(pins(),outcome.clone()).is_err());
    for bad in [ActiveWindow{expires_ms:0,ttl_ns:1},ActiveWindow{expires_ms:1,ttl_ns:0},ActiveWindow{expires_ms:u64::MAX,ttl_ns:1},ActiveWindow{expires_ms:window().expires_ms,ttl_ns:30_000_000_001}]{assert!(value.reply_with_window(pins(),outcome.clone(),Some(bad)).is_err());}
    assert!(request(Kind::Status).reply_with_window(pins(),Outcome::Idle{retiring:false},Some(window())).is_err());
    let active=ActiveWindow::new(milvago_browser_agent::Timestamp::now()+time::Duration::seconds(10),Duration::from_secs(5)).unwrap();
    let reply=value.reply_with_window(pins(),outcome.clone(),Some(active)).unwrap();
    let delivery=reply.delivery(Instant::now()-Duration::from_secs(4),SystemTime::now()-Duration::from_secs(4),None).unwrap();
    assert!(delivery.deadline.unwrap().remaining().unwrap()<=Duration::from_secs(1));assert!(delivery.wire().unwrap()[15]<=1000);
    let active=ActiveWindow::new(milvago_browser_agent::Timestamp::now()+time::Duration::seconds(1),Duration::from_secs(30)).unwrap();
    let reply=value.reply_with_window(pins(),outcome.clone(),Some(active)).unwrap();
    let delivery=reply.delivery(Instant::now(),SystemTime::now(),None).unwrap();assert!(delivery.deadline.unwrap().remaining().unwrap()<=Duration::from_secs(1));
    let(capture,clock)=crate::proxy::clock::Capture::fixture(1).unwrap();
    let reply=value.reply_with_window(pins(),outcome,Some(window())).unwrap();let delivery=reply.delivery(Instant::now(),SystemTime::now(),Some(capture)).unwrap();
    clock.set(30_000_000_001);assert!(delivery.check().is_err());clock.set(2);assert!(delivery.check().is_err());
}
#[test]
fn proxy_network_lifecycle_status_cannot_be_a_permission(){
    let value=request(Kind::Status);
    assert!(value.response(pins(),Outcome::Granted{operation:NetworkOperation::Activation,ticket:ticket(),boot:boot(),retiring:false}).is_err());
    assert!(value.response(pins(),Outcome::Validated{operation:NetworkOperation::Activation,ticket:ticket(),boot:boot(),retiring:false}).is_err());
    let reply=value.response(pins(),Outcome::Pending{operation:NetworkOperation::Activation,ticket:ticket(),boot:boot(),retiring:false}).unwrap();assert_eq!(reply.wire().unwrap()[2],2);
    assert_eq!(request(Kind::Activate).response(pins(),Outcome::Granted{operation:NetworkOperation::Activation,ticket:ticket(),boot:boot(),retiring:false}).unwrap().wire().unwrap()[2],1);
}
#[test]
fn proxy_network_lifecycle_validation_refuses_activation_after_retirement(){
    let value=request(Kind::Validate);
    assert!(value.response(pins(),Outcome::Validated{operation:NetworkOperation::Activation,ticket:ticket(),boot:boot(),retiring:true}).is_err());
    for(operation,retiring)in [(NetworkOperation::Activation,false),(NetworkOperation::Retirement,true)]{
        assert_eq!(value.response(pins(),Outcome::Validated{operation,ticket:ticket(),boot:boot(),retiring}).unwrap().wire().unwrap()[2],6);
    }
    assert!(value.response(pins(),Outcome::Validated{operation:NetworkOperation::Retirement,ticket:ticket(),boot:boot(),retiring:false}).is_err());
}
#[test]
fn proxy_network_lifecycle_settle_and_validate_require_exact_ticket_and_boot(){
    for kind in [Kind::Settle,Kind::Validate]{for(which,bad)in [(0,uuid::Uuid::new_v4()),(0,uuid::Uuid::nil()),(1,uuid::Uuid::nil()),(1,uuid::Uuid::max())]{
        let(t,b)=if which==0{(bad,boot())}else{(ticket(),bad)};let outcome=if kind==Kind::Settle{Outcome::Settled{operation:NetworkOperation::Activation,ticket:t,boot:b,retiring:false}}else{Outcome::Validated{operation:NetworkOperation::Activation,ticket:t,boot:b,retiring:false}};
        assert!(request(kind).response(pins(),outcome).is_err());
    }}
}
#[test]
fn proxy_network_lifecycle_response_word_layout_is_fixed(){
    let ticket=uuid::Uuid::from_bytes([0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15]);
    let value=Request::fixture(Kind::Retire,Some([7;8]),Some(ticket));
    let words=value.response(pins(),Outcome::Granted{operation:NetworkOperation::Retirement,ticket,boot:boot(),retiring:true}).unwrap().wire().unwrap();
    assert_eq!(words,[MAGIC,1,1,2,0x00010203,0x04050607,0x08090a0b,0x0c0d0e0f,0x04040404,0x04040404,0x04040404,0x04040404,1,0,0,0]);
    for outcome in [Outcome::Idle{retiring:false},Outcome::Busy{retiring:true}]{let words=request(Kind::Status).response(pins(),outcome).unwrap().wire().unwrap();assert_eq!(&words[3..12],&[0;9]);assert_eq!(&words[13..],&[0;3]);}
}
#[test]
fn proxy_network_lifecycle_internal_handshakes_never_become_public_grants(){
    for(kind,outcome)in [(Kind::Describe,Outcome::Described),(Kind::Authenticate,Outcome::Authenticated)]{
        let value=request(kind);let reply=value.response(pins(),outcome).unwrap();assert!(reply.wire().is_err());
        assert!(value.response(pins(),Outcome::Idle{retiring:false}).is_err());
    }
}

#[test]
fn proxy_network_lifecycle_root_readiness_has_a_separate_role_and_channel(){
    for kind in [Kind::Authenticate,Kind::Activate,Kind::Retire,Kind::Status,Kind::Settle,Kind::Validate,Kind::ObserveRetirement]{
        let request=request(kind);assert_eq!(request.caller_role(),Some(CallerRole::App));
        assert!(!String::from_utf8(request.bytes().unwrap()).unwrap().contains("readiness"));
        assert!(request.reply(pins(),Outcome::RootAuthenticated).is_err());
    }
    assert_eq!(request(Kind::Describe).caller_role(),None);
    let auth=request(Kind::RootAuthenticate);assert_eq!(auth.caller_role(),Some(CallerRole::RootAgent));
    let reply=auth.reply(pins(),Outcome::RootAuthenticated).unwrap();assert!(reply.wire().is_err());
    assert!(auth.reply(pins(),Outcome::Authenticated).is_err());
    assert_eq!(pins().readiness_name().unwrap(),format!("AAAAAAAAAA.ai.milvago.{}.network-readiness",crate::extension_update::EDITION));
    for op in [6,7]{assert!(AppAction::decode(frame(op,uuid::Uuid::nil())).is_err());}
}
#[test]
fn proxy_network_lifecycle_root_readiness_binds_boot_context_and_exact_challenge(){
    let expected=pins();let facts=readiness_facts(&expected,boot()).unwrap();
    let request=Request::fixture_readiness([7;8],facts);assert_eq!(request.caller_role(),Some(CallerRole::RootAgent));
    let reply=request.reply(expected.clone(),Outcome::RootReady{boot:boot()}).unwrap();
    assert_eq!(Reply::parse(&reply.bytes(&request).unwrap(),&request).unwrap().outcome,reply.outcome);
    assert!(reply.wire().is_err());
    assert!(request.reply(expected.clone(),Outcome::RootReady{boot:uuid::Uuid::from_bytes([5;16])}).is_err());
    for i in 0..32{let mut bad=request.clone();bad.readiness.as_mut().unwrap()[i]^=1;assert!(reply.check(&bad).is_err());}
    for i in 0..5{let mut changed=expected.clone();match i{0=>changed.context[0]^=1,1=>changed.agent[0]^=1,2=>changed.app[0]^=1,3=>changed.team="BBBBBBBBBB".into(),_=>changed.edition="other".into()};assert!(request.reply(changed,Outcome::RootReady{boot:boot()}).is_err());}
    for b in [uuid::Uuid::nil(),uuid::Uuid::max()]{assert!(readiness_facts(&expected,b).is_err());assert!(request.reply(expected.clone(),Outcome::RootReady{boot:b}).is_err());}
    for facts in [[0;32],[255;32]]{assert!(Request::fixture_readiness([7;8],facts).bytes().is_err());}
}
#[test]
fn proxy_network_lifecycle_root_readiness_cannot_mint_ticket_or_active_window(){
    let request=Request::fixture_readiness([7;8],readiness_facts(&pins(),boot()).unwrap());
    let mut bad=request.clone();bad.ticket=Some(ticket());assert!(bad.bytes().is_err());
    let mut bad=request.clone();bad.kind=Kind::Status;assert!(bad.bytes().is_err());
    assert!(request.reply_with_window(pins(),Outcome::RootReady{boot:boot()},Some(window())).is_err());
    assert!(request.response(pins(),Outcome::Granted{operation:NetworkOperation::Activation,ticket:ticket(),boot:boot(),retiring:false}).is_err());
    for kind in [Kind::Describe,Kind::Authenticate,Kind::Activate,Kind::Retire,Kind::Status,Kind::Settle,Kind::Validate,Kind::ObserveRetirement]{assert!(super::tests::request(kind).reply(pins(),Outcome::RootReady{boot:boot()}).is_err());}
    let original=request.bytes().unwrap();let text=String::from_utf8(original.clone()).unwrap();
    let mut image:serde_json::Value=serde_json::from_slice(&original).unwrap();image["readiness"]=serde_json::json!("image/png");assert!(Request::parse(&serde_json::to_vec(&image).unwrap()).is_err());
    assert!(Request::parse(text.replacen("{","{\"uid\":0,",1).as_bytes()).is_err());
    let mut bad=request;bad.readiness=None;assert!(bad.bytes().is_err());
}
#[test]
fn proxy_network_lifecycle_root_readiness_drops_late_reply_without_renewing_window(){
    use crate::proxy::transport::IoDeadline;
    let request=Request::fixture_readiness([7;8],readiness_facts(&pins(),boot()).unwrap());
    let reply=request.reply(pins(),Outcome::RootReady{boot:boot()}).unwrap();
    let delivery=reply.delivery(Instant::now(),SystemTime::now(),None).unwrap();
    let original=IoDeadline::from_instant(Instant::now()+Duration::from_secs(30)).unwrap();
    let live=delivery.readiness_response_deadline(original).unwrap();
    assert!(live.monotonic()<=original.monotonic()&&live.wall()<=original.wall());
    let expired=original.cap_monotonic(Instant::now()-Duration::from_secs(1));
    assert!(delivery.readiness_response_deadline(expired).is_none());
    let value=super::tests::request(Kind::Authenticate);let reply=value.reply(pins(),Outcome::Authenticated).unwrap();
    let other=reply.delivery(Instant::now(),SystemTime::now(),None).unwrap();
    assert!(other.readiness_response_deadline(original).is_none());
}

#[test]
fn proxy_network_lifecycle_observed_retirement_ack_is_exact_and_never_a_permission(){
    let value=request(Kind::ObserveRetirement);
    let good=Outcome::Settled{operation:NetworkOperation::Retirement,ticket:ticket(),boot:boot(),retiring:true};
    let reply=value.response(pins(),good.clone()).unwrap();let words=reply.wire().unwrap();
    assert_eq!(words[2],3);assert_eq!(words[3],2);assert_eq!(&words[12..],&[1,0,0,0]);
    assert_eq!(Reply::parse(&reply.bytes(&value).unwrap(),&value).unwrap().outcome,good);
    for outcome in [Outcome::Settled{operation:NetworkOperation::Activation,ticket:ticket(),boot:boot(),retiring:true},
        Outcome::Settled{operation:NetworkOperation::Retirement,ticket:ticket(),boot:boot(),retiring:false},
        Outcome::Settled{operation:NetworkOperation::Retirement,ticket:uuid::Uuid::new_v4(),boot:boot(),retiring:true},
        Outcome::Settled{operation:NetworkOperation::Retirement,ticket:ticket(),boot:uuid::Uuid::nil(),retiring:true},
        Outcome::Granted{operation:NetworkOperation::Retirement,ticket:ticket(),boot:boot(),retiring:true}]{assert!(value.response(pins(),outcome).is_err());}
    assert!(value.reply_with_window(pins(),good,Some(window())).is_err());
    assert_eq!(value.caller_role(),Some(CallerRole::App));
}
