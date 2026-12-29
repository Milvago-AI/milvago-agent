use super::*;
use ed25519_dalek::{Signer,SigningKey};
use serde_json::{Value,json};
fn manifest()->Value{
    let artifact=|n:u8|json!({"bytes":4096,"sha256":format!("{n:02x}").repeat(32),"cdhashes":[format!("{n:02x}").repeat(20)]});
    json!({"schema":1,"kind":"macos-runtime-release","edition":crate::extension_update::EDITION,"platform":"macos","release":env!("CARGO_PKG_VERSION"),"team_id":"AAAAAAAAAA","source_sha256":"11".repeat(32),"expires_at":(milvago_browser_agent::Timestamp::now()+time::Duration::hours(1)).rfc3339_seconds(),"architectures":["aarch64-apple-darwin","x86_64-apple-darwin"],"agent":artifact(7),"helpers":{"verifier":artifact(8),"review":artifact(9),"flow":artifact(10)}})
}
fn request(value:&Value)->Vec<u8>{
    let key=SigningKey::from_bytes(&[42;32]);let payload=serde_json::to_vec(value).unwrap();signed(&payload,&key,DOMAIN)
}
fn signed(payload:&[u8],key:&SigningKey,domain:&[u8])->Vec<u8>{
    let mut message=domain.to_vec();message.extend_from_slice(payload);
    serde_json::to_vec(&json!({"schema":1,"release_public_key":STANDARD.encode(key.verifying_key().to_bytes()),"release_manifest":{"payload":STANDARD.encode(payload),"signature":STANDARD.encode(key.sign(&message).to_bytes())}})).unwrap()
}
fn application_manifest()->Value{
    let mut v=manifest();v["schema"]=json!(2);v["architectures"]=json!(["aarch64-apple-darwin"]);v["agent_cdhashes"]=json!(["07".repeat(20),"0b".repeat(20)]);
    v["application"]=json!({"app":{"bytes":32768,"sha256":"0c".repeat(32),"cdhashes":["0c".repeat(20)]},"safari":{"bytes":16384,"sha256":"0d".repeat(32),"cdhashes":["0d".repeat(20)]}});v
}
fn application_request(v:&Value)->Vec<u8>{signed(&serde_json::to_vec(v).unwrap(),&SigningKey::from_bytes(&[42;32]),APPLICATION_DOMAIN)}
fn successor_manifest()->Value{
    let mut value=application_manifest();let parts=env!("CARGO_PKG_VERSION").split('.').map(|v|v.parse::<u16>().unwrap()).collect::<Vec<_>>();
    value["release"]=json!(format!("{}.{}.{}",parts[0],parts[1],parts[2].checked_add(1).unwrap()));value
}
fn predecessor_manifest()->Value{let mut value=application_manifest();value["release"]=json!("0.0.0");value}
#[test]fn macos_release_origin_authenticates_installed_history_without_granting_current_version_authority(){
    let current=VerifiedRuntimeRelease::verify(&application_request(&application_manifest())).unwrap();
    let mut old=predecessor_manifest();old["expires_at"]=json!((milvago_browser_agent::Timestamp::now()-time::Duration::hours(1)).rfc3339_seconds());
    let bytes=application_request(&old);let origin=current.origin(&bytes).unwrap();assert_eq!(origin.version(),"0.0.0");assert!(VerifiedRuntimeRelease::verify(&bytes).is_err());
    assert_eq!(serde_json::from_slice::<Value>(&origin.runtime(1000).unwrap()).unwrap()["release"],"0.0.0");
    assert_eq!(current.origin(&current.encoded().unwrap()).unwrap().commitment(),current.commitment());
}
#[test]fn macos_release_origin_refuses_foreign_key_team_architecture_and_same_version_equivocation(){
    let current=VerifiedRuntimeRelease::verify(&application_request(&application_manifest())).unwrap();
    for fault in ["key","team","architecture","future","same-version","signature","schema"]{
        let mut old=predecessor_manifest();
        match fault{
            "team"=>old["team_id"]=json!("BBBBBBBBBB"),
            "architecture"=>old["architectures"]=json!(["x86_64-apple-darwin"]),
            "future"=>old=successor_manifest(),
            "same-version"=>{old=application_manifest();old["source_sha256"]=json!("22".repeat(32));},
            _=>{},
        }
        let bytes=match fault{
            "key"=>signed(&serde_json::to_vec(&old).unwrap(),&SigningKey::from_bytes(&[43;32]),APPLICATION_DOMAIN),
            "signature"=>{let mut value:Value=serde_json::from_slice(&application_request(&old)).unwrap();value["release_manifest"]["signature"]=json!(STANDARD.encode([0;64]));serde_json::to_vec(&value).unwrap()},
            "schema"=>request(&manifest()),
            _=>application_request(&old),
        };
        assert!(current.origin(&bytes).is_err(),"{fault}");
    }
}
#[test]fn macos_release_predecessor_pairs_old_requirements_with_exact_compiled_successor(){
    let old=application_request(&predecessor_manifest());let current=application_request(&application_manifest());
    assert!(VerifiedRuntimeRelease::verify(&old).is_err());let(previous,next)=VerifiedRuntimeRelease::predecessor(&old,&current).unwrap().parts();
    assert_eq!(previous.version(),"0.0.0");assert_eq!(next.version(),env!("CARGO_PKG_VERSION"));assert_ne!(previous.commitment(),next.commitment());
    assert!(VerifiedRuntimeRelease::verify(&old).is_err());assert!(VerifiedRuntimeRelease::verify(&current).is_ok());
}
#[test]fn macos_release_predecessor_requires_same_key_team_architecture_and_newer_version(){
    let old=application_request(&predecessor_manifest());let current=application_manifest();
    for(field,value)in[("team_id",json!("BBBBBBBBBB")),("architectures",json!(["x86_64-apple-darwin"])),("edition",json!("other")),("release",json!("0.0.0"))]{
        let mut changed=current.clone();changed[field]=value;assert!(VerifiedRuntimeRelease::predecessor(&old,&application_request(&changed)).is_err());
    }
    assert!(VerifiedRuntimeRelease::predecessor(&old,&application_request(&successor_manifest())).is_err());
    let wrong_key=signed(&serde_json::to_vec(&current).unwrap(),&SigningKey::from_bytes(&[43;32]),APPLICATION_DOMAIN);
    assert!(VerifiedRuntimeRelease::predecessor(&old,&wrong_key).is_err());
    assert!(VerifiedRuntimeRelease::predecessor(&application_request(&current),&application_request(&current)).is_err());
}
#[test]fn macos_release_predecessor_preserves_historical_expiry_without_renewing_current_authority(){
    let mut old=predecessor_manifest();old["expires_at"]=json!((milvago_browser_agent::Timestamp::now()-time::Duration::hours(1)).rfc3339_seconds());
    let mut current=application_manifest();let(previous,next)=VerifiedRuntimeRelease::predecessor(&application_request(&old),&application_request(&current)).unwrap().parts();
    assert!(previous.fresh().is_err());next.fresh().unwrap();
    current["expires_at"]=old["expires_at"].clone();assert!(VerifiedRuntimeRelease::predecessor(&application_request(&old),&application_request(&current)).is_err());
}
#[test]fn macos_release_predecessor_keeps_full_schema_signature_and_input_constraints(){
    let old=application_request(&predecessor_manifest());let current=application_request(&application_manifest());
    for bad in [Vec::new(),b"\x89PNG\r\n".to_vec(),vec![b'x';INPUT_LIMIT+1],b"null".to_vec()]{assert!(VerifiedRuntimeRelease::predecessor(&bad,&current).is_err());assert!(VerifiedRuntimeRelease::predecessor(&old,&bad).is_err());}
    let mut legacy=manifest();legacy["release"]=json!("0.0.0");assert!(VerifiedRuntimeRelease::predecessor(&request(&legacy),&current).is_err());
    assert!(VerifiedRuntimeRelease::predecessor(&old,&request(&manifest())).is_err());
    let mut tampered:Value=serde_json::from_slice(&old).unwrap();tampered["release_manifest"]["signature"]=json!(STANDARD.encode([0;64]));
    assert!(VerifiedRuntimeRelease::predecessor(&serde_json::to_vec(&tampered).unwrap(),&current).is_err());
}
#[test]fn macos_release_admission_root_successor_keeps_current_reader_strict(){
    let old=VerifiedRuntimeRelease::verify(&application_request(&application_manifest())).unwrap();let raw=application_request(&successor_manifest());
    assert!(VerifiedRuntimeRelease::verify(&raw).is_err());let next=old.successor(&raw).unwrap();
    assert_eq!(next.previous(),old.commitment());assert_eq!(next.encoded().unwrap(),raw);assert_ne!(next.commitment(),old.commitment());next.fresh().unwrap();
    let mut expired=application_manifest();expired["expires_at"]=json!((milvago_browser_agent::Timestamp::now()-time::Duration::hours(1)).rfc3339_seconds());
    let old=VerifiedRuntimeRelease::verify(&application_request(&expired)).unwrap();assert!(old.fresh().is_err());assert!(old.successor(&raw).is_ok());
}
#[test]fn macos_release_admission_root_successor_uses_installed_key_and_complete_context(){
    let old=VerifiedRuntimeRelease::verify(&application_request(&application_manifest())).unwrap();let next=successor_manifest();
    assert!(old.successor(&signed(&serde_json::to_vec(&next).unwrap(),&SigningKey::from_bytes(&[43;32]),APPLICATION_DOMAIN)).is_err(),"SUCCESSOR_INSTALLED_KEY_REQUIRED");
    for(key,value)in [("team_id",json!("BBBBBBBBBB")),("edition",json!("other")),("architectures",json!(["x86_64-apple-darwin"])),("release",json!(env!("CARGO_PKG_VERSION"))),("release",json!("0.0.0")),("release",json!({"image":"not-a-version"}))]{
        let mut bad=next.clone();bad[key]=value;assert!(old.successor(&application_request(&bad)).is_err(),"SUCCESSOR_CONTEXT_REQUIRED {key}");
    }
    let mut legacy=manifest();legacy["release"]=next["release"].clone();assert!(old.successor(&request(&legacy)).is_err());
    let legacy=VerifiedRuntimeRelease::verify(&request(&manifest())).unwrap();assert!(legacy.successor(&application_request(&next)).is_err());
}
#[test]fn macos_release_admission_root_successor_retains_strict_encoding_and_signature(){
    let old=VerifiedRuntimeRelease::verify(&application_request(&application_manifest())).unwrap();let next=successor_manifest();
    assert!(old.successor(&request(&next)).is_err());
    let mut raw:Value=serde_json::from_slice(&application_request(&next)).unwrap();raw["release_manifest"]["signature"]=json!(STANDARD.encode([0u8;64]));assert!(old.successor(&serde_json::to_vec(&raw).unwrap()).is_err());
    assert!(old.successor(&signed(&serde_json::to_vec_pretty(&next).unwrap(),&SigningKey::from_bytes(&[42;32]),APPLICATION_DOMAIN)).is_err());
    for bad in [Vec::new(),b"\x89PNG\r\n".to_vec(),vec![b'x';INPUT_LIMIT+1],b"null".to_vec()]{assert!(old.successor(&bad).is_err());}
}
#[test]fn macos_release_admission_root_successor_expiry_does_not_grant_staging(){
    let old=VerifiedRuntimeRelease::verify(&application_request(&application_manifest())).unwrap();let mut next=successor_manifest();
    next["expires_at"]=json!((milvago_browser_agent::Timestamp::now()-time::Duration::seconds(1)).rfc3339_seconds());assert!(old.successor(&application_request(&next)).is_err());
    let next = old.successor(&application_request(&successor_manifest())).unwrap();
    let now = Instant::now();
    let utc = milvago_browser_agent::Timestamp::now();
    let start = now - Duration::from_secs(20);
    let short = super::super::super::BootstrapBudget::from_started(start, Duration::from_secs(30)).unwrap();
    assert_eq!(next.publication_budget_at(utc, now, short).unwrap().deadline, start + Duration::from_secs(30));

    let mut complete = super::super::super::BootstrapBudget::complete().unwrap();
    complete.started = start;
    complete.deadline = start + crate::proxy::install_operation::COMPLETE_BUDGET;
    assert_eq!(next.publication_budget_at(utc, now, complete).unwrap().deadline, complete.deadline);
    let near_expiry = next.release.expires - time::Duration::seconds(2);
    assert_eq!(next.publication_budget_at(near_expiry, now, complete).unwrap().deadline, now + Duration::from_secs(2));
    assert!(next.publication_budget_at(next.release.expires, now, complete).is_err());
    let setup=super::super::super::BootstrapBudget::first_setup().unwrap();
    let observed=Instant::now();
    assert_eq!(next.publication_budget_at(near_expiry,observed,setup).unwrap().deadline,observed+Duration::from_secs(2));
    assert!(next.publication_budget_at(next.release.expires,observed,setup).is_err());
    let spent = super::super::super::BootstrapBudget::from(now - Duration::from_secs(31));
    assert!(next.publication_budget_at(utc, now, spent).is_err());
}
#[test]fn macos_runtime_release_application_v2_retains_complete_signed_requirements_and_existing_runtime(){
    for arch in ["aarch64-apple-darwin","x86_64-apple-darwin"]{let mut v=application_manifest();v["architectures"]=json!([arch]);let raw=application_request(&v);let release=VerifiedRuntimeRelease::verify(&raw).unwrap();release.fresh().unwrap();
        let a=release.application.as_ref().unwrap();assert_eq!(a.artifacts.app.bytes,32768);assert_eq!(a.artifacts.safari.sha256,"0d".repeat(32));assert_eq!(a.agent_cdhashes,vec!["07".repeat(20),"0b".repeat(20)]);
        let old=VerifiedRuntimeRelease::verify(&request(&manifest())).unwrap();assert!(old.application.is_none());assert_eq!(release.runtime(1000).unwrap(),old.runtime(1000).unwrap());assert_eq!(release.encoded().unwrap(),raw);
        assert_eq!(VerifiedRuntimeRelease::verify(&raw).unwrap().commitment(),release.commitment());assert_ne!(release.commitment(),old.commitment());}
}
#[test]fn macos_runtime_release_application_v2_never_reinterprets_the_historical_signature_domain(){
    let v=application_manifest();assert!(VerifiedRuntimeRelease::verify(&request(&v)).is_err());
    assert!(VerifiedRuntimeRelease::verify(&application_request(&manifest())).is_err());
    let mut partial=manifest();partial["schema"]=json!(2);assert!(VerifiedRuntimeRelease::verify(&application_request(&partial)).is_err());
    let mut old=manifest();old["application"]=v["application"].clone();assert!(VerifiedRuntimeRelease::verify(&request(&old)).is_err());
}
#[test]fn macos_runtime_release_application_v2_requires_exact_union_and_distinct_all_role_pin_sets(){
    for pins in [json!([]),json!(["07".repeat(20)]),json!(["07".repeat(20),"0b".repeat(20),"0e".repeat(20)]),json!(["0b".repeat(20),"07".repeat(20)]),json!(["07".repeat(20),"07".repeat(20)]),json!(["00".repeat(20),"07".repeat(20)]),json!(["0b".repeat(20),"0e".repeat(20)])]{let mut v=application_manifest();v["agent_cdhashes"]=pins;assert!(VerifiedRuntimeRelease::verify(&application_request(&v)).is_err());}
    for role in ["/helpers/verifier","/helpers/review","/helpers/flow","/application/app","/application/safari"]{for hash in ["07","0b"]{let mut v=application_manifest();v.pointer_mut(role).unwrap()["cdhashes"]=json!([hash.repeat(20)]);assert!(VerifiedRuntimeRelease::verify(&application_request(&v)).is_err());}}
    let mut v=application_manifest();v["application"]["safari"]["cdhashes"]=v["application"]["app"]["cdhashes"].clone();assert!(VerifiedRuntimeRelease::verify(&application_request(&v)).is_err());
}
#[test]fn macos_runtime_release_application_v2_bounds_all_composite_executables_and_thin_pin_counts(){
    for pointer in ["/helpers/flow","/application/app","/application/safari"]{for(key,value)in [("bytes",json!(32)),("bytes",json!(67108865)),("sha256",json!("00".repeat(32))),("sha256",json!({"image":"private-v2-marker"})),("cdhashes",json!([])),("cdhashes",json!(["0c".repeat(20),"0d".repeat(20)]))]{let mut v=application_manifest();v.pointer_mut(pointer).unwrap()[key]=value;assert!(VerifiedRuntimeRelease::verify(&application_request(&v)).is_err(),"{pointer}/{key}");}}
    let mut v=application_manifest();v["architectures"]=json!(["aarch64-apple-darwin","x86_64-apple-darwin"]);assert!(VerifiedRuntimeRelease::verify(&application_request(&v)).is_err());
    let mut v=application_manifest();for pointer in ["/helpers/flow/bytes","/application/app/bytes","/application/safari/bytes"]{*v.pointer_mut(pointer).unwrap()=json!(64*1024*1024);}assert!(VerifiedRuntimeRelease::verify(&application_request(&v)).is_err());
}
#[test]fn macos_runtime_release_application_v2_full_commitment_and_historical_freshness_are_distinct(){
    let original=VerifiedRuntimeRelease::verify(&application_request(&application_manifest())).unwrap();
    for pointer in ["/application/app/sha256","/application/safari/sha256"]{let mut v=application_manifest();*v.pointer_mut(pointer).unwrap()=json!("1e".repeat(32));let changed=VerifiedRuntimeRelease::verify(&application_request(&v)).unwrap();assert_ne!(original.commitment(),changed.commitment());}
    let mut v=application_manifest();v["expires_at"]=json!((milvago_browser_agent::Timestamp::now()-time::Duration::hours(1)).rfc3339_seconds());let old=VerifiedRuntimeRelease::verify(&application_request(&v)).unwrap();assert!(old.application.is_some()&&old.runtime(1000).is_ok());assert!(old.fresh().is_err()&&old.publication_budget(milvago_browser_agent::Timestamp::now(),Instant::now()).is_err());
}
#[test]fn macos_runtime_release_application_v2_refuses_unknown_duplicate_null_and_noncanonical_documents(){
    for(pointer,value)in [("/application",Value::Null),("/agent_cdhashes",json!({"image":"private-v2-marker"}))]{let mut v=application_manifest();*v.pointer_mut(pointer).unwrap()=value;assert!(VerifiedRuntimeRelease::verify(&application_request(&v)).is_err());}
    let mut v=application_manifest();v["application"]["signing_authorized"]=json!(true);assert!(VerifiedRuntimeRelease::verify(&application_request(&v)).is_err());
    let text=serde_json::to_string(&application_manifest()).unwrap();let duplicate=text.replacen("{","{\"schema\":2,",1);assert!(VerifiedRuntimeRelease::verify(&signed(duplicate.as_bytes(),&SigningKey::from_bytes(&[42;32]),APPLICATION_DOMAIN)).is_err());
    let pretty=serde_json::to_vec_pretty(&application_manifest()).unwrap();assert!(VerifiedRuntimeRelease::verify(&signed(&pretty,&SigningKey::from_bytes(&[42;32]),APPLICATION_DOMAIN)).is_err());
}
#[test]fn macos_runtime_release_application_v2_projects_exact_three_executable_expectations(){
    let release=VerifiedRuntimeRelease::verify(&application_request(&application_manifest())).unwrap();let e=release.installed_application().unwrap();
    assert_eq!(&e.operational_input(2000,2001,[1;32],[2;32],[3;32]).unwrap().bytes()[418..438],&[7;20]);
    let mut alternate=application_manifest();alternate["agent"]["cdhashes"]=json!(["0b".repeat(20)]);let selected=VerifiedRuntimeRelease::verify(&application_request(&alternate)).unwrap().installed_application().unwrap();assert_eq!(&selected.operational_input(2000,2001,[1;32],[2;32],[3;32]).unwrap().bytes()[418..438],&[11;20]);
    assert_eq!(e.executable_sizes(),[32768,16384,4096]);assert_eq!(e.executable_sha256(),[[12;32],[13;32],[10;32]]);
    assert_eq!(e.path().file_name().unwrap(),if crate::extension_update::EDITION=="community"{"Milvago Community.app"}else{"Milvago Enterprise.app"});
    assert!(release.installed_binaries().is_ok()&&release.installed_review().is_ok());
    for pointer in ["/application/app/sha256","/application/safari/sha256","/helpers/flow/sha256"]{let mut value=application_manifest();*value.pointer_mut(pointer).unwrap()=json!("1e".repeat(32));let other=VerifiedRuntimeRelease::verify(&application_request(&value)).unwrap().installed_application().unwrap();assert_ne!(e,other);}
}
#[test]fn macos_runtime_release_application_projection_refuses_historical_v1_and_unsupported_internal_context(){
    assert!(VerifiedRuntimeRelease::verify(&request(&manifest())).unwrap().installed_application().is_err());
    let mut release=VerifiedRuntimeRelease::verify(&application_request(&application_manifest())).unwrap();release.manifest.architectures.push("x86_64-apple-darwin".into());assert!(release.installed_application().is_err());
    let mut release=VerifiedRuntimeRelease::verify(&application_request(&application_manifest())).unwrap();release.application.as_mut().unwrap().agent_cdhashes[0]="00".repeat(20);assert!(release.installed_application().is_err());
}
#[test]fn macos_runtime_release_projects_only_existing_schema_two_fixed_roles(){
    let raw=request(&manifest());let release=VerifiedRuntimeRelease::verify(&raw).unwrap();release.fresh().unwrap();let runtime:Value=serde_json::from_slice(&release.runtime(1000).unwrap()).unwrap();
    assert_eq!(runtime,json!({"schema":2,"edition":crate::extension_update::EDITION,"release":env!("CARGO_PKG_VERSION"),"team_id":"AAAAAAAAAA","service_uid":1000,"agent":{"cdhashes":["07".repeat(20)]},"helpers":{"verifier":{"cdhashes":["08".repeat(20)]},"review":{"cdhashes":["09".repeat(20)]},"flow":{"cdhashes":["0a".repeat(20)]}}}));
    assert_ne!(release.commitment(),[0;32]);assert_eq!(VerifiedRuntimeRelease::verify(&release.encoded().unwrap()).unwrap().commitment(),release.commitment());
    for uid in [0,i32::MAX as u32+1,u32::MAX]{assert!(release.runtime(uid).is_err());}
}
#[test]fn macos_runtime_release_review_projection_refuses_unmeasured_architecture_pin_sets(){
    let mut value=manifest();assert!(VerifiedRuntimeRelease::verify(&request(&value)).unwrap().installed_review().is_err());
    value["architectures"]=json!(["aarch64-apple-darwin"]);assert!(VerifiedRuntimeRelease::verify(&request(&value)).unwrap().installed_review().is_ok());
    for role in ["review","verifier"]{let mut changed=value.clone();changed["helpers"][role]["cdhashes"]=json!(["11".repeat(20),"22".repeat(20)]);assert!(VerifiedRuntimeRelease::verify(&request(&changed)).unwrap().installed_review().is_err());}
}
#[test]fn macos_runtime_release_review_projection_preserves_historical_signed_context(){
    use milvago_macos_artifact_identity::{ExpectedInstalledReview,CapturedReviewPart,Edition,Architecture};
    let mut value=manifest();value["architectures"]=json!(["aarch64-apple-darwin"]);value["expires_at"]=json!((milvago_browser_agent::Timestamp::now()-time::Duration::hours(1)).rfc3339_seconds());
    let release=VerifiedRuntimeRelease::verify(&request(&value)).unwrap();assert!(release.fresh().is_err());
    let expected=ExpectedInstalledReview::new(if crate::extension_update::EDITION=="community"{Edition::Community}else{Edition::Commercial},"AAAAAAAAAA",env!("CARGO_PKG_VERSION"),&"11".repeat(32),&[Architecture::Arm64],CapturedReviewPart::new(4096,&"09".repeat(32)).unwrap(),CapturedReviewPart::new(4096,&"08".repeat(32)).unwrap(),&[[9;20]],&[[8;20]]).unwrap();assert_eq!(release.installed_review().unwrap(),expected);
    value["source_sha256"]=json!("22".repeat(32));assert_ne!(VerifiedRuntimeRelease::verify(&request(&value)).unwrap().installed_review().unwrap(),expected);
}
#[test]fn macos_runtime_release_requires_the_root_selected_key_and_exact_domain(){
    let value=manifest();let raw=request(&value);let mut changed:Value=serde_json::from_slice(&raw).unwrap();changed["release_public_key"]=json!(STANDARD.encode(SigningKey::from_bytes(&[43;32]).verifying_key().to_bytes()));assert!(VerifiedRuntimeRelease::verify(&serde_json::to_vec(&changed).unwrap()).is_err());
    let payload=serde_json::to_vec(&value).unwrap();for domain in [b"".as_slice(),b"milvago.macos-installer-source.v1\0",b"milvago.policy.v1\0"]{assert!(VerifiedRuntimeRelease::verify(&signed(&payload,&SigningKey::from_bytes(&[42;32]),domain)).is_err());}
    changed=serde_json::from_slice(&raw).unwrap();let mut payload=STANDARD.decode(changed["release_manifest"]["payload"].as_str().unwrap()).unwrap();payload[0]^=1;changed["release_manifest"]["payload"]=json!(STANDARD.encode(payload));assert!(VerifiedRuntimeRelease::verify(&serde_json::to_vec(&changed).unwrap()).is_err());
}
#[test]fn macos_runtime_release_refuses_unknown_duplicate_null_and_wrong_scalar_fields(){
    for(pointer,value)in[("/schema",json!(true)),("/team_id",json!({"image":"private-runtime-marker"})),("/helpers/flow",json!(null)),("/agent/bytes",json!(true)),("/source_sha256",json!("00".repeat(32)))]{let mut v=manifest();*v.pointer_mut(pointer).unwrap()=value;assert!(VerifiedRuntimeRelease::verify(&request(&v)).is_err());}
    for(parent,key)in[("","unknown"),("/agent","path"),("/helpers","signing_authorized")]{let mut v=manifest();v.pointer_mut(parent).unwrap()[key]=json!("private-runtime-marker");assert!(VerifiedRuntimeRelease::verify(&request(&v)).is_err());}
    let raw=serde_json::to_string(&manifest()).unwrap();for(from,to)in[("{","{\"schema\":1,"),("\"agent\":{","\"agent\":{\"bytes\":4096,")]{let payload=raw.replacen(from,to,1);assert!(VerifiedRuntimeRelease::verify(&signed(payload.as_bytes(),&SigningKey::from_bytes(&[42;32]),DOMAIN)).is_err());}
}
#[test]fn macos_runtime_release_binds_compiled_context_and_closed_architectures(){
    for(pointer,value)in[("/schema",json!(2)),("/kind",json!("other")),("/edition",json!("other")),("/platform",json!("linux")),("/release",json!("0.0.0")),("/team_id",json!("aaaaAAAAAA")),("/architectures",json!([])),("/architectures",json!(["arm64e-apple-darwin"])),("/architectures",json!(["x86_64-apple-darwin","aarch64-apple-darwin"])),("/architectures",json!(["aarch64-apple-darwin","aarch64-apple-darwin"]))]{let mut v=manifest();*v.pointer_mut(pointer).unwrap()=value;assert!(VerifiedRuntimeRelease::verify(&request(&v)).is_err());}
}
#[test]fn macos_runtime_release_refuses_each_invalid_role_size_hash_and_pin_set(){
    for pointer in ["/agent","/helpers/flow","/helpers/review","/helpers/verifier"]{for(key,value)in[("bytes",json!(32)),("bytes",json!(134217729)),("sha256",json!("00".repeat(32))),("sha256",json!("AA".repeat(32))),("cdhashes",json!([])),("cdhashes",json!(["00".repeat(20)])),("cdhashes",json!(["AA".repeat(20)])),("cdhashes",json!(["11".repeat(20),"11".repeat(20)])),("cdhashes",json!(["22".repeat(20),"11".repeat(20)])),("cdhashes",json!(vec!["11".repeat(20);5]))]{let mut v=manifest();v.pointer_mut(pointer).unwrap()[key]=value;assert!(VerifiedRuntimeRelease::verify(&request(&v)).is_err(),"{pointer}/{key}");}}
}
#[test]fn macos_runtime_release_distinguishes_authentic_existing_requirements_from_fresh_publication(){
    let mut v=manifest();v["expires_at"]=json!((milvago_browser_agent::Timestamp::now()-time::Duration::hours(1)).rfc3339_seconds());let release=VerifiedRuntimeRelease::verify(&request(&v)).unwrap();assert!(release.fresh().is_err());assert!(release.runtime(1000).is_ok());
    for value in ["not-time","2035-01-01T00:00:00+00:00","2035-01-01T00:00:00.001Z","+10000-01-01T00:00:00Z","-0001-01-01T00:00:00Z","2035-01-01T00:00:60Z","2035-99-99T99:99:99Z"]{v["expires_at"]=json!(value);assert!(VerifiedRuntimeRelease::verify(&request(&v)).is_err());}
}
#[test]fn macos_runtime_release_admission_budget_never_extends_after_wall_clock_rollback(){
    let release=VerifiedRuntimeRelease::verify(&request(&manifest())).unwrap();release.fresh().unwrap();let started=Instant::now();
    let capped=release.publication_budget(milvago_browser_agent::Timestamp::now(),started).unwrap();assert_eq!(capped.deadline,started+Duration::from_secs(30));
    let near=release.publication_budget(release.expires-time::Duration::milliseconds(1),Instant::now()-Duration::from_millis(2)).unwrap();
    assert!(release.fresh().is_ok());assert!(near.check().is_err());assert!(release.publication_budget(release.expires,Instant::now()).is_err());
}
#[test]fn macos_runtime_release_requires_canonical_payload_and_base64_without_echoing_input(){
    let v=manifest();let payload=serde_json::to_vec_pretty(&v).unwrap();assert!(VerifiedRuntimeRelease::verify(&signed(&payload,&SigningKey::from_bytes(&[42;32]),DOMAIN)).is_err());
    let raw=request(&v);for pointer in ["/release_public_key","/release_manifest/payload","/release_manifest/signature"]{let mut changed:Value=serde_json::from_slice(&raw).unwrap();let value=changed.pointer_mut(pointer).unwrap();*value=json!(format!("{} ",value.as_str().unwrap()));assert!(VerifiedRuntimeRelease::verify(&serde_json::to_vec(&changed).unwrap()).is_err());}
    for raw in [b"{\"image\":\"private-runtime-marker\"}".to_vec(),vec![b'x';INPUT_LIMIT+1],Vec::new(),b"null".to_vec()]{assert_eq!(VerifiedRuntimeRelease::verify(&raw).err().unwrap().to_string(),"macOS runtime release requires reconciliation");}
}

fn with_collector(mut v: Value) -> Value {
    v["helpers"]["collector"] = json!({"bundle_sha256":"a3".repeat(32),"package_sha256":"b4".repeat(32)});
    v
}

#[test]
fn collector_delivery_is_canonical_and_commercial_application_only() {
    let v = with_collector(application_manifest());
    let result = VerifiedRuntimeRelease::verify(&application_request(&v));
    assert_eq!(result.is_ok(), crate::extension_update::EDITION == "commercial");
    assert!(VerifiedRuntimeRelease::verify(&request(&with_collector(manifest()))).is_err());
    for bad in [
        Value::Null, json!(true), json!({}), json!("image/png"),
        json!({"bundle_sha256":"a3".repeat(32)}),
        json!({"package_sha256":"b4".repeat(32)}),
        json!({"bundle_sha256":"a3".repeat(32),"package_sha256":"a3".repeat(32)}),
        json!({"bundle_sha256":"a3".repeat(32),"package_sha256":"b4".repeat(32),"extra":0}),
    ] {
        let mut changed = v.clone();
        changed["helpers"]["collector"] = bad;
        assert!(VerifiedRuntimeRelease::verify(&application_request(&changed)).is_err());
    }
    for key in ["bundle_sha256", "package_sha256"] {
        for invalid in [json!("00".repeat(32)), json!("12".repeat(31)), json!("AA".repeat(32)),
                        json!("xy".repeat(32)), json!([1,2]), json!(false)] {
            let mut changed = v.clone();
            changed["helpers"]["collector"][key] = invalid;
            assert!(VerifiedRuntimeRelease::verify(&application_request(&changed)).is_err());
        }
    }
}

#[test]
fn historical_runtime_cannot_authorize_a_combined_package() {
    let base = VerifiedRuntimeRelease::verify(&application_request(&application_manifest())).unwrap();
    let next = base.successor(&application_request(&successor_manifest())).unwrap();
    next.check_package(false, &"b4".repeat(32)).unwrap();
    assert!(next.check_package(true, &"b4".repeat(32)).is_err());
    next.require_standalone().unwrap();
    assert!(base.check_collector(&"22".repeat(32), &"a3".repeat(32)).is_err());
    assert_eq!(base.check_collector(&"11".repeat(32), &"a3".repeat(32)).is_ok(),
               crate::extension_update::EDITION == "commercial");
}

#[cfg(feature = "enterprise-extension")]
#[test]
fn collector_signature_binds_the_bundle_source_and_final_package() {
    let legacy = application_manifest();
    let paired = with_collector(legacy.clone());
    let base = VerifiedRuntimeRelease::verify(&application_request(&legacy)).unwrap();
    let current = VerifiedRuntimeRelease::verify(&application_request(&paired)).unwrap();
    assert_ne!(base.commitment(), current.commitment());
    assert_eq!(base.runtime(501).unwrap(), current.runtime(501).unwrap());
    current.check_collector(&"11".repeat(32), &"a3".repeat(32)).unwrap();
    assert!(current.check_collector(&"11".repeat(32), &"b4".repeat(32)).is_err());
    assert!(current.check_collector(&"22".repeat(32), &"a3".repeat(32)).is_err());
    let mut altered: Value = serde_json::from_slice(&application_request(&legacy)).unwrap();
    altered["release_manifest"]["payload"] = json!(STANDARD.encode(serde_json::to_vec(&paired).unwrap()));
    assert!(VerifiedRuntimeRelease::verify(&serde_json::to_vec(&altered).unwrap()).is_err());
    assert!(current.successor(&application_request(&successor_manifest())).is_err());
    let newer = application_request(&with_collector(successor_manifest()));
    for previous in [base, current] {
        let next = previous.successor(&newer).unwrap();
        next.check_package(true, &"b4".repeat(32)).unwrap();
        assert!(next.check_package(true, &"a3".repeat(32)).is_err());
        assert!(next.check_package(false, &"b4".repeat(32)).is_err());
        assert!(next.require_standalone().is_err());
    }
}
