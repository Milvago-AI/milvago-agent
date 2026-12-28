use super::*;
use serde_json::Value;
fn request()->Value{
    let part=|bytes,n|json!({"bytes":bytes,"sha256":hex(&[n;32])});let binary="milvago-browser-agent";
    let pins=serde_json::to_string(&json!({"schema":1,"edition":"community","release":"9.99.1","team_id":"AAAAAAAAAA","agent":{"cdhashes":[hex(&[21;20]),hex(&[22;20])]}})).unwrap();
    let mut provider=json!({"artifact":"/signed/ai.milvago.community.network-proxy.systemextension","executable":part(4096,37),"info":part(128,38),"pins":part(pins.len()as u64,39),"agent_pins":pins,"provisioning_profile":part(128,40),"resource_seal":part(128,41),"locales":[part(128,42),part(128,43),part(128,44),part(128,45)]});
    provider["build_input"]=json!({"artifact":"/unsigned/ai.milvago.community.network-proxy.systemextension","executable":part(2048,117),"info":provider["info"],"pins":provider["pins"],"provisioning_profile":provider["provisioning_profile"],"locales":provider["locales"]});
    json!({"schema":1,"role":"runtime-signing-request","edition":"community","team_id":"AAAAAAAAAA","release":"9.99.1","source_sha256":hex(&[17;32]),"architecture":"aarch64-apple-darwin","expires_at":"2099-12-31T23:59:59Z",
        "agents":[{"architecture":"aarch64-apple-darwin","artifact":format!("/signed/arm/{binary}"),"executable":part(4096,31),"build_input":{"artifact":format!("/unsigned/arm/{binary}"),"executable":part(2048,111)}},{"architecture":"x86_64-apple-darwin","artifact":format!("/signed/intel/{binary}"),"executable":part(8192,32),"build_input":{"artifact":format!("/unsigned/intel/{binary}"),"executable":part(2048,112)}}],
        "verifier":{"artifact":"/signed/milvago-code-verifier","executable":part(4096,33),"build_input":{"artifact":"/unsigned/milvago-code-verifier","executable":part(2048,113)}},
        "review":{"artifact":"/signed/Milvago Review.app","review":part(8192,34),"verifier":part(4096,33),"info":part(128,35),"resource_seal":part(128,36),"build_input":{"artifact":"/unsigned/Milvago Review.app","review":part(4096,114),"verifier":part(2048,113),"info":part(128,35)}},"provider":provider})
}
fn encode(v:&Value)->Vec<u8>{serde_json::to_vec(v).unwrap()}
fn application_request()->Value{
    let runtime=request();let part=|bytes,n|json!({"bytes":bytes,"sha256":hex(&[n;32])});
    let mut provider=runtime["provider"].clone();provider.as_object_mut().unwrap().remove("artifact");provider.as_object_mut().unwrap().remove("build_input");
    let mut unsigned_provider=runtime["provider"]["build_input"].clone();unsigned_provider.as_object_mut().unwrap().remove("artifact");
    let resources=(0..crate::SAFARI_RESOURCE_COUNT as u8).map(|i|part(128,200+i)).collect::<Vec<_>>();let locales=(0..8).map(|i|part(128,86+i)).collect::<Vec<_>>();
    let pins=serde_json::to_string(&json!({"schema":1,"edition":"community","release":"9.99.1","team_id":"AAAAAAAAAA","agent_cdhashes":[hex(&[21;20]),hex(&[22;20])]})).unwrap();
    let app=json!({"schema":1,"role":"application-bundle","edition":"community","team_id":"AAAAAAAAAA","release":"9.99.1","source_sha256":hex(&[17;32]),"architectures":["aarch64-apple-darwin"],"artifact":"/signed/Milvago Community.app","root_agent_pins":hex(ExpectedApplicationAgentPins::new(Edition::Community,"AAAAAAAAAA","9.99.1",&hex(&[17;32]),Architecture::Arm64,[21;20]).unwrap().encoded()),
        "executable":part(32768,82),"info":part(128,83),"provisioning_profile":part(128,84),"resource_seal":part(128,85),"locales":locales,
        "safari":{"executable":part(16384,51),"info":part(128,52),"resource_seal":part(128,53),"resources":resources,"agent_pins":pins},"provider":provider,
        "build_input":{"artifact":"/unsigned/Milvago Community.app","executable":part(16384,182),"info":part(128,83),"provisioning_profile":part(128,84),"locales":locales,
            "safari":{"executable":part(8192,151),"info":part(128,52),"resources":resources},"provider":unsigned_provider}});
    json!({"schema":2,"role":"application-runtime-signing-request","runtime":runtime,"application":app})
}
#[test]fn application_runtime_cli_prepares_complete_capture_contract_for_both_editions_and_architectures(){
    for edition in ["community","commercial"]{for arch in ["aarch64-apple-darwin","x86_64-apple-darwin"]{
        let mut v=application_request();v["runtime"]["architecture"]=json!(arch);v["application"]["architectures"]=json!([arch]);
        if edition=="commercial"{v=serde_json::from_str(&serde_json::to_string(&v).unwrap().replace("community","commercial").replace("milvago-browser-agent","milvago-commercial-bridge").replace("Milvago Community.app","Milvago Enterprise.app")).unwrap();
            let size=v["runtime"]["provider"]["agent_pins"].as_str().unwrap().len();for pointer in ["/runtime/provider/pins/bytes","/runtime/provider/build_input/pins/bytes","/application/provider/pins/bytes","/application/build_input/provider/pins/bytes"]{*v.pointer_mut(pointer).unwrap()=json!(size);}}
        v["application"]["root_agent_pins"]=json!(hex(ExpectedApplicationAgentPins::new(if edition=="community"{Edition::Community}else{Edition::Commercial},"AAAAAAAAAA","9.99.1",&hex(&[17;32]),Architecture::parse(arch).unwrap(),[if arch.starts_with("aarch64"){21}else{22};20]).unwrap().encoded()));
        let raw=encode(&v);assert!(raw.len()<=16384);let p=prepare_application_request(&raw).unwrap();assert_eq!(p.runtime.context.architecture().target(),arch);
    }}
}
#[test]fn application_runtime_cli_refuses_facts_private_keys_wrong_types_and_missing_build_capture(){
    for key in ["observations","private_key","signature","canonical_payload","signing_authorized","release_reserved"]{let mut v=application_request();v[key]=json!(true);assert!(prepare_application_request(&encode(&v)).is_err());}
    for pointer in ["/application/team_id","/runtime/release","/application/source_sha256","/application/architectures","/application/executable/bytes"]{let mut v=application_request();*v.pointer_mut(pointer).unwrap()=json!({"image":"private-application-marker"});assert!(prepare_application_request(&encode(&v)).is_err());}
    let mut v=application_request();v["application"]["build_input"]=Value::Null;assert!(prepare_application_request(&encode(&v)).is_err());v["application"].as_object_mut().unwrap().remove("build_input");assert!(prepare_application_request(&encode(&v)).is_err());
}
#[test]fn application_runtime_cli_refuses_foreign_composite_context_before_native_observation(){
    for which in 0..5{let mut v=application_request();let mut app=v["application"].clone();match which{
        0=>{app=serde_json::from_str(&serde_json::to_string(&app).unwrap().replace("community","commercial").replace("Milvago Community.app","Milvago Enterprise.app")).unwrap();let size=app["provider"]["agent_pins"].as_str().unwrap().len();app["provider"]["pins"]["bytes"]=json!(size);app["build_input"]["provider"]["pins"]["bytes"]=json!(size);},
        1=>app=serde_json::from_str(&serde_json::to_string(&app).unwrap().replace("AAAAAAAAAA","BBBBBBBBBB")).unwrap(),
        2=>app=serde_json::from_str(&serde_json::to_string(&app).unwrap().replace("9.99.1","9.99.2")).unwrap(),
        3=>app["source_sha256"]=json!(hex(&[18;32])),_=>app["architectures"]=json!(["x86_64-apple-darwin"])
    }
        app["root_agent_pins"]=json!(hex(ExpectedApplicationAgentPins::new(edition(app["edition"].as_str().unwrap()).unwrap(),app["team_id"].as_str().unwrap(),app["release"].as_str().unwrap(),app["source_sha256"].as_str().unwrap(),Architecture::parse(app["architectures"][0].as_str().unwrap()).unwrap(),[21;20]).unwrap().encoded()));
        let isolated:ApplicationRequest=serde_json::from_value(app.clone()).unwrap();assert!(crate::prepare_application(&isolated).is_ok(),"foreign expected-input control{which}");
        v["application"]=app;assert_eq!(prepare_application_request(&encode(&v)).err(),Some(Error::Metadata),"context{which}");}
    for arches in [json!([]),json!(["x86_64-apple-darwin"]),json!(["aarch64-apple-darwin","x86_64-apple-darwin"])]{let mut v=application_request();v["application"]["architectures"]=arches;assert!(prepare_application_request(&encode(&v)).is_err());}
    let mut v=application_request();v["schema"]=json!(1);assert!(prepare_application_request(&encode(&v)).is_err());v=application_request();v["role"]=json!("runtime-signing-request");assert!(prepare_application_request(&encode(&v)).is_err());
}
#[test]fn application_runtime_cli_refuses_alias_relative_traversal_and_foreign_bundle_paths(){
    for path in ["relative/Milvago Community.app","/signed/../Milvago Community.app","/signed//Milvago Community.app","/signed/Host.app/Milvago Community.app","/signed/Milvago Enterprise.app","/signed/Milvago Review.app"]{let mut v=application_request();v["application"]["artifact"]=json!(path);assert!(prepare_application_request(&encode(&v)).is_err());}
    let mut v=application_request();v["application"]["artifact"]=v["application"]["build_input"]["artifact"].clone();assert!(prepare_application_request(&encode(&v)).is_err());
}
#[test]fn application_runtime_cli_has_closed_bound_duplicate_fields_and_no_portable_native_success(){
    let raw=encode(&application_request());assert!(raw.len()<16384);let text=String::from_utf8(raw.clone()).unwrap();
    let duplicate=text.replacen("{","{\"schema\":2,",1);assert!(prepare_application_request(duplicate.as_bytes()).is_err());
    let mut large=raw.clone();large.resize(16385,b' ');assert!(prepare_application_request(&large).is_err());let mut trailing=raw.clone();trailing.push(b'x');assert!(prepare_application_request(&trailing).is_err());
    #[cfg(not(target_os="macos"))]{assert_eq!(execute_application(&raw).err(),Some(Error::Unavailable));assert_eq!(crate::execute(&raw).err(),Some(Error::Unavailable));}
    assert!(prepare(&raw).is_err());
}
fn refused(v:&Value){assert!(matches!(execute(&encode(v)),Err(Error::Expected)));}
#[test]fn runtime_release_cli_valid_capture_contract_prepares_without_claiming_native_success(){let v=request();let p=prepare(&encode(&v)).unwrap();assert_eq!(p.agents.len(),2);assert_eq!(p.context.architecture(),Architecture::Arm64);}
#[cfg(not(target_os="macos"))]
#[test]fn runtime_release_cli_has_no_portable_native_or_json_observation_fallback(){let v=request();assert_eq!(execute(&encode(&v)).err(),Some(Error::Unavailable));let mut v=v;v["observations"]=json!({"verified":true});refused(&v);}
#[test]fn runtime_release_cli_contract_covers_both_editions_and_selected_architectures(){for edition in ["community","commercial"]{for architecture in ["aarch64-apple-darwin","x86_64-apple-darwin"]{let mut v=request();v["architecture"]=json!(architecture);if edition=="commercial"{let raw=serde_json::to_string(&v).unwrap().replace("community","commercial").replace("milvago-browser-agent","milvago-commercial-bridge");v=serde_json::from_str(&raw).unwrap();let bytes=v["provider"]["agent_pins"].as_str().unwrap().len();v["provider"]["pins"]["bytes"]=json!(bytes);v["provider"]["build_input"]["pins"]["bytes"]=json!(bytes);}let p=prepare(&encode(&v)).unwrap_or_else(|e|panic!("{edition}/{architecture}: {e:?}"));assert_eq!(p.context.architecture().target(),architecture);}}}
#[test]fn runtime_release_cli_closed_fields_refuse_declared_authority_and_private_keys(){for key in ["observations","source_provenance_verified","signing_authorized","release_reserved","private_key","signature","canonical_payload","signing_message_hex"]{let mut v=request();v[key]=json!("runtime-private-marker");refused(&v);}for key in ["binary","portable_proxy","role","signature_verified"]{let mut v=request();v["agents"][0][key]=json!(true);refused(&v);}}
#[test]fn runtime_release_cli_requires_every_build_capture_and_refuses_null(){for role in ["verifier","review","provider"]{let mut v=request();v[role]["build_input"]=Value::Null;refused(&v);v[role].as_object_mut().unwrap().remove("build_input");refused(&v);}let mut v=request();v["agents"][0]["build_input"]=Value::Null;refused(&v);}
#[test]fn runtime_release_cli_images_wrong_types_and_boolean_numbers_are_refused(){for key in ["team_id","release","source_sha256","architecture","expires_at"]{let mut v=request();v[key]=json!({"image":"runtime-private-marker"});refused(&v);}for key in ["agents","verifier","review","provider"]{let mut v=request();v[key]=json!("runtime-private-marker");refused(&v);}let mut v=request();v["schema"]=json!(true);refused(&v);v=request();v["provider"]["executable"]["bytes"]=json!(true);refused(&v);}
#[test]fn runtime_release_cli_duplicated_fields_are_never_last_value_wins(){let raw=String::from_utf8(encode(&request())).unwrap();for(key,duplicate)in[("schema","1"),("role","\"runtime-signing-request\""),("team_id","\"AAAAAAAAAA\"")]{let marker=format!("\"{key}\":");let doubled=raw.replacen(&marker,&format!("\"{key}\":{duplicate},{marker}"),1);assert!(matches!(execute(doubled.as_bytes()),Err(Error::Expected)));}let doubled=raw.replacen("\"build_input\":{","\"build_input\":{\"artifact\":\"/duplicate\",",1);assert!(matches!(execute(doubled.as_bytes()),Err(Error::Expected)));}
#[test]fn runtime_release_cli_requires_two_distinct_agent_architectures(){for count in [0,1,3]{let mut v=request();let agents=v["agents"].as_array_mut().unwrap();if count<2{agents.truncate(count);}else{agents.push(agents[0].clone());}refused(&v);}let mut v=request();v["agents"][1]["architecture"]=v["agents"][0]["architecture"].clone();refused(&v);}
#[test]fn runtime_release_cli_paths_are_fixed_standalone_and_nonoverlapping(){for path in ["relative/milvago-code-verifier","/signed/../milvago-code-verifier","/signed//milvago-code-verifier","/signed/Host.app/milvago-code-verifier","/signed/other","/signed/milvago-code-verifier\0"]{let mut v=request();v["verifier"]["artifact"]=json!(path);refused(&v);}let mut v=request();v["agents"][1]["artifact"]=v["agents"][0]["artifact"].clone();refused(&v);v=request();v["review"]["artifact"]=v["review"]["build_input"]["artifact"].clone();refused(&v);}
#[test]fn runtime_release_cli_checks_all_capture_relations_before_native_inspection(){for which in 0..8{let mut v=request();match which{0=>v["agents"][1]["build_input"]["executable"]["bytes"]=json!(8192),1=>v["verifier"]["build_input"]["executable"]["bytes"]=json!(4096),2=>v["review"]["verifier"]["sha256"]=json!("99".repeat(32)),3=>v["review"]["build_input"]["verifier"]["sha256"]=json!("99".repeat(32)),4=>v["review"]["build_input"]["info"]["sha256"]=json!("99".repeat(32)),5=>v["provider"]["build_input"]["locales"][3]["sha256"]=json!("99".repeat(32)),6=>v["provider"]["build_input"]["provisioning_profile"]["sha256"]=json!("99".repeat(32)),_=>v["provider"]["build_input"]["executable"]["bytes"]=json!(4096)}refused(&v);}}
#[test]fn runtime_release_cli_input_bound_rejects_trailing_and_oversized_documents(){let raw=encode(&request());assert!(raw.len()<16384);let mut bad=raw.clone();bad.push(b'x');assert!(matches!(execute(&bad),Err(Error::Expected)));let mut large=raw;large.resize(16385,b' ');assert!(matches!(execute(&large),Err(Error::Expected)));assert!(matches!(execute(&[]),Err(Error::Expected)));}
