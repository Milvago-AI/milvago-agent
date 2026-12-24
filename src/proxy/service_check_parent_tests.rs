use super::*;
fn facts()->Facts{Facts{uid:1000,gid:1001,user:uuid::Uuid::from_bytes([1;16]),group:uuid::Uuid::from_bytes([2;16]),directory:crate::macos_file_identity::PersistentIdentity{volume:[17;16],inode:2},anchor:[3;32],runtime:[4;32],machine:[5;32],installation:[6;32],authority:[7;32],policy:[8;32],catalogue:[9;32],generation:0,scope:[10;32],tls:Some([11;32])}}
fn request()->ParentReleaseRequest{ParentReleaseRequest{schema:1,kind:KIND.into(),nonce:[12;32],snapshot:[13;32],operation:uuid::Uuid::from_bytes([14;16]),previous:[15;32],current:[16;32],original_end:123456789,expected:facts()}}
fn reply(request:&ParentReleaseRequest)->Vec<u8>{serde_json::to_vec(&ParentReply{schema:1,kind:KIND.into(),nonce:request.nonce,request:exchange_hash(&request.bytes().unwrap()),snapshot:request.snapshot,observed:request.expected.clone()}).unwrap()}
#[test]
fn service_parent_read_cannot_cross_active_or_current_release_purposes(){
    let request=request();let bytes=request.bytes().unwrap();let parsed=ParentReleaseRequest::parse(&bytes).unwrap();parsed.check_reply(&reply(&request)).unwrap();assert_eq!(parsed.original_end(),123456789);assert_eq!(parsed.expected(),&facts());assert_eq!(parsed.mutation_context(),request.mutation_context());
    assert!(Request::parse(&bytes).is_err());assert!(ReleaseRequest::parse(&bytes).is_err());
    let ordinary=Request::new(facts(),JobState::Prepared).unwrap();let current=ReleaseRequest{schema:1,nonce:[21;32],snapshot:[22;32],expected:facts()};
    assert!(ParentReleaseRequest::parse(&ordinary.bytes().unwrap()).is_err());assert!(ParentReleaseRequest::parse(&current.bytes().unwrap()).is_err());assert!(ordinary.check_reply(&reply(&request)).is_err());assert!(current.check_reply(&reply(&request)).is_err());assert!(request.check_reply(&ordinary.reply(facts()).unwrap()).is_err());
}
#[test]
fn service_parent_read_reply_binds_original_end_operation_pair_nonce_snapshot_and_facts(){
    let original=request();let bytes=reply(&original);original.check_reply(&bytes).unwrap();
    for field in 0..9{let mut other=original.clone();match field{0=>other.original_end+=1,1=>other.operation=uuid::Uuid::new_v4(),2=>other.previous[0]^=1,3=>other.current[0]^=1,4=>other.nonce[0]^=1,5=>other.snapshot[0]^=1,6=>other.expected.generation+=1,7=>other.expected.runtime[0]^=1,_=>other.expected.tls=None}assert!(other.check_reply(&bytes).is_err(),"{field}");}
    for field in 0..7{let mut value:ParentReply=serde_json::from_slice(&bytes).unwrap();match field{0=>value.schema=2,1=>value.kind="macos-release-read".into(),2=>value.nonce[0]^=1,3=>value.request[0]^=1,4=>value.snapshot[0]^=1,5=>value.observed.uid+=1,_=>value.observed.authority[0]^=1}assert!(original.check_reply(&serde_json::to_vec(&value).unwrap()).is_err());}
}
#[test]
fn service_parent_read_closed_canonical_bounded_hostile_inputs(){
    let request=request();let bytes=request.bytes().unwrap();let response=reply(&request);
    for value in [vec![],b"null".to_vec(),b"[]".to_vec(),b"\x89PNG\r\n".to_vec(),vec![255],vec![b' ';LIMIT+1]]{assert!(ParentReleaseRequest::parse(&value).is_err());assert!(request.check_reply(&value).is_err());}
    let mut trailing=bytes.clone();trailing.push(b' ');assert!(ParentReleaseRequest::parse(&trailing).is_err());let mut trailing=response;trailing.push(b' ');assert!(request.check_reply(&trailing).is_err());
    for key in ["jobs","pid","activate","ignore_fence","execute","peer_policy"]{let mut value:serde_json::Value=serde_json::from_slice(&bytes).unwrap();value[key]=true.into();assert!(ParentReleaseRequest::parse(&serde_json::to_vec(&value).unwrap()).is_err());}
    let text=String::from_utf8(bytes).unwrap();assert!(ParentReleaseRequest::parse(format!("{{\"schema\":1,{}",&text[1..]).as_bytes()).is_err());
}
#[test]
fn service_parent_read_rejects_invalid_context_end_and_fact_shapes(){
    for field in 0..13{let mut value=request();match field{0=>value.schema=2,1=>value.kind.clear(),2=>value.nonce=[0;32],3=>value.snapshot=[0;32],4=>value.operation=uuid::Uuid::nil(),5=>value.operation=uuid::Uuid::max(),6=>value.previous=[0;32],7=>value.current=value.previous,8=>value.original_end=0,9=>value.original_end=u64::MAX,10=>value.expected.uid=0,11=>value.expected.directory.inode=0,_=>value.expected.tls=Some([0;32])}assert!(value.bytes().is_err());assert!(ParentReleaseRequest::parse(&serde_json::to_vec(&value).unwrap()).is_err());}
    for key in ["original_end","operation","current","expected"]{let mut value:serde_json::Value=serde_json::from_slice(&request().bytes().unwrap()).unwrap();value[key]=serde_json::json!({"image":"png"});assert!(ParentReleaseRequest::parse(&serde_json::to_vec(&value).unwrap()).is_err());}
}
#[test]
fn service_parent_read_numeric_end_never_renews_the_window(){
    let value=request();value.check_time(1).unwrap();value.check_time(value.original_end()-1).unwrap();for now in [0,value.original_end(),value.original_end()+1,u64::MAX]{assert!(value.check_time(now).is_err());}
    let parsed=ParentReleaseRequest::parse(&value.bytes().unwrap()).unwrap();assert_eq!(parsed.original_end(),value.original_end());assert!(parsed.check_time(value.original_end()).is_err());
}
#[test]
fn service_parent_read_rejects_unknown_reply_data_and_field_types(){
    let value=request();let bytes=reply(&value);
    for key in ["activate","original_end","operation","ignore_fence","clock_capability"]{let mut data:serde_json::Value=serde_json::from_slice(&bytes).unwrap();data[key]=true.into();assert!(value.check_reply(&serde_json::to_vec(&data).unwrap()).is_err());}
    for key in ["nonce","request","snapshot","observed"]{let mut data:serde_json::Value=serde_json::from_slice(&bytes).unwrap();data[key]=serde_json::json!(["image/png"]);assert!(value.check_reply(&serde_json::to_vec(&data).unwrap()).is_err());}
}
#[test]#[ignore="isolated actual current worker snapshot and canonical parent reply; no native peer authentication claim"]
fn service_parent_read_root_current_snapshot_binds_actual_reply(){
    use std::{fs,os::unix::fs::PermissionsExt};assert_eq!(unsafe{libc::geteuid()},0);let root=tempfile::tempdir().unwrap();fs::set_permissions(root.path(),fs::Permissions::from_mode(0o755)).unwrap();
    let runtime=serde_json::to_vec(&serde_json::json!({"schema":2,"edition":crate::extension_update::EDITION,"release":env!("CARGO_PKG_VERSION"),"service_uid":1000,"team_id":"AAAAAAAAAA","agent":{"cdhashes":["44".repeat(20)]},"helpers":{"verifier":{"cdhashes":["11".repeat(20)]},"review":{"cdhashes":["22".repeat(20)]},"flow":{"cdhashes":["33".repeat(20)]}}})).unwrap();
    let mut value=request();
    // Preserve the producer's canonical field order.
    let fence=format!("{{\"schema\":1,\"operation\":\"{}\",\"intent\":{},\"previous\":{},\"current\":{}}}",value.operation,serde_json::to_string(&[1u8;32]).unwrap(),serde_json::to_string(&value.previous).unwrap(),serde_json::to_string(&value.current).unwrap()).into_bytes();
    for(name,bytes)in [("runtime.json",runtime.as_slice()),(crate::proxy::service_launchd::RELEASE_MUTATION,fence.as_slice())]{fs::write(root.path().join(name),bytes).unwrap();fs::set_permissions(root.path().join(name),fs::Permissions::from_mode(0o644)).unwrap();}
    let base=Directory::open(root.path(),0,false).unwrap();let snapshot=Snapshot::capture(&base).unwrap();value.snapshot=snapshot.commitment().unwrap();value.expected.runtime=snapshot.runtime_digest();let response=value.reply_current(value.expected.clone(),&snapshot,&base).unwrap();value.check_reply(&response).unwrap();
    let path=root.path().join(crate::proxy::service_launchd::RELEASE_MUTATION);let bytes=fs::read(&path).unwrap();fs::rename(&path,root.path().join("original-fence")).unwrap();fs::write(&path,bytes).unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o644)).unwrap();assert!(value.reply_current(value.expected.clone(),&snapshot,&base).is_err());base.close().unwrap();
}
