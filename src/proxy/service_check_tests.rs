use super::*;
use std::time::{Duration,Instant};
fn facts()->Facts{Facts{uid:1000,gid:1001,user:uuid::Uuid::from_bytes([1;16]),group:uuid::Uuid::from_bytes([2;16]),directory:crate::macos_file_identity::PersistentIdentity{volume:[17;16],inode:2},
    anchor:[3;32],runtime:[4;32],machine:[5;32],installation:[6;32],authority:[7;32],policy:[8;32],catalogue:[9;32],generation:0,scope:[10;32],tls:Some([11;32])}}
fn release_request()->ReleaseRequest{ReleaseRequest{schema:1,nonce:[21;32],snapshot:[22;32],expected:facts()}}
fn release_reply(request:&ReleaseRequest)->Vec<u8>{serde_json::to_vec(&ReleaseReply{schema:1,nonce:request.nonce,request:release_hash(&request.bytes().unwrap()),snapshot:request.snapshot,observed:facts()}).unwrap()}
#[test]fn service_release_request_and_ordinary_request_cannot_cross_purposes(){
    let request=release_request();let bytes=request.bytes().unwrap();ReleaseRequest::parse(&bytes).unwrap();assert!(Request::parse(&bytes).is_err());
    let ordinary=Request::new(facts(),JobState::Prepared).unwrap();assert!(ReleaseRequest::parse(&ordinary.bytes().unwrap()).is_err());
    let reply=release_reply(&request);request.check_reply(&reply).unwrap();assert!(ordinary.check_reply(&reply).is_err());
    assert!(request.check_reply(&ordinary.reply(facts()).unwrap()).is_err());
}
#[test]fn service_release_request_reply_binds_nonce_snapshot_full_request_and_facts(){
    let request=release_request();let reply=release_reply(&request);request.check_reply(&reply).unwrap();
    for field in 0..4{let mut other=request.clone();match field{0=>other.nonce[0]^=1,1=>other.snapshot[0]^=1,2=>other.expected.runtime[0]^=1,_=>other.expected.generation+=1}assert!(other.check_reply(&reply).is_err());}
    for field in 0..6{let mut other:ReleaseReply=serde_json::from_slice(&reply).unwrap();match field{0=>other.schema=2,1=>other.nonce[0]^=1,2=>other.request[0]^=1,3=>other.snapshot[0]^=1,4=>other.observed.authority[0]^=1,_=>other.observed.tls=None}assert!(request.check_reply(&serde_json::to_vec(&other).unwrap()).is_err());}
}
#[test]fn service_release_request_is_canonical_closed_and_bounded(){
    let request=release_request();let bytes=request.bytes().unwrap();let reply=release_reply(&request);
    for value in [vec![],b"null".to_vec(),b"[]".to_vec(),b"\x89PNG\r\n".to_vec(),vec![255],vec![b' ';LIMIT+1]]{assert!(ReleaseRequest::parse(&value).is_err());assert!(request.check_reply(&value).is_err());}
    let mut trailing=bytes.clone();trailing.push(b' ');assert!(ReleaseRequest::parse(&trailing).is_err());
    let mut trailing=reply;trailing.push(b' ');assert!(request.check_reply(&trailing).is_err());
    for key in ["jobs","pid","activate","ignore_fence","execute"]{let mut value:serde_json::Value=serde_json::from_slice(&bytes).unwrap();value[key]=true.into();assert!(ReleaseRequest::parse(&serde_json::to_vec(&value).unwrap()).is_err());}
    let text=String::from_utf8(bytes).unwrap();assert!(ReleaseRequest::parse(format!("{{\"schema\":1,{}",&text[1..]).as_bytes()).is_err());
}
#[test]fn service_release_request_rejects_invalid_nonce_snapshot_account_or_schema(){
    for field in 0..7{let mut request=release_request();match field{0=>request.schema=2,1=>request.nonce=[0;32],2=>request.snapshot=[0;32],3=>request.expected.uid=0,4=>request.expected.directory.inode=0,5=>request.expected.scope=[0;32],_=>request.expected.tls=Some([0;32])}assert!(request.bytes().is_err());assert!(ReleaseRequest::parse(&serde_json::to_vec(&request).unwrap()).is_err());}
}
fn guard(deadline:Instant)->impl FnMut()->Result<()>{move||if Instant::now()<deadline{Ok(())}else{Err(refused())}}
#[test]fn service_check_reply_requires_independent_exact_facts_and_request_nonce(){
    let request=Request::new(facts(),JobState::Published).unwrap();let bytes=request.reply(facts()).unwrap();request.check_reply(&bytes).unwrap();
    let original_facts = facts().commitment().unwrap();
    assert_eq!(original_facts, public_digest(&serde_json::to_vec(&facts()).unwrap()));
    assert!(Request::new(facts(),JobState::Published).unwrap().check_reply(&bytes).is_err());
    let mut other_mode=request.clone();other_mode.jobs=JobState::Prepared;
    assert!(other_mode.check_reply(&bytes).is_err());
    assert_eq!(Request::parse(&other_mode.bytes().unwrap()).unwrap().jobs,JobState::Prepared);
    other_mode.jobs=JobState::Recovering;
    assert!(other_mode.check_reply(&bytes).is_err());
    assert_eq!(Request::parse(&other_mode.bytes().unwrap()).unwrap().jobs,JobState::Recovering);
    for index in 0..16{let mut other=facts();other.directory.volume[index]^=1;assert_ne!(other.commitment().unwrap(),original_facts);assert!(request.reply(other).is_err());}
    for field in 0..15{let mut other=facts();match field{0=>other.uid+=1,1=>other.gid+=1,2=>other.user=uuid::Uuid::from_bytes([21;16]),3=>other.group=uuid::Uuid::from_bytes([22;16]),
        4=>other.directory.inode+=1,5=>other.anchor[0]^=1,6=>other.runtime[0]^=1,7=>other.machine[0]^=1,8=>other.installation[0]^=1,9=>other.authority[0]^=1,
        10=>other.policy[0]^=1,11=>other.catalogue[0]^=1,12=>other.generation+=1,13=>other.scope[0]^=1,_=>other.tls=None}
        assert_ne!(other.commitment().unwrap(), original_facts);
        assert!(request.reply(other).is_err());}
}
#[test]fn service_check_request_and_reply_are_closed_canonical_bounded_data(){
    let request=Request::new(facts(),JobState::Published).unwrap();let bytes=request.bytes().unwrap();Request::parse(&bytes).unwrap();
    for bytes in [vec![],b"null".to_vec(),b"[]".to_vec(),b"image/png".to_vec(),vec![0xff],vec![b' ';LIMIT+1]]{assert!(Request::parse(&bytes).is_err());assert!(request.check_reply(&bytes).is_err());}
    let mut trailing=request.bytes().unwrap();trailing.push(b' ');assert!(Request::parse(&trailing).is_err());
    let mut value:serde_json::Value=serde_json::from_slice(&request.bytes().unwrap()).unwrap();value["execute"]=serde_json::json!(true);assert!(Request::parse(&serde_json::to_vec(&value).unwrap()).is_err());
    let text=String::from_utf8(request.bytes().unwrap()).unwrap();
    for replaced in [text.replace("\"jobs\":\"published\",", ""),text.replace("\"published\"", "\"unknown\""),text.replace("\"published\"", "1")]{assert!(Request::parse(replaced.as_bytes()).is_err());}
    let text=String::from_utf8(request.bytes().unwrap()).unwrap();assert!(Request::parse(format!("{{\"schema\":1,{}",&text[1..]).as_bytes()).is_err());
    let mut value:serde_json::Value=serde_json::from_slice(&request.reply(facts()).unwrap()).unwrap();value["observed"]["credential"]=serde_json::json!("unexpected");assert!(request.check_reply(&serde_json::to_vec(&value).unwrap()).is_err());
}
#[test]fn service_check_invalid_accounts_digests_schema_and_nonce_refuse(){
    for field in 0..9{let mut f=facts();match field{0=>f.uid=0,1=>f.gid=u32::MAX,2=>f.user=uuid::Uuid::nil(),3=>f.group=f.user,4=>f.directory.inode=0,5=>f.authority=[0;32],6=>f.scope=[0;32],7=>f.tls=Some([0;32]),_=>f.runtime=[0;32]}assert!(Request::new(f,JobState::Published).is_err());}
    for directory in [crate::macos_file_identity::PersistentIdentity{volume:[0;16],inode:2},crate::macos_file_identity::PersistentIdentity{volume:[255;16],inode:2},crate::macos_file_identity::PersistentIdentity{volume:[17;16],inode:u64::MAX}]{let mut f=facts();f.directory=directory;assert!(Request::new(f,JobState::Published).is_err());}
    for bad_nonce in [false,true]{let mut request=Request::new(facts(),JobState::Published).unwrap();if bad_nonce{request.nonce=[0;32]}else{request.schema=1}assert!(request.bytes().is_err());}
}
#[test]fn service_check_scope_is_exact_sorted_bounded_and_not_a_host_grant(){
    assert_ne!(scope(&[]).unwrap(),scope(&["a.example.com".into()]).unwrap());
    for hosts in [vec!["a.example.com".into();2],vec!["b.example.com".into(),"a.example.com".into()],vec!["*.example.com".into()],vec!["image/png".into()],vec!["a.example.com".into();33]]{assert!(scope(&hosts).is_err());}
}
#[test]fn service_check_duplex_reads_exactly_one_frame_in_each_direction(){
    let(mut parent,stream)=Channel::pair().unwrap();let deadline=Instant::now()+Duration::from_secs(1);let request=Request::new(facts(),JobState::Published).unwrap();let sent=request.bytes().unwrap();let expected=sent.clone();
    let child=std::thread::spawn(move||{let mut channel=Channel::new(stream).unwrap();let bytes=channel.receive(guard(deadline)).unwrap();assert_eq!(bytes,expected);let request=Request::parse(&bytes).unwrap();channel.send(&request.reply(facts()).unwrap(),guard(deadline)).unwrap();channel.close().unwrap();});
    parent.send(&sent,guard(deadline)).unwrap();let reply=parent.receive(guard(deadline)).unwrap();request.check_reply(&reply).unwrap();parent.close().unwrap();child.join().unwrap();
}
#[test]fn service_check_short_oversized_zero_and_trailing_frames_refuse(){
    for frame in [vec![],vec![0,0,0],vec![0;4],((LIMIT+1)as u32).to_be_bytes().to_vec(),vec![0,0,0,3,1,2],vec![0,0,0,1,7,8]]{
        let(mut channel,mut stream)=Channel::pair().unwrap();stream.write_all(&frame).unwrap();stream.shutdown(std::net::Shutdown::Write).unwrap();
        assert!(channel.receive(guard(Instant::now()+Duration::from_millis(100))).is_err());channel.close().unwrap();
    }
}
#[test]fn service_check_a_peer_that_keeps_its_direction_open_cannot_hang_the_owner(){
    let(mut channel,mut stream)=Channel::pair().unwrap();stream.write_all(&[0,0,0,1,7]).unwrap();let start=Instant::now();
    assert!(channel.receive(guard(start+Duration::from_millis(30))).is_err());assert!(start.elapsed()<Duration::from_secs(1));channel.close().unwrap();
}
#[test]fn service_check_closed_peer_and_expired_original_guard_refuse_without_sigpipe(){
    let(mut channel,stream)=Channel::pair().unwrap();drop(stream);assert!(channel.send(b"frame",||Ok(())).is_err());channel.close().unwrap();
    let(mut channel,_)=Channel::pair().unwrap();assert!(channel.send(b"frame",||Err(refused())).is_err());channel.close().unwrap();
}
