// Included in the isolated Root installation fixture module.
impl Fixture{
    fn identity(&self)->Result<Identity>{Identity::load(RootDirectory::fixture(self.path(),false)?,RootDirectory::fixture(&self.installation(),true)?,RootDirectory::fixture(&self.registration(),true)?,ACCOUNT,MACHINE.into())}
    fn policy_request(&self,policy:u64,catalogue:u64)->Vec<u8>{
        let identity=self.identity().unwrap();let binding=Binding::parse(&fs::read(self.private()).unwrap(),crate::extension_update::EDITION).unwrap();
        let mut value:serde_json::Value=serde_json::from_slice(&tls_policy::export(&identity.state.0,&binding).unwrap()).unwrap();identity.finish().unwrap();
        for(key,revision,duration)in [("policy",policy,time::Duration::minutes(10)),("catalogue",catalogue,time::Duration::hours(1))]{
            let envelope:crate::Envelope=serde_json::from_value(value[key].clone()).unwrap();let mut decoded=super::super::tests::decoded(&envelope);
            decoded["revision"]=serde_json::json!(revision);decoded["issued_at"]=serde_json::json!(milvago_browser_agent::Timestamp::now());decoded["expires_at"]=serde_json::json!(milvago_browser_agent::Timestamp::now()+duration);
            value[key]=serde_json::to_value(super::super::tests::signed(&decoded)).unwrap();
        }
        tls_policy::canonical_request_for_test(value).unwrap()
    }
    fn refresh_policy(&self,bytes:&[u8])->Result<()>{self.refresh_policy_with(bytes,||Ok((ACCOUNT,MACHINE.into())))}
    fn refresh_policy_with(&self,bytes:&[u8],observe:impl FnMut()->Result<(Account,String)>)->Result<()>{tls_policy::perform(self.identity()?,bytes,observe)}
    fn policy_file(&self)->std::path::PathBuf{self.installation().join("tls-policy.json")}
    fn policy_pending(&self)->std::path::PathBuf{self.installation().join(".tls-policy.pending")}
}
fn change_policy_request(bytes:&[u8],key:&str,change:impl FnOnce(&mut serde_json::Value))->Vec<u8>{
    let mut value:serde_json::Value=serde_json::from_slice(bytes).unwrap();let env:crate::Envelope=serde_json::from_value(value[key].clone()).unwrap();let mut decoded=super::super::tests::decoded(&env);change(&mut decoded);
    value[key]=serde_json::to_value(super::super::tests::signed(&decoded)).unwrap();tls_policy::canonical_request_for_test(value).unwrap()
}
fn policy_fixture()->Fixture{let f=fixture();f.publish().unwrap();f}
#[test]#[ignore="isolated Root policy data filesystem fixture"]
fn macos_tls_policy_root_current_documents_do_not_rewrite_enrollment_or_keys(){
    let f=policy_fixture();let state=fs::read(f.registration().join("state.bin")).unwrap();let key=fs::read(f.registration().join("state.key")).unwrap();let anchor=fs::read(f.private()).unwrap();let bytes=f.policy_request(8,4);f.refresh_policy(&bytes).unwrap();
    let source=f.source().unwrap();assert_eq!(source.current_state().shadow_revision,8);assert_eq!(source.state.0.shadow_revision,7);source.check().unwrap();source.finish().unwrap();
    assert_eq!(fs::read(f.registration().join("state.bin")).unwrap(),state);assert_eq!(fs::read(f.registration().join("state.key")).unwrap(),key);assert_eq!(fs::read(f.private()).unwrap(),anchor);
    let m=fs::metadata(f.policy_file()).unwrap();assert_eq!((m.uid(),m.gid(),m.mode()&0o7777,m.nlink()),(0,0,0o600,1));
}
#[test]#[ignore="isolated Root policy data filesystem fixture"]
fn macos_tls_policy_root_updates_are_atomic_and_exact_current_replay_is_a_noop(){
    let f=policy_fixture();let first=f.policy_request(8,4);f.refresh_policy(&first).unwrap();let ino=fs::metadata(f.policy_file()).unwrap().ino();let old=fs::read(f.policy_file()).unwrap();f.refresh_policy(&first).unwrap();assert_eq!(fs::metadata(f.policy_file()).unwrap().ino(),ino);assert_eq!(fs::read(f.policy_file()).unwrap(),old);
    let next=f.policy_request(9,5);f.refresh_policy(&next).unwrap();assert_ne!(fs::metadata(f.policy_file()).unwrap().ino(),ino);assert!(f.refresh_policy(&first).is_err());assert_eq!(f.source().unwrap().current_state().shadow_revision,9);
}
#[test]#[ignore="isolated Root policy data filesystem fixture"]
fn macos_tls_policy_root_every_fault_preserves_data_and_exact_request_can_reconcile(){
    for point in [files::Fault::TlsPolicyStaged,files::Fault::TlsPolicyBeforeRename,files::Fault::TlsPolicyBeforeSync,files::Fault::TlsPolicyPublished,files::Fault::TlsPolicyAck]{
        let f=policy_fixture();let bytes=f.policy_request(8,4);let state=fs::read(f.registration().join("state.bin")).unwrap();files::inject(point);assert!(f.refresh_policy(&bytes).is_err()&&files::fault_consumed());
        let published=matches!(point,files::Fault::TlsPolicyBeforeSync|files::Fault::TlsPolicyPublished|files::Fault::TlsPolicyAck);assert_eq!(f.policy_file().exists(),published);assert_eq!(f.policy_pending().exists(),!published);
        if point==files::Fault::TlsPolicyBeforeSync{let meta=fs::metadata(f.policy_file()).unwrap();files::inject_sync_fault(meta.dev(),meta.ino());assert!(f.refresh_policy(&bytes).is_err()&&files::sync_fault_consumed());assert_eq!(fs::metadata(f.policy_file()).unwrap().ino(),meta.ino());}
        f.refresh_policy(&bytes).unwrap();assert!(!f.policy_pending().exists());assert_eq!(f.source().unwrap().current_state().shadow_revision,8);assert_eq!(fs::read(f.registration().join("state.bin")).unwrap(),state);
    }
}
#[test]#[ignore="isolated Root policy data filesystem fixture"]
fn macos_tls_policy_root_malformed_binary_unknown_and_noncanonical_requests_leave_no_files(){
    let f=policy_fixture();let good=f.policy_request(8,4);let mut spaced=good.clone();spaced.push(b' ');let mut unknown:serde_json::Value=serde_json::from_slice(&good).unwrap();unknown["approved"]=serde_json::json!(true);
    for bytes in [Vec::new(),b"\x89PNG\r\n".to_vec(),b"{}".to_vec(),spaced,serde_json::to_vec(&unknown).unwrap(),vec![b' ';tls_policy::INPUT_LIMIT+1]]{assert!(f.refresh_policy(&bytes).is_err());assert!(!f.policy_file().exists()&&!f.policy_pending().exists());}
}
#[test]#[ignore="isolated Root policy data filesystem fixture"]
fn macos_tls_policy_root_real_signatures_and_device_recipient_are_mandatory(){
    for kind in 0..3{let f=policy_fixture();let bytes=f.policy_request(8,4);let bad=if kind==2{change_policy_request(&bytes,"policy",|v|v["config"]["dlp_context"]["device_id"]=serde_json::json!("33333333-3333-4333-8333-333333333333"))}else{let mut value:serde_json::Value=serde_json::from_slice(&bytes).unwrap();value[if kind==0{"policy"}else{"catalogue"}]["signature"]=serde_json::json!(STANDARD.encode([0;64]));tls_policy::canonical_request_for_test(value).unwrap()};
        assert!(f.refresh_policy(&bad).is_err());assert!(!f.policy_file().exists()&&!f.policy_pending().exists());}
}
#[test]#[ignore="isolated Root policy data filesystem fixture"]
fn macos_tls_policy_root_initial_revisions_and_persisted_floors_prevent_rollback(){
    let f=policy_fixture();for(p,c)in [(6,4),(8,2)]{assert!(f.refresh_policy(&f.policy_request(p,c)).is_err());assert!(!f.policy_file().exists());}
    f.refresh_policy(&f.policy_request(9,5)).unwrap();let old=fs::read(f.policy_file()).unwrap();for(p,c)in [(8,5),(9,4),(7,3)]{assert!(f.refresh_policy(&f.policy_request(p,c)).is_err());assert_eq!(fs::read(f.policy_file()).unwrap(),old);}
}
#[test]#[ignore="isolated Root policy data filesystem fixture"]
fn macos_tls_policy_root_signed_same_revision_content_forks_are_refused(){
    let f=policy_fixture();let bytes=f.policy_request(7,3);let changed=change_policy_request(&bytes,"policy",|v|v["config"]["dlp"]["inspection"]=serde_json::json!(false));assert!(f.refresh_policy(&changed).is_err());assert!(!f.policy_file().exists());
    f.refresh_policy(&bytes).unwrap();let old=fs::read(f.policy_file()).unwrap();assert!(f.refresh_policy(&changed).is_err());assert_eq!(fs::read(f.policy_file()).unwrap(),old);
}
#[test]#[ignore="isolated Root policy data filesystem fixture"]
fn macos_tls_policy_root_issue_time_cannot_move_back_after_a_snapshot(){
    let f=policy_fixture();let first=f.policy_request(8,4);f.refresh_policy(&first).unwrap();let old=fs::read(f.policy_file()).unwrap();let next=f.policy_request(9,5);
    let mut original:serde_json::Value=serde_json::from_slice(&first).unwrap();let env:crate::Envelope=serde_json::from_value(original["policy"].take()).unwrap();let date=super::super::tests::decoded(&env)["issued_at"].as_str().unwrap().parse::<milvago_browser_agent::Timestamp>().unwrap();
    let next=change_policy_request(&next,"policy",|v|v["issued_at"]=serde_json::json!(date-time::Duration::seconds(1)));assert!(f.refresh_policy(&next).is_err());assert_eq!(fs::read(f.policy_file()).unwrap(),old);
}
#[test]#[ignore="isolated Root policy data filesystem fixture"]
fn macos_tls_policy_root_source_change_after_staging_prevents_publication(){
    let f=policy_fixture();let bytes=f.policy_request(8,4);let mut changed=false;assert!(f.refresh_policy_with(&bytes,||{if !changed&&f.policy_pending().exists(){changed=true;fs::write(f.registration().join("state.bin"),b"changed").unwrap();}Ok((ACCOUNT,MACHINE.into()))}).is_err());assert!(changed&&!f.policy_file().exists()&&f.policy_pending().exists());
}
#[test]#[ignore="isolated Root policy data filesystem fixture"]
fn macos_tls_policy_root_account_guid_or_machine_drift_refuses_the_update(){
    for group in [false,true]{let f=policy_fixture();assert!(f.refresh_policy_with(&f.policy_request(8,4),||Ok((changed_record(group),MACHINE.into()))).is_err());assert!(!f.policy_file().exists()&&!f.policy_pending().exists());}
    let f=policy_fixture();assert!(f.refresh_policy_with(&f.policy_request(8,4),||Ok((ACCOUNT,"macos|cd123456-1234-4321-abcd-0123456789ab".into()))).is_err());assert!(!f.policy_file().exists());
}
#[test]#[ignore="isolated Root policy data filesystem fixture"]
fn macos_tls_policy_root_anchor_change_after_staging_refuses_the_update(){
    let f=policy_fixture();let bytes=f.policy_request(8,4);let mut changed=false;assert!(f.refresh_policy_with(&bytes,||{if !changed&&f.policy_pending().exists(){changed=true;fs::write(f.public(),b"{}").unwrap();}Ok((ACCOUNT,MACHINE.into()))}).is_err());assert!(changed&&!f.policy_file().exists());
}
#[test]#[ignore="isolated Root policy data filesystem fixture"]
fn macos_tls_policy_root_foreign_current_files_are_not_overwritten_or_adopted(){
    use std::os::unix::fs::symlink;
    for kind in 0..4{let f=policy_fixture();let bytes=f.policy_request(8,4);let outside=f.installation().join("outside-policy");fs::write(&outside,b"foreign").unwrap();fs::set_permissions(&outside,fs::Permissions::from_mode(0o600)).unwrap();match kind{0=>fs::write(f.policy_file(),b"foreign").unwrap(),1=>symlink(&outside,f.policy_file()).unwrap(),2=>fs::hard_link(&outside,f.policy_file()).unwrap(),_=>fs::create_dir(f.policy_file()).unwrap()};assert!(f.refresh_policy(&bytes).is_err());assert_eq!(fs::read(outside).unwrap(),b"foreign");assert!(!f.policy_pending().exists());}
}
#[test]#[ignore="isolated Root policy data filesystem fixture"]
fn macos_tls_policy_root_different_or_partial_pending_files_are_preserved(){
    for body in [b"foreign".as_slice(),b"{".as_slice()]{let f=policy_fixture();let bytes=f.policy_request(8,4);fs::write(f.policy_pending(),body).unwrap();fs::set_permissions(f.policy_pending(),fs::Permissions::from_mode(0o600)).unwrap();assert!(f.refresh_policy(&bytes).is_err());assert_eq!(fs::read(f.policy_pending()).unwrap(),body);assert!(!f.policy_file().exists());}
}
#[test]#[ignore="isolated Root policy data filesystem fixture"]
fn macos_tls_policy_root_snapshot_cannot_be_rebound_to_another_root_installation(){
    let f=policy_fixture();f.refresh_policy(&f.policy_request(8,4)).unwrap();let bytes=fs::read(f.policy_file()).unwrap();let other=policy_fixture();fs::write(other.policy_file(),&bytes).unwrap();fs::set_permissions(other.policy_file(),fs::Permissions::from_mode(0o600)).unwrap();assert!(other.source().is_err());assert!(other.refresh_policy(&other.policy_request(9,5)).is_err());assert_eq!(fs::read(other.policy_file()).unwrap(),bytes);
}
#[test]#[ignore="isolated Root policy data filesystem fixture"]
fn macos_tls_policy_root_source_retains_the_current_snapshot_and_both_anchors(){
    let f=policy_fixture();f.refresh_policy(&f.policy_request(8,4)).unwrap();let source=f.source().unwrap();source.check().unwrap();let bytes=fs::read(f.policy_file()).unwrap();fs::write(f.policy_file(),&bytes).unwrap();assert!(source.check().is_err());source.finish().unwrap();
}
#[test]#[ignore="isolated Root policy data filesystem fixture"]
fn macos_tls_policy_root_shared_enrollment_lock_prevents_concurrent_updates(){
    let f=policy_fixture();let bytes=f.policy_request(8,4);let source=f.source().unwrap();assert!(f.refresh_policy(&bytes).is_err());assert!(!f.policy_file().exists()&&!f.policy_pending().exists());source.check().unwrap();source.finish().unwrap();
}
#[test]#[ignore="isolated Root policy data filesystem fixture"]
fn macos_tls_policy_root_expired_current_snapshot_requires_fresh_data_without_fallback(){
    let f=policy_fixture();let bytes=f.policy_request(8,4);let expiry=milvago_browser_agent::Timestamp::now()+time::Duration::seconds(1);let bytes=change_policy_request(&bytes,"policy",|v|v["expires_at"]=serde_json::json!(expiry));f.refresh_policy(&bytes).unwrap();
    let deadline=Instant::now()+std::time::Duration::from_secs(3);while milvago_browser_agent::Timestamp::now()<expiry{assert!(Instant::now()<deadline);std::thread::sleep(std::time::Duration::from_millis(10));}
    assert!(f.source().is_err());f.refresh_policy(&f.policy_request(9,5)).unwrap();assert_eq!(f.source().unwrap().current_state().shadow_revision,9);
}
#[test]#[ignore="isolated Root policy data filesystem fixture"]
fn macos_tls_policy_root_seed_uses_current_documents_and_keeps_root_queues_private(){
    let f=policy_fixture();f.refresh_policy(&f.policy_request(8,4)).unwrap();let source=f.source().unwrap();let(key,data)=seed::prepare(&source).unwrap();let cipher=Aes256Gcm::new_from_slice(&key).unwrap();let plain=Zeroizing::new(cipher.decrypt((&data[1..13]).try_into().unwrap(),Payload{msg:&data[13..],aad:crate::AAD}).unwrap());let state:State=serde_json::from_slice(&plain).unwrap();assert_eq!(state.shadow_revision,8);assert_eq!(state.detection.revision,4);assert!(state.queue.is_empty()&&state.shadow_queue.is_empty());assert_ne!(&*key,source.key_record.bytes());source.finish().unwrap();
}
#[test]#[ignore="isolated Root policy data filesystem fixture"]
fn macos_tls_policy_root_expiry_during_observation_cannot_publish_or_acknowledge(){
    let f=policy_fixture();let expiry=milvago_browser_agent::Timestamp::now()+time::Duration::seconds(1);let bytes=change_policy_request(&f.policy_request(8,4),"policy",|v|v["expires_at"]=serde_json::json!(expiry));let mut waited=false;
    assert!(f.refresh_policy_with(&bytes,||{if !waited&&f.policy_pending().exists(){waited=true;let deadline=Instant::now()+std::time::Duration::from_secs(3);while milvago_browser_agent::Timestamp::now()<=expiry{assert!(Instant::now()<deadline);std::thread::sleep(std::time::Duration::from_millis(10));}}Ok((ACCOUNT,MACHINE.into()))}).is_err());
    assert!(waited&&!f.policy_file().exists()&&f.policy_pending().exists());
}
