// Root effects are exercised only in the owned offline CHOWN-only sandbox.
const REVIEW_UID:u32=2000;
const REVIEW_GID:u32=2001;
fn review_identity(uid:u32)->crate::proxy::review_user::Identity{crate::proxy::review_user::Identity::fixture(uid,REVIEW_GID,if uid==REVIEW_UID{21}else{22})}
fn review_request(uid:u32)->Vec<u8>{format!("{{\"schema\":1,\"uid\":{uid}}}").into_bytes()}
fn prepare_review(f:&Fixture,uid:u32)->Result<()>{review_layout::fixture(f.source()?,&review_request(uid),||Ok((ACCOUNT,MACHINE.into())),|uid|Ok(review_identity(uid)))}
fn review_paths(f:&Fixture,uid:u32)->Vec<std::path::PathBuf>{
    use crate::proxy::service_layout::{entries_for,Kind};let plan=entries_for(Kind::Review,uid);let mut paths=vec![f.path().join(Kind::Review.name(uid))];for entry in plan.iter().skip(1){paths.push(paths[entry.parent].join(&entry.name));}paths
}
fn review_nodes(f:&Fixture,uid:u32)->Vec<(u64,u64)>{review_paths(f,uid).iter().map(|p|{let m=fs::symlink_metadata(p).unwrap();(m.dev(),m.ino())}).collect()}
fn review_journal(f:&Fixture,uid:u32)->std::path::PathBuf{f.installation().join(format!("review-{uid}"))}
#[test]#[ignore="isolated CHOWN-only Review layout fixture"]
fn macos_review_layout_root_creates_exact_root_parents_user_leases_and_private_witness(){
    let f=fixture();prepare_review(&f,REVIEW_UID).unwrap();let plan=crate::proxy::service_layout::entries_for(crate::proxy::service_layout::Kind::Review,REVIEW_UID);assert_eq!(plan.len(),51);assert_eq!(plan.iter().filter(|e|e.directory).count(),33);
    for(entry,path)in plan.iter().zip(review_paths(&f,REVIEW_UID)){let m=fs::symlink_metadata(path).unwrap();assert_eq!((m.uid(),m.gid(),m.mode()&0o7777),(if entry.delegated{REVIEW_UID}else{0},if entry.delegated{REVIEW_GID}else{0},entry.mode));assert_eq!(m.is_dir(),entry.directory);if !entry.directory{assert!(m.is_file());assert_eq!((m.len(),m.nlink()),(0,1));}}
    let journal=review_journal(&f,REVIEW_UID);assert_eq!(fs::metadata(&journal).unwrap().mode()&0o7777,0o700);assert_eq!(fs::read(journal.join("review-layout.complete.json")).unwrap(),fs::read(journal.join("review-layout.prepared.json")).unwrap());assert!(!f.path().join(".review-2000.pending").exists());assert!(!f.path().join("review").exists());
    let receipt=fs::read(f.path().join("review-2000/layout.json")).unwrap();let text=std::str::from_utf8(&receipt).unwrap();assert!(!text.contains("synthetic-2000")&&!text.contains("15151515-1515-1515-1515-151515151515"));assert!(text.contains("identity"));
}
#[test]#[ignore="isolated CHOWN-only Review layout fixture"]
fn macos_review_layout_root_retry_preserves_all_nodes_and_authoritative_bytes(){
    let f=fixture();prepare_review(&f,REVIEW_UID).unwrap();let before=review_nodes(&f,REVIEW_UID);let receipt=fs::read(f.path().join("review-2000/layout.json")).unwrap();let complete=fs::read(review_journal(&f,REVIEW_UID).join("review-layout.complete.json")).unwrap();prepare_review(&f,REVIEW_UID).unwrap();assert_eq!(before,review_nodes(&f,REVIEW_UID));assert_eq!(receipt,fs::read(f.path().join("review-2000/layout.json")).unwrap());assert_eq!(complete,fs::read(review_journal(&f,REVIEW_UID).join("review-layout.complete.json")).unwrap());
}
#[test]#[ignore="isolated CHOWN-only Review layout fixture"]
fn macos_review_layout_root_multiple_users_never_share_nodes_or_journals(){
    let f=fixture();prepare_review(&f,2000).unwrap();let before=review_nodes(&f,2000);prepare_review(&f,2002).unwrap();let other=review_nodes(&f,2002);assert_eq!(before,review_nodes(&f,2000));assert!(!before.iter().any(|n|other.contains(n)));assert_ne!(fs::read(review_journal(&f,2000).join("review-layout.intent.json")).unwrap(),fs::read(review_journal(&f,2002).join("review-layout.intent.json")).unwrap());prepare_review(&f,2000).unwrap();prepare_review(&f,2002).unwrap();
}
#[test]#[ignore="isolated CHOWN-only Review layout fixture"]
fn macos_review_layout_root_resume_retains_prepared_nodes_after_known_faults(){
    use files::Fault;for point in [Fault::LayoutIntent,Fault::LayoutPrepared,Fault::LayoutDelegated,Fault::LayoutReceipt,Fault::LayoutBeforePublish,Fault::LayoutPublished,Fault::LayoutComplete,Fault::ReviewAck]{let f=fixture();files::inject(point);assert!(prepare_review(&f,REVIEW_UID).is_err()&&files::fault_consumed());let prepared=fs::read(review_journal(&f,REVIEW_UID).join("review-layout.prepared.json")).ok();prepare_review(&f,REVIEW_UID).unwrap();if let Some(bytes)=prepared{assert_eq!(bytes,fs::read(review_journal(&f,REVIEW_UID).join("review-layout.prepared.json")).unwrap());}assert!(!f.path().join(".review-2000.pending").exists());}
}
#[test]#[ignore="isolated CHOWN-only Review layout fixture"]
fn macos_review_layout_root_unclaimed_private_or_public_stages_are_preserved(){
    for point in [files::Fault::ReviewJournal,files::Fault::LayoutStage]{let f=fixture();files::inject(point);assert!(prepare_review(&f,REVIEW_UID).is_err()&&files::fault_consumed());let path=if point==files::Fault::ReviewJournal{review_journal(&f,REVIEW_UID)}else{f.path().join(".review-2000.pending")};let before=fs::metadata(&path).unwrap().ino();assert!(prepare_review(&f,REVIEW_UID).is_err());assert_eq!(fs::metadata(path).unwrap().ino(),before);assert!(!f.path().join("review-2000").exists());}
}
#[test]#[ignore="isolated CHOWN-only Review layout fixture"]
fn macos_review_layout_root_ambiguous_transfer_never_reclaims_or_acknowledges(){
    let f=fixture();files::inject(files::Fault::LayoutFirstDelegate);assert!(prepare_review(&f,REVIEW_UID).is_err()&&files::fault_consumed());let path=f.path().join(".review-2000.pending/review-2000/launcher.lock");let before=fs::metadata(&path).unwrap();assert_eq!(before.uid(),REVIEW_UID);assert!(prepare_review(&f,REVIEW_UID).is_err());let after=fs::metadata(path).unwrap();assert_eq!((before.ino(),before.uid(),before.gid()),(after.ino(),after.uid(),after.gid()));assert!(!review_journal(&f,REVIEW_UID).join("review-layout.delegated.json").exists());assert!(!f.path().join("review-2000").exists());
}
#[test]#[ignore="isolated CHOWN-only Review layout fixture"]
fn macos_review_layout_root_foreign_destinations_and_private_directories_are_not_adopted(){
    for kind in 0..3{let f=fixture();let path=match kind{0=>f.path().join("review-2000"),1=>f.path().join(".review-2000.pending"),_=>review_journal(&f,REVIEW_UID)};fs::create_dir(&path).unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(if kind==2{0o700}else{0o755})).unwrap();fs::write(path.join("foreign"),b"preserve").unwrap();let inode=fs::metadata(&path).unwrap().ino();assert!(prepare_review(&f,REVIEW_UID).is_err());assert_eq!(fs::metadata(&path).unwrap().ino(),inode);assert_eq!(fs::read(path.join("foreign")).unwrap(),b"preserve");}
}
#[test]#[ignore="isolated CHOWN-only Review layout fixture"]
fn macos_review_layout_root_malformed_or_service_uid_selection_has_no_effect(){
    let f=fixture();for bytes in [b"\x89PNG".as_slice(),b"{}",b"{\"schema\":1,\"uid\":1000}",b"{\"schema\":1,\"uid\":\"2000\"}",b"{\"schema\":1,\"uid\":2000,\"path\":\"/other\"}"]{let mut called=false;assert!(review_layout::fixture(f.source().unwrap(),bytes,||Ok((ACCOUNT,MACHINE.into())),|uid|{called=true;Ok(review_identity(uid))}).is_err());assert!(!called);assert!(!review_journal(&f,REVIEW_UID).exists());assert!(!f.path().join("review-2000").exists());}
}
#[test]#[ignore="isolated CHOWN-only Review layout fixture"]
fn macos_review_layout_root_user_identity_drift_prevents_publication(){
    for change in 0..3{let f=fixture();let mut drift=false;let result=review_layout::fixture(f.source().unwrap(),&review_request(REVIEW_UID),||Ok((ACCOUNT,MACHINE.into())),|uid|{let mut identity=review_identity(uid);if review_journal(&f,uid).join("review-layout.prepared.json").exists(){drift=true;identity=crate::proxy::review_user::Identity::fixture(if change==2{uid+2}else{uid},if change==1{REVIEW_GID+2}else{REVIEW_GID},if change==0{23}else{21});}Ok(identity)});assert!(result.is_err()&&drift);assert!(!f.path().join("review-2000").exists());assert!(!review_journal(&f,REVIEW_UID).join("review-layout.complete.json").exists());prepare_review(&f,REVIEW_UID).unwrap();}
}
#[test]#[ignore="isolated CHOWN-only Review layout fixture"]
fn macos_review_layout_root_service_record_and_machine_drift_are_still_checked(){
    for kind in 0..3{let f=fixture();let mut drift=false;let result=review_layout::fixture(f.source().unwrap(),&review_request(REVIEW_UID),||{if review_journal(&f,REVIEW_UID).join("review-layout.prepared.json").exists(){drift=true;Ok(if kind==2{(ACCOUNT,"macos|cd123456-1234-4321-abcd-0123456789ab".into())}else{(changed_record(kind==1),MACHINE.into())})}else{Ok((ACCOUNT,MACHINE.into()))}},|uid|Ok(review_identity(uid)));assert!(result.is_err()&&drift);assert!(!f.path().join("review-2000").exists());}
}
#[test]#[ignore="isolated CHOWN-only Review layout fixture"]
fn macos_review_layout_root_recycled_uid_refuses_existing_resources_without_reset(){
    let f=fixture();prepare_review(&f,REVIEW_UID).unwrap();let before=review_nodes(&f,REVIEW_UID);let bytes=fs::read(review_journal(&f,REVIEW_UID).join("review-layout.intent.json")).unwrap();assert!(review_layout::fixture(f.source().unwrap(),&review_request(REVIEW_UID),||Ok((ACCOUNT,MACHINE.into())),|uid|Ok(crate::proxy::review_user::Identity::fixture(uid,REVIEW_GID,23))).is_err());assert_eq!(review_nodes(&f,REVIEW_UID),before);assert_eq!(fs::read(review_journal(&f,REVIEW_UID).join("review-layout.intent.json")).unwrap(),bytes);
}
#[test]#[ignore="isolated CHOWN-only Review layout fixture"]
fn macos_review_layout_root_deadline_expires_before_user_lookup_or_creation(){
    let f=fixture();let mut source=f.source().unwrap();source.identity.started=Instant::now()-std::time::Duration::from_secs(30);let mut called=false;assert!(review_layout::fixture(source,&review_request(REVIEW_UID),||Ok((ACCOUNT,MACHINE.into())),|uid|{called=true;Ok(review_identity(uid))}).is_err());assert!(!called);assert!(!review_journal(&f,REVIEW_UID).exists());
}
#[test]#[ignore="isolated CHOWN-only Review layout fixture"]
fn macos_review_layout_root_partial_authoritative_records_are_preserved(){
    for name in ["review-layout.intent.json","review-layout.prepared.json","review-layout.delegated.json","review-layout.complete.json"]{let f=fixture();prepare_review(&f,REVIEW_UID).unwrap();let before=review_nodes(&f,REVIEW_UID);let path=review_journal(&f,REVIEW_UID).join(name);for bad in [b"".as_slice(),b"{}",b"\x89PNG"]{fs::write(&path,bad).unwrap();assert!(prepare_review(&f,REVIEW_UID).is_err());assert_eq!(fs::read(&path).unwrap(),bad);assert_eq!(review_nodes(&f,REVIEW_UID),before);}}
}
#[test]#[ignore="isolated CHOWN-only Review layout fixture"]
fn macos_review_layout_root_public_receipt_bytes_modes_and_group_are_exact(){
    let f=fixture();prepare_review(&f,REVIEW_UID).unwrap();let path=f.path().join("review-2000/layout.json");let good=fs::read(&path).unwrap();let before=review_nodes(&f,REVIEW_UID);for bad in [b"{}".to_vec(),b"\x89PNG".to_vec(),vec![b' ';crate::proxy::service_layout::LIMIT+1]]{fs::write(&path,&bad).unwrap();assert!(prepare_review(&f,REVIEW_UID).is_err());assert_eq!(fs::read(&path).unwrap(),bad);assert_eq!(review_nodes(&f,REVIEW_UID),before);}fs::write(&path,&good).unwrap();for mode in [0o600,0o444,0o640]{fs::set_permissions(&path,fs::Permissions::from_mode(mode)).unwrap();assert!(prepare_review(&f,REVIEW_UID).is_err());}fs::set_permissions(&path,fs::Permissions::from_mode(0o644)).unwrap();let name=std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();assert_eq!(unsafe{libc::chown(name.as_ptr(),0,REVIEW_GID)},0);assert!(prepare_review(&f,REVIEW_UID).is_err());
}
#[test]#[ignore="isolated CHOWN-only Review layout fixture"]
fn macos_review_layout_root_replaced_or_linked_nodes_are_refused(){
    for kind in 0..3{let f=fixture();prepare_review(&f,REVIEW_UID).unwrap();let path=f.path().join("review-2000/slot-0/review.lock");let held=path.with_extension("held");let name=std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();if kind==2{assert_eq!(unsafe{libc::chown(name.as_ptr(),0,0)},0);fs::hard_link(&path,&held).unwrap();assert_eq!(unsafe{libc::chown(name.as_ptr(),REVIEW_UID,REVIEW_GID)},0);}else{fs::rename(&path,&held).unwrap();if kind==0{symlink(&held,&path).unwrap();}else{fs::write(&path,b"").unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o600)).unwrap();assert_eq!(unsafe{libc::chown(name.as_ptr(),REVIEW_UID,REVIEW_GID)},0);}}assert!(prepare_review(&f,REVIEW_UID).is_err());assert!(fs::symlink_metadata(held).is_ok());}
}
#[test]#[ignore="isolated CHOWN-only Review layout fixture"]
fn macos_review_layout_root_retry_without_stage_replays_public_parent_barrier(){
    let f=fixture();files::inject(files::Fault::LayoutComplete);assert!(prepare_review(&f,REVIEW_UID).is_err()&&files::fault_consumed());assert!(!f.path().join(".review-2000.pending").exists());let m=fs::metadata(f.path()).unwrap();files::inject_sync_fault(m.dev(),m.ino());assert!(prepare_review(&f,REVIEW_UID).is_err()&&files::sync_fault_consumed());prepare_review(&f,REVIEW_UID).unwrap();
}
#[test]#[ignore="isolated CHOWN-only Review layout fixture"]
fn macos_review_layout_root_dynamic_entries_cannot_escape_a_retained_parent(){
    let f=fixture();let root=RootDirectory::fixture(f.path(),false).unwrap();for name in ["",".","..","../installation","a/b","a\\b","/other","a\0b","é"]{assert!(root.has_entry(name).is_err());}assert!(!review_journal(&f,REVIEW_UID).exists());
}
