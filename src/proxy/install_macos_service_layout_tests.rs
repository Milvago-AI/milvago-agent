// These tests run only in the owned, offline CHOWN-only Root fixture.
fn prepare_layout(f:&Fixture)->Result<()>{service_layout::prepare(f.source()?,||Ok((ACCOUNT,MACHINE.into())))}
fn layout_node_paths(f:&Fixture)->Vec<std::path::PathBuf>{
    let plan=crate::proxy::service_layout::entries();let mut paths=vec![f.path().join("service")];
    for entry in plan.iter().skip(1){paths.push(paths[entry.parent].join(&entry.name));}paths
}
fn layout_nodes(f:&Fixture)->Vec<(u64,u64)>{layout_node_paths(f).iter().map(|p|{let m=fs::symlink_metadata(p).unwrap();(m.dev(),m.ino())}).collect()}
fn layout_journal(f:&Fixture,name:&str)->Vec<u8>{fs::read(f.installation().join(name)).unwrap()}
#[test]#[ignore="isolated CHOWN-only service layout fixture"]
fn macos_service_layout_root_creates_one_edition_tree_and_exact_service_nodes(){
    let f=fixture();prepare_layout(&f).unwrap();let plan=crate::proxy::service_layout::entries();assert_eq!(plan.len(),53);assert_eq!(plan.iter().filter(|e|e.directory).count(),36);
    for(entry,path)in plan.iter().zip(layout_node_paths(&f)){
        let m=fs::symlink_metadata(path).unwrap();assert_eq!(m.is_dir(),entry.directory);assert_eq!((m.uid(),m.gid(),m.mode()&0o7777),(if entry.delegated{ACCOUNT.uid}else{0},if entry.delegated{ACCOUNT.gid}else{0},entry.mode));
        if !entry.directory{assert!(m.is_file());assert_eq!((m.nlink(),m.len()),(1,0));}
    }
    let pins=crate::proxy::runtime::read_client(RootDirectory::fixture(f.path(),false).unwrap().directory()).unwrap();let bytes=fs::read(f.path().join("service/layout.json")).unwrap();let r=crate::proxy::service_layout::Receipt::parse(&bytes,pins.digest(),ACCOUNT.uid,ACCOUNT.gid).unwrap();assert_eq!(r.nodes.len(),53);assert_eq!(r.schema,2);let json:serde_json::Value=serde_json::from_slice(&bytes).unwrap();for node in json["nodes"].as_array().unwrap(){assert_eq!(node["volume"].as_array().unwrap().len(),16);assert!(node.get("device").is_none());}
    assert_eq!(layout_journal(&f,"service-layout.complete.json"),layout_journal(&f,"service-layout.prepared.json"));assert!(!f.path().join(".service-layout.pending").exists());
    for name in ["run","flow-service","bin"]{assert!(!f.path().join(name).exists());}
}
#[test]#[ignore="isolated CHOWN-only service layout fixture"]
fn macos_service_layout_root_identical_retry_preserves_all_nodes_and_records(){
    let f=fixture();prepare_layout(&f).unwrap();let before=layout_nodes(&f);let receipt=fs::read(f.path().join("service/layout.json")).unwrap();let prepared=layout_journal(&f,"service-layout.prepared.json");prepare_layout(&f).unwrap();assert_eq!(before,layout_nodes(&f));assert_eq!(receipt,fs::read(f.path().join("service/layout.json")).unwrap());assert_eq!(prepared,layout_journal(&f,"service-layout.prepared.json"));
}
#[test]#[ignore="isolated CHOWN-only service layout fixture"]
fn macos_service_layout_root_faults_resume_the_exact_prepared_tree(){
    use files::Fault;
    for point in [Fault::LayoutIntent,Fault::LayoutPrepared,Fault::LayoutDelegated,Fault::LayoutReceipt,Fault::LayoutBeforePublish,Fault::LayoutPublished,Fault::LayoutComplete,Fault::LayoutAck]{
        let f=fixture();files::inject(point);assert!(prepare_layout(&f).is_err()&&files::fault_consumed());let prepared=fs::read(f.installation().join("service-layout.prepared.json")).ok();
        if !matches!(point,Fault::LayoutPublished|Fault::LayoutComplete|Fault::LayoutAck){assert!(!f.path().join("service").exists());}
        prepare_layout(&f).unwrap();if let Some(bytes)=prepared{assert_eq!(bytes,layout_journal(&f,"service-layout.prepared.json"));}assert!(!f.path().join(".service-layout.pending").exists());
    }
}
#[test]#[ignore="isolated CHOWN-only service layout fixture"]
fn macos_service_layout_root_unclaimed_stage_is_preserved_without_adoption(){
    let f=fixture();files::inject(files::Fault::LayoutStage);assert!(prepare_layout(&f).is_err()&&files::fault_consumed());let stage=f.path().join(".service-layout.pending");let inode=fs::metadata(&stage).unwrap().ino();assert!(prepare_layout(&f).is_err());assert_eq!(fs::metadata(stage).unwrap().ino(),inode);assert!(!f.path().join("service").exists());assert!(!f.installation().join("service-layout.prepared.json").exists());
}
#[test]#[ignore="isolated CHOWN-only service layout fixture"]
fn macos_service_layout_root_foreign_destination_or_stage_never_gets_taken_over(){
    for name in ["service",".service-layout.pending"]{let f=fixture();let path=f.path().join(name);fs::create_dir(&path).unwrap();fs::write(path.join("foreign"),b"preserve").unwrap();let inode=fs::metadata(&path).unwrap().ino();assert!(prepare_layout(&f).is_err());assert_eq!(fs::metadata(&path).unwrap().ino(),inode);assert_eq!(fs::read(path.join("foreign")).unwrap(),b"preserve");assert!(!f.installation().join("service-layout.intent.json").exists());}
}
#[test]#[ignore="isolated CHOWN-only service layout fixture"]
fn macos_service_layout_root_malformed_private_records_are_not_reset(){
    for name in ["service-layout.intent.json","service-layout.prepared.json","service-layout.delegated.json","service-layout.complete.json"]{let f=fixture();prepare_layout(&f).unwrap();let before=layout_nodes(&f);let path=f.installation().join(name);for bytes in [b"\x89PNG\r\n".as_slice(),b"{}",b"",b"null"]{fs::write(&path,bytes).unwrap();assert!(prepare_layout(&f).is_err());assert_eq!(fs::read(&path).unwrap(),bytes);assert_eq!(layout_nodes(&f),before);}}
}
#[test]#[ignore="isolated CHOWN-only service layout fixture"]
fn macos_service_layout_root_public_receipt_tampering_is_preserved_and_refused(){
    let f=fixture();prepare_layout(&f).unwrap();let before=layout_nodes(&f);let path=f.path().join("service/layout.json");let good=fs::read(&path).unwrap();let mut value:serde_json::Value=serde_json::from_slice(&good).unwrap();value["runtime"]=serde_json::json!(vec![0;32]);
    for bad in [b"{}".to_vec(),b"\x89PNG".to_vec(),serde_json::to_vec(&value).unwrap(),vec![b' ';crate::proxy::service_layout::LIMIT+1]]{fs::write(&path,&bad).unwrap();assert!(prepare_layout(&f).is_err());assert_eq!(fs::read(&path).unwrap(),bad);assert_eq!(layout_nodes(&f),before);}
    fs::write(&path,&good).unwrap();for mode in [0o600,0o444,0o640]{fs::set_permissions(&path,fs::Permissions::from_mode(mode)).unwrap();assert!(prepare_layout(&f).is_err());assert_eq!(fs::metadata(&path).unwrap().mode()&0o7777,mode);}
    fs::set_permissions(&path,fs::Permissions::from_mode(0o644)).unwrap();let name=std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();assert_eq!(unsafe{libc::chown(name.as_ptr(),0,ACCOUNT.gid)},0);assert!(prepare_layout(&f).is_err());assert_eq!(unsafe{libc::chown(name.as_ptr(),0,0)},0);prepare_layout(&f).unwrap();
}
#[test]#[ignore="isolated CHOWN-only service layout fixture"]
fn macos_service_layout_root_replaced_slot_or_lease_is_never_adopted(){
    for file in [false,true]{let f=fixture();prepare_layout(&f).unwrap();let path=f.path().join(if file{"service/flow-service/slot-0/service.lock"}else{"service/flow-service/slot-0/scratch"});let old=path.with_extension("old");fs::rename(&path,&old).unwrap();if file{fs::write(&path,b"").unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o600)).unwrap();}else{fs::create_dir(&path).unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o700)).unwrap();}let p=std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();assert_eq!(unsafe{libc::chown(p.as_ptr(),ACCOUNT.uid,ACCOUNT.gid)},0);let inode=fs::metadata(&path).unwrap().ino();assert!(prepare_layout(&f).is_err());assert_eq!(fs::metadata(&path).unwrap().ino(),inode);assert!(old.exists());}
}
#[test]#[ignore="isolated CHOWN-only service layout fixture"]
fn macos_service_layout_root_symlink_and_hardlink_leases_are_refused(){
    for link in [false,true]{let f=fixture();prepare_layout(&f).unwrap();let path=f.path().join("service/flow-service/slot-0/service.lock");let old=path.with_extension("old");if link{let name=std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();assert_eq!(unsafe{libc::chown(name.as_ptr(),0,0)},0);fs::hard_link(&path,&old).unwrap();assert_eq!(unsafe{libc::chown(name.as_ptr(),ACCOUNT.uid,ACCOUNT.gid)},0);}else{fs::rename(&path,&old).unwrap();symlink(&old,&path).unwrap();}assert!(prepare_layout(&f).is_err());assert!(fs::symlink_metadata(&old).is_ok());}
}
#[test]#[ignore="isolated CHOWN-only service layout fixture"]
fn macos_service_layout_root_guid_or_machine_drift_refuses_before_publication(){
    for kind in 0..3{let f=fixture();let mut calls=0;let mut drift=false;let result=service_layout::prepare(f.source().unwrap(),||{calls+=1;if f.installation().join("service-layout.prepared.json").exists(){drift=true;Ok(if kind==2{(ACCOUNT,"macos|cd123456-1234-4321-abcd-0123456789ab".into())}else{(changed_record(kind==1),MACHINE.into())})}else{Ok((ACCOUNT,MACHINE.into()))}});assert!(result.is_err()&&drift&&calls>1);assert!(!f.path().join("service").exists());assert!(!f.installation().join("service-layout.complete.json").exists());prepare_layout(&f).unwrap();}
}
#[test]#[ignore="isolated CHOWN-only service layout fixture"]
fn macos_service_layout_root_expired_original_deadline_cannot_create_intent(){
    let f=fixture();let mut source=f.source().unwrap();source.identity.started=Instant::now()-std::time::Duration::from_secs(30);assert!(service_layout::prepare(source,||Ok((ACCOUNT,MACHINE.into()))).is_err());assert!(!f.path().join("service").exists());assert!(!f.installation().join("service-layout.intent.json").exists());
}
#[test]#[ignore="isolated CHOWN-only service layout fixture"]
fn macos_service_layout_root_missing_runtime_binding_refuses_without_effects(){
    let f=fixture();fs::remove_file(f.installation().join("runtime-bootstrap.json")).unwrap();assert!(prepare_layout(&f).is_err());assert!(!f.path().join("service").exists());assert!(!f.installation().join("service-layout.intent.json").exists());
}
#[test]#[ignore="isolated CHOWN-only service layout fixture"]
fn macos_service_layout_root_resumed_absent_stage_still_requires_parent_barrier(){
    let f=fixture();files::inject(files::Fault::LayoutComplete);assert!(prepare_layout(&f).is_err()&&files::fault_consumed());assert!(!f.path().join(".service-layout.pending").exists());let m=fs::metadata(f.path()).unwrap();files::inject_sync_fault(m.dev(),m.ino());assert!(prepare_layout(&f).is_err()&&files::sync_fault_consumed());prepare_layout(&f).unwrap();
}
#[test]#[ignore="isolated CHOWN-only service layout fixture"]
fn macos_service_layout_root_ambiguous_delegation_without_sync_witness_is_preserved(){
    let f=fixture();files::inject(files::Fault::LayoutFirstDelegate);assert!(prepare_layout(&f).is_err()&&files::fault_consumed());let prepared=layout_journal(&f,"service-layout.prepared.json");let path=f.path().join(".service-layout.pending/service/agent");let before=fs::metadata(&path).unwrap();assert_eq!(before.uid(),ACCOUNT.uid);assert!(prepare_layout(&f).is_err());let after=fs::metadata(&path).unwrap();assert_eq!((before.ino(),before.uid(),before.gid()),(after.ino(),after.uid(),after.gid()));assert_eq!(layout_journal(&f,"service-layout.prepared.json"),prepared);assert!(!f.installation().join("service-layout.delegated.json").exists());assert!(!f.path().join("service").exists());
}
