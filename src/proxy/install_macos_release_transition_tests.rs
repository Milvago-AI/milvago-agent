fn release_candidate(f:&Fixture,change:impl FnOnce(&mut serde_json::Value))->Vec<u8>{
    use ed25519_dalek::Signer;
    let intent:serde_json::Value=serde_json::from_slice(&fs::read(f.installation().join("runtime-bootstrap.json")).unwrap()).unwrap();
    let mut input:serde_json::Value=serde_json::from_str(intent["release_request"].as_str().unwrap()).unwrap();
    let mut payload:serde_json::Value=serde_json::from_slice(&STANDARD.decode(input["release_manifest"]["payload"].as_str().unwrap()).unwrap()).unwrap();
    assert_eq!(payload["schema"],2);
    let parts=env!("CARGO_PKG_VERSION").split('.').map(|v|v.parse::<u16>().unwrap()).collect::<Vec<_>>();
    payload["release"]=serde_json::json!(format!("{}.{}.{}",parts[0],parts[1],parts[2]+1));change(&mut payload);
    let bytes=serde_json::to_vec(&payload).unwrap();let mut signed=b"milvago.macos-runtime-release.v2\0".to_vec();signed.extend_from_slice(&bytes);
    input["release_manifest"]["payload"]=STANDARD.encode(&bytes).into();input["release_manifest"]["signature"]=STANDARD.encode(ed25519_dalek::SigningKey::from_bytes(&[42;32]).sign(&signed).to_bytes()).into();
    serde_json::to_vec(&input).unwrap()
}
fn release_admit(f:&Fixture,bytes:&[u8],observe:impl Fn()->Result<(Account,String)>)->Result<()>{
    release_transition::perform(f.source()?,bytes,observe,|_|Ok(()))
}
#[test]#[ignore="isolated original policy budget survives final Source close"]
fn macos_release_admission_root_policy_cap_survives_close(){
    let f=metadata_fixture();let bytes=release_candidate(&f,|_|());let source=f.source().unwrap();
    let mut observation=ObservationBudget::capture(&source).unwrap();
    observation.policy=observation.policy.cap_for_test(std::time::Duration::from_secs(2));
    assert!(release_transition::fixture_close_budget(source,&bytes,observation,std::time::Duration::from_millis(2100)).is_err(),"RELEASE_ADMISSION_POLICY_MUST_SURVIVE_CLOSE");
    assert!(f.installation().join("release-transition.admitted.json").exists());
}
#[test]#[ignore="isolated Root successor admission preserves installed runtime and quota"]
fn macos_release_admission_root_prepares_and_retries_without_runtime_change(){
    let f=metadata_fixture();let bytes=release_candidate(&f,|_|());
    let paths=[f.path().join("runtime.json"),f.installation().join("runtime-bootstrap.json"),f.installation().join(dq::CURRENT),f.installation().join(dq::MARKER)];
    let before=paths.iter().map(fs::read).collect::<std::io::Result<Vec<_>>>().unwrap();
    release_admit(&f,&bytes,||Ok((ACCOUNT,MACHINE.into()))).unwrap();
    let intent=f.installation().join("release-transition.intent.json");let receipt=f.installation().join("release-transition.admitted.json");
    let original=[(fs::metadata(&intent).unwrap().ino(),fs::read(&intent).unwrap()),(fs::metadata(&receipt).unwrap().ino(),fs::read(&receipt).unwrap())];
    release_admit(&f,&bytes,||Ok((ACCOUNT,MACHINE.into()))).unwrap();
    assert_eq!(original,[(fs::metadata(&intent).unwrap().ino(),fs::read(&intent).unwrap()),(fs::metadata(&receipt).unwrap().ino(),fs::read(&receipt).unwrap())]);
    assert_eq!(before,paths.iter().map(fs::read).collect::<std::io::Result<Vec<_>>>().unwrap());
    let source=f.source().unwrap();let admission=release_transition::Admission::open(&source).unwrap();admission.check(&source).unwrap();admission.close().unwrap();source.finish().unwrap();
}
#[test]#[ignore="isolated partial admission is preserved and complete admission retries exactly"]
fn macos_release_admission_root_partial_intent_is_not_adopted(){
    for fault in [files::Fault::ReleaseAdmissionIntent,files::Fault::ReleaseAdmissionComplete]{
        let f=metadata_fixture();let bytes=release_candidate(&f,|_|());files::inject(fault);
        assert!(release_admit(&f,&bytes,||Ok((ACCOUNT,MACHINE.into()))).is_err());assert!(files::fault_consumed());
        let path=f.installation().join("release-transition.intent.json");let original=(fs::metadata(&path).unwrap().ino(),fs::read(&path).unwrap());
        assert_eq!(release_admit(&f,&bytes,||Ok((ACCOUNT,MACHINE.into()))).is_ok(),fault==files::Fault::ReleaseAdmissionComplete);
        assert_eq!(original,(fs::metadata(&path).unwrap().ino(),fs::read(path).unwrap()));
    }
}
#[test]
#[ignore = "isolated campaign cannot replace the package of an admitted transition"]
fn macos_release_admission_root_campaign_checks_selected_version_before_deposit() {
    let f = metadata_fixture();
    let first = release_candidate(&f, |_| ());
    let later = release_candidate(&f, |payload| {
        payload["release"] = serde_json::json!("7.8.9")
    });
    let check = |request: &[u8], version: &str| -> Result<()> {
        let source = f.source()?;
        release_transition::check_campaign_candidate(&source, request, version).and(source.finish())
    };
    let source = f.source().unwrap();
    let version = source
        .runtime_binding
        .successor(&first)
        .unwrap()
        .version()
        .unwrap()
        .to_owned();
    source.finish().unwrap();
    check(&first, &version).unwrap();
    check(&later, "7.8.9").unwrap();
    assert!(check(&first, "7.8.9").is_err());
    release_admit(&f, &first, || Ok((ACCOUNT, MACHINE.into()))).unwrap();
    check(&first, &version).unwrap();
    assert!(check(&later, "7.8.9").is_err());
    fs::remove_file(f.installation().join("release-transition.admitted.json")).unwrap();
    assert!(check(&first, &version).is_err());
}

#[test]
#[ignore = "isolated admission must leave activation and recovery records in place"]
fn macos_release_admission_root_defers_to_every_activation_phase() {
    let f = metadata_fixture();
    let request = release_candidate(&f, |_| ());
    let source = f.source().unwrap();
    let version = source.runtime_binding.successor(&request).unwrap().version().unwrap().to_owned();
    release_transition::check_campaign_candidate(&source, &request, &version).unwrap();
    source.finish().unwrap();
    let root = f.installation();
    for marker in [
        files::release_origin::ACTIVATION_STAGE, files::release_origin::ACTIVATION,
        files::release_origin::RUNNING_STAGE, files::release_origin::RUNNING,
        files::release_origin::FINALIZING_STAGE, files::release_origin::FINALIZING,
    ] {
        let path = root.join(marker);
        fs::write(&path, b"preserve").unwrap();
        let source = f.source().unwrap();
        assert!(release_transition::check_campaign_candidate(&source, &request, &version).is_err(), "{marker}");
        source.finish().unwrap();
        assert!(release_admit(&f, &request, || Ok((ACCOUNT, MACHINE.into()))).is_err(), "{marker}");
        assert!(!root.join("release-transition.intent.json").exists(), "{marker}");
        assert!(!root.join("release-transition.admitted.json").exists(), "{marker}");
        assert_eq!(fs::read(&path).unwrap(), b"preserve");
        fs::remove_file(path).unwrap();
    }
    release_admit(&f, &request, || Ok((ACCOUNT, MACHINE.into()))).unwrap();
}

#[test]#[ignore="isolated complete admission binds the original intent inode"]
fn macos_release_admission_root_record_replacement_refuses(){
    for name in ["release-transition.intent.json"]{
        let f=metadata_fixture();let bytes=release_candidate(&f,|_|());release_admit(&f,&bytes,||Ok((ACCOUNT,MACHINE.into()))).unwrap();
        replace_root_record(&f.installation().join(name));
        assert!(release_admit(&f,&bytes,||Ok((ACCOUNT,MACHINE.into()))).is_err(),"RELEASE_ADMISSION_ORIGINAL_RECORD_REQUIRED {name}");
    }
}
#[test]#[ignore="isolated old-agent witness is rechecked after the native observer"]
fn macos_release_admission_root_last_observer_keeps_old_agent(){
    let probe=metadata_fixture();let count=std::cell::Cell::new(0);
    release_admit(&probe,&release_candidate(&probe,|_|()),||{count.set(count.get()+1);Ok((ACCOUNT,MACHINE.into()))}).unwrap();
    for at in [1,count.get()]{
        let f=metadata_fixture();let bytes=release_candidate(&f,|_|());let calls=std::cell::Cell::new(0);
        let name=if crate::extension_update::EDITION=="community"{"milvago-browser-agent"}else{"milvago-commercial-bridge"};
        assert!(release_admit(&f,&bytes,||{
            calls.set(calls.get()+1);if calls.get()==at{replace_root_record(&f.path().join("bin").join(name));}Ok((ACCOUNT,MACHINE.into()))
        }).is_err(),"RELEASE_ADMISSION_OLD_AGENT_MUST_SURVIVE_OBSERVER");
        assert_eq!(calls.get(),at);
        if at==1{assert!(!f.installation().join("release-transition.admitted.json").exists());}
    }
}
#[test]#[ignore="isolated final observation cannot replace an owned admission intent"]
fn macos_release_admission_root_late_intent_change_refuses(){
    let f=metadata_fixture();let bytes=release_candidate(&f,|_|());let changed=std::cell::Cell::new(false);
    assert!(release_admit(&f,&bytes,||{
        if f.installation().join("release-transition.admitted.json").exists()&&!changed.replace(true){replace_root_record(&f.installation().join("release-transition.intent.json"));}Ok((ACCOUNT,MACHINE.into()))
    }).is_err(),"RELEASE_ADMISSION_INTENT_MUST_SURVIVE_OBSERVER");assert!(changed.get());
}
#[test]#[ignore="isolated bad successor cannot create an admission or change active files"]
fn macos_release_admission_root_bad_candidates_have_no_publication(){
    for kind in 0..4{
        let f=metadata_fixture();let mut bytes=release_candidate(&f,|value|{if kind==0{value["release"]=env!("CARGO_PKG_VERSION").into();}if kind==1{value["team_id"]="BBBBBBBBBB".into();}if kind==2{value["expires_at"]="2000-01-01T00:00:00Z".into();}});
        if kind==3{bytes=b"\x89PNG\r\n".to_vec();}
        assert!(release_admit(&f,&bytes,||Ok((ACCOUNT,MACHINE.into()))).is_err());
        assert!(!f.installation().join("release-transition.intent.json").exists());assert!(!f.installation().join("release-transition.admitted.json").exists());
    }
}

#[test]#[ignore="isolated successor projection binds future artifacts and the original operation"]
fn macos_release_admission_root_artifacts_use_successor_and_original_operation(){
    let f=metadata_fixture();let bytes=release_candidate(&f,|v|{
        for (path,n) in [(vec!["agent"],0x71u8),(vec!["helpers","verifier"],0x72),(vec!["helpers","review"],0x73),(vec!["application","app"],0x74),(vec!["application","safari"],0x75),(vec!["helpers","flow"],0x76)]{
            let mut value=&mut *v;for part in path{value=&mut value[part];}value["bytes"]=4096.into();value["sha256"]=format!("{n:02x}").repeat(32).into();
        }
    });
    release_admit(&f,&bytes,||Ok((ACCOUNT,MACHINE.into()))).unwrap();
    let source=f.source().unwrap();let admission=release_transition::Admission::open(&source).unwrap();let future=admission.artifacts(&source).unwrap();
    assert_ne!(future.binaries,source.runtime_binding.installed_binaries().unwrap(),"SUCCESSOR_ARTIFACTS_MUST_NOT_USE_CURRENT_BINDING");
    assert_eq!(future.binaries[0].sha256(),&[0x71;32]);assert_eq!(future.binaries[1].sha256(),&[0x72;32]);
    assert_eq!(future.review.executable_sha256(),[[0x73;32],[0x72;32]]);assert_eq!(future.application.executable_sha256(),[[0x74;32],[0x75;32],[0x76;32]]);
    let intent:serde_json::Value=serde_json::from_slice(&fs::read(f.installation().join("release-transition.intent.json")).unwrap()).unwrap();let uuid=intent["operation"].as_str().unwrap();
    let edition=if crate::extension_update::EDITION=="community"{milvago_macos_artifact_identity::Edition::Community}else{milvago_macos_artifact_identity::Edition::Commercial};
    assert_eq!(future.source.path(edition).unwrap().file_name().unwrap(),uuid);assert_eq!(future.staging.path(edition).unwrap().file_name().unwrap(),uuid);assert_ne!(future.source,future.staging);
    admission.close().unwrap();source.finish().unwrap();
}
#[test]#[ignore="isolated replaced admission cannot select release locations"]
fn macos_release_admission_root_artifacts_recheck_retained_admission(){
    let f=metadata_fixture();let bytes=release_candidate(&f,|_|());release_admit(&f,&bytes,||Ok((ACCOUNT,MACHINE.into()))).unwrap();
    let source=f.source().unwrap();let admission=release_transition::Admission::open(&source).unwrap();admission.artifacts(&source).unwrap();
    replace_root_record(&f.installation().join("release-transition.intent.json"));
    assert!(admission.artifacts(&source).is_err(),"RELEASE_ARTIFACTS_REQUIRE_RETAINED_ADMISSION");admission.close().unwrap();source.finish().unwrap();
}

fn release_store_fixture()->(Fixture,files::release_store::Parts,uuid::Uuid){
    let f = metadata_fixture();
    let (parts, operation) = release_store_on(&f);
    (f,parts,operation)
}
fn release_store_on(f:&Fixture)->(files::release_store::Parts,uuid::Uuid){
    use sha2::{Digest,Sha256};
    use std::os::unix::fs::PermissionsExt;
    let mut contents=(0..7+milvago_macos_artifact_identity::APPLICATION_FILES).map(|i|vec![i as u8+1;64]).collect::<Vec<_>>();contents[4]=contents[1].clone();
    let parts:files::release_store::Parts=std::array::from_fn(|i|files::release_store::Part{bytes:contents[i].len()as u64,sha256:Sha256::digest(&contents[i]).into()});
    let bytes=release_candidate(&f,|v|{
        for(path,index)in [(vec!["agent"],0),(vec!["helpers","verifier"],1),(vec!["helpers","review"],3),(vec!["application","app"],7+milvago_macos_artifact_identity::APPLICATION_EXECUTABLES[0]),(vec!["application","safari"],7+milvago_macos_artifact_identity::APPLICATION_EXECUTABLES[1]),(vec!["helpers","flow"],7+milvago_macos_artifact_identity::APPLICATION_EXECUTABLES[2])]{
            let mut at=&mut *v;for key in path{at=&mut at[key];}at["bytes"]=parts[index].bytes.into();at["sha256"]=crate::sha256_hex(&contents[index]).into();
        }
    });release_admit(&f,&bytes,||Ok((ACCOUNT,MACHINE.into()))).unwrap();
    let value:serde_json::Value=serde_json::from_slice(&fs::read(f.installation().join("release-transition.intent.json")).unwrap()).unwrap();let operation=uuid::Uuid::parse_str(value["operation"].as_str().unwrap()).unwrap();
    let source=f.source().unwrap();let admission=release_transition::Admission::open(&source).unwrap();let expected=admission.artifacts(&source).unwrap();let layout=files::release_store::Layout::new(&expected,parts).unwrap();
    let root=f.installation().join("release-source").join(operation.to_string());fs::create_dir_all(&root).unwrap();fs::set_permissions(root.parent().unwrap(),fs::Permissions::from_mode(0o700)).unwrap();fs::set_permissions(&root,fs::Permissions::from_mode(0o700)).unwrap();
    let mut paths:Vec<std::path::PathBuf>=Vec::new();for(parent,name,part)in layout.fixture_entries(){let path=parent.map_or_else(||root.join(&name),|p|paths[p].join(&name));
        if let Some(i)=part{fs::write(&path,&contents[i]).unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o600)).unwrap();}else{fs::create_dir(&path).unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o700)).unwrap();}paths.push(path);
    }
    release_import::fixture_import(&source,&admission,parts).unwrap();
    admission.close().unwrap();source.finish().unwrap();(parts,operation)
}
fn release_store_layout(source:&Source,parts:files::release_store::Parts)->files::release_store::Layout{
    let admission=release_transition::Admission::open(source).unwrap();let expected=admission.artifacts(source).unwrap();let layout=files::release_store::Layout::new(&expected,parts).unwrap();admission.close().unwrap();layout
}
#[test]#[ignore="isolated complete private release tree copy"]
fn macos_release_admission_root_store_copies_all_parts_without_active_change(){
    let(f,parts,operation)=release_store_fixture();let paths=[f.path().join("runtime.json"),f.installation().join(dq::CURRENT),f.installation().join(dq::MARKER)];let before=paths.iter().map(fs::read).collect::<std::io::Result<Vec<_>>>().unwrap();
    let source=f.source().unwrap();let input=files::release_store::Tree::incoming(&source.installation,operation,release_store_layout(&source,parts),&||Ok(())).unwrap();let witness=input.witness().unwrap();
    let output=input.copy(&||Ok(())).unwrap();assert_eq!(output.parts(),parts);assert_ne!(output.witness().unwrap(),witness);input.revalidate(&||Ok(())).unwrap();output.revalidate(&||Ok(())).unwrap();
    output.close().unwrap();input.close().unwrap();source.finish().unwrap();assert_eq!(before,paths.iter().map(fs::read).collect::<std::io::Result<Vec<_>>>().unwrap());
}
#[test]#[ignore="isolated release source has an exact closed inventory"]
fn macos_release_admission_root_store_refuses_extra_source_file(){
    let(f,parts,operation)=release_store_fixture();let root=f.installation().join("release-source").join(operation.to_string());fs::write(root.join("unexpected-executable"),b"fixture").unwrap();
    let source=f.source().unwrap();assert!(files::release_store::Tree::incoming(&source.installation,operation,release_store_layout(&source,parts),&||Ok(())).is_err());assert!(!f.installation().join("release-staging").exists());source.finish().unwrap();
}
#[test]#[ignore="isolated no-follow and single-link source files"]
fn macos_release_admission_root_store_refuses_linked_source_file(){
    use std::os::unix::fs::symlink;
    for symbolic in [false,true]{let(f,parts,operation)=release_store_fixture();let root=f.installation().join("release-source").join(operation.to_string());let name=if crate::extension_update::EDITION=="community"{"milvago-browser-agent"}else{"milvago-commercial-bridge"};let path=root.join(name);let other=f.installation().join("source-link-target");
        if symbolic{fs::rename(&path,&other).unwrap();symlink(&other,&path).unwrap();}else{fs::hard_link(&path,&other).unwrap();}
        let source=f.source().unwrap();assert!(files::release_store::Tree::incoming(&source.installation,operation,release_store_layout(&source,parts),&||Ok(())).is_err());source.finish().unwrap();
    }
}
#[test]#[ignore="isolated existing staged tree is never overwritten"]
fn macos_release_admission_root_store_preserves_existing_destination(){
    let(f,parts,operation)=release_store_fixture();let source=f.source().unwrap();let input=files::release_store::Tree::incoming(&source.installation,operation,release_store_layout(&source,parts),&||Ok(())).unwrap();let output=input.copy(&||Ok(())).unwrap();let before=output.witness().unwrap();
    assert!(input.copy(&||Ok(())).is_err(),"RELEASE_STORE_MUST_NOT_OVERWRITE_EXISTING");assert_eq!(output.witness().unwrap(),before);output.close().unwrap();input.close().unwrap();source.finish().unwrap();
}
#[test]#[ignore="isolated original source descriptors detect same-byte replacement"]
fn macos_release_admission_root_store_keeps_original_source_objects(){
    let(f,parts,operation)=release_store_fixture();let source=f.source().unwrap();let input=files::release_store::Tree::incoming(&source.installation,operation,release_store_layout(&source,parts),&||Ok(())).unwrap();
    let name=if crate::extension_update::EDITION=="community"{"milvago-browser-agent"}else{"milvago-commercial-bridge"};replace_root_record(&f.installation().join("release-source").join(operation.to_string()).join(name));
    assert!(input.copy(&||Ok(())).is_err(),"RELEASE_STORE_ORIGINAL_SOURCE_REQUIRED");assert!(!f.installation().join("release-staging").exists());input.close().unwrap();source.finish().unwrap();
}
#[test]#[ignore="isolated interrupted release copy is preserved without completion"]
fn macos_release_admission_root_store_stops_on_guard_and_preserves_partial(){
    let(f,parts,operation)=release_store_fixture();let source=f.source().unwrap();let input=files::release_store::Tree::incoming(&source.installation,operation,release_store_layout(&source,parts),&||Ok(())).unwrap();let before=input.witness().unwrap();
    let name=if crate::extension_update::EDITION=="community"{"milvago-browser-agent"}else{"milvago-commercial-bridge"};let destination=f.installation().join("release-staging").join(operation.to_string());
    assert!(input.copy(&||{if destination.join(name).exists(){Err(refused())}else{Ok(())}}).is_err());assert!(destination.exists());assert_eq!(input.witness().unwrap(),before);assert!(input.copy(&||Ok(())).is_err());input.close().unwrap();source.finish().unwrap();
}

#[test]#[ignore="isolated release store operation and stage come from admission"]
fn macos_release_admission_root_store_binds_original_operation_and_stage(){
    let(f,parts,operation)=release_store_fixture();let source=f.source().unwrap();
    // The foreign UUID also contains a complete valid tree. A mere missing
    // directory must not be the reason that this authority mismatch fails.
    use std::os::unix::fs::PermissionsExt;
    let foreign=uuid::Uuid::new_v4();let parent=f.installation().join("release-source");let root=parent.join(foreign.to_string());fs::create_dir(&root).unwrap();fs::set_permissions(&root,fs::Permissions::from_mode(0o700)).unwrap();
    let mut relative:Vec<std::path::PathBuf>=Vec::new();for(p,name,part)in release_store_layout(&source,parts).fixture_entries(){
        let path=p.map_or_else(||std::path::PathBuf::from(&name),|p|relative[p].join(&name));let destination=root.join(&path);
        if part.is_some(){fs::copy(parent.join(operation.to_string()).join(&path),&destination).unwrap();fs::set_permissions(&destination,fs::Permissions::from_mode(0o600)).unwrap();}else{fs::create_dir(&destination).unwrap();fs::set_permissions(&destination,fs::Permissions::from_mode(0o700)).unwrap();}relative.push(path);
    }
    assert!(files::release_store::Tree::incoming(&source.installation,foreign,release_store_layout(&source,parts),&||Ok(())).is_err(),"RELEASE_STORE_OPERATION_REQUIRED");
    let admission=release_transition::Admission::open(&source).unwrap();let mut expected=admission.artifacts(&source).unwrap();expected.source=expected.staging.clone();
    assert!(files::release_store::Layout::new(&expected,parts).is_err());assert!(!operation.is_nil());admission.close().unwrap();source.finish().unwrap();
}

#[test]#[ignore="isolated pure lease is repeated after the final source read"]
fn macos_release_admission_root_store_expiry_after_read_writes_nothing(){
    let(f,parts,operation)=release_store_fixture();let source=f.source().unwrap();let input=files::release_store::Tree::incoming(&source.installation,operation,release_store_layout(&source,parts),&||Ok(())).unwrap();
    let expired=std::rc::Rc::new(std::cell::Cell::new(false));let after=expired.clone();files::release_store::fixture_after_read(move||after.set(true));
    assert!(input.copy(&||if expired.get(){Err(refused())}else{Ok(())}).is_err());assert!(expired.get());assert!(files::release_store::fixture_read_hook_empty());
    let name=if crate::extension_update::EDITION=="community"{"milvago-browser-agent"}else{"milvago-commercial-bridge"};let destination=f.installation().join("release-staging").join(operation.to_string()).join(name);
    assert_eq!(fs::metadata(destination).unwrap().len(),0,"RELEASE_STORE_NO_WRITE_AFTER_EXPIRY");input.close().unwrap();source.finish().unwrap();
}

// The coordinator fixture substitutes only native signing observations. Every
// source/staged tree, hash, record, inode and copy below uses real isolated FS.
struct StageObservation{parts:files::release_store::Parts}
impl release_staging::Observation for StageObservation{
    fn inspect_executable(&self,_:&release_transition::Artifacts,_:&milvago_macos_artifact_identity::ReleaseLocation)->Result<()>{Ok(())}
    fn parts(&self)->files::release_store::Parts{self.parts}
    fn check(&self)->Result<()>{Ok(())}
    fn revalidate(&mut self)->Result<()>{Ok(())}
    fn close(self)->Result<()>{Ok(())}
}
fn stage_release(f:&Fixture,parts:files::release_store::Parts,observe:impl Fn()->Result<(Account,String)>)->Result<()>{
    release_staging::perform(f.source()?,observe,|_|Ok(()),|_,_|Ok(StageObservation{parts}))
}
#[test]#[ignore="isolated complete staging and exact cold retry preserve active state"]
fn macos_release_admission_root_stage_preserves_current_and_retries_complete(){
    let(f,parts,operation)=release_store_fixture();
    let paths=[f.path().join("runtime.json"),f.installation().join("runtime-bootstrap.json"),f.installation().join(dq::CURRENT),f.installation().join(dq::MARKER)];
    let before=paths.iter().map(fs::read).collect::<std::io::Result<Vec<_>>>().unwrap();
    stage_release(&f,parts,||Ok((ACCOUNT,MACHINE.into()))).unwrap();
    let receipt=f.installation().join("release-transition.staged.json");let bytes=fs::read(&receipt).unwrap();let inode=fs::metadata(&receipt).unwrap().ino();
    let value:serde_json::Value=serde_json::from_slice(&bytes).unwrap();assert_eq!(value["operation"],operation.to_string());assert_eq!(value["schema"],2);
    stage_release(&f,parts,||Ok((ACCOUNT,MACHINE.into()))).unwrap();
    assert_eq!(fs::read(receipt.clone()).unwrap(),bytes);assert_eq!(fs::metadata(receipt).unwrap().ino(),inode);
    assert_eq!(before,paths.iter().map(fs::read).collect::<std::io::Result<Vec<_>>>().unwrap());
}
#[test]#[ignore="isolated unreceipted copy remains refused"]
fn macos_release_admission_root_stage_refuses_unreceipted_tree(){
    let(f,parts,operation)=release_store_fixture();let source=f.source().unwrap();let input=files::release_store::Tree::incoming(&source.installation,operation,release_store_layout(&source,parts),&||Ok(())).unwrap();
    let output=input.copy(&||Ok(())).unwrap();let witness=output.witness().unwrap();output.close().unwrap();input.close().unwrap();source.finish().unwrap();
    assert!(stage_release(&f,parts,||Ok((ACCOUNT,MACHINE.into()))).is_err());assert!(!f.installation().join("release-transition.staged.json").exists());
    let source=f.source().unwrap();let output=files::release_store::Tree::staged(&source.installation,operation,release_store_layout(&source,parts),&||Ok(())).unwrap();assert_eq!(output.witness().unwrap(),witness);output.close().unwrap();source.finish().unwrap();
}
#[test]#[ignore="isolated native parts must match actual original bytes before copy"]
fn macos_release_admission_root_stage_bad_parts_precede_copy(){
    for index in [0,7]{let(f,mut parts,_)=release_store_fixture();parts[index].bytes+=1;
        assert!(stage_release(&f,parts,||Ok((ACCOUNT,MACHINE.into()))).is_err());assert!(!f.installation().join("release-staging").exists());assert!(!f.installation().join("release-transition.staged.json").exists());
    }
}
#[test]#[ignore="isolated output native failure cannot acquire a staging receipt"]
fn macos_release_admission_root_stage_native_output_refusal_keeps_partial(){
    let(f,parts,operation)=release_store_fixture();
    assert!(release_staging::perform(f.source().unwrap(),||Ok((ACCOUNT,MACHINE.into())),|_|Ok(()),|e,l|if l==&e.staging{Err(refused())}else{Ok(StageObservation{parts})}).is_err());
    assert!(f.installation().join("release-staging").join(operation.to_string()).exists());assert!(!f.installation().join("release-transition.staged.json").exists());
    assert!(stage_release(&f,parts,||Ok((ACCOUNT,MACHINE.into()))).is_err());
}
#[test]#[ignore="isolated old executable remains owned after the machine observer"]
fn macos_release_admission_root_stage_old_agent_survives_observer(){
    let(f,parts,operation)=release_store_fixture();let changed=std::cell::Cell::new(false);let name=if crate::extension_update::EDITION=="community"{"milvago-browser-agent"}else{"milvago-commercial-bridge"};
    assert!(stage_release(&f,parts,||{if f.installation().join("release-staging").join(operation.to_string()).exists()&&!changed.replace(true){replace_root_record(&f.path().join("bin").join(name));}Ok((ACCOUNT,MACHINE.into()))}).is_err(),"STAGING_OLD_AGENT_SURVIVES_OBSERVER");
    assert!(changed.get());assert!(!f.installation().join("release-transition.staged.json").exists());
}
#[test]#[ignore="isolated input survives the output native observer"]
fn macos_release_admission_root_stage_input_survives_output_observer(){
    let(f,parts,operation)=release_store_fixture();let name=if crate::extension_update::EDITION=="community"{"milvago-browser-agent"}else{"milvago-commercial-bridge"};let changed=std::cell::Cell::new(false);
    assert!(release_staging::perform(f.source().unwrap(),||Ok((ACCOUNT,MACHINE.into())),|_|Ok(()),|e,l|{if l==&e.staging&&!changed.replace(true){replace_root_record(&f.installation().join("release-source").join(operation.to_string()).join(name));}Ok(StageObservation{parts})}).is_err());
    assert!(changed.get());assert!(!f.installation().join("release-transition.staged.json").exists());
}
#[test]#[ignore="isolated last observer cannot replace the staged executable"]
fn macos_release_admission_root_stage_last_observer_keeps_output(){
    let(f,parts,operation)=release_store_fixture();let changed=std::cell::Cell::new(false);let name=if crate::extension_update::EDITION=="community"{"milvago-browser-agent"}else{"milvago-commercial-bridge"};
    assert!(stage_release(&f,parts,||{if f.installation().join("release-transition.staged.json").exists()&&!changed.replace(true){replace_root_record(&f.installation().join("release-staging").join(operation.to_string()).join(name));}Ok((ACCOUNT,MACHINE.into()))}).is_err(),"STAGING_OUTPUT_SURVIVES_FINAL_OBSERVER");
    assert!(changed.get());assert!(stage_release(&f,parts,||Ok((ACCOUNT,MACHINE.into()))).is_err());
}
#[test]#[ignore="isolated staging receipt keeps its original inode during acknowledgement"]
fn macos_release_admission_root_stage_receipt_survives_observer(){
    let(f,parts,_)=release_store_fixture();let changed=std::cell::Cell::new(false);let receipt=f.installation().join("release-transition.staged.json");
    assert!(stage_release(&f,parts,||{if receipt.exists()&&!changed.replace(true){replace_root_record(&receipt);}Ok((ACCOUNT,MACHINE.into()))}).is_err(),"STAGING_RECEIPT_SURVIVES_FINAL_OBSERVER");assert!(changed.get());
}
#[test]#[ignore="isolated original policy cap survives final staging closes"]
fn macos_release_admission_root_stage_policy_cap_survives_all_closes(){
    let(f,parts,_)=release_store_fixture();let source=f.source().unwrap();let mut budget=ObservationBudget::capture(&source).unwrap();budget.policy=budget.policy.cap_for_test(std::time::Duration::from_secs(6));
    assert!(release_staging::fixture_close_budget(source,|_,_|Ok(StageObservation{parts}),budget,std::time::Duration::from_millis(6100)).is_err(),"STAGING_POLICY_CAP_SURVIVES_CLOSE");
    assert!(f.installation().join("release-transition.staged.json").exists());
}

#[test]#[ignore="isolated actual Root egid80 normalizes all release records before retry"]
fn macos_release_admission_root_stage_nonzero_gid_keeps_root_records(){
    struct Restore(libc::gid_t);impl Drop for Restore{fn drop(&mut self){assert_eq!(unsafe{libc::setegid(self.0)},0);}}
    let(f,parts,old_operation)=release_store_fixture();
    let intent=f.installation().join("release-transition.intent.json");let receipt=f.installation().join("release-transition.admitted.json");
    let value:serde_json::Value=serde_json::from_slice(&fs::read(&intent).unwrap()).unwrap();let candidate=value["successor"].as_str().unwrap().as_bytes().to_vec();
    fs::remove_file(&intent).unwrap();fs::remove_file(&receipt).unwrap();fs::remove_file(f.installation().join("release-transition.imported.json")).unwrap();
    let restore=Restore(unsafe{libc::getegid()});assert_eq!(unsafe{libc::setegid(80)},0);
    let probe=f.installation().join("gid-probe");fs::write(&probe,b"fixture").unwrap();assert_eq!(fs::metadata(&probe).unwrap().gid(),80);fs::remove_file(probe).unwrap();
    release_admit(&f,&candidate,||Ok((ACCOUNT,MACHINE.into()))).unwrap();
    for path in [&intent,&receipt]{assert_eq!(fs::metadata(path).unwrap().gid(),0,"RELEASE_RECORD_GROUP_MUST_BE_ROOT");}
    let value:serde_json::Value=serde_json::from_slice(&fs::read(&intent).unwrap()).unwrap();let new_operation=value["operation"].as_str().unwrap();
    fs::rename(f.installation().join("release-source").join(old_operation.to_string()),f.installation().join("release-source").join(new_operation)).unwrap();
    let source=f.source().unwrap();let admission=release_transition::Admission::open(&source).unwrap();release_import::fixture_import(&source,&admission,parts).unwrap();admission.close().unwrap();source.finish().unwrap();
    assert_eq!(fs::metadata(f.installation().join("release-transition.imported.json")).unwrap().gid(),0,"IMPORTED_RECORD_GROUP_MUST_BE_ROOT");
    stage_release(&f,parts,||Ok((ACCOUNT,MACHINE.into()))).unwrap();
    assert_eq!(fs::metadata(f.installation().join("release-transition.staged.json")).unwrap().gid(),0,"STAGING_RECORD_GROUP_MUST_BE_ROOT");
    stage_release(&f,parts,||Ok((ACCOUNT,MACHINE.into()))).unwrap();drop(restore);
}

#[test]#[ignore="isolated completed staging retry reestablishes receipt durability"]
fn macos_release_admission_root_stage_retry_syncs_original_receipt(){
    let(f,parts,_)=release_store_fixture();stage_release(&f,parts,||Ok((ACCOUNT,MACHINE.into()))).unwrap();
    let path=f.installation().join("release-transition.staged.json");let before=fs::read(&path).unwrap();let metadata=fs::metadata(&path).unwrap();
    files::inject_sync_fault(metadata.dev(),metadata.ino());
    assert!(stage_release(&f,parts,||Ok((ACCOUNT,MACHINE.into()))).is_err(),"STAGING_RETRY_REQUIRES_DURABLE_RECEIPT");assert!(files::sync_fault_consumed());
    stage_release(&f,parts,||Ok((ACCOUNT,MACHINE.into()))).unwrap();assert_eq!(fs::read(&path).unwrap(),before);assert_eq!(fs::metadata(path).unwrap().ino(),metadata.ino());
}

#[test]#[ignore="isolated low inherited file-size bound refuses before any stage tree"]
fn macos_release_admission_root_stage_honors_inherited_file_limit(){
    struct Restore(libc::rlimit);impl Drop for Restore{fn drop(&mut self){assert_eq!(unsafe{libc::setrlimit(libc::RLIMIT_FSIZE,&self.0)},0);}}
    let(f,parts,_)=release_store_fixture();let source=f.source().unwrap();let mut original=libc::rlimit{rlim_cur:0,rlim_max:0};assert_eq!(unsafe{libc::getrlimit(libc::RLIMIT_FSIZE,&mut original)},0);let restore=Restore(original);
    let restricted=libc::rlimit{rlim_cur:32,rlim_max:original.rlim_max};assert_eq!(unsafe{libc::setrlimit(libc::RLIMIT_FSIZE,&restricted)},0);
    assert!(release_staging::perform(source,||Ok((ACCOUNT,MACHINE.into())),|_|Ok(()),|_,_|Ok(StageObservation{parts})).is_err());drop(restore);
    assert!(!f.installation().join("release-staging").exists());assert!(!f.installation().join("release-transition.staged.json").exists());
}

#[test]#[ignore="isolated staging resyncs both original admission records before any copy"]
fn macos_release_admission_root_stage_requires_durable_admission(){
    for name in ["release-transition.intent.json","release-transition.admitted.json"]{
        let(f,parts,_)=release_store_fixture();let metadata=fs::metadata(f.installation().join(name)).unwrap();files::inject_sync_fault(metadata.dev(),metadata.ino());
        assert!(stage_release(&f,parts,||Ok((ACCOUNT,MACHINE.into()))).is_err(),"STAGING_REQUIRES_DURABLE_ADMISSION");assert!(files::sync_fault_consumed());
        assert!(!f.installation().join("release-staging").exists());assert!(!f.installation().join("release-transition.staged.json").exists());
        stage_release(&f,parts,||Ok((ACCOUNT,MACHINE.into()))).unwrap();
    }
}
#[test]#[ignore="isolated interruption after a durable complete receipt resumes exactly"]
fn macos_release_admission_root_stage_complete_receipt_retries_after_interruption(){
    let(f,parts,_)=release_store_fixture();files::inject(files::Fault::ReleaseStagingReceipt);
    assert!(stage_release(&f,parts,||Ok((ACCOUNT,MACHINE.into()))).is_err());assert!(files::fault_consumed());
    let path=f.installation().join("release-transition.staged.json");let bytes=fs::read(&path).unwrap();let inode=fs::metadata(&path).unwrap().ino();
    stage_release(&f,parts,||Ok((ACCOUNT,MACHINE.into()))).unwrap();assert_eq!(fs::read(&path).unwrap(),bytes);assert_eq!(fs::metadata(path).unwrap().ino(),inode);
}

include!("install_macos_release_import_tests.rs");
