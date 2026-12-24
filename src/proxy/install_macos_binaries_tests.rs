// Dummy incoming files exercise real streaming and publication, never execution.
fn binaries_fixture()->Fixture{
    let f=jobs_fixture();fs::rename(f.path().join("bin"),f.installation().join("binary-source")).unwrap();
    fs::set_permissions(f.installation().join("binary-source"),fs::Permissions::from_mode(0o700)).unwrap();
    let agent=jobs_agent(&f).file_name().unwrap().to_owned();
    for name in [agent.to_str().unwrap(),"milvago-code-verifier"]{fs::set_permissions(f.installation().join("binary-source").join(name),fs::Permissions::from_mode(0o600)).unwrap();}f
}
fn binary_input(f:&Fixture)->std::path::PathBuf{f.installation().join("binary-source").join(jobs_agent(f).file_name().unwrap())}
fn binary_intent(f:&Fixture)->std::path::PathBuf{f.installation().join("service-binaries.intent.json")}
fn binary_complete(f:&Fixture)->std::path::PathBuf{f.installation().join("service-binaries.complete.json")}
fn install_binaries(f:&Fixture)->Result<()>{binaries::fixture(f.source()?,||Ok((ACCOUNT,MACHINE.into())))}
fn binary_expiry(f:&Fixture,seconds:i64){
    use ed25519_dalek::{SigningKey,Signer};
    let path=f.installation().join("runtime-bootstrap.json");let mut intent:serde_json::Value=serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    let mut request:serde_json::Value=serde_json::from_str(intent["release_request"].as_str().unwrap()).unwrap();
    let mut payload:serde_json::Value=serde_json::from_slice(&STANDARD.decode(request["release_manifest"]["payload"].as_str().unwrap()).unwrap()).unwrap();
    payload["expires_at"]=(milvago_browser_agent::Timestamp::now()+time::Duration::seconds(seconds)).rfc3339_seconds().into();
    let payload=serde_json::to_vec(&payload).unwrap();let key=SigningKey::from_bytes(&[42;32]);let mut message=b"milvago.macos-runtime-release.v1\0".to_vec();message.extend_from_slice(&payload);
    request["release_manifest"]["payload"]=STANDARD.encode(&payload).into();request["release_manifest"]["signature"]=STANDARD.encode(key.sign(&message).to_bytes()).into();
    intent["release_request"]=String::from_utf8(serde_json::to_vec(&request).unwrap()).unwrap().into();fs::write(path,serde_json::to_vec(&intent).unwrap()).unwrap();
}
#[test]#[ignore="isolated CHOWN-only executable-placement fixture"]
fn macos_binaries_root_publishes_exact_pair_and_private_completion(){
    let f=binaries_fixture();let original=fs::read(binary_input(&f)).unwrap();let state=fs::read(f.registration().join("state.bin")).unwrap();install_binaries(&f).unwrap();
    assert_eq!(fs::read(jobs_agent(&f)).unwrap(),original);assert_eq!(fs::read(f.path().join("bin/milvago-code-verifier")).unwrap(),vec![b'V';4096]);assert_eq!(fs::read_dir(f.path().join("bin")).unwrap().count(),2);
    assert_eq!(fs::metadata(f.path().join("bin")).unwrap().mode()&0o7777,0o755);
    for path in [jobs_agent(&f),f.path().join("bin/milvago-code-verifier")]{let m=fs::metadata(path).unwrap();assert!(m.is_file());assert_eq!((m.uid(),m.gid(),m.mode()&0o7777,m.nlink()),(0,0,0o755,1));}
    for path in [binary_intent(&f),binary_complete(&f),binary_input(&f)]{assert_eq!(fs::metadata(path).unwrap().mode()&0o7777,0o600);}
    let value:serde_json::Value=serde_json::from_slice(&fs::read(binary_complete(&f)).unwrap()).unwrap();assert_eq!(value["intent_sha256"],crate::sha256_hex(&fs::read(binary_intent(&f)).unwrap()));assert_eq!(state,fs::read(f.registration().join("state.bin")).unwrap());assert!(!f.path().join(".bin.pending").exists());
}
#[test]#[ignore="isolated CHOWN-only executable-placement fixture"]
fn macos_binaries_root_inspects_incoming_code_before_intention_and_installed_code_after_publication(){
    let f=binaries_fixture();let mut reads=0;let mut installed=0;
    binaries::fixture_inspection(f.source().unwrap(),||Ok((ACCOUNT,MACHINE.into())),|e|{reads+=1;if reads<=2{assert!(!binary_intent(&f).exists()&&!f.path().join("bin").exists());}assert!(e.binary_source_path().to_string_lossy().contains("installation/binary-source/"));Ok(())},|_|{installed+=1;assert!(f.path().join("bin").exists());Ok(())}).unwrap();assert!(reads>=4&&installed>=4);assert!(binary_complete(&f).exists());
}
#[test]#[ignore="isolated CHOWN-only executable-placement fixture"]
fn macos_binaries_root_requires_fresh_release_but_does_not_double_subtract_elapsed_time(){
    let f=binaries_fixture();binary_expiry(&f,-60);let source=f.source().unwrap();assert!(source.runtime_binding.installed_binaries().is_ok());assert!(binaries::fixture(source,||Ok((ACCOUNT,MACHINE.into()))).is_err());assert!(!binary_intent(&f).exists());
    let f=binaries_fixture();binary_expiry(&f,15);let source=f.source().unwrap();let started=Instant::now()-std::time::Duration::from_secs(20);source.runtime_binding.binary_publication_budget(started).unwrap().check().unwrap();
    let f=binaries_fixture();binary_expiry(&f,4);let source=f.source().unwrap();let expiry=source.runtime_binding.release_expiry_for_test();files::inject(files::Fault::BinariesBeforePublishExpiryDelay);assert!(binaries::fixture(source,||Ok((ACCOUNT,MACHINE.into()))).is_err());assert!(files::fault_consumed());assert!(milvago_browser_agent::Timestamp::now()>=expiry);assert!(binary_intent(&f).exists()&&!f.path().join("bin").exists()&&!binary_complete(&f).exists());
}
#[test]#[ignore="isolated CHOWN-only executable-placement fixture"]
fn macos_binaries_root_rejects_wrong_private_input_modes_links_and_node_types(){
    for which in 0..7{let f=binaries_fixture();let path=binary_input(&f);match which{
        0=>fs::set_permissions(&path,fs::Permissions::from_mode(0o755)).unwrap(),
        1=>fs::hard_link(&path,f.installation().join("foreign-hardlink")).unwrap(),
        2=>{fs::rename(&path,f.installation().join("foreign-kept")).unwrap();symlink(f.installation().join("foreign-kept"),&path).unwrap();},
        3=>{fs::remove_file(&path).unwrap();let c=std::ffi::CString::new(path.to_str().unwrap()).unwrap();assert_eq!(unsafe{libc::mkfifo(c.as_ptr(),0o600)},0);},
        4=>{let c=std::ffi::CString::new(path.to_str().unwrap()).unwrap();assert_eq!(unsafe{libc::chown(c.as_ptr(),0,2)},0);},
        5=>fs::write(&path,b"\x89PNG").unwrap(),_=>{fs::remove_file(&path).unwrap();fs::create_dir(&path).unwrap();},
    }assert!(install_binaries(&f).is_err());assert!(!binary_intent(&f).exists()&&!f.path().join("bin").exists());}
}
#[test]#[ignore="isolated CHOWN-only executable-placement fixture"]
fn macos_binaries_root_requires_both_input_roles_and_full_signed_hashes(){
    for which in 0..3{let f=binaries_fixture();if which==0{fs::remove_file(binary_input(&f)).unwrap();}else if which==1{fs::remove_file(f.installation().join("binary-source/milvago-code-verifier")).unwrap();}else{fs::write(binary_input(&f),vec![b'B';4096]).unwrap();}
        assert!(install_binaries(&f).is_err());assert!(!binary_intent(&f).exists());
    }
}
#[test]#[ignore="isolated CHOWN-only executable-placement fixture"]
fn macos_binaries_root_preserves_foreign_stages_destinations_and_journals(){
    for which in 0..4{let f=binaries_fixture();let path=match which{0=>f.path().join("bin"),1=>f.path().join(".bin.pending"),2=>binary_intent(&f),_=>binary_complete(&f)};
        fs::write(&path,b"preserve-foreign").unwrap();let inode=fs::metadata(&path).unwrap().ino();assert!(install_binaries(&f).is_err());assert_eq!(fs::read(&path).unwrap(),b"preserve-foreign");assert_eq!(fs::metadata(path).unwrap().ino(),inode);
    }
}
#[test]#[ignore="isolated CHOWN-only executable-placement fixture"]
fn macos_binaries_root_never_adopts_or_reacknowledges_identical_published_files(){
    let f=binaries_fixture();install_binaries(&f).unwrap();let complete=fs::read(binary_complete(&f)).unwrap();let node=fs::metadata(jobs_agent(&f)).unwrap().ino();assert!(install_binaries(&f).is_err());assert_eq!(complete,fs::read(binary_complete(&f)).unwrap());assert_eq!(node,fs::metadata(jobs_agent(&f)).unwrap().ino());
    fs::remove_file(binary_intent(&f)).unwrap();fs::remove_file(binary_complete(&f)).unwrap();assert!(install_binaries(&f).is_err());assert!(!binary_intent(&f).exists());assert_eq!(node,fs::metadata(jobs_agent(&f)).unwrap().ino());
}
#[test]#[ignore="isolated CHOWN-only executable-placement fixture"]
fn macos_binaries_root_interruption_preserves_partial_or_published_data_without_retry(){
    for point in [files::Fault::BinariesIntent,files::Fault::BinariesCopied,files::Fault::BinariesStaged,files::Fault::BinariesBeforePublish,files::Fault::BinariesPrivatePublished,files::Fault::BinariesPublished,files::Fault::BinariesComplete,files::Fault::BinariesAck]{
        let f=binaries_fixture();files::inject(point);assert!(install_binaries(&f).is_err()&&files::fault_consumed());assert!(binary_intent(&f).exists());
        let published=matches!(point,files::Fault::BinariesPrivatePublished|files::Fault::BinariesPublished|files::Fault::BinariesComplete|files::Fault::BinariesAck);assert_eq!(f.path().join("bin").exists(),published);assert_eq!(binary_complete(&f).exists(),matches!(point,files::Fault::BinariesComplete|files::Fault::BinariesAck));
        let stage=f.path().join(".bin.pending");if stage.exists(){assert_eq!(fs::metadata(stage).unwrap().mode()&0o7777,0o700);}if point==files::Fault::BinariesPrivatePublished{assert_eq!(fs::metadata(f.path().join("bin")).unwrap().mode()&0o7777,0o700);}
        let before=fs::read(binary_intent(&f)).unwrap();assert!(install_binaries(&f).is_err());assert_eq!(before,fs::read(binary_intent(&f)).unwrap());
    }
}
#[test]#[ignore="isolated CHOWN-only executable-placement fixture"]
fn macos_binaries_root_rechecks_both_account_guids_and_machine_after_intention(){
    for which in 0..3{let f=binaries_fixture();let mut changed=false;let result=binaries::fixture(f.source().unwrap(),||{
        if binary_intent(&f).exists(){changed=true;return Ok(if which==2{(ACCOUNT,"macos|ba123456-1234-4321-abcd-0123456789ab".into())}else{(changed_record(which==1),MACHINE.into())});}Ok((ACCOUNT,MACHINE.into()))
    });assert!(changed&&result.is_err());assert!(!f.path().join("bin").exists()&&!binary_complete(&f).exists());}
}
#[test]#[ignore="isolated CHOWN-only executable-placement fixture"]
fn macos_binaries_root_original_phase_started_is_preserved_before_effects(){
    let f=binaries_fixture();let mut source=f.source().unwrap();assert!(Phase::Binaries.restore_started(&mut source,Instant::now()-std::time::Duration::from_secs(31)).is_err());let mut called=false;
    assert!(binaries::fixture(source,||{called=true;Ok((ACCOUNT,MACHINE.into()))}).is_err());assert!(!called&&!binary_intent(&f).exists());
}
#[test]#[ignore="isolated CHOWN-only executable-placement fixture"]
fn macos_binaries_root_refuses_tighter_inherited_file_limit_before_intention(){
    let f=binaries_fixture();let source=f.source().unwrap();let mut old=libc::rlimit{rlim_cur:0,rlim_max:0};assert_eq!(unsafe{libc::getrlimit(libc::RLIMIT_FSIZE,&mut old)},0);let low=libc::rlimit{rlim_cur:4095,rlim_max:old.rlim_max};assert_eq!(unsafe{libc::setrlimit(libc::RLIMIT_FSIZE,&low)},0);
    let result=binaries::fixture(source,||Ok((ACCOUNT,MACHINE.into())));assert_eq!(unsafe{libc::setrlimit(libc::RLIMIT_FSIZE,&old)},0);assert!(result.is_err());assert!(!binary_intent(&f).exists());
}
#[test]#[ignore="isolated CHOWN-only executable-placement fixture"]
fn macos_binaries_root_rejects_runtime_source_changes_after_intention(){
    let f=binaries_fixture();let mut changed=false;let result=binaries::fixture(f.source().unwrap(),||{if !changed&&binary_intent(&f).exists(){changed=true;let path=f.path().join("runtime.json");let mut bytes=fs::read(&path).unwrap();bytes.push(b' ');fs::write(path,bytes).unwrap();}Ok((ACCOUNT,MACHINE.into()))});assert!(changed&&result.is_err());assert!(!f.path().join("bin").exists());
}
#[test]#[ignore="isolated CHOWN-only executable-placement fixture"]
fn macos_binaries_root_checks_named_stage_files_before_directory_publication(){
    for which in 0..3{let f=binaries_fixture();let mut changed=false;let name=jobs_agent(&f).file_name().unwrap().to_owned();let stage=f.path().join(".bin.pending");let staged=stage.join(name);
        let result=binaries::fixture(f.source().unwrap(),||{if !changed&&staged.exists(){changed=true;match which{
            0=>{let bytes=fs::read(&staged).unwrap();fs::rename(&staged,f.installation().join("kept-staged-agent")).unwrap();fs::write(&staged,bytes).unwrap();fs::set_permissions(&staged,fs::Permissions::from_mode(0o755)).unwrap();},
            1=>fs::write(stage.join("extra"),b"foreign-preserve").unwrap(),_=>symlink("foreign",stage.join("extra")).unwrap(),
        }}Ok((ACCOUNT,MACHINE.into()))});assert!(changed&&result.is_err());assert!(!f.path().join("bin").exists()&&!binary_complete(&f).exists());if which>0{assert!(fs::symlink_metadata(stage.join("extra")).is_ok());}
    }
}

#[test]#[ignore="isolated CHOWN-only executable-placement fixture"]
fn macos_binaries_root_rechecks_input_bytes_during_copy_publication(){
    let f=binaries_fixture();let mut changed=false;let result=binaries::fixture(f.source().unwrap(),||{if !changed&&f.path().join(".bin.pending").read_dir().map(|mut d|d.next().is_some()).unwrap_or(false){changed=true;fs::write(binary_input(&f),vec![b'B';4096]).unwrap();}Ok((ACCOUNT,MACHINE.into()))});assert!(changed&&result.is_err());assert!(!f.path().join("bin").exists()&&!binary_complete(&f).exists());
}
#[test]#[ignore="isolated CHOWN-only executable-placement fixture"]
fn macos_binaries_root_last_observer_cannot_acknowledge_changed_installed_metadata(){
    let probe=binaries_fixture();let mut total=0;binaries::fixture(probe.source().unwrap(),||{if binary_complete(&probe).exists(){total+=1;}Ok((ACCOUNT,MACHINE.into()))}).unwrap();assert!(total>1);
    let f=binaries_fixture();let mut calls=0;let mut changed=false;let result=binaries::fixture(f.source().unwrap(),||{if binary_complete(&f).exists(){calls+=1;if calls==total{changed=true;fs::set_permissions(jobs_agent(&f),fs::Permissions::from_mode(0o444)).unwrap();}}Ok((ACCOUNT,MACHINE.into()))});assert!(changed&&result.is_err());assert!(binary_complete(&f).exists());
}
#[test]#[ignore="isolated CHOWN-only executable-placement fixture"]
fn macos_binaries_root_unavailable_native_inspection_never_authorizes_completion(){
    for after in [false,true]{let f=binaries_fixture();let result=if after{binaries::fixture_inspection(f.source().unwrap(),||Ok((ACCOUNT,MACHINE.into())),|_|Ok(()),|_|Err(refused()))}else{binaries::install(f.source().unwrap(),||Ok((ACCOUNT,MACHINE.into())))};assert!(result.is_err());assert!(!binary_complete(&f).exists());assert_eq!(f.path().join("bin").exists(),after);}
}
#[test]#[ignore="isolated CHOWN-only executable-placement fixture"]
fn macos_binaries_root_actual_placement_feeds_job_and_discovery_producers(){
    let f=binaries_fixture();install_binaries(&f).unwrap();prepare_layout(&f).unwrap();prepare_jobs(&f).unwrap();jobs_reader(&f).unwrap();
    fs::create_dir(launchd_path(&f)).unwrap();fs::set_permissions(launchd_path(&f),fs::Permissions::from_mode(0o755)).unwrap();publish_jobs(&f).unwrap();launchd_reader(&f).unwrap();assert!(binary_complete(&f).exists());
}
