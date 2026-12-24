// Only dummy fixed executables and scratch-local discovery directories are used.
fn launchd_path(f:&Fixture)->std::path::PathBuf{f.path().join("LaunchDaemons")}
fn launchd_intent(f:&Fixture)->std::path::PathBuf{f.installation().join("service-launchd.intent.json")}
fn launchd_receipt(f:&Fixture)->std::path::PathBuf{f.path().join(crate::proxy::service_launchd::RECEIPT)}
fn launchd_directory(f:&Fixture)->RootDirectory{RootDirectory::fixture(&launchd_path(f),false).unwrap()}
fn launchd_fixture()->Fixture{
    let f=binaries_fixture();install_binaries(&f).unwrap();prepare_layout(&f).unwrap();prepare_jobs(&f).unwrap();
    fs::create_dir(launchd_path(&f)).unwrap();fs::set_permissions(launchd_path(&f),fs::Permissions::from_mode(0o755)).unwrap();f
}
#[test]
#[ignore = "isolated Root release supervisor registration and retry"]
fn macos_release_root_scheduler_resumes_exact_stage_and_preserves_conflicts() {
    let f = launchd_fixture();
    let global = launchd_directory(&f);
    let (stage, name) = crate::proxy::service_release_job::names();
    let stage = launchd_path(&f).join(stage);
    let path = launchd_path(&f).join(name);
    let bytes = crate::proxy::service_release_job::plist();
    let deploy = || files::service_launchd::release_job(&global, &|| Ok(()), &|| Ok(()));
    fs::write(&stage, b"incomplete").unwrap();
    fs::set_permissions(&stage, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(deploy().is_err());
    assert!(!path.exists());
    assert_eq!(fs::read(&stage).unwrap(), b"incomplete");
    fs::write(&stage, &bytes).unwrap();
    let ino = fs::metadata(&stage).unwrap().ino();
    deploy().unwrap().close().unwrap();
    deploy().unwrap().close().unwrap();
    assert_eq!(fs::metadata(&path).unwrap().ino(), ino);
    assert!(!stage.exists());
    fs::write(&path, b"other job").unwrap();
    assert!(deploy().is_err());
    assert_eq!(fs::read(&path).unwrap(), b"other job");
    global.close().unwrap();
}

fn publish_jobs(f:&Fixture)->Result<()>{service_launchd::fixture(f.source()?,launchd_directory(f),||Ok((ACCOUNT,MACHINE.into())))}
fn launchd_reader(f:&Fixture)->std::io::Result<crate::proxy::service_launchd::Receipt>{
    let public=crate::protected_unix::Directory::fixture_public(f.path())?;
    let global=crate::protected_unix::Directory::fixture_public(&launchd_path(f))?;
    let pins=crate::proxy::runtime::read_client(&public).map_err(std::io::Error::other)?;
    let bundle=crate::proxy::service_jobs::Bundle::new(pins.digest(),"AAAAAAAAAA",ACCOUNT.uid,ACCOUNT.gid)?;
    crate::proxy::service_launchd::verify_at(&public,&global,&bundle)
}
#[test]#[ignore="isolated CHOWN-only native-job publication fixture"]
fn macos_service_launchd_root_publishes_exact_pair_and_complete_identity_witness(){
    let f=launchd_fixture();let state=fs::read(f.registration().join("state.bin")).unwrap();assert!(launchd_reader(&f).is_err());publish_jobs(&f).unwrap();let receipt=launchd_reader(&f).unwrap();assert_eq!(receipt.schema,2);assert!(!fs::read_to_string(launchd_receipt(&f)).unwrap().contains("\"device\":"));
    let names=crate::proxy::service_launchd::names();let expected=["agent.plist","tls-maintenance.plist"];
    assert_eq!(fs::read_dir(launchd_path(&f)).unwrap().count(),2);
    for(index,((stage,name),prepared))in names.into_iter().zip(expected).enumerate(){
        let path=launchd_path(&f).join(name);assert_eq!(fs::read(&path).unwrap(),fs::read(jobs_output(&f).join(prepared)).unwrap());let m=fs::symlink_metadata(&path).unwrap();
        assert_eq!((m.uid(),m.gid(),m.mode()&0o7777,m.nlink()),(0,0,0o644,1));assert!(receipt.jobs[index]==crate::proxy::service_launchd::Node::of_file(&File::open(&path).unwrap()).unwrap());assert!(!launchd_path(&f).join(stage).exists());
    }
    assert_eq!(fs::metadata(launchd_intent(&f)).unwrap().mode()&0o7777,0o600);assert_eq!(fs::metadata(launchd_receipt(&f)).unwrap().mode()&0o7777,0o644);
    assert_eq!(receipt.intent_sha256,crate::sha256_hex(&fs::read(launchd_intent(&f)).unwrap()));assert_eq!(state,fs::read(f.registration().join("state.bin")).unwrap());
    let text=fs::read_to_string(launchd_receipt(&f)).unwrap();assert!(!text.contains("credential")&&!text.contains("bootstrap_token")&&!text.contains("state.key"));assert!(!f.path().join(".service-launchd.pending").exists());
}
#[test]#[ignore="isolated CHOWN-only native-job publication fixture"]
fn macos_service_launchd_root_requires_prepared_layout_jobs_and_native_inspection(){
    for case in 0..3{let f=launchd_fixture();match case{
        0=>fs::remove_file(f.path().join("service/layout.json")).unwrap(),
        1=>fs::remove_file(jobs_output(&f).join("publication.json")).unwrap(),_=>{},
    }
        let result=if case==2{service_launchd::fixture_inspection(f.source().unwrap(),launchd_directory(&f),||Ok((ACCOUNT,MACHINE.into())),|_|Err(refused()))}else{publish_jobs(&f)};
        assert!(result.is_err());assert!(!launchd_intent(&f).exists()&&!launchd_receipt(&f).exists());assert_eq!(fs::read_dir(launchd_path(&f)).unwrap().count(),0);
    }
}
#[test]#[ignore="isolated CHOWN-only native-job publication fixture"]
fn macos_service_launchd_root_preserves_all_foreign_discovery_and_journal_names(){
    let names=crate::proxy::service_launchd::names();
    for which in 0..7{let f=launchd_fixture();let path=match which{
        0=>launchd_path(&f).join(names[0].0),1=>launchd_path(&f).join(names[0].1),2=>launchd_path(&f).join(names[1].0),3=>launchd_path(&f).join(names[1].1),
        4=>launchd_intent(&f),5=>launchd_receipt(&f),_=>f.path().join(".service-launchd.pending"),
    };fs::write(&path,b"foreign-preserve").unwrap();let inode=fs::metadata(&path).unwrap().ino();assert!(publish_jobs(&f).is_err());assert_eq!(fs::read(&path).unwrap(),b"foreign-preserve");assert_eq!(fs::metadata(path).unwrap().ino(),inode);
        if which!=4{assert!(!launchd_intent(&f).exists());}assert!(launchd_reader(&f).is_err());
    }
}
#[test]#[ignore="isolated CHOWN-only native-job publication fixture"]
fn macos_service_launchd_root_never_adopts_identical_published_jobs_or_reacknowledges(){
    let f=launchd_fixture();publish_jobs(&f).unwrap();let intent=fs::read(launchd_intent(&f)).unwrap();let receipt=fs::read(launchd_receipt(&f)).unwrap();let observed=launchd_reader(&f).unwrap();
    assert!(publish_jobs(&f).is_err());assert_eq!(intent,fs::read(launchd_intent(&f)).unwrap());assert_eq!(receipt,fs::read(launchd_receipt(&f)).unwrap());assert!(launchd_reader(&f).unwrap()==observed);
    fs::remove_file(launchd_intent(&f)).unwrap();assert!(publish_jobs(&f).is_err());assert!(!launchd_intent(&f).exists());assert_eq!(receipt,fs::read(launchd_receipt(&f)).unwrap());
}
#[test]#[ignore="isolated CHOWN-only native-job publication fixture"]
fn macos_service_launchd_root_interruption_never_turns_partial_pair_into_complete_witness(){
    for point in [files::Fault::LaunchdIntent,files::Fault::LaunchdStaged,files::Fault::LaunchdFirst,files::Fault::LaunchdPair,files::Fault::LaunchdReceipt,files::Fault::LaunchdPublished,files::Fault::LaunchdComplete,files::Fault::LaunchdAck]{
        let f=launchd_fixture();files::inject(point);assert!(publish_jobs(&f).is_err());assert!(files::fault_consumed());assert!(launchd_intent(&f).exists());
        let complete=matches!(point,files::Fault::LaunchdPublished|files::Fault::LaunchdComplete|files::Fault::LaunchdAck);
        assert_eq!(launchd_reader(&f).is_ok(),complete);assert_eq!(launchd_receipt(&f).exists(),complete);
        let intent=fs::read(launchd_intent(&f)).unwrap();assert!(publish_jobs(&f).is_err());assert_eq!(intent,fs::read(launchd_intent(&f)).unwrap());
        if point==files::Fault::LaunchdFirst{let names=crate::proxy::service_launchd::names();assert!(launchd_path(&f).join(names[0].1).exists());assert!(!launchd_path(&f).join(names[1].1).exists());assert!(launchd_path(&f).join(names[1].0).exists());}
    }
}
#[test]#[ignore="isolated CHOWN-only native-job publication fixture"]
fn macos_service_launchd_root_rechecks_both_account_guids_and_machine_after_intention(){
    for which in 0..3{let f=launchd_fixture();let mut changed=false;let result=service_launchd::fixture(f.source().unwrap(),launchd_directory(&f),||{
        if launchd_intent(&f).exists(){changed=true;if which==2{return Ok((ACCOUNT,"macos|ba123456-1234-4321-abcd-0123456789ab".into()));}return Ok((changed_record(which==1),MACHINE.into()));}Ok((ACCOUNT,MACHINE.into()))
    });assert!(changed&&result.is_err());assert!(!launchd_receipt(&f).exists());assert_eq!(fs::read_dir(launchd_path(&f)).unwrap().count(),0);}
}
#[test]#[ignore="isolated CHOWN-only native-job publication fixture"]
fn macos_service_launchd_root_original_deadline_is_not_rearmed(){
    let f=launchd_fixture();let mut source=f.source().unwrap();source.identity.started=Instant::now()-std::time::Duration::from_secs(31);let mut called=false;
    assert!(service_launchd::fixture(source,launchd_directory(&f),||{called=true;Ok((ACCOUNT,MACHINE.into()))}).is_err());assert!(!called&&!launchd_intent(&f).exists());
}
#[test]#[ignore="isolated CHOWN-only native-job publication fixture"]
fn macos_service_launchd_root_rejects_changed_source_or_artifact_between_job_renames(){
    for which in 0..3{let f=launchd_fixture();let first=launchd_path(&f).join(crate::proxy::service_launchd::names()[0].1);let mut changed=false;
        let result=service_launchd::fixture(f.source().unwrap(),launchd_directory(&f),||{if first.exists()&&!changed{changed=true;match which{
            0=>fs::set_permissions(jobs_output(&f).join("agent.plist"),fs::Permissions::from_mode(0o444)).unwrap(),
            1=>fs::write(jobs_agent(&f),vec![b'B';4096]).unwrap(),
            _=>{let mut bytes=fs::read(f.path().join("runtime.json")).unwrap();bytes.push(b' ');fs::write(f.path().join("runtime.json"),bytes).unwrap();},
        }}Ok((ACCOUNT,MACHINE.into()))});assert!(changed&&result.is_err());assert!(!launchd_receipt(&f).exists());assert!(!launchd_path(&f).join(crate::proxy::service_launchd::names()[1].1).exists());
    }
}
#[test]#[ignore="isolated CHOWN-only native-job publication fixture"]
fn macos_service_launchd_root_refuses_witness_when_last_observer_changes_published_metadata(){
    let probe=launchd_fixture();let mut total=0;service_launchd::fixture(probe.source().unwrap(),launchd_directory(&probe),||{if launchd_receipt(&probe).exists(){total+=1;}Ok((ACCOUNT,MACHINE.into()))}).unwrap();assert!(total>1);
    let f=launchd_fixture();let mut calls=0;let mut changed=false;let result=service_launchd::fixture(f.source().unwrap(),launchd_directory(&f),||{
        if launchd_receipt(&f).exists(){calls+=1;if calls==total{changed=true;fs::set_permissions(launchd_path(&f).join(crate::proxy::service_launchd::names()[0].1),fs::Permissions::from_mode(0o444)).unwrap();}}Ok((ACCOUNT,MACHINE.into()))
    });assert!(changed&&result.is_err());assert!(launchd_receipt(&f).exists());assert!(launchd_reader(&f).is_err());
}
#[test]#[ignore="isolated CHOWN-only native-job publication fixture"]
fn macos_service_launchd_root_reader_rejects_foreign_file_metadata_and_node_types(){
    for which in 0..8{let f=launchd_fixture();publish_jobs(&f).unwrap();let path=launchd_path(&f).join(crate::proxy::service_launchd::names()[which%2].1);match which{
        0=>fs::set_permissions(&path,fs::Permissions::from_mode(0o444)).unwrap(),1=>fs::set_permissions(&path,fs::Permissions::from_mode(0o664)).unwrap(),
        2=>{let c=std::ffi::CString::new(path.to_str().unwrap()).unwrap();assert_eq!(unsafe{libc::chown(c.as_ptr(),0,2)},0);},
        3=>fs::hard_link(&path,f.path().join("foreign-hardlink")).unwrap(),
        4=>{fs::remove_file(&path).unwrap();symlink(jobs_output(&f).join("agent.plist"),&path).unwrap();},
        5=>{fs::remove_file(&path).unwrap();fs::create_dir(&path).unwrap();},
        6=>{fs::remove_file(&path).unwrap();let c=std::ffi::CString::new(path.to_str().unwrap()).unwrap();assert_eq!(unsafe{libc::mkfifo(c.as_ptr(),0o644)},0);},
        _=>{let bytes=fs::read(&path).unwrap();fs::rename(&path,f.path().join("kept-old-job")).unwrap();fs::write(&path,bytes).unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o644)).unwrap();},
    }assert!(launchd_reader(&f).is_err());}
}
#[test]#[ignore="isolated CHOWN-only native-job publication fixture"]
fn macos_service_launchd_root_reader_binds_prepared_publication_and_canonical_witness(){
    for which in 0..7{let f=launchd_fixture();publish_jobs(&f).unwrap();let path=launchd_receipt(&f);let mut value:serde_json::Value=serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();match which{
        0=>{value["extra"]=true.into();},1=>{value["intent_sha256"]="00".repeat(32).into();},2=>{value["prepared"]["node"]["inode"]=1.into();},
        3=>{value["directory"]["inode"]=1.into();},4=>{value["jobs"][1]=value["jobs"][0].clone();},5=>{value["schema"]=1.into();},_=>{},
    }let bytes=if which==6{serde_json::to_vec_pretty(&value).unwrap()}else{serde_json::to_vec(&value).unwrap()};fs::write(path,bytes).unwrap();assert!(launchd_reader(&f).is_err());}
}
#[test]#[ignore="isolated CHOWN-only native-job publication fixture"]
fn macos_service_launchd_root_reader_rejects_pair_content_and_receipt_mode_drift(){
    for which in 0..4{let f=launchd_fixture();publish_jobs(&f).unwrap();match which{
        0|1=>{let path=launchd_path(&f).join(crate::proxy::service_launchd::names()[which].1);let mut bytes=fs::read(&path).unwrap();bytes[0]^=1;fs::write(path,bytes).unwrap();},
        2=>fs::set_permissions(launchd_receipt(&f),fs::Permissions::from_mode(0o444)).unwrap(),
        _=>fs::set_permissions(jobs_output(&f).join("publication.json"),fs::Permissions::from_mode(0o444)).unwrap(),
    }assert!(launchd_reader(&f).is_err());}
}
#[test]#[ignore="isolated CHOWN-only native-job publication fixture"]
fn macos_service_launchd_root_rejects_wrong_discovery_directory_group_and_permissions(){
    for which in 0..2{let f=launchd_fixture();let global=launchd_directory(&f);if which==0{let c=std::ffi::CString::new(launchd_path(&f).to_str().unwrap()).unwrap();assert_eq!(unsafe{libc::chown(c.as_ptr(),0,2)},0);}else{fs::set_permissions(launchd_path(&f),fs::Permissions::from_mode(0o775)).unwrap();}
        assert!(service_launchd::fixture(f.source().unwrap(),global,||Ok((ACCOUNT,MACHINE.into()))).is_err());assert!(!launchd_intent(&f).exists());
    }
}

#[test]#[ignore="isolated CHOWN-only native-job publication fixture"]
fn macos_service_launchd_root_production_phase_preserves_pre_observation_started(){
    let f=launchd_fixture();let mut source=f.source().unwrap();let expired=Instant::now()-std::time::Duration::from_secs(31);
    assert!(source.started.elapsed()<std::time::Duration::from_secs(30));
    assert!(Phase::PublishServiceJobs.restore_started(&mut source,expired).is_err());
    assert!(source.started.elapsed()>=std::time::Duration::from_secs(31));assert!(!launchd_intent(&f).exists());
}

#[test]#[ignore="isolated CHOWN-only native-job publication fixture"]
fn macos_service_launchd_root_last_guard_binary_mutation_prevents_first_job_promotion(){
    let f=launchd_fixture();let names=crate::proxy::service_launchd::names();let mut calls=0;let mut changed=false;
    let result=service_launchd::fixture(f.source().unwrap(),launchd_directory(&f),||{
        if names.iter().all(|(stage,_)|launchd_path(&f).join(stage).exists())&&!launchd_path(&f).join(names[0].1).exists(){
            calls+=1;if calls==2{changed=true;fs::write(jobs_agent(&f),vec![b'B';4096]).unwrap();}
        }Ok((ACCOUNT,MACHINE.into()))
    });assert!(changed&&result.is_err());assert!(!launchd_path(&f).join(names[0].1).exists());assert!(!launchd_receipt(&f).exists());
}
#[test]#[ignore="isolated CHOWN-only native-job publication fixture"]
fn macos_service_launchd_root_requires_every_private_layout_completion_witness(){
    for name in ["service-layout.intent.json","service-layout.prepared.json","service-layout.delegated.json","service-layout.complete.json"]{
        let f=launchd_fixture();fs::remove_file(f.installation().join(name)).unwrap();assert!(publish_jobs(&f).is_err());assert!(!launchd_intent(&f).exists());assert_eq!(fs::read_dir(launchd_path(&f)).unwrap().count(),0);
    }
}
#[test]#[ignore="isolated CHOWN-only native-job publication fixture"]
fn macos_service_launchd_root_rejects_replaced_discovery_directory_after_first_promotion(){
    let f=launchd_fixture();let mut changed=false;let first=crate::proxy::service_launchd::names()[0].1;
    let result=service_launchd::fixture(f.source().unwrap(),launchd_directory(&f),||{
        if !changed&&launchd_path(&f).join(first).exists(){changed=true;fs::rename(launchd_path(&f),f.path().join("kept-old-discovery")).unwrap();fs::create_dir(launchd_path(&f)).unwrap();fs::set_permissions(launchd_path(&f),fs::Permissions::from_mode(0o755)).unwrap();}Ok((ACCOUNT,MACHINE.into()))
    });assert!(changed&&result.is_err());assert!(!launchd_receipt(&f).exists());assert!(f.path().join("kept-old-discovery").join(first).exists());assert_eq!(fs::read_dir(launchd_path(&f)).unwrap().count(),0);
}
