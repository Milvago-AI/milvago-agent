// Dummy byte fixtures are never linked or executed as Agents. The test-only
// inspector skips Apple Security; production never uses this fixture entry.
fn jobs_fixture()->Fixture{
    let f=fixture();let bin=f.path().join("bin");fs::create_dir(&bin).unwrap();fs::set_permissions(&bin,fs::Permissions::from_mode(0o755)).unwrap();
    let agent=vec![b'A';4096];let verifier=vec![b'V';4096];let name=if crate::extension_update::EDITION=="community"{"milvago-browser-agent"}else{"milvago-commercial-bridge"};
    for(name,bytes)in [(name,agent.as_slice()),("milvago-code-verifier",verifier.as_slice())]{let path=bin.join(name);fs::write(&path,bytes).unwrap();fs::set_permissions(path,fs::Permissions::from_mode(0o755)).unwrap();}
    let runtime=fs::read(f.path().join("runtime.json")).unwrap();let intent=runtime::fixture_binary_intent(&runtime,ACCOUNT,MACHINE,&agent,&verifier).unwrap();fs::write(f.installation().join("runtime-bootstrap.json"),intent).unwrap();f
}
fn jobs_agent(f:&Fixture)->std::path::PathBuf{f.path().join("bin").join(if crate::extension_update::EDITION=="community"{"milvago-browser-agent"}else{"milvago-commercial-bridge"})}
fn prepare_jobs(f:&Fixture)->Result<()>{service_jobs::prepare_fixture(f.source()?,||Ok((ACCOUNT,MACHINE.into())))}
fn jobs_reader(f:&Fixture)->std::io::Result<()>{
    let public=crate::protected_unix::Directory::fixture_public(f.path())?;let pins=crate::proxy::runtime::read_client(&public).map_err(std::io::Error::other)?;
    crate::proxy::service_jobs::verify(&public,pins.digest(),"AAAAAAAAAA",ACCOUNT.uid,ACCOUNT.gid)
}
fn jobs_intent(f:&Fixture)->std::path::PathBuf{f.installation().join("service-jobs.intent.json")}
fn jobs_output(f:&Fixture)->std::path::PathBuf{f.path().join("service-jobs")}
#[test]#[ignore="isolated CHOWN-only service-job fixture"]
fn macos_service_jobs_root_publishes_exact_files_and_private_source_intent(){
    let f=jobs_fixture();let state=fs::read(f.registration().join("state.bin")).unwrap();prepare_jobs(&f).unwrap();jobs_reader(&f).unwrap();
    let mut names=fs::read_dir(jobs_output(&f)).unwrap().map(|e|e.unwrap().file_name()).collect::<Vec<_>>();names.sort();assert_eq!(names,vec!["agent.plist","publication.json","tls-maintenance.plist"]);
    for name in [&jobs_intent(&f),&jobs_output(&f).join("agent.plist"),&jobs_output(&f).join("tls-maintenance.plist"),&jobs_output(&f).join("publication.json")]{
        let m=fs::symlink_metadata(name).unwrap();assert!(m.is_file());assert_eq!((m.uid(),m.gid(),m.nlink()),(0,0,1));assert_eq!(m.mode()&0o7777,if name==&jobs_intent(&f){0o600}else{0o644});
    }
    assert_eq!(fs::metadata(jobs_output(&f)).unwrap().mode()&0o7777,0o755);assert_eq!(state,fs::read(f.registration().join("state.bin")).unwrap());assert!(!f.path().join(".service-jobs.pending").exists());
    let text=fs::read_to_string(jobs_output(&f).join("agent.plist")).unwrap();assert!(!text.contains("WatchPaths")&&!text.contains("SoftResourceLimits")&&!text.contains("HardResourceLimits")&&!text.contains("EnvironmentVariables"));
}
#[test]#[ignore="isolated CHOWN-only service-job fixture"]
fn macos_service_jobs_root_preserves_foreign_destinations_stages_and_intentions(){
    for which in 0..3{let f=jobs_fixture();let path=match which{0=>jobs_output(&f),1=>f.path().join(".service-jobs.pending"),_=>jobs_intent(&f)};
        if which<2{fs::create_dir(&path).unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o755)).unwrap();fs::write(path.join("foreign"),b"preserve").unwrap();}
        else{fs::write(&path,b"preserve").unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o600)).unwrap();}
        let inode=fs::symlink_metadata(&path).unwrap().ino();assert!(prepare_jobs(&f).is_err());assert_eq!(inode,fs::symlink_metadata(&path).unwrap().ino());assert_eq!(fs::read(if which<2{path.join("foreign")}else{path}).unwrap(),b"preserve");
    }
}
#[test]#[ignore="isolated CHOWN-only service-job fixture"]
fn macos_service_jobs_root_never_replaces_or_reacknowledges_an_existing_bundle(){
    let f=jobs_fixture();prepare_jobs(&f).unwrap();let before=fs::read(jobs_output(&f).join("publication.json")).unwrap();let node=fs::metadata(jobs_output(&f)).unwrap().ino();
    assert!(prepare_jobs(&f).is_err());assert_eq!(before,fs::read(jobs_output(&f).join("publication.json")).unwrap());assert_eq!(node,fs::metadata(jobs_output(&f)).unwrap().ino());jobs_reader(&f).unwrap();
}
#[test]#[ignore="isolated CHOWN-only service-job fixture"]
fn macos_service_jobs_root_interruption_preserves_partial_or_published_data_without_retry(){
    for point in [files::Fault::JobsIntent,files::Fault::JobsStaged,files::Fault::JobsPrepared,files::Fault::JobsPublished,files::Fault::JobsComplete,files::Fault::JobsAck]{
        let f=jobs_fixture();files::inject(point);assert!(prepare_jobs(&f).is_err()&&files::fault_consumed());assert!(jobs_intent(&f).exists());let before=fs::read(jobs_intent(&f)).unwrap();
        let published=matches!(point,files::Fault::JobsPublished|files::Fault::JobsComplete|files::Fault::JobsAck);assert_eq!(jobs_output(&f).exists(),published);assert_eq!(jobs_reader(&f).is_ok(),published);
        assert!(prepare_jobs(&f).is_err());assert_eq!(before,fs::read(jobs_intent(&f)).unwrap());assert_eq!(jobs_output(&f).exists(),published);
    }
}
#[test]#[ignore="isolated CHOWN-only service-job fixture"]
fn macos_service_jobs_root_rechecks_both_account_guids_and_machine_before_publication(){
    for change in 0..3{let f=jobs_fixture();let mut drift=false;let result=service_jobs::prepare_fixture(f.source().unwrap(),||{
        if jobs_intent(&f).exists(){drift=true;Ok((if change<2{changed_record(change==1)}else{ACCOUNT},if change==2{"macos|cd123456-1234-4321-abcd-0123456789ab".into()}else{MACHINE.into()}))}
        else{Ok((ACCOUNT,MACHINE.into()))}
    });assert!(result.is_err()&&drift);assert!(!jobs_output(&f).exists());}
}
#[test]#[ignore="isolated CHOWN-only service-job fixture"]
fn macos_service_jobs_root_rechecks_runtime_source_after_private_intent(){
    let f=jobs_fixture();let mut changed=false;assert!(service_jobs::prepare_fixture(f.source().unwrap(),||{
        if jobs_intent(&f).exists()&&!changed{changed=true;let path=f.path().join("runtime.json");let mut v:serde_json::Value=serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();v["team_id"]=serde_json::json!("BBBBBBBBBB");fs::write(path,serde_json::to_vec(&v).unwrap()).unwrap();}
        Ok((ACCOUNT,MACHINE.into()))
    }).is_err());assert!(changed&&!jobs_output(&f).exists());
}
#[test]#[ignore="isolated CHOWN-only service-job fixture"]
fn macos_service_jobs_root_original_deadline_is_not_rearmed(){
    let f=jobs_fixture();let mut source=f.source().unwrap();source.identity.started=Instant::now()-std::time::Duration::from_secs(31);let mut observed=false;
    assert!(service_jobs::prepare_fixture(source,||{observed=true;Ok((ACCOUNT,MACHINE.into()))}).is_err());assert!(!observed&&!jobs_intent(&f).exists()&&!jobs_output(&f).exists());
}
#[test]#[ignore="isolated CHOWN-only service-job fixture"]
fn macos_service_jobs_root_requires_authenticated_current_policy_before_effects(){
    let f=jobs_fixture();f.update_state(|state|state.shadow_policy.as_mut().unwrap().signature=STANDARD.encode([0;64]));assert!(prepare_jobs(&f).is_err());assert!(!jobs_intent(&f).exists()&&!jobs_output(&f).exists());
}
#[test]#[ignore="isolated CHOWN-only service-job fixture"]
fn macos_service_jobs_root_reader_refuses_changed_job_bytes_and_noncanonical_receipts(){
    for which in 0..4{let f=jobs_fixture();prepare_jobs(&f).unwrap();let path=jobs_output(&f).join(if which==0{"agent.plist"}else if which==1{"tls-maintenance.plist"}else{"publication.json"});
        let mut bytes=fs::read(&path).unwrap();if which<2{bytes.push(b' ');}else if which==2{let mut v:serde_json::Value=serde_json::from_slice(&bytes).unwrap();v["authority"]=serde_json::json!(true);bytes=serde_json::to_vec(&v).unwrap();}else{bytes.push(b'\n');}fs::write(path,bytes).unwrap();assert!(jobs_reader(&f).is_err());
    }
}
#[test]#[ignore="isolated CHOWN-only service-job fixture"]
fn macos_service_jobs_root_reader_refuses_wrong_modes_groups_links_and_fifo(){
    for which in 0..5{let f=jobs_fixture();prepare_jobs(&f).unwrap();let path=jobs_output(&f).join("agent.plist");match which{
        0=>fs::set_permissions(&path,fs::Permissions::from_mode(0o444)).unwrap(),
        1=>{let c=std::ffi::CString::new(path.to_str().unwrap()).unwrap();assert_eq!(unsafe{libc::chown(c.as_ptr(),0,2)},0);},
        2=>fs::hard_link(&path,jobs_output(&f).join("alias")).unwrap(),
        3=>{fs::rename(&path,jobs_output(&f).join("other")).unwrap();symlink("other",&path).unwrap();},
        _=>{fs::remove_file(&path).unwrap();let c=std::ffi::CString::new(path.to_str().unwrap()).unwrap();assert_eq!(unsafe{libc::mkfifo(c.as_ptr(),0o644)},0);},
    }assert!(jobs_reader(&f).is_err());}
}
#[test]#[ignore="isolated CHOWN-only service-job fixture"]
fn macos_service_jobs_root_late_metadata_change_cannot_be_acknowledged(){
    for phase in 0..3{for(mode,gid)in [(0o644,0),(0o600,0),(0o444,0),(0o644,2)]{
        let f=jobs_fixture();let mut changed=false;let mut published_guards=0;let result=service_jobs::prepare_fixture(f.source().unwrap(),||{
            let stage=f.path().join(".service-jobs.pending");let published=jobs_output(&f);let root=if published.exists(){published}else{stage};
            if jobs_output(&f).exists(){published_guards+=1;}
            let selected=if phase==0{root.join("publication.json").exists()}else{published_guards>=phase};
            if selected&&!changed{changed=true;let path=root.join("agent.plist");fs::set_permissions(&path,fs::Permissions::from_mode(mode)).unwrap();
                let c=std::ffi::CString::new(path.to_str().unwrap()).unwrap();assert_eq!(unsafe{libc::chown(c.as_ptr(),0,gid)},0);
            }Ok((ACCOUNT,MACHINE.into()))
        });assert!(changed);if mode==0o644&&gid==0{result.unwrap();jobs_reader(&f).unwrap();}else{assert!(result.is_err(),"late job metadata was acknowledged: mode={mode:o} gid={gid}");}
    }}
}
#[test]#[ignore="isolated CHOWN-only service-job fixture"]
fn macos_service_jobs_root_reader_binds_complete_runtime_team_uid_and_gid(){
    let f=jobs_fixture();prepare_jobs(&f).unwrap();let public=crate::protected_unix::Directory::fixture_public(f.path()).unwrap();let pins=crate::proxy::runtime::read_client(&public).unwrap();
    for(runtime,team,uid,gid)in [([7;32],"AAAAAAAAAA",ACCOUNT.uid,ACCOUNT.gid),(pins.digest(),"BBBBBBBBBB",ACCOUNT.uid,ACCOUNT.gid),(pins.digest(),"AAAAAAAAAA",2000,ACCOUNT.gid),(pins.digest(),"AAAAAAAAAA",ACCOUNT.uid,2001)]{
        assert!(crate::proxy::service_jobs::verify(&public,runtime,team,uid,gid).is_err());
    }
}
#[test]#[ignore="isolated CHOWN-only service-job fixture"]
fn macos_service_jobs_root_rejects_wrong_public_private_contexts_before_intent(){
    let f=jobs_fixture();let public=RootDirectory::fixture(f.path(),false).unwrap();let private=RootDirectory::fixture(&f.installation(),true).unwrap();let bundle=crate::proxy::service_jobs::Bundle::new([7;32],"AAAAAAAAAA",1000,1001).unwrap();
    assert!(files::service_jobs::publish(&private,&public,[9;32],&bundle,||Ok(())).is_err());assert!(files::service_jobs::publish(&public,&private,[0;32],&bundle,||Ok(())).is_err());assert!(!jobs_intent(&f).exists()&&!jobs_output(&f).exists());
}
#[test]#[ignore="isolated CHOWN-only service-job fixture"]
fn macos_service_jobs_root_last_observer_cannot_substitute_another_canonical_intent_hash(){
    // A read-only observer is the positive control. Even a byte-identical
    // rewrite invalidates the retained original receipt's metadata witness.
    for change in 0..3{let f=jobs_fixture();let mut guards=0;let mut observed=false;let result=service_jobs::prepare_fixture(f.source().unwrap(),||{
        if jobs_output(&f).exists(){guards+=1;}
        if guards==2{let path=jobs_output(&f).join("publication.json");let mut value:crate::proxy::service_jobs::Publication=serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            if change==1{assert_ne!(value.intent_sha256,"22".repeat(32));value.intent_sha256="22".repeat(32);}
            if change!=0{fs::write(path,serde_json::to_vec(&value).unwrap()).unwrap();}observed=true;
            // Public semantic consistency alone admits either canonical hash.
            jobs_reader(&f).unwrap();
        }Ok((ACCOUNT,MACHINE.into()))
    });assert!(observed);assert_eq!(result.is_ok(),change==0,"change={change}");}
}
#[test]#[ignore="isolated CHOWN-only installed-binary fixture"]
fn macos_service_jobs_root_requires_both_installed_executables_before_intent(){
    for verifier in [false,true]{let f=jobs_fixture();fs::remove_file(if verifier{f.path().join("bin/milvago-code-verifier")}else{jobs_agent(&f)}).unwrap();assert!(prepare_jobs(&f).is_err());assert!(!jobs_intent(&f).exists()&&!jobs_output(&f).exists());}
}
#[test]#[ignore="isolated CHOWN-only installed-binary fixture"]
fn macos_service_jobs_root_requires_signed_size_and_hash_not_only_a_filename(){
    for which in 0..3{let f=jobs_fixture();let path=jobs_agent(&f);let bytes=if which==0{vec![b'X';4096]}else if which==1{vec![b'A';4095]}else{vec![b'A';4097]};fs::write(path,bytes).unwrap();assert!(prepare_jobs(&f).is_err());assert!(!jobs_intent(&f).exists());}
}
#[test]#[ignore="isolated CHOWN-only installed-binary fixture"]
fn macos_service_jobs_root_refuses_writable_special_linked_or_redirected_executables(){
    for which in 0..7{let f=jobs_fixture();let path=jobs_agent(&f);match which{
        0=>fs::set_permissions(&path,fs::Permissions::from_mode(0o777)).unwrap(),
        1=>fs::set_permissions(&path,fs::Permissions::from_mode(0o4755)).unwrap(),
        2=>fs::set_permissions(&path,fs::Permissions::from_mode(0o644)).unwrap(),
        3=>{let c=std::ffi::CString::new(path.to_str().unwrap()).unwrap();assert_eq!(unsafe{libc::chown(c.as_ptr(),0,2)},0);},
        4=>fs::hard_link(&path,f.path().join("bin/foreign-alias")).unwrap(),
        5=>{fs::rename(&path,f.path().join("bin/foreign-file")).unwrap();symlink("foreign-file",&path).unwrap();},
        _=>{fs::remove_file(&path).unwrap();let c=std::ffi::CString::new(path.to_str().unwrap()).unwrap();assert_eq!(unsafe{libc::mkfifo(c.as_ptr(),0o755)},0);},
    }assert!(prepare_jobs(&f).is_err());assert!(!jobs_intent(&f).exists());}
}
#[test]#[ignore="isolated CHOWN-only installed-binary fixture"]
fn macos_service_jobs_root_distinguishes_agent_and_verifier_bytes(){
    let f=jobs_fixture();let path=jobs_agent(&f);let verifier=f.path().join("bin/milvago-code-verifier");let agent=fs::read(&path).unwrap();let other=fs::read(&verifier).unwrap();fs::write(&path,other).unwrap();fs::write(&verifier,agent).unwrap();assert!(prepare_jobs(&f).is_err());assert!(!jobs_intent(&f).exists());
}
#[test]#[ignore="isolated CHOWN-only installed-binary fixture"]
fn macos_service_jobs_root_detects_named_binary_replacement_after_observation(){
    let f=jobs_fixture();let mut changed=false;assert!(service_jobs::prepare_fixture_with_inspection(f.source().unwrap(),||Ok((ACCOUNT,MACHINE.into())),|expected|{
        if !changed{changed=true;let path=f.path().join("bin").join(expected.name());let bytes=fs::read(&path).unwrap();fs::rename(&path,f.path().join("bin/previous-file")).unwrap();fs::write(&path,bytes).unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o755)).unwrap();}Ok(())
    }).is_err());assert!(changed&&!jobs_intent(&f).exists());
}
#[test]#[ignore="isolated CHOWN-only installed-binary fixture"]
fn macos_service_jobs_root_rejects_wrong_or_replaced_binary_directory(){
    for which in 0..3{let f=jobs_fixture();let bin=f.path().join("bin");match which{
        0=>fs::set_permissions(&bin,fs::Permissions::from_mode(0o700)).unwrap(),
        1=>{let c=std::ffi::CString::new(bin.to_str().unwrap()).unwrap();assert_eq!(unsafe{libc::chown(c.as_ptr(),0,2)},0);},
        _=>{fs::rename(&bin,f.path().join("other-bin")).unwrap();symlink("other-bin",&bin).unwrap();},
    }assert!(prepare_jobs(&f).is_err());assert!(!jobs_intent(&f).exists());}
}
#[test]#[ignore="isolated CHOWN-only installed-binary fixture"]
fn macos_service_jobs_root_never_publishes_after_a_signature_inspection_error(){
    let f=jobs_fixture();let mut called=false;assert!(service_jobs::prepare_fixture_with_inspection(f.source().unwrap(),||Ok((ACCOUNT,MACHINE.into())),|_|{called=true;Err(refused())}).is_err());assert!(called&&!jobs_intent(&f).exists()&&!jobs_output(&f).exists());
    #[cfg(not(target_os="macos"))]
    {assert!(service_jobs::prepare(f.source().unwrap(),||Ok((ACCOUNT,MACHINE.into()))).is_err());assert!(!jobs_intent(&f).exists());}
}
#[test]#[ignore="isolated CHOWN-only installed-binary fixture"]
fn macos_service_jobs_root_rechecks_binary_immutability_during_and_after_publication(){
    for published in [false,true]{let f=jobs_fixture();let mut changed=false;assert!(service_jobs::prepare_fixture(f.source().unwrap(),||{
        if !changed&&(if published{jobs_output(&f).exists()}else{jobs_intent(&f).exists()}){changed=true;fs::write(jobs_agent(&f),vec![b'X';4096]).unwrap();}Ok((ACCOUNT,MACHINE.into()))
    }).is_err());assert!(changed);assert_eq!(jobs_output(&f).exists(),published);assert!(jobs_intent(&f).exists());}
}
