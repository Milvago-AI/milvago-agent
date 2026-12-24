// Included in the bounded CHOWN-only Root installation fixtures.
fn maintenance_identity(f:&TlsIssueFixture)->Result<Identity>{Identity::load(RootDirectory::fixture(f.fixture.path(),false)?,RootDirectory::fixture(&f.fixture.installation(),true)?,RootDirectory::fixture(&f.fixture.registration(),true)?,ACCOUNT,MACHINE.into())}
fn prepare_maintenance(f:&TlsIssueFixture)->Result<()>{tls_maintenance::prepare(f.fixture.source()?,||Ok((ACCOUNT,MACHINE.into())))}
fn maintain(f:&TlsIssueFixture)->Result<()>{tls_maintenance::perform(maintenance_identity(f)?,|_|Ok(vec!["a.example.com".into(),"b.example.com".into()]),||Ok((ACCOUNT,MACHINE.into())))}
fn maintenance_request(f:&TlsIssueFixture,bytes:&[u8]){fs::write(f.fixture.path().join("tls-policy.request.json"),bytes).unwrap();}
#[test]#[ignore="isolated CHOWN-only maintenance fixture"]
fn macos_tls_maintenance_root_prepares_root_owned_service_write_only_input(){
    let f=installed_renewal_fixture(false);prepare_maintenance(&f).unwrap();let metadata=fs::metadata(f.fixture.path().join("tls-policy.request.json")).unwrap();assert_eq!((metadata.uid(),metadata.gid(),metadata.mode()&0o7777,metadata.nlink(),metadata.len()),(0,ACCOUNT.gid,0o620,1,0));
    let a=fs::read(f.fixture.installation().join("tls-maintenance.intent.json")).unwrap();assert_eq!(fs::read(f.fixture.installation().join("tls-maintenance.complete.json")).unwrap(),a);let value:serde_json::Value=serde_json::from_slice(&a).unwrap();assert_eq!(value["node"]["inode"].as_u64().unwrap(),metadata.ino());assert!(!f.fixture.path().join(".tls-policy.request.pending").exists());
}
#[test]#[ignore="isolated CHOWN-only maintenance fixture"]
fn macos_tls_maintenance_root_repeat_preparation_preserves_mutable_data_and_inode(){
    let f=installed_renewal_fixture(false);prepare_maintenance(&f).unwrap();let request=f.fixture.policy_request(8,4);maintenance_request(&f,&request);let path=f.fixture.path().join("tls-policy.request.json");let inode=fs::metadata(&path).unwrap().ino();prepare_maintenance(&f).unwrap();assert_eq!(fs::metadata(&path).unwrap().ino(),inode);assert_eq!(fs::read(path).unwrap(),request);
}
#[test]#[ignore="isolated CHOWN-only maintenance fixture"]
fn macos_tls_maintenance_root_post_intent_faults_resume_exact_prepared_node(){
    for point in [files::Fault::MaintenanceIntent,files::Fault::MaintenancePublished,files::Fault::MaintenanceGroup,files::Fault::MaintenanceDelegated,files::Fault::MaintenanceComplete,files::Fault::MaintenanceAck]{
        let f=installed_renewal_fixture(false);files::inject(point);assert!(prepare_maintenance(&f).is_err()&&files::fault_consumed());let raw=fs::read(f.fixture.installation().join("tls-maintenance.intent.json")).unwrap();let value:serde_json::Value=serde_json::from_slice(&raw).unwrap();
        let path=f.fixture.path().join("tls-policy.request.json");if fs::metadata(&path).is_ok_and(|metadata|metadata.mode()&0o7777==0o620){maintenance_request(&f,b"already mutable data");}
        prepare_maintenance(&f).unwrap();assert_eq!(fs::metadata(path).unwrap().ino(),value["node"]["inode"].as_u64().unwrap());assert_eq!(fs::read(f.fixture.installation().join("tls-maintenance.intent.json")).unwrap(),raw);
    }
}
#[test]#[ignore="isolated CHOWN-only maintenance fixture"]
fn macos_tls_maintenance_root_orphan_or_foreign_objects_are_not_adopted(){
    let f=installed_renewal_fixture(false);files::inject(files::Fault::MaintenanceStage);assert!(prepare_maintenance(&f).is_err()&&files::fault_consumed());let stage=f.fixture.path().join(".tls-policy.request.pending");let inode=fs::metadata(&stage).unwrap().ino();assert!(prepare_maintenance(&f).is_err());assert_eq!(fs::metadata(stage).unwrap().ino(),inode);assert!(!f.fixture.installation().join("tls-maintenance.intent.json").exists());
    for name in ["tls-policy.request.json",".tls-policy.request.pending"]{let f=installed_renewal_fixture(false);let path=f.fixture.path().join(name);fs::write(&path,b"foreign").unwrap();assert!(prepare_maintenance(&f).is_err());assert_eq!(fs::read(path).unwrap(),b"foreign");}
}
#[test]#[ignore="isolated CHOWN-only maintenance fixture"]
fn macos_tls_maintenance_root_malformed_private_completion_is_preserved_and_refused(){
    let f=installed_renewal_fixture(true);prepare_maintenance(&f).unwrap();let request=f.fixture.policy_request(8,4);maintenance_request(&f,&request);let path=f.fixture.installation().join("tls-maintenance.complete.json");fs::write(&path,b"\x89PNG\r\n").unwrap();assert!(maintain(&f).is_err());assert_eq!(fs::read(path).unwrap(),b"\x89PNG\r\n");assert!(!f.fixture.installation().join("tls-policy.json").exists());
}
#[test]#[ignore="isolated CHOWN-only maintenance fixture"]
fn macos_tls_maintenance_root_signed_refresh_then_actual_installed_renewal(){
    let f=installed_renewal_fixture(true);prepare_maintenance(&f).unwrap();let request=f.fixture.policy_request(8,4);maintenance_request(&f,&request);let original=fs::read(f.fixture.path().join("proxy-tls/generation.json")).unwrap();let key=fs::read(f.issuer().join("issuer-ca.pk8")).unwrap();maintain(&f).unwrap();assert_ne!(fs::read(f.fixture.path().join("proxy-tls/generation.json")).unwrap(),original);let source=f.fixture.source().unwrap();assert_eq!(source.current_state().shadow_revision,8);source.finish().unwrap();assert_eq!(fs::read(f.issuer().join("issuer-ca.pk8")).unwrap(),key);
}
#[test]#[ignore="isolated CHOWN-only maintenance fixture"]
fn macos_tls_maintenance_root_signed_refresh_without_tls_requires_absent_material(){
    let f=fixture();
    f.publish().unwrap();
    tls_maintenance::prepare(f.source().unwrap(),||Ok((ACCOUNT,MACHINE.into()))).unwrap();
    fs::write(f.path().join("tls-policy.request.json"),f.policy_request(8,4)).unwrap();
    let maintain_empty=||{
        let identity=Identity::load(RootDirectory::fixture(f.path(),false)?,RootDirectory::fixture(&f.installation(),true)?,
            RootDirectory::fixture(&f.registration(),true)?,ACCOUNT,MACHINE.into())?;
        tls_maintenance::perform(identity,|_|Ok(Vec::new()),||Ok((ACCOUNT,MACHINE.into())))
    };
    maintain_empty().unwrap();
    let source=f.source().unwrap();
    assert_eq!(source.current_state().shadow_revision,8);
    tls_renewal::require_absent(&source).unwrap();
    assert!(tls_renewal::perform(source,|_|Ok(Vec::new()),||Ok((ACCOUNT,MACHINE.into()))).is_err());
    let stage=f.path().join(".proxy-tls-renewal.pending");
    fs::write(&stage,b"unsettled material").unwrap();
    assert!(maintain_empty().is_err());
    assert_eq!(fs::read(stage).unwrap(),b"unsettled material");
    assert!(!f.path().join("proxy-tls").exists());
}
#[test]#[ignore="isolated CHOWN-only maintenance fixture"]
fn macos_tls_maintenance_root_untrusted_input_cannot_change_policy_or_generation(){
    let f=installed_renewal_fixture(true);prepare_maintenance(&f).unwrap();let original=fs::read(f.fixture.path().join("proxy-tls/generation.json")).unwrap();let request=f.fixture.policy_request(8,4);let mut value:serde_json::Value=serde_json::from_slice(&request).unwrap();value["policy"]["signature"]=serde_json::json!("A".repeat(88));let wrong=tls_policy::canonical_request_for_test(value).unwrap();
    for bytes in [b"\x89PNG\r\n".to_vec(),b"{}".to_vec(),wrong,vec![0;crate::proxy::tls_policy_mailbox::LIMIT+1]]{maintenance_request(&f,&bytes);assert!(maintain(&f).is_err());assert_eq!(fs::read(f.fixture.path().join("tls-policy.request.json")).unwrap(),bytes);assert!(!f.fixture.installation().join("tls-policy.json").exists());assert_eq!(fs::read(f.fixture.path().join("proxy-tls/generation.json")).unwrap(),original);}
}
#[test]#[ignore="isolated CHOWN-only maintenance fixture"]
fn macos_tls_maintenance_root_replay_noop_and_signed_rollback_floor(){
    let f=installed_renewal_fixture(true);prepare_maintenance(&f).unwrap();let request=f.fixture.policy_request(8,4);maintenance_request(&f,&request);maintain(&f).unwrap();let receipt=fs::read(f.fixture.path().join("proxy-tls/generation.json")).unwrap();let data=fs::read(f.fixture.installation().join("tls-renewal-data.json")).unwrap();maintain(&f).unwrap();assert_eq!(fs::read(f.fixture.path().join("proxy-tls/generation.json")).unwrap(),receipt);assert_eq!(fs::read(f.fixture.installation().join("tls-renewal-data.json")).unwrap(),data);
    maintenance_request(&f,&f.fixture.policy_request(7,4));assert!(maintain(&f).is_err());assert_eq!(fs::read(f.fixture.path().join("proxy-tls/generation.json")).unwrap(),receipt);
}
#[test]#[ignore="isolated CHOWN-only maintenance fixture"]
fn macos_tls_maintenance_root_late_account_and_machine_drift_cannot_acknowledge(){
    for kind in 0..3{let f=installed_renewal_fixture(true);prepare_maintenance(&f).unwrap();maintenance_request(&f,&f.fixture.policy_request(8,4));let original=fs::read(f.fixture.path().join("proxy-tls/generation.json")).unwrap();let mut drift=false;
        assert!(tls_maintenance::perform(maintenance_identity(&f).unwrap(),|_|Ok(vec!["a.example.com".into(),"b.example.com".into()]),||{if f.fixture.installation().join("tls-policy.json").exists(){drift=true;return Ok(if kind==2{(ACCOUNT,"macos|cd123456-1234-4321-abcd-0123456789ab".into())}else{(changed_record(kind==1),MACHINE.into())});}Ok((ACCOUNT,MACHINE.into()))}).is_err());assert!(drift);assert_eq!(fs::read(f.fixture.path().join("proxy-tls/generation.json")).unwrap(),original);
    }
}
#[test]#[ignore="isolated CHOWN-only maintenance fixture"]
fn macos_tls_maintenance_root_global_deadline_is_not_rearmed_after_policy_refresh(){
    let f=installed_renewal_fixture(true);prepare_maintenance(&f).unwrap();maintenance_request(&f,&f.fixture.policy_request(8,4));let original=fs::read(f.fixture.path().join("proxy-tls/generation.json")).unwrap();let mut identity=maintenance_identity(&f).unwrap();identity.started=Instant::now()-std::time::Duration::from_secs(25);let deadline=identity.started+std::time::Duration::from_secs(30);let mut selected=false;
    assert!(tls_maintenance::perform(identity,|_|{selected=true;let limit=Instant::now()+std::time::Duration::from_secs(7);while Instant::now()<=deadline{assert!(Instant::now()<limit);std::thread::sleep(std::time::Duration::from_millis(5));}Ok(vec!["a.example.com".into(),"b.example.com".into()])},||Ok((ACCOUNT,MACHINE.into()))).is_err());assert!(selected);assert_eq!(fs::read(f.fixture.path().join("proxy-tls/generation.json")).unwrap(),original);
}
#[test]#[ignore="isolated CHOWN-only maintenance fixture"]
fn macos_tls_maintenance_root_inlet_metadata_and_link_changes_are_refused(){
    for kind in 0..4{let f=installed_renewal_fixture(false);prepare_maintenance(&f).unwrap();maintenance_request(&f,&f.fixture.policy_request(8,4));let path=f.fixture.path().join("tls-policy.request.json");let held=f.fixture.path().join("held-input");match kind{
        0=>fs::set_permissions(&path,fs::Permissions::from_mode(0o644)).unwrap(),
        1=>{let name=std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();assert_eq!(unsafe{libc::chown(name.as_ptr(),0,ACCOUNT.gid+1)},0);},
        2=>{fs::rename(&path,&held).unwrap();std::os::unix::fs::symlink(&held,&path).unwrap();},
        _=>fs::hard_link(&path,&held).unwrap(),
    }assert!(maintain(&f).is_err());assert!(!f.fixture.installation().join("tls-policy.json").exists());}
}
#[test]#[ignore="isolated CHOWN-only maintenance fixture"]
fn macos_tls_maintenance_root_busy_input_lock_preserves_previous_data(){
    let f=installed_renewal_fixture(false);prepare_maintenance(&f).unwrap();let request=f.fixture.policy_request(8,4);maintenance_request(&f,&request);let file=fs::OpenOptions::new().write(true).open(f.fixture.path().join("tls-policy.request.json")).unwrap();fs2::FileExt::try_lock_exclusive(&file).unwrap();assert!(maintain(&f).is_err());assert_eq!(fs::read(f.fixture.path().join("tls-policy.request.json")).unwrap(),request);drop(file);maintain(&f).unwrap();
}
#[test]#[ignore="isolated CHOWN-only maintenance fixture"]
fn macos_tls_maintenance_root_expired_original_policy_can_acquire_fresh_signed_data(){
    let f=TlsIssueFixture::new();let expiry=milvago_browser_agent::Timestamp::now()+time::Duration::seconds(3);f.fixture.update_state(|state|{let mut policy=super::super::tests::decoded(state.shadow_policy.as_ref().unwrap());policy["issued_at"]=serde_json::json!(milvago_browser_agent::Timestamp::now()-time::Duration::minutes(1));policy["expires_at"]=serde_json::json!(expiry);state.shadow_policy=Some(super::super::tests::signed(&policy));});let request=f.fixture.policy_request(8,4);f.run().unwrap();let f=install_renewal_fixture(f,false);prepare_maintenance(&f).unwrap();maintenance_request(&f,&request);wait_fixture_expiry(expiry);assert!(f.fixture.source().is_err());maintain(&f).unwrap();let source=f.fixture.source().unwrap();assert_eq!(source.current_state().shadow_revision,8);source.finish().unwrap();
}
#[test]#[ignore="isolated CHOWN-only maximum-shape maintenance fixture"]
fn macos_tls_maintenance_root_maximum_upstreams_renew_under_inherited_256_descriptors(){
    use rcgen::{CertificateParams,KeyPair,IsCa,BasicConstraints,KeyUsagePurpose};let mut f=TlsIssueFixture::new();let mut roots=vec![fs::read(f.upstream_dir().join("upstream-0.der")).unwrap()];
    for _ in 1..256{let mut parameters=CertificateParams::new(Vec::<String>::new()).unwrap();parameters.is_ca=IsCa::Ca(BasicConstraints::Constrained(0));parameters.key_usages=vec![KeyUsagePurpose::KeyCertSign];roots.push(parameters.self_signed(&KeyPair::generate().unwrap()).unwrap().der().to_vec());}
    roots.sort_by_key(|root|crate::sha256_hex(root));for(index,root)in roots.iter().enumerate(){f.write(&format!("upstream-{index}.der"),root);}f.upstream["roots"]=serde_json::json!(roots.iter().map(|root|crate::sha256_hex(root)).collect::<Vec<_>>());f.save();f.run().unwrap();let f=install_renewal_fixture(f,true);prepare_maintenance(&f).unwrap();maintenance_request(&f,&f.fixture.policy_request(8,4));
    struct Limits(libc::rlimit);impl Drop for Limits{fn drop(&mut self){assert_eq!(unsafe{libc::setrlimit(libc::RLIMIT_NOFILE,&self.0)},0);}}
    let mut previous=libc::rlimit{rlim_cur:0,rlim_max:0};assert_eq!(unsafe{libc::getrlimit(libc::RLIMIT_NOFILE,&mut previous)},0);assert!(previous.rlim_cur>=1024);let restore=Limits(previous);let limited=libc::rlimit{rlim_cur:256,rlim_max:previous.rlim_max};assert_eq!(unsafe{libc::setrlimit(libc::RLIMIT_NOFILE,&limited)},0);
    let started=Instant::now();let result=maintain(&f);if result.is_err(){let certificates=f.fixture.path().join(".proxy-tls-renewal.pending/certificates");eprintln!("MAINT_MAX elapsed_ms={} policy={} pending={} current={} staged_public={}",started.elapsed().as_millis(),f.fixture.installation().join("tls-policy.json").exists(),f.fixture.installation().join(".tls-renewal-data.pending.json").exists(),f.fixture.installation().join("tls-renewal-data.json").exists(),fs::read_dir(certificates).map(|entries|entries.count()).unwrap_or(0));}result.unwrap();let mut actual=libc::rlimit{rlim_cur:0,rlim_max:0};assert_eq!(unsafe{libc::getrlimit(libc::RLIMIT_NOFILE,&mut actual)},0);assert_eq!(actual.rlim_cur,256);drop(restore);assert!(!f.fixture.path().join(".proxy-tls-renewal.pending").exists());let value:serde_json::Value=serde_json::from_slice(&fs::read(f.fixture.path().join("proxy-tls/certificates/tls.json")).unwrap()).unwrap();assert_eq!(value["upstream_roots"].as_array().unwrap().len(),256);
}
