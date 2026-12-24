fn release_read_fixture(tls:bool)->(Fixture,Identity,crate::proxy::service_check::Request,crate::proxy::service_release_read::Snapshot){
    let(f,_)=preparation_retry_fixture(tls);let source=f.source().unwrap();
    let request=preflight::bound::fixture_request(&source,tls).unwrap();
    let Source{identity,policy}=source;policy.close().unwrap();
    #[derive(serde::Serialize)]struct Fence{schema:u32,operation:uuid::Uuid,intent:[u8;32],previous:[u8;32],current:[u8;32]}
    let bytes=serde_json::to_vec(&Fence{schema:1,operation:uuid::Uuid::new_v4(),intent:[1;32],previous:[2;32],current:[3;32]}).unwrap();
    fs::write(f.path().join(crate::proxy::service_launchd::RELEASE_MUTATION),bytes).unwrap();
    fs::set_permissions(f.path().join(crate::proxy::service_launchd::RELEASE_MUTATION),fs::Permissions::from_mode(0o644)).unwrap();
    let snapshot=crate::proxy::service_release_read::Snapshot::capture(identity.public.directory()).unwrap();
    (f,identity,request,snapshot)
}
fn release_read_exchange(f:&Fixture,i:&Identity,request:&crate::proxy::service_check::Request,snapshot:&crate::proxy::service_release_read::Snapshot,mode:&str)->Result<()>{
    let deadline=Instant::now()+std::time::Duration::from_secs(5);
    crate::proxy::install_operation::fixture_service_exchange(request,f.path(),mode,&mut ||{
        i.check()?;i.operation().check()?;snapshot.check(i.public.directory())?;
        if Instant::now()>=deadline{return Err("fixture release read expired".into());}Ok(())
    })
}
fn nonce_read_request(request:&crate::proxy::service_check::Request,snapshot:&crate::proxy::service_release_read::Snapshot)->crate::proxy::service_check::ReleaseRequest{
    crate::proxy::service_check::ReleaseRequest::new(request.expected.clone(),snapshot).unwrap()
}
fn nonce_read_exchange(f:&Fixture,i:&Identity,request:&crate::proxy::service_check::ReleaseRequest,snapshot:&crate::proxy::service_release_read::Snapshot,mode:&str,budget:std::time::Duration,lease:impl Fn()->Result<()>)->Result<()>{
    let deadline=Instant::now()+budget;
    crate::proxy::install_operation::fixture_release_service_exchange(request,f.path(),mode,&mut ||{
        lease()?;i.check()?;i.operation().check()?;snapshot.check(i.public.directory())?;
        if Instant::now()>=deadline{return Err("fixture nonce release read expired".into());}Ok(())
    })
}
fn nonce_read_oracle(f:&Fixture,request:&crate::proxy::service_check::ReleaseRequest){
    let base=crate::protected_unix::Directory::open(&f.path().join("proof-result"),ACCOUNT.uid,false).unwrap();
    let proof=base.read("release-observed",64,false).unwrap();base.close().unwrap();
    let expected=crate::proxy::service_check::public_digest(&request.bytes().unwrap()).iter().map(|b|format!("{b:02x}")).collect::<String>();
    assert_eq!(proof,expected.as_bytes());
}
#[test]#[ignore="isolated actual service UID with distinct nonce-bound release exchange"]
fn macos_release_read_root_nonce_request_observes_service_without_tls(){
    let(f,i,expected,snapshot)=release_read_fixture(false);let request=nonce_read_request(&expected,&snapshot);let before=preparation_retry_snapshot(&f);
    nonce_read_exchange(&f,&i,&request,&snapshot,"nonce-release-no-tls",std::time::Duration::from_secs(5),||Ok(())).unwrap();
    nonce_read_oracle(&f,&request);preparation_retry_unchanged(&before);assert!(!application_activation_clear(f.path()));i.finish().unwrap();
}
#[test]#[ignore="isolated actual service UID with distinct nonce-bound TLS observation"]
fn macos_release_read_root_nonce_request_observes_service_tls(){
    let(f,i,expected,snapshot)=release_read_fixture(true);let request=nonce_read_request(&expected,&snapshot);let before=preparation_retry_snapshot(&f);
    nonce_read_exchange(&f,&i,&request,&snapshot,"nonce-release-tls",std::time::Duration::from_secs(5),||Ok(())).unwrap();
    nonce_read_oracle(&f,&request);preparation_retry_unchanged(&before);i.finish().unwrap();
}
#[test]#[ignore="isolated actual service reply binds nonce, file observation and full request"]
fn macos_release_read_root_nonce_altered_reply_bindings_are_refused(){
    for mode in ["nonce-release-wrong-nonce","nonce-release-wrong-snapshot","nonce-release-wrong-request"]{
        let(f,i,expected,snapshot)=release_read_fixture(true);let request=nonce_read_request(&expected,&snapshot);
        assert!(nonce_read_exchange(&f,&i,&request,&snapshot,mode,std::time::Duration::from_secs(5),||Ok(())).is_err());
        nonce_read_oracle(&f,&request);assert!(!application_activation_clear(f.path()));i.finish().unwrap();
    }
}
#[test]#[ignore="isolated valid service observation followed by nonzero exit is insufficient"]
fn macos_release_read_root_nonce_valid_reply_requires_successful_child_exit(){
    let(f,i,expected,snapshot)=release_read_fixture(true);let request=nonce_read_request(&expected,&snapshot);
    assert!(nonce_read_exchange(&f,&i,&request,&snapshot,"nonce-release-reply-then-fail",std::time::Duration::from_secs(5),||Ok(())).is_err());
    nonce_read_oracle(&f,&request);assert!(!application_activation_clear(f.path()));i.finish().unwrap();
}
#[test]#[ignore="isolated valid service observation followed by extra frame is insufficient"]
fn macos_release_read_root_nonce_trailing_frame_is_refused_and_reaped(){
    let(f,i,expected,snapshot)=release_read_fixture(true);let request=nonce_read_request(&expected,&snapshot);
    assert!(nonce_read_exchange(&f,&i,&request,&snapshot,"nonce-release-trailing-frame",std::time::Duration::from_secs(5),||Ok(())).is_err());
    nonce_read_oracle(&f,&request);i.finish().unwrap();
}
#[test]#[ignore="isolated service that keeps the channel open is bounded and reaped"]
fn macos_release_read_root_nonce_reply_without_eof_cannot_hang_the_owner(){
    let(f,i,expected,snapshot)=release_read_fixture(true);let request=nonce_read_request(&expected,&snapshot);let started=Instant::now();
    assert!(nonce_read_exchange(&f,&i,&request,&snapshot,"nonce-release-no-eof",std::time::Duration::from_secs(2),||Ok(())).is_err());
    assert!(started.elapsed()<std::time::Duration::from_secs(5));nonce_read_oracle(&f,&request);i.finish().unwrap();
}
#[test]#[ignore="isolated original owner lease can refuse after actual service observation"]
fn macos_release_read_root_nonce_observation_cannot_renew_original_owner_lease(){
    let(f,i,expected,snapshot)=release_read_fixture(true);let request=nonce_read_request(&expected,&snapshot);let cancelled=Cell::new(false);
    let lease=||{if f.path().join("proof-result/release-observed").exists(){cancelled.set(true);Err("fixture original lease withdrawn".into())}else{Ok(())}};
    assert!(nonce_read_exchange(&f,&i,&request,&snapshot,"nonce-release-no-eof",std::time::Duration::from_secs(5),lease).is_err());
    assert!(cancelled.get());nonce_read_oracle(&f,&request);assert!(!application_activation_clear(f.path()));i.finish().unwrap();
}
#[test]#[ignore="isolated child independently refuses a different actual mutation snapshot"]
fn macos_release_read_root_nonce_request_cannot_substitute_observed_snapshot(){
    let(f,i,expected,snapshot)=release_read_fixture(true);let request=nonce_read_request(&expected,&snapshot);
    let path=f.path().join(crate::proxy::service_launchd::RELEASE_MUTATION);let text=fs::read_to_string(&path).unwrap();let value:serde_json::Value=serde_json::from_str(&text).unwrap();
    let changed=text.replace(value["operation"].as_str().unwrap(),&uuid::Uuid::new_v4().to_string());fs::write(&path,changed).unwrap();
    let current=crate::proxy::service_release_read::Snapshot::capture(i.public.directory()).unwrap();assert!(request.check_snapshot(&current).is_err());
    assert!(nonce_read_exchange(&f,&i,&request,&current,"nonce-release-tls",std::time::Duration::from_secs(5),||Ok(())).is_err());
    assert!(!f.path().join("proof-result/release-observed").exists());assert!(!application_activation_clear(f.path()));i.finish().unwrap();
}
#[test]#[ignore="isolated nonce-bound reader still rejects changed credential and corrupt private TLS key"]
fn macos_release_read_root_nonce_request_cannot_authorize_changed_service_inputs(){
    for mode in ["nonce-release-changed-credential","nonce-release-bad-key"]{
        let(f,i,expected,snapshot)=release_read_fixture(true);let request=nonce_read_request(&expected,&snapshot);let before=preparation_retry_snapshot(&f);
        assert!(nonce_read_exchange(&f,&i,&request,&snapshot,mode,std::time::Duration::from_secs(5),||Ok(())).is_err());
        nonce_read_oracle(&f,&request);assert_eq!(fs::read(f.path().join("proof-result/outcome")).unwrap(),b"REFUSED!");preparation_retry_unchanged(&before);i.finish().unwrap();
    }
}
#[test]#[ignore="isolated actual service UID read behind the release fence"]
fn macos_release_read_root_actual_service_state_is_read_only_without_tls(){
    let(f,i,request,snapshot)=release_read_fixture(false);
    let before=preparation_retry_snapshot(&f);assert_eq!(fs::read(f.path().join("state/state.bin")).unwrap_err().kind(),std::io::ErrorKind::PermissionDenied);
    release_read_exchange(&f,&i,&request,&snapshot,"release-no-tls").unwrap();
    assert_eq!(fs::read(f.path().join("proof-result/outcome")).unwrap(),b"ACCEPTED");
    assert_eq!(fs::read(f.path().join("state/state.bin")).unwrap_err().kind(),std::io::ErrorKind::PermissionDenied);preparation_retry_unchanged(&before);
    assert!(f.source().is_err());snapshot.check(i.public.directory()).unwrap();i.finish().unwrap();
}
#[test]#[ignore="isolated actual service UID observes all retained stop markers as data"]
fn macos_release_read_root_all_stop_markers_remain_present_and_never_allow_active_source(){
    let(f,i,request,previous)=release_read_fixture(false);
    for name in &crate::proxy::service_release_read::MARKERS[..3]{fs::write(f.path().join(name),b"retained retirement data").unwrap();fs::set_permissions(f.path().join(name),fs::Permissions::from_mode(0o644)).unwrap();}
    assert!(previous.check(i.public.directory()).is_err());
    let snapshot=crate::proxy::service_release_read::Snapshot::capture(i.public.directory()).unwrap();
    assert_ne!(previous.commitment().unwrap(),snapshot.commitment().unwrap());
    release_read_exchange(&f,&i,&request,&snapshot,"release-no-tls").unwrap();
    for name in &crate::proxy::service_release_read::MARKERS[..3]{assert_eq!(fs::read(f.path().join(name)).unwrap(),b"retained retirement data");}
    assert!(!application_activation_clear(f.path()));assert!(f.source().is_err());i.finish().unwrap();
}
#[test]#[ignore="isolated actual service UID TLS custody read behind the release fence"]
fn macos_release_read_root_actual_service_tls_and_encrypted_state_remain_unchanged(){
    let(f,i,request,snapshot)=release_read_fixture(true);let before=preparation_retry_snapshot(&f);
    for path in ["state/state.bin","proxy-tls/keys/leaf-0.pk8"]{assert_eq!(fs::read(f.path().join(path)).unwrap_err().kind(),std::io::ErrorKind::PermissionDenied);}
    release_read_exchange(&f,&i,&request,&snapshot,"release-tls").unwrap();
    assert_eq!(fs::read(f.path().join("proof-result/outcome")).unwrap(),b"ACCEPTED");
    for path in ["state/state.bin","proxy-tls/keys/leaf-0.pk8"]{assert_eq!(fs::read(f.path().join(path)).unwrap_err().kind(),std::io::ErrorKind::PermissionDenied);}
    preparation_retry_unchanged(&before);assert!(!application_activation_clear(f.path()));i.finish().unwrap();
}
#[test]#[ignore="isolated actual service UID rejects changed authority behind the release fence"]
fn macos_release_read_root_changed_service_credential_cannot_match_root_facts(){
    let(f,i,request,snapshot)=release_read_fixture(true);let before=preparation_retry_snapshot(&f);
    assert!(release_read_exchange(&f,&i,&request,&snapshot,"release-changed-credential").is_err());
    assert_eq!(fs::read(f.path().join("proof-result/outcome")).unwrap(),b"REFUSED!");
    preparation_retry_unchanged(&before);assert!(!application_activation_clear(f.path()));i.finish().unwrap();
}
#[test]#[ignore="isolated actual service UID rejects corrupt private TLS key behind the release fence"]
fn macos_release_read_root_corrupt_service_tls_key_cannot_pass_preflight(){
    let(f,i,request,snapshot)=release_read_fixture(true);let before=preparation_retry_snapshot(&f);
    assert!(release_read_exchange(&f,&i,&request,&snapshot,"release-bad-key").is_err());
    assert_eq!(fs::read(f.path().join("proof-result/outcome")).unwrap(),b"REFUSED!");
    preparation_retry_unchanged(&before);assert!(!application_activation_clear(f.path()));i.finish().unwrap();
}
