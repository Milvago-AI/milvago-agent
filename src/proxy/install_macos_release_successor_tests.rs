#[test]#[ignore="isolated inherited lock descriptions preserve the original Root owners"]
fn macos_release_successor_root_inherited_descriptions_keep_both_original_locks(){
    use std::os::fd::AsRawFd;
    let f=fixture();let source=f.source().unwrap();
    let inherited=files::InheritedLocks::fixture(&source.installation,&source.registration,source._enrollment_lock.try_clone().unwrap(),source._state_lock.try_clone().unwrap()).unwrap();
    inherited.check(&source.installation,&source.registration).unwrap();assert!(f.source().is_err());
    let(a,b)=inherited.parts();for file in [&a,&b]{assert_ne!(unsafe{libc::fcntl(file.as_raw_fd(),libc::F_GETFD)}&libc::FD_CLOEXEC,0);}
    files::close(a).unwrap();files::close(b).unwrap();assert!(f.source().is_err());
    source.finish().unwrap();f.source().unwrap().finish().unwrap();
}
#[test]#[ignore="isolated independent, swapped or read-only descriptors cannot replace the original locks"]
fn macos_release_successor_root_inherited_roles_refuse_other_descriptions(){
    for fault in ["independent","swapped","readonly"]{
        let f=fixture();let source=f.source().unwrap();
        let(a,b)=match fault{
            "independent"=>(fs::OpenOptions::new().read(true).write(true).open(f.installation().join("enrollment.lock")).unwrap(),fs::OpenOptions::new().read(true).write(true).open(f.registration().join("state.lock")).unwrap()),
            "swapped"=>(source._state_lock.try_clone().unwrap(),source._enrollment_lock.try_clone().unwrap()),
            _=>(fs::File::open(f.installation().join("enrollment.lock")).unwrap(),source._state_lock.try_clone().unwrap()),
        };
        assert!(files::InheritedLocks::fixture(&source.installation,&source.registration,a,b).is_err(),"{fault}");assert!(f.source().is_err());
        source.check().unwrap();source.finish().unwrap();f.source().unwrap().finish().unwrap();
    }
}
fn verify_release_successor(f:&Fixture,parts:files::release_store::Parts,complete:&mut release_staging::Completion<'_>)->Result<()>{
    release_staging::verify_existing(f.source()?,launchd_directory(f),None,||Ok((ACCOUNT,MACHINE.into())),|_|Ok(()),|_,_|Ok(StageObservation{parts}),complete)
}
fn successor_originals(f:&Fixture,operation:uuid::Uuid)->Vec<(std::path::PathBuf,u64,Vec<u8>)>{
    let(_,binary)=executable_paths(f,operation);
    let mut paths=vec![f.path().join("runtime.json"),f.installation().join("runtime-bootstrap.json"),f.installation().join(dq::CURRENT),binary];
    for name in ["release-transition.intent.json","release-transition.admitted.json","release-transition.imported.json","release-transition.staged.json","release-transition.handoff.json","release-transition.executable.json"]{paths.push(f.installation().join(name));}
    paths.into_iter().map(|p|{let inode=fs::metadata(&p).unwrap().ino();let bytes=fs::read(&p).unwrap();(p,inode,bytes)}).collect()
}
fn unchanged_successor(original:&[(std::path::PathBuf,u64,Vec<u8>)]){for(path,inode,bytes)in original{assert_eq!(fs::metadata(path).unwrap().ino(),*inode);assert_eq!(fs::read(path).unwrap(),*bytes);}}
#[test]#[ignore="isolated read-only successor verification observes all proofs and leaves original objects unchanged"]
fn macos_release_successor_root_reopens_complete_proofs_without_rewriting(){
    let(f,parts,operation)=release_store_fixture();prepare_executable(&f,parts).unwrap();let before=successor_originals(&f,operation);let called=Cell::new(false);
    verify_release_successor(&f,parts,&mut|source,admission,staged,handoff,executable,lease,guard|{
        assert!(!called.replace(true));lease()?;guard()?;assert!(f.source().is_err());
        let facts=handoff.facts(source,admission,staged,executable.witness())?;assert_eq!(facts.operation,operation);
        assert_ne!(facts.predecessor,facts.successor);assert_eq!(executable.file().metadata()?.mode()&0o7777,0o500);Ok(())
    }).unwrap();assert!(called.get());unchanged_successor(&before);f.source().unwrap().finish().unwrap();
}
#[test]#[ignore="isolated successor verification refuses every missing proof without repair or callback"]
fn macos_release_successor_root_missing_proof_is_never_recreated(){
    for name in ["release-transition.admitted.json","release-transition.imported.json","release-transition.staged.json","release-transition.handoff.json","release-transition.executable.json"]{
        let(f,parts,operation)=release_store_fixture();prepare_executable(&f,parts).unwrap();let path=f.installation().join(name);
        let before=successor_originals(&f,operation).into_iter().filter(|(p,_,_)|p!=&path).collect::<Vec<_>>();fs::remove_file(&path).unwrap();let called=Cell::new(false);
        assert!(verify_release_successor(&f,parts,&mut|_,_,_,_,_,_,_|{called.set(true);Ok(())}).is_err(),"{name}");
        assert!(!called.get()&&!path.exists());unchanged_successor(&before);
    }
}
#[test]#[ignore="isolated final successor checks reject substituted quota or proofs after exchange"]
fn macos_release_successor_root_callback_cannot_substitute_retained_objects(){
    for name in [dq::CURRENT,"release-transition.staged.json","release-transition.handoff.json","release-transition.executable.json"]{
        let(f,parts,_)=release_store_fixture();prepare_executable(&f,parts).unwrap();let path=f.installation().join(name);let bytes=fs::read(&path).unwrap();let called=Cell::new(false);
        assert!(verify_release_successor(&f,parts,&mut|_,_,_,_,_,_,_|{called.set(true);replace_root_record(&path);Ok(())}).is_err(),"{name}");assert!(called.get());assert_eq!(fs::read(path).unwrap(),bytes);
    }
}
#[test]#[ignore="isolated final successor checks rehash both staged and executable bytes after exchange"]
fn macos_release_successor_root_callback_cannot_rewrite_candidate_bytes(){
    for executable in [false,true]{
        let(f,parts,operation)=release_store_fixture();prepare_executable(&f,parts).unwrap();let(_,binary)=executable_paths(&f,operation);
        let path=if executable{binary.clone()}else{f.installation().join("release-staging").join(operation.to_string()).join(binary.file_name().unwrap())};let called=Cell::new(false);
        assert!(verify_release_successor(&f,parts,&mut|_,_,_,_,_,_,_|{called.set(true);let mut bytes=fs::read(&path)?;bytes[0]^=1;fs::set_permissions(&path,fs::Permissions::from_mode(0o600))?;fs::write(&path,bytes)?;fs::set_permissions(&path,fs::Permissions::from_mode(if executable{0o500}else{0o600}))?;Ok(())}).is_err());assert!(called.get());
    }
}

fn successor_historical_fixture()->(Fixture,Vec<u8>,Vec<u8>){
    successor_historical_fixture_with_policy(8, 4)
}
fn successor_historical_fixture_with_policy(revision: u64, catalogue: u64)->(Fixture,Vec<u8>,Vec<u8>){
    use ed25519_dalek::Signer;
    let f=ab_fixture();f.publish().unwrap();let policy=f.policy_request(revision,catalogue);
    let path=f.installation().join("runtime-bootstrap.json");let mut intent:serde_json::Value=serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    let current=intent["release_request"].as_str().unwrap().as_bytes().to_vec();let mut old:serde_json::Value=serde_json::from_slice(&current).unwrap();
    let mut manifest:serde_json::Value=serde_json::from_slice(&STANDARD.decode(old["release_manifest"]["payload"].as_str().unwrap()).unwrap()).unwrap();
    manifest["release"]="0.0.0".into();manifest["expires_at"]=serde_json::json!((milvago_browser_agent::Timestamp::now()-time::Duration::hours(1)).rfc3339_seconds());
    let payload=serde_json::to_vec(&manifest).unwrap();let mut signed=b"milvago.macos-runtime-release.v2\0".to_vec();signed.extend_from_slice(&payload);
    old["release_manifest"]["payload"]=STANDARD.encode(&payload).into();old["release_manifest"]["signature"]=STANDARD.encode(ed25519_dalek::SigningKey::from_bytes(&[42;32]).sign(&signed).to_bytes()).into();
    let runtime_path=f.path().join("runtime.json");let mut runtime:serde_json::Value=serde_json::from_slice(&fs::read(&runtime_path).unwrap()).unwrap();runtime["release"]="0.0.0".into();let runtime=serde_json::to_vec(&runtime).unwrap();
    intent["runtime_sha256"]=crate::sha256_hex(&runtime).into();intent["release_request"]=serde_json::to_string(&old).unwrap().into();
    fs::write(runtime_path,runtime).unwrap();fs::write(path,serde_json::to_vec(&intent).unwrap()).unwrap();(f,current,policy)
}
fn successor_historical_source(f:&Fixture,current:&[u8],locks:&[File;2])->Result<Source>{
    successor_historical_source_budget(f,current,locks,BootstrapBudget::capture(std::time::Duration::from_secs(30))?)
}
fn successor_historical_source_budget(f:&Fixture,current:&[u8],locks:&[File;2],budget:BootstrapBudget)->Result<Source>{
    let public=RootDirectory::fixture(f.path(),false)?;let installation=RootDirectory::fixture(&f.installation(),true)?;let registration=RootDirectory::fixture(&f.registration(),true)?;
    let inherited=files::InheritedLocks::fixture(&installation,&registration,locks[0].try_clone()?,locks[1].try_clone()?)?;
    let predecessor=runtime::Predecessor::open(&installation,current)?;
    Source::from_identity(Identity::load_successor(public,installation,registration,ACCOUNT,MACHINE.into(),inherited,predecessor,budget)?)
}
fn successor_historical_locks(f:&Fixture)->[File;2]{
    [RootDirectory::fixture(&f.installation(),true).unwrap().enrollment_lock().unwrap(),RootDirectory::fixture(&f.registration(),true).unwrap().state_lock().unwrap()]
}
#[test]#[ignore="isolated successor loads the complete historical encrypted Source under original lock descriptions"]
fn macos_release_successor_root_historical_source_keeps_original_identity_and_locks(){
    let(f,current,_)=successor_historical_fixture();let paths=[f.registration().join("state.key"),f.registration().join("state.bin"),f.installation().join("provision.json")];
    let before=paths.iter().map(|p|(fs::metadata(p).unwrap().ino(),fs::read(p).unwrap())).collect::<Vec<_>>();let locks=successor_historical_locks(&f);
    let source=successor_historical_source(&f,&current,&locks).unwrap();source.check().unwrap();assert_eq!(source.runtime_binding.version(),"0.0.0");assert!(source.account==ACCOUNT);
    assert_eq!(source.runtime_binding.client(source.public.directory()).unwrap().service_uid(),ACCOUNT.uid);assert!(crate::proxy::runtime::read_client(source.public.directory()).is_err());assert!(f.source().is_err());
    let seed=dq::Seed::capture(&source).unwrap();drop(seed);source.finish().unwrap();assert!(f.source().is_err());
    for file in locks{files::close(file).unwrap();}assert!(f.source().is_err());
    assert_eq!(before,paths.iter().map(|p|(fs::metadata(p).unwrap().ino(),fs::read(p).unwrap())).collect::<Vec<_>>());
}
#[test]#[ignore="isolated successor verifies a historical signed policy snapshot and refuses active mutation or a current-version substitution"]
fn macos_release_successor_root_historical_policy_snapshot_is_verified_and_read_only(){
    let(f,current,policy)=successor_historical_fixture();let locks=successor_historical_locks(&f);let source=successor_historical_source(&f,&current,&locks).unwrap();
    let mut request:serde_json::Value=serde_json::from_slice(&policy).unwrap();request["release"]="0.0.0".into();let request=tls_policy::canonical_request_for_test(request).unwrap();
    let context=tls_policy::context(&source,&fs::read(f.private()).unwrap());source.finish().unwrap();
    let snapshot=|request:&[u8]|format!("{{\"schema\":1,\"source\":{},\"request\":{}}}",serde_json::to_string(&context).unwrap(),std::str::from_utf8(request).unwrap()).into_bytes();
    let path=f.policy_file();fs::write(&path,snapshot(&request)).unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o600)).unwrap();let original=fs::read(&path).unwrap();let inode=fs::metadata(&path).unwrap().ino();
    let source=successor_historical_source(&f,&current,&locks).unwrap();assert!(matches!(&source.policy,tls_policy::Current::Snapshot{..}));assert_eq!(source.current_state().shadow_revision,8);source.check().unwrap();
    let Source{identity,policy}=source;policy.close().unwrap();assert!(tls_policy::perform(identity,&request,||Ok((ACCOUNT,MACHINE.into()))).is_err());
    assert_eq!(fs::metadata(&path).unwrap().ino(),inode);assert_eq!(fs::read(&path).unwrap(),original);
    let mut changed:serde_json::Value=serde_json::from_slice(&request).unwrap();changed["release"]=env!("CARGO_PKG_VERSION").into();let changed=tls_policy::canonical_request_for_test(changed).unwrap();fs::write(&path,snapshot(&changed)).unwrap();
    assert!(successor_historical_source(&f,&current,&locks).is_err());for file in locks{files::close(file).unwrap();}
}

struct ContinuationObservation<'a>{parts:files::release_store::Parts,open:&'a Cell<usize>,closed:&'a Cell<usize>,fail:bool}
impl release_staging::Observation for ContinuationObservation<'_>{
    fn parts(&self)->files::release_store::Parts{self.parts}
    fn check(&self)->Result<()>{Ok(())}
    fn revalidate(&mut self)->Result<()>{Ok(())}
    fn inspect_executable(&self,_:&release_transition::Artifacts,_:&milvago_macos_artifact_identity::ReleaseLocation)->Result<()>{Ok(())}
    fn close(self)->Result<()>{self.open.set(self.open.get()-1);self.closed.set(self.closed.get()+1);if self.fail{Err(refused())}else{Ok(())}}
}
fn retain_release(f:&Fixture,source:Source,parts:files::release_store::Parts,complete:&mut release_staging::Completion<'_>)->Result<release_staging::Retained>{
    release_staging::retain_existing(source,launchd_directory(f),None,||Ok((ACCOUNT,MACHINE.into())),|_|Ok(()),|_,_|Ok(StageObservation{parts}),complete)
}
#[test]#[ignore="isolated continuation retains original locks after all read-only observers close"]
fn macos_release_continuation_root_keeps_locks_until_explicit_finish(){
    let(f,parts,operation)=release_store_fixture();prepare_executable(&f,parts).unwrap();let before=successor_originals(&f,operation);
    let open=Cell::new(0);let closed=Cell::new(0);let completed=Cell::new(false);
    let held=release_staging::retain_existing(f.source().unwrap(),launchd_directory(&f),None,||Ok((ACCOUNT,MACHINE.into())),|_|Ok(()),|_,_|{
        open.set(open.get()+1);Ok(ContinuationObservation{parts,open:&open,closed:&closed,fail:false})
    },&mut|_,_,_,_,_,lease,guard|{assert_eq!(open.get(),2);lease()?;guard()?;completed.set(true);Ok(())}).unwrap();
    assert!(completed.get());assert_eq!((open.get(),closed.get()),(0,2));assert!(f.source().is_err());unchanged_successor(&before);
    held.finish().unwrap();f.source().unwrap().finish().unwrap();unchanged_successor(&before);
}
#[test]#[ignore="isolated continuation closes policy before real retirement and retains original identity, locks and quota"]
fn macos_release_continuation_root_withdraws_services_under_original_descriptions(){
    use std::os::fd::AsRawFd;
    let(f,parts,operation)=release_store_fixture();prepare_executable(&f,parts).unwrap();let before=successor_originals(&f,operation);
    let source=f.source().unwrap();let descriptors=[source._enrollment_lock.as_raw_fd(),source._state_lock.as_raw_fd()];let started=source.started;
    let held=retain_release(&f,source,parts,&mut|_,_,_,_,_,_,_|Ok(())).unwrap();let manager=RetireManager::new();let called=Cell::new(false);
    held.withdraw(&||Ok(()),|identity,guard,lease|{
        assert!(!called.replace(true));assert_eq!([identity._enrollment_lock.as_raw_fd(),identity._state_lock.as_raw_fd()],descriptors);assert_eq!(identity.started,started);
        assert!(f.identity().is_err());let global=launchd_directory(&f);let observe=||{guard()?;lease()?;Ok((ACCOUNT,MACHINE.into()))};let budget=identity.operation();
        retirement::perform_retained(&identity,&global,budget,observe,&manager)?;
        provider_retirement::perform_retained(&identity,&global,budget,observe,&manager)?;
        unpublish::perform_retained(&identity,&global,budget,observe,&manager)?;
        assert_eq!([identity._enrollment_lock.as_raw_fd(),identity._state_lock.as_raw_fd()],descriptors);identity.check()?;assert!(f.identity().is_err());
        let a=global.close();let b=identity.finish();a.and(b).and(lease())
    }).unwrap();
    assert!(called.get());assert_eq!(*manager.calls.borrow(),[StartJob::Maintenance,StartJob::Agent]);unchanged_successor(&before);
    assert!(f.source().is_err());f.identity().unwrap().finish().unwrap();
}
#[test]#[ignore="isolated observer close failure cannot produce a retained continuation"]
fn macos_release_continuation_root_failed_close_never_retains_source(){
    let(f,parts,operation)=release_store_fixture();prepare_executable(&f,parts).unwrap();let before=successor_originals(&f,operation);
    let open=Cell::new(0);let closed=Cell::new(0);let completed=Cell::new(false);
    let result=release_staging::retain_existing(f.source().unwrap(),launchd_directory(&f),None,||Ok((ACCOUNT,MACHINE.into())),|_|Ok(()),|_,_|{
        open.set(open.get()+1);Ok(ContinuationObservation{parts,open:&open,closed:&closed,fail:true})
    },&mut|_,_,_,_,_,_,_|{completed.set(true);Ok(())});
    assert!(result.is_err()&&completed.get());assert_eq!((open.get(),closed.get()),(0,2));f.source().unwrap().finish().unwrap();unchanged_successor(&before);
}
#[test]#[ignore="isolated continuation guard failure closes original ownership without entering withdrawal"]
fn macos_release_continuation_root_refused_guard_cannot_enter_phase(){
    let(f,parts,operation)=release_store_fixture();prepare_executable(&f,parts).unwrap();let before=successor_originals(&f,operation);
    let held=retain_release(&f,f.source().unwrap(),parts,&mut|_,_,_,_,_,_,_|Ok(())).unwrap();let called=Cell::new(false);
    assert!(held.withdraw(&||Err(refused()),|identity,_,_|{called.set(true);identity.finish()}).is_err());assert!(!called.get());
    f.source().unwrap().finish().unwrap();unchanged_successor(&before);assert!(!retire_marker(&f).exists());
}
#[test]#[ignore="isolated original deadline expires while held and cannot be replaced by a fresh guard"]
fn macos_release_continuation_root_retention_never_renews_original_deadline(){
    let(f,parts,operation)=release_store_fixture();prepare_executable(&f,parts).unwrap();let before=successor_originals(&f,operation);
    let mut source=f.source().unwrap();source.identity.operation_limit=std::time::Duration::from_secs(5);let end=source.operation().deadline;
    let held=retain_release(&f,source,parts,&mut|_,_,_,_,_,_,_|Ok(())).unwrap();assert!(Instant::now()<end);
    std::thread::sleep(end.saturating_duration_since(Instant::now())+std::time::Duration::from_millis(1));let called=Cell::new(false);
    assert!(held.withdraw(&||Ok(()),|identity,_,_|{called.set(true);identity.finish()}).is_err());assert!(!called.get());
    f.source().unwrap().finish().unwrap();unchanged_successor(&before);
}
#[test]#[ignore="isolated substitution by final guard is checked before administrative ownership transfer"]
fn macos_release_continuation_root_checks_data_after_last_guard(){
    let(f,parts,_)=release_store_fixture();prepare_executable(&f,parts).unwrap();let path=f.registration().join("state.key");let bytes=fs::read(&path).unwrap();
    let held=retain_release(&f,f.source().unwrap(),parts,&mut|_,_,_,_,_,_,_|Ok(())).unwrap();let called=Cell::new(false);let changed=Cell::new(false);
    assert!(held.withdraw(&||{if !changed.replace(true){retire_replace(&path);}Ok(())},|identity,_,_|{called.set(true);identity.finish()}).is_err());
    assert!(changed.get()&&!called.get());assert_eq!(fs::read(&path).unwrap(),bytes);assert!(!retire_marker(&f).exists());assert!(f.source().is_err());
    // The cold reader must also reject the substituted origin key. Restore
    // the exact fixture inode before testing that both locks were released.
    fs::remove_file(&path).unwrap();fs::rename(path.with_extension("original-retirement-fixture"),&path).unwrap();f.source().unwrap().finish().unwrap();
}

#[test]
#[ignore = "enrolled repair verifies signed policy against the actual predecessor release"]
fn macos_repair_root_refreshes_policy_only_for_the_retained_predecessor() {
    let (f, current, renewal) = successor_historical_fixture_with_policy(7, 3);
    let locks = successor_historical_locks(&f);
    let source = successor_historical_source(&f, &current, &locks).unwrap();
    let old = source.runtime_binding.version();
    assert_ne!(old, env!("CARGO_PKG_VERSION"));
    let paired = source.runtime_binding.replacement().unwrap();
    let binding = Binding::parse(&fs::read(f.private()).unwrap(), crate::extension_update::EDITION).unwrap();
    let anchor = Anchor::capture_identity(&source).unwrap();
    prepare_historical_maintenance(&f, &source, &anchor);
    tls_maintenance::prepare_mailbox(&source, &anchor, false, || Ok((ACCOUNT, MACHINE.into())),
        &|| source.check()).unwrap().close().unwrap();
    assert!(tls_maintenance::prepare_mailbox(&source, &anchor, true, || Ok((ACCOUNT, MACHINE.into())),
        &|| source.check()).is_err());
    anchor.close().unwrap();
    let state = &source.identity.state.0;
    let policy = STANDARD.decode(&state.shadow_policy.as_ref().unwrap().payload).unwrap();
    let catalogue = STANDARD.decode(&state.detection.envelope.as_ref().unwrap().payload).unwrap();
    let prepared = [
        crate::proxy::policy::digest(b"milvago.proxy.policy.v1", &[&policy]),
        crate::proxy::policy::digest(b"milvago.proxy.catalog.v1", &[&catalogue]),
    ];
    let mut request: serde_json::Value = serde_json::from_slice(&renewal).unwrap();
    request["release"] = old.into();
    let mailbox = tls_policy::canonical_request_for_test(request).unwrap();
    let observe = || Ok((ACCOUNT, MACHINE.into()));
    let check = || source.check();
    assert!(tls_policy::refresh_for_start(&source, &binding, &mailbox, prepared, None, &check, observe).is_err());
    assert!(tls_policy::refresh_for_start(&source, &binding, &renewal, prepared, Some(&paired), &check, observe).is_err());
    assert!(tls_policy::refresh_for_start(&source, &binding, &mailbox, prepared, Some(&paired), &|| Err(refused()), observe).is_err());
    assert!(!f.policy_file().exists());
    tls_policy::refresh_for_start(&source, &binding, &mailbox, prepared, Some(&paired), &check, observe).unwrap();
    source.finish().unwrap();
    let reopened = successor_historical_source(&f, &current, &locks).unwrap();
    assert!(matches!(&reopened.policy, tls_policy::Current::Snapshot { .. }));
    assert_eq!(reopened.current_state().shadow_revision, 7);
    reopened.finish().unwrap();
    for lock in locks { files::close(lock).unwrap(); }
}

#[test]
#[ignore = "isolated signed predecessor migration after the policy materially changed"]
fn macos_repair_root_stages_advanced_policy_only_for_the_signed_pair() {
    let (f, current, request) = successor_historical_fixture_with_policy(8, 3);
    let locks = successor_historical_locks(&f);
    let source = successor_historical_source(&f, &current, &locks).unwrap();
    let paired = source.runtime_binding.replacement().unwrap();
    let binding = Binding::parse(&fs::read(f.private()).unwrap(), crate::extension_update::EDITION).unwrap();
    let prepared = tls_policy::document_digests(&source.identity.state.0).unwrap();
    let changed = change_policy_request(&request, "policy", |p| p["config"]["dlp"]["inspection"] = false.into());
    let mut request: serde_json::Value = serde_json::from_slice(&changed).unwrap();
    request["release"] = source.runtime_binding.version().into();
    let bytes = tls_policy::canonical_request_for_test(request).unwrap();
    let refresh = |digests, successor| tls_policy::refresh_for_start(&source, &binding,
        &bytes, digests, successor, &|| source.check(), || Ok((ACCOUNT, MACHINE.into())));
    assert!(refresh(prepared, None).is_err());
    assert!(refresh([[1; 32]; 2], Some(&paired)).is_err());
    assert!(!f.policy_file().exists());
    refresh(prepared, Some(&paired)).unwrap();
    source.finish().unwrap();
    let source = successor_historical_source(&f, &current, &locks).unwrap();
    assert_eq!(source.current_state().shadow_revision, 8);
    assert!(tls_policy::start_documents(&source, prepared).is_err());
    assert!(!start_records(&f, StartJob::Maintenance).0.exists());
    source.finish().unwrap();
    for lock in locks { files::close(lock).unwrap(); }
}

#[test]
#[ignore = "isolated enrolled repair with an expired, interrupted TLS publication"]
fn macos_repair_root_recovers_expired_pending_renewal() {
    let (f, current, renewal) = successor_historical_fixture_with_policy(7, 3);
    let locks = successor_historical_locks(&f);
    let source = successor_historical_source(&f, &current, &locks).unwrap();
    let paired = source.runtime_binding.replacement().unwrap();
    let binding = Binding::parse(&fs::read(f.private()).unwrap(), crate::extension_update::EDITION).unwrap();
    let prepared = tls_policy::document_digests(&source.identity.state.0).unwrap();
    let mut request: serde_json::Value = serde_json::from_slice(&renewal).unwrap();
    request["release"] = source.runtime_binding.version().into();
    let first = tls_policy::canonical_request_for_test(request).unwrap();
    let refresh = |bytes: &[u8]| tls_policy::refresh_for_start(&source, &binding, bytes, prepared,
        Some(&paired), &|| source.check(), || Ok((ACCOUNT, MACHINE.into())));
    refresh(&first).unwrap();
    let committed = fs::read(f.policy_file()).unwrap();
    let enrollment = fs::read(f.registration().join("state.bin")).unwrap();
    let issue = milvago_browser_agent::Timestamp::now();
    let expires = issue + time::Duration::seconds(3);
    let staged = change_policy_request(&first, "policy", |doc| {
        doc["issued_at"] = serde_json::json!(issue);
        doc["expires_at"] = serde_json::json!(expires);
    });
    files::inject(files::Fault::TlsPolicyStaged);
    assert!(refresh(&staged).is_err() && files::fault_consumed());
    let interrupted = fs::read(f.policy_pending()).unwrap();
    let renewed = change_policy_request(&staged, "policy", |doc| {
        doc["issued_at"] = serde_json::json!(issue + time::Duration::milliseconds(1));
        doc["expires_at"] = serde_json::json!(issue + time::Duration::minutes(10));
    });
    assert!(refresh(&renewed).is_err());
    let deadline = Instant::now() + std::time::Duration::from_secs(5);
    while milvago_browser_agent::Timestamp::now() <= expires {
        assert!(Instant::now() < deadline);
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let fork = change_policy_request(&renewed, "policy", |doc| doc["config"]["dlp"]["inspection"] = false.into());
    for invalid in [&staged, &first, &fork] {
        assert!(refresh(invalid).is_err());
        assert_eq!(fs::read(f.policy_pending()).unwrap(), interrupted);
        assert_eq!(fs::read(f.policy_file()).unwrap(), committed);
    }
    let mut tampered: serde_json::Value = serde_json::from_slice(&interrupted).unwrap();
    tampered["request"]["policy"]["signature"] = serde_json::json!(STANDARD.encode([0u8; 64]));
    // Replace only the signature bytes to preserve the canonical field order.
    let original_signature = serde_json::from_slice::<serde_json::Value>(&interrupted).unwrap()
        ["request"]["policy"]["signature"].as_str().unwrap().to_owned();
    let invalid = String::from_utf8(interrupted.clone()).unwrap().replacen(&original_signature,
        tampered["request"]["policy"]["signature"].as_str().unwrap(), 1);
    fs::write(f.policy_pending(), &invalid).unwrap();
    assert!(refresh(&renewed).is_err());
    assert_eq!(fs::read(f.policy_pending()).unwrap(), invalid.as_bytes());
    fs::write(f.policy_pending(), &interrupted).unwrap();
    files::inject(files::Fault::TlsPolicyBeforeRename);
    assert!(refresh(&renewed).is_err() && files::fault_consumed());
    assert_eq!(fs::read(f.policy_file()).unwrap(), committed);
    let authenticated = fs::read(f.policy_pending()).unwrap();
    assert_ne!(authenticated, interrupted);
    refresh(&renewed).unwrap();
    assert_eq!(fs::read(f.policy_file()).unwrap(), authenticated);
    assert!(!f.policy_pending().exists());
    assert_eq!(fs::read(f.registration().join("state.bin")).unwrap(), enrollment);
    source.finish().unwrap();
    for lock in locks { files::close(lock).unwrap(); }
}
