fn origin_prepare(source:&Source)->release_origin::Origin{
    release_origin::Origin::prepare(source,&||source.check(),&||source.operation().check()).unwrap()
}
fn origin_restore_current(f:&Fixture,current:&[u8]){
    let path=f.installation().join("runtime-bootstrap.json");
    let mut intent:serde_json::Value=serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    let mut runtime:serde_json::Value=serde_json::from_slice(&fs::read(f.path().join("runtime.json")).unwrap()).unwrap();runtime["release"]=env!("CARGO_PKG_VERSION").into();let runtime=serde_json::to_vec(&runtime).unwrap();
    intent["release_request"]=String::from_utf8(current.to_vec()).unwrap().into();intent["runtime_sha256"]=crate::sha256_hex(&runtime).into();
    fs::write(f.path().join("runtime.json"),runtime).unwrap();fs::write(path,serde_json::to_vec(&intent).unwrap()).unwrap();
}
#[test]#[ignore="isolated origin metadata retains exact bytes and does not export registration secrets"]
fn macos_release_origin_root_current_prepare_is_exact_and_retry_durable(){
    let f=ab_fixture();f.publish().unwrap();let source=f.source().unwrap();let value=origin_prepare(&source);
    assert_eq!(value.runtime(),source.runtime_record.bytes());assert_eq!(value.commitment(),source.runtime_binding.release_commitment());
    let path=f.installation().join(release_origin::NAME);let bytes=fs::read(&path).unwrap();let meta=fs::metadata(&path).unwrap();
    let data:serde_json::Value=serde_json::from_slice(&bytes).unwrap();assert!(data.get("key").is_none()&&data.get("credential").is_none());
    assert_eq!(meta.mode()&0o7777,0o600);assert_eq!((meta.uid(),meta.gid(),meta.nlink()),(0,0,1));
    value.close().unwrap();source.finish().unwrap();let source=f.source().unwrap();assert!(source.origin.is_some());
    files::inject_sync_fault(meta.dev(),meta.ino());assert!(release_origin::Origin::prepare(&source,&||source.check(),&||Ok(())).is_err());assert!(files::sync_fault_consumed());
    origin_prepare(&source).close().unwrap();source.finish().unwrap();assert_eq!(fs::read(&path).unwrap(),bytes);assert_eq!(fs::metadata(path).unwrap().ino(),meta.ino());
}
#[test]#[ignore="isolated incomplete origin staging cannot break the installed reader or be adopted"]
fn macos_release_origin_root_incomplete_pending_is_preserved(){
    for bytes in [b"{".as_slice(),b"\x89PNG\r\n".as_slice(),b"unrelated".as_slice()]{
        let f=ab_fixture();f.publish().unwrap();let path=f.installation().join(".release-origin.pending");fs::write(&path,bytes).unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o600)).unwrap();
        let source=f.source().unwrap();assert!(source.origin.is_none());assert!(release_origin::Origin::prepare(&source,&||source.check(),&||Ok(())).is_err());
        source.finish().unwrap();assert_eq!(fs::read(&path).unwrap(),bytes);assert!(!f.installation().join(release_origin::NAME).exists());
    }
}
#[test]#[ignore="isolated complete pending origin can resume only under the unchanged live Source"]
fn macos_release_origin_root_complete_pending_retains_its_inode(){
    let f=ab_fixture();f.publish().unwrap();let source=f.source().unwrap();origin_prepare(&source).close().unwrap();source.finish().unwrap();
    let path=f.installation().join(release_origin::NAME);let pending=f.installation().join(".release-origin.pending");let meta=fs::metadata(&path).unwrap();let bytes=fs::read(&path).unwrap();fs::rename(&path,&pending).unwrap();
    let source=f.source().unwrap();origin_prepare(&source).close().unwrap();source.finish().unwrap();assert!(!pending.exists());assert_eq!(fs::metadata(&path).unwrap().ino(),meta.ino());assert_eq!(fs::read(path).unwrap(),bytes);
}
#[test]#[ignore="isolated origin roles reject public destinations, broad modes, oversize and non-root group inheritance"]
fn macos_release_origin_root_file_roles_are_private_and_bounded(){
    struct Restore(libc::gid_t);impl Drop for Restore{fn drop(&mut self){assert_eq!(unsafe{libc::setegid(self.0)},0);}}
    let f=ab_fixture();f.publish().unwrap();let source=f.source().unwrap();
    for name in [release_origin::NAME,".release-origin.pending"]{
        for(root,mode,bytes)in [(&source.public,0o600,vec![1]),(&source.installation,0o644,vec![1]),(&source.installation,0o600,vec![1;32769])]{assert!(root.create_leased(name,&bytes,mode,&||Ok(())).is_err());assert!(!root.has_entry(name).unwrap());}
    }
    let restore=Restore(unsafe{libc::getegid()});assert_eq!(unsafe{libc::setegid(80)},0);origin_prepare(&source).close().unwrap();drop(restore);source.finish().unwrap();
    assert_eq!(fs::metadata(f.installation().join(release_origin::NAME)).unwrap().gid(),0);
}
#[test]#[ignore="isolated origin metadata never follows aliases, hard links or blocking file types"]
fn macos_release_origin_root_unsafe_file_objects_are_refused(){
    for fault in ["mode","group","link","symlink","fifo","pending"]{
        let f=ab_fixture();f.publish().unwrap();let source=f.source().unwrap();origin_prepare(&source).close().unwrap();source.finish().unwrap();let path=f.installation().join(release_origin::NAME);
        match fault{
            "mode"=>fs::set_permissions(&path,fs::Permissions::from_mode(0o644)).unwrap(),
            "group"=>{let file=File::open(&path).unwrap();assert_eq!(unsafe{libc::fchown(std::os::fd::AsRawFd::as_raw_fd(&file),0,80)},0);},
            "link"=>fs::hard_link(&path,path.with_extension("alias")).unwrap(),
            "symlink"=>{let other=path.with_extension("original");fs::rename(&path,&other).unwrap();symlink(other,&path).unwrap();},
            "fifo"=>{fs::remove_file(&path).unwrap();let name=std::ffi::CString::new(path.to_str().unwrap()).unwrap();assert_eq!(unsafe{libc::mkfifo(name.as_ptr(),0o600)},0);},
            _=>{let pending=f.installation().join(".release-origin.pending");fs::write(&pending,b"conflict").unwrap();fs::set_permissions(pending,fs::Permissions::from_mode(0o600)).unwrap();},
        }
        assert!(f.source().is_err(),"{fault}");
    }
}
#[test]#[ignore="isolated canonical origin metadata remains bound to the original installation"]
fn macos_release_origin_root_rebound_fields_are_refused(){
    for field in ["account","anchors","directories","machine","records","registration","schema"]{
        let f=ab_fixture();f.publish().unwrap();let source=f.source().unwrap();origin_prepare(&source).close().unwrap();source.finish().unwrap();let path=f.installation().join(release_origin::NAME);
        let mut value:serde_json::Value=serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        match field{
            "account"=>value[field][0]=serde_json::json!(ACCOUNT.uid+1),
            "anchors"|"registration"=>value[field][0][0]=serde_json::json!(value[field][0][0].as_u64().unwrap()^1),
            "directories"=>value[field][0]["inode"]=serde_json::json!(value[field][0]["inode"].as_u64().unwrap()+1),
            "records"=>value[field][0]=uuid::Uuid::new_v4().to_string().into(),
            "machine"=>value[field]="another-machine".into(),
            _=>value[field]=serde_json::json!(2),
        }
        let bytes=release_origin::canonical_for_test(value).unwrap();fs::write(&path,&bytes).unwrap();assert!(f.source().is_err(),"{field}");assert_eq!(fs::read(path).unwrap(),bytes);
    }
}
#[test]#[ignore="isolated cold current reader retains original encrypted quota, replay set, floors and TLS contexts"]
fn macos_release_origin_root_cold_current_code_retains_original_quota_and_tls(){
    let(f,current,_)=successor_historical_fixture();let locks=successor_historical_locks(&f);let source=successor_historical_source(&f,&current,&locks).unwrap();
    let seed=dq::Seed::capture(&source).unwrap();let initial=dq::Initialization::new(&seed,uuid::Uuid::new_v4()).unwrap();
    let intent=source.installation.create_leased("network-job.intent.json",&serde_json::to_vec(&serde_json::json!({"schema":2,"operation":initial.id(),"quota":initial})).unwrap(),0o600,&||source.check()).unwrap();intent.close().unwrap();
    quota_initialize(&source,&initial,true,&||source.check()).unwrap().close().unwrap();let clock=QuotaClock::new();let run=uuid::Uuid::new_v4().to_string();let envelope=quota_signed(&source,&clock,100,true,Some(&run));
    assert!(matches!(quota_consume(&source,&initial,&envelope,&clock,true,&||source.check(),|_,_|Ok(17)).unwrap(),dq::Outcome::Collected(17)));
    let anchor=fs::read(f.private()).unwrap();let held=Anchor::capture(&source).unwrap();let contexts=[tls_issue::source_stamp(&source,&anchor),tls_policy::context(&source,&anchor),tls_import_stamp(&source,&anchor),handoff_stamp(&source,&held),network_lifecycle::Context::capture(&source).unwrap().digest()];
    held.close().unwrap();let old_lifecycle=service_launchd::stamp(&source);origin_prepare(&source).close().unwrap();let plaintext=quota_plain(&f,&source,&initial);
    let paths=[f.registration().join("state.key"),f.registration().join("state.bin"),f.installation().join(dq::CURRENT),f.installation().join(dq::MARKER)];let before=paths.iter().map(|p|(fs::metadata(p).unwrap().ino(),fs::read(p).unwrap())).collect::<Vec<_>>();
    source.finish().unwrap();for file in locks{files::close(file).unwrap();}origin_restore_current(&f,&current);
    let source=f.source().unwrap();assert_eq!(source.runtime_binding.version(),env!("CARGO_PKG_VERSION"));assert_eq!(source.origin_version(),"0.0.0");
    initial.check(&dq::Seed::capture(&source).unwrap(),initial.id()).unwrap();assert_eq!(quota_plain(&f,&source,&initial),plaintext);
    assert_eq!(before,paths.iter().map(|p|(fs::metadata(p).unwrap().ino(),fs::read(p).unwrap())).collect::<Vec<_>>());
    let held=Anchor::capture(&source).unwrap();assert_eq!([tls_issue::source_stamp(&source,&anchor),tls_policy::context(&source,&anchor),tls_import_stamp(&source,&anchor),handoff_stamp(&source,&held),network_lifecycle::Context::capture_origin(&source).unwrap().digest()],contexts);held.close().unwrap();
    assert_ne!(service_launchd::stamp(&source),old_lifecycle);assert_ne!(network_lifecycle::Context::capture(&source).unwrap().digest(),contexts[4]);
    assert!(matches!(quota_consume::<()>(&source,&initial,&envelope,&clock,true,&||source.check(),|_,_|panic!("replayed run")).unwrap(),dq::Outcome::Waiting{..}));
    let replay=quota_plain(&f,&source,&initial);assert_eq!(replay["revision"],2);assert_eq!(replay["ledger"]["used_runs"],plaintext["ledger"]["used_runs"]);assert_eq!(replay["last_continuous_ns"],plaintext["last_continuous_ns"]);
    let ciphertext=fs::read(f.installation().join(dq::CURRENT)).unwrap();
    let stale=quota_signed(&source,&clock,99,true,None);assert!(quota_consume::<()>(&source,&initial,&stale,&clock,true,&||source.check(),|_,_|panic!("rollback")).is_err());
    assert_eq!(fs::read(f.installation().join(dq::CURRENT)).unwrap(),ciphertext);assert_eq!(quota_plain(&f,&source,&initial),replay);
    clock.advance(61_000_000_000,61);let next=quota_signed(&source,&clock,101,true,None);assert!(matches!(quota_consume(&source,&initial,&next,&clock,true,&||source.check(),|_,_|Ok(19)).unwrap(),dq::Outcome::Collected(19)));
    let data=quota_plain(&f,&source,&initial);assert_eq!(data["revision"],3);assert!(data["ledger"]["used_runs"].get(&run).is_some());assert_eq!(data["ledger"]["settings_revision"],101);assert_eq!(data["initialization"],plaintext["initialization"]);source.finish().unwrap();
}
#[test]#[ignore="isolated cold current policy reader authenticates old storage and exact current refresh without rollback"]
fn macos_release_origin_root_cold_current_policy_and_refresh_keep_original_context(){
    let(f,current,policy)=successor_historical_fixture();let locks=successor_historical_locks(&f);let source=successor_historical_source(&f,&current,&locks).unwrap();
    let mut old:serde_json::Value=serde_json::from_slice(&policy).unwrap();old["release"]="0.0.0".into();let old=tls_policy::canonical_request_for_test(old).unwrap();
    let context=tls_policy::context(&source,&fs::read(f.private()).unwrap());origin_prepare(&source).close().unwrap();source.finish().unwrap();
    let bytes=format!("{{\"schema\":1,\"source\":{},\"request\":{}}}",serde_json::to_string(&context).unwrap(),std::str::from_utf8(&old).unwrap()).into_bytes();
    fs::write(f.policy_file(),&bytes).unwrap();fs::set_permissions(f.policy_file(),fs::Permissions::from_mode(0o600)).unwrap();for file in locks{files::close(file).unwrap();}origin_restore_current(&f,&current);
    let source=f.source().unwrap();assert_eq!(source.current_state().shadow_revision,8);let Source{identity,policy:snapshot}=source;snapshot.close().unwrap();
    assert!(tls_policy::refresh(&identity,&old,||Ok((ACCOUNT,MACHINE.into()))).is_err());assert_eq!(fs::read(f.policy_file()).unwrap(),bytes);
    tls_policy::refresh(&identity,&policy,||Ok((ACCOUNT,MACHINE.into()))).unwrap();identity.finish().unwrap();let stored:serde_json::Value=serde_json::from_slice(&fs::read(f.policy_file()).unwrap()).unwrap();
    assert_eq!(stored["request"]["release"],"0.0.0");let incoming:serde_json::Value=serde_json::from_slice(&policy).unwrap();assert_eq!(stored["request"]["policy"],incoming["policy"]);assert_eq!(stored["request"]["catalogue"],incoming["catalogue"]);
    let source=f.source().unwrap();assert_eq!(source.current_state().shadow_revision,8);source.check().unwrap();source.finish().unwrap();
}
#[test]#[ignore="isolated read-only successor exchange cannot recreate missing installation origin"]
fn macos_release_origin_root_readonly_exchange_requires_existing_origin(){
    let(f,parts,_)=release_store_fixture();prepare_executable(&f,parts).unwrap();let path=f.installation().join(release_origin::NAME);fs::remove_file(&path).unwrap();let called=Cell::new(false);
    assert!(verify_release_successor(&f,parts,&mut|_,_,_,_,_,_,_|{called.set(true);Ok(())}).is_err());assert!(!called.get()&&!path.exists());
}
#[test]#[ignore="isolated post-rename interruption leaves complete metadata that a new reader can reconcile"]
fn macos_release_origin_root_post_rename_failure_does_not_publish_partial_metadata(){
    let f=ab_fixture();f.publish().unwrap();let source=f.source().unwrap();let path=f.installation().join(release_origin::NAME);let stopped=Cell::new(false);
    assert!(release_origin::Origin::prepare(&source,&||{source.check()?;if path.exists(){stopped.set(true);return Err(refused());}Ok(())},&||Ok(())).is_err());assert!(stopped.get());source.finish().unwrap();
    let bytes=fs::read(&path).unwrap();let inode=fs::metadata(&path).unwrap().ino();let source=f.source().unwrap();assert!(source.origin.is_some());origin_prepare(&source).close().unwrap();source.finish().unwrap();
    assert_eq!(fs::read(&path).unwrap(),bytes);assert_eq!(fs::metadata(path).unwrap().ino(),inode);
}
#[test]#[ignore="isolated final native observer cannot replace the retained installation origin"]
fn macos_release_origin_root_handoff_final_observer_retains_origin(){
    let(f,parts,_)=release_store_fixture();let fired=Cell::new(false);let path=f.installation().join(release_origin::NAME);
    assert!(prepare_release_handoff(&f,parts,||{if f.installation().join("release-transition.handoff.json").exists()&&!fired.replace(true){replace_root_record(&path);}Ok((ACCOUNT,MACHINE.into()))}).is_err());assert!(fired.get());
}
