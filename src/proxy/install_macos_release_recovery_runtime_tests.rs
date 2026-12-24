// Actual signed runtime replacement, closed live owners and new lock claims.
fn recovery_runtime_load(f:&Fixture,budget:BootstrapBudget)->Result<Identity>{
    Identity::load_recovery(RootDirectory::fixture(f.path(),false)?,RootDirectory::fixture(&f.installation(),true)?,RootDirectory::fixture(&f.registration(),true)?,ACCOUNT,MACHINE.into(),None,budget)
}
fn recovery_runtime_applied()->Fixture{
    let(f,locks,i)=runtime_swap_fixture();let mut swap=release_runtime::RuntimeSwap::prepare(i,uuid::Uuid::new_v4(),&||Ok(()),&||Ok(())).unwrap();
    swap.apply(&||Ok(()),&||Ok(())).unwrap();swap.close().unwrap();for lock in locks{files::close(lock).unwrap();}f
}
fn recovery_runtime_fixture()->(Fixture,Identity){
    let f=recovery_runtime_applied();let i=recovery_runtime_load(&f,BootstrapBudget::capture(std::time::Duration::from_secs(30)).unwrap()).unwrap();(f,i)
}
fn recovery_runtime_expiring_fixture()->(Fixture,Identity,milvago_browser_agent::Timestamp){
    use ed25519_dalek::Signer;
    let(f,current,_)=successor_historical_fixture();let mut input:serde_json::Value=serde_json::from_slice(&current).unwrap();
    let mut manifest:serde_json::Value=serde_json::from_slice(&STANDARD.decode(input["release_manifest"]["payload"].as_str().unwrap()).unwrap()).unwrap();
    let expires=(milvago_browser_agent::Timestamp::now()+time::Duration::seconds(6)).rfc3339_seconds();manifest["expires_at"]=expires.clone().into();
    let payload=serde_json::to_vec(&manifest).unwrap();let mut signed=b"milvago.macos-runtime-release.v2\0".to_vec();signed.extend_from_slice(&payload);
    input["release_manifest"]["payload"]=STANDARD.encode(&payload).into();input["release_manifest"]["signature"]=STANDARD.encode(ed25519_dalek::SigningKey::from_bytes(&[42;32]).sign(&signed).to_bytes()).into();let current=serde_json::to_vec(&input).unwrap();
    let locks=successor_historical_locks(&f);let source=successor_historical_source(&f,&current,&locks).unwrap();origin_prepare(&source).close().unwrap();source.finish().unwrap();let Source{identity,policy}=successor_historical_source(&f,&current,&locks).unwrap();policy.close().unwrap();
    let mut swap=release_runtime::RuntimeSwap::prepare(identity,uuid::Uuid::new_v4(),&||Ok(()),&||Ok(())).unwrap();swap.apply(&||Ok(()),&||Ok(())).unwrap();swap.close().unwrap();for lock in locks{files::close(lock).unwrap();}
    let i=recovery_runtime_load(&f,BootstrapBudget::capture(std::time::Duration::from_secs(30)).unwrap()).unwrap();(f,i,milvago_browser_agent::Timestamp::parse_rfc3339(&expires).unwrap())
}
fn recovery_runtime_snapshot(f:&Fixture)->Vec<(std::path::PathBuf,u64,Vec<u8>)>{
    let mut values=runtime_swap_originals(f);
    for p in [f.path().join(files::release_runtime::RUNTIME_OLD),f.installation().join(files::release_runtime::BOOTSTRAP_OLD),f.installation().join("release-mutation.intent.json"),f.path().join(crate::proxy::service_launchd::RELEASE_MUTATION)]{
        let node=fs::metadata(&p).unwrap().ino();let bytes=fs::read(&p).unwrap();values.push((p,node,bytes));
    }values
}
#[test]#[ignore="isolated cold runtime read retains signed pair under fresh locks without activation"]
fn macos_recovery_runtime_root_real_applied_context_retains_originals_and_fence(){
    let(f,i)=recovery_runtime_fixture();let before=recovery_runtime_snapshot(&f);let fds=parent_jobs_fds(&f);
    let proof=runtime::RecoveryRuntime::capture(&i,&||Ok(())).unwrap();let facts=proof.facts(&i,&||Ok(())).unwrap();
    assert_ne!(facts.previous,facts.current);assert_eq!(facts.current,i.runtime_binding.release_commitment());assert_eq!(facts.runtime,i.runtime_record.witness());assert_eq!(facts.bootstrap,i.runtime_binding.intent_witness());assert_ne!(facts.original_runtime,facts.runtime);assert_ne!(facts.original_bootstrap,facts.bootstrap);
    let fence:serde_json::Value=serde_json::from_slice(&fs::read(f.path().join(crate::proxy::service_launchd::RELEASE_MUTATION)).unwrap()).unwrap();assert_eq!(fence["operation"],facts.operation.to_string());assert_eq!(fence["previous"],serde_json::to_value(facts.previous).unwrap());
    assert_eq!(proof.facts(&i,&||Ok(())).unwrap(),facts);proof.close(&i,&||Ok(())).unwrap();assert_eq!(parent_jobs_fds(&f),fds);runtime_swap_unchanged(&before);
    assert!(Source::from_identity(i).is_err());assert!(f.source().is_err());runtime_swap_unchanged(&before);
}
#[test]#[ignore="isolated live inherited locks cannot be replaced by a fresh recovery claim"]
fn macos_recovery_runtime_root_requires_the_previous_owners_to_close(){
    let(f,locks,i)=runtime_swap_fixture();let mut swap=release_runtime::RuntimeSwap::prepare(i,uuid::Uuid::new_v4(),&||Ok(()),&||Ok(())).unwrap();swap.apply(&||Ok(()),&||Ok(())).unwrap();
    assert!(runtime::RecoveryRuntime::capture(swap.identity().unwrap(),&||Ok(())).is_err());assert!(recovery_runtime_load(&f,BootstrapBudget::capture(std::time::Duration::from_secs(30)).unwrap()).is_err());
    swap.close().unwrap();assert!(recovery_runtime_load(&f,BootstrapBudget::capture(std::time::Duration::from_secs(30)).unwrap()).is_err());for lock in locks{files::close(lock).unwrap();}
    let ordinary=f.identity().unwrap();assert!(runtime::RecoveryRuntime::capture(&ordinary,&||Ok(())).is_err());ordinary.finish().unwrap();
    let i=recovery_runtime_load(&f,BootstrapBudget::capture(std::time::Duration::from_secs(30)).unwrap()).unwrap();runtime::RecoveryRuntime::capture(&i,&||Ok(())).unwrap().close(&i,&||Ok(())).unwrap();i.finish().unwrap();
}
#[test]#[ignore="isolated malformed or noncanonical fence is only rejected, never repaired"]
fn macos_recovery_runtime_root_refuses_png_unknown_fields_and_forged_pair(){
    let(f,i)=recovery_runtime_fixture();let path=f.path().join(crate::proxy::service_launchd::RELEASE_MUTATION);let original=fs::read(&path).unwrap();let mut candidates=vec![b"\x89PNG\r\n".to_vec(),b"null".to_vec(),vec![1;4097],{let mut v=original.clone();v.push(b' ');v}];
    for mode in 0..6{let mut value:serde_json::Value=serde_json::from_slice(&original).unwrap();match mode{0=>value["extra"]=true.into(),1=>value["schema"]=2.into(),2=>value["operation"]=uuid::Uuid::nil().to_string().into(),3=>value["previous"]=value["current"].clone(),4=>value["intent"]=serde_json::json!(vec![0u8;32]),_=>value["current"]=serde_json::json!(vec![41u8;32])};candidates.push(serde_json::to_vec(&value).unwrap());}
    for bytes in candidates{fs::write(&path,&bytes).unwrap();let fds=parent_jobs_fds(&f);assert!(runtime::RecoveryRuntime::capture(&i,&||Ok(())).is_err());assert_eq!(parent_jobs_fds(&f),fds);assert_eq!(fs::read(&path).unwrap(),bytes);}
    fs::write(&path,original).unwrap();runtime::RecoveryRuntime::capture(&i,&||Ok(())).unwrap().close(&i,&||Ok(())).unwrap();i.finish().unwrap();
}
#[test]#[ignore="isolated captured files cannot be rebound to same-byte foreign objects"]
fn macos_recovery_runtime_root_same_byte_replacement_poison_is_terminal(){
    for role in 0..4{
        let(f,i)=recovery_runtime_fixture();let fds=parent_jobs_fds(&f);let proof=runtime::RecoveryRuntime::capture(&i,&||Ok(())).unwrap();
        let path=match role{0=>f.path().join(files::release_runtime::RUNTIME_OLD),1=>f.installation().join(files::release_runtime::BOOTSTRAP_OLD),2=>f.installation().join("release-mutation.intent.json"),_=>f.path().join(crate::proxy::service_launchd::RELEASE_MUTATION)};
        retire_replace(&path);let inode=fs::metadata(&path).unwrap().ino();let bytes=fs::read(&path).unwrap();assert!(proof.check(&i,&||Ok(())).is_err());assert!(proof.facts(&i,&||Ok(())).is_err());assert!(proof.close(&i,&||Ok(())).is_err());assert_eq!(parent_jobs_fds(&f),fds);assert_eq!(fs::metadata(&path).unwrap().ino(),inode);assert_eq!(fs::read(path).unwrap(),bytes);i.finish().unwrap();
    }
}
#[test]#[ignore="isolated loss of administrative role cannot be undone by restoring a flag"]
fn macos_recovery_runtime_root_role_change_never_rearms_a_captured_scope(){
    for withdrawn in [false,true]{let(f,mut i)=recovery_runtime_fixture();let fds=parent_jobs_fds(&f);let proof=runtime::RecoveryRuntime::capture(&i,&||Ok(())).unwrap();if withdrawn{i.withdrawn=true;}else{i.recovery=false;}
        assert!(proof.check(&i,&||Ok(())).is_err());i.recovery=true;i.withdrawn=false;assert!(proof.facts(&i,&||Ok(())).is_err());assert!(proof.close(&i,&||Ok(())).is_err());assert_eq!(parent_jobs_fds(&f),fds);i.finish().unwrap();}
}
#[test]#[ignore="isolated guard loss closes all private descriptions and stays failed"]
fn macos_recovery_runtime_root_guard_loss_cannot_be_retried(){
    let(f,i)=recovery_runtime_fixture();let fds=parent_jobs_fds(&f);let proof=runtime::RecoveryRuntime::capture(&i,&||Ok(())).unwrap();assert!(proof.check(&i,&||Err(refused())).is_err());assert!(proof.check(&i,&||Ok(())).is_err());assert!(proof.close(&i,&||Ok(())).is_err());assert_eq!(parent_jobs_fds(&f),fds);i.finish().unwrap();
}
#[test]#[ignore="isolated fresh recovery context keeps its one original budget through close"]
fn macos_recovery_runtime_root_original_deadline_stays_expired(){
    let f=recovery_runtime_applied();let i=recovery_runtime_load(&f,BootstrapBudget::capture(std::time::Duration::from_secs(4)).unwrap()).unwrap();let fds=parent_jobs_fds(&f);let proof=runtime::RecoveryRuntime::capture(&i,&||Ok(())).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(4100));assert!(proof.check(&i,&||Ok(())).is_err());assert!(proof.close(&i,&||Ok(())).is_err());assert_eq!(parent_jobs_fds(&f),fds);assert!(i.finish().is_err());
}
#[test]#[ignore="isolated same account and signed release in another real root cannot replace this recovery"]
fn macos_recovery_runtime_root_foreign_genuine_context_cannot_rebind(){
    let(f,i)=recovery_runtime_fixture();let(_other,j)=recovery_runtime_fixture();let fds=parent_jobs_fds(&f);let proof=runtime::RecoveryRuntime::capture(&i,&||Ok(())).unwrap();assert!(proof.check(&j,&||Ok(())).is_err());assert!(proof.check(&i,&||Ok(())).is_err());assert!(proof.close(&i,&||Ok(())).is_err());assert_eq!(parent_jobs_fds(&f),fds);i.finish().unwrap();j.finish().unwrap();
}
#[test]#[ignore="isolated real signed expiry during the post-close guard cannot report fresh recovery"]
fn macos_recovery_runtime_root_release_expiry_after_real_file_closes_is_refused(){
    let(f,i,expires)=recovery_runtime_expiring_fixture();let before=parent_jobs_fds(&f);let proof=runtime::RecoveryRuntime::capture(&i,&||Ok(())).unwrap();let delayed=Cell::new(false);
    let guard=||->Result<()>{
        if parent_jobs_fds(&f)==before{
            if !delayed.replace(true){let left=std::time::Duration::try_from(expires - milvago_browser_agent::Timestamp::now()).unwrap();assert!(left<=std::time::Duration::from_secs(6));std::thread::sleep(left+std::time::Duration::from_millis(50));}
        }else{assert!(milvago_browser_agent::Timestamp::now()<expires,"release must still be valid before the actual file closes");}Ok(())
    };
    assert!(proof.close(&i,&guard).is_err());assert!(delayed.get());assert!(milvago_browser_agent::Timestamp::now()>expires);i.operation().check().unwrap();assert_eq!(parent_jobs_fds(&f),before);i.finish().unwrap();assert!(f.path().join(crate::proxy::service_launchd::RELEASE_MUTATION).exists());
}
