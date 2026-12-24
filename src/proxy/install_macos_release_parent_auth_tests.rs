// Real signed pair and protected objects; native code inspection is substituted.
fn parent_auth_fixture(short:Option<std::time::Duration>)->(Fixture,[File;2],Identity,release_parent::View,release_runtime::RuntimeSwap,uuid::Uuid,([u8;32],[u8;32])){
    let(f,locks,parent,mut view,mut swap)=parent_view_fixture_with_budget(short);view.observe_prepared(&parent).unwrap();swap.apply(&||view.check(&parent),&||Ok(())).unwrap();view.observe_applied(&parent).unwrap();
    let v:serde_json::Value=serde_json::from_slice(&fs::read(f.path().join(crate::proxy::service_launchd::RELEASE_MUTATION)).unwrap()).unwrap();let operation=serde_json::from_value(v["operation"].clone()).unwrap();let r=parent.runtime_binding.replacement().unwrap();let pair=(r.previous(),r.commitment());(f,locks,parent,view,swap,operation,pair)
}
fn parent_auth_paths(f:&Fixture)->[std::path::PathBuf;7]{[f.installation().join(files::release_runtime::BOOTSTRAP_OLD),f.installation().join("runtime-bootstrap.json"),f.path().join(files::release_runtime::RUNTIME_OLD),f.path().join("runtime.json"),f.installation().join("release-mutation.intent.json"),f.path().join(crate::proxy::service_launchd::RELEASE_MUTATION),f.installation().join(release_origin::NAME)]}
fn parent_auth_poison_close(locks:[File;2],parent:Identity,view:release_parent::View,swap:release_runtime::RuntimeSwap){let _=swap.close();let _=view.close();let _=parent.finish();for lock in locks{files::close(lock).unwrap();}}
#[test]#[ignore="isolated actual applied pair selects only its signed historical policy and closes private descriptions"]
fn macos_parent_auth_root_actual_pair_and_old_peer_policy(){
    let(f,locks,parent,view,swap,op,pair)=parent_auth_fixture(None);let before=parent_jobs_fds(&f);let guard=||view.check_applied(&parent);let value=runtime::AppliedReadParent::capture(&parent.public,&parent.installation,op,pair,&guard).unwrap();assert!(parent_jobs_fds(&f).len()>before.len());let expected=parent.runtime_binding.lifecycle_peers().unwrap();let called=Cell::new(0);
    value.fixture_inspect(&parent.public,&parent.installation,op,pair,&|policy|{called.set(called.get()+1);assert_eq!(policy.worker_parts(),expected.agent().worker_parts());Ok(())},&guard).unwrap();assert_eq!(called.get(),1);value.check(&parent.public,&parent.installation,op,pair,&guard).unwrap();
    let old=parent.public.record_exact(files::release_runtime::RUNTIME_OLD,16384,0o644).unwrap();assert_eq!(files::release_runtime::original_witness(&old).unwrap(),parent.runtime_record.witness());old.close().unwrap();let old=parent.installation.record_exact(files::release_runtime::BOOTSTRAP_OLD,16384,0o600).unwrap();assert_eq!(files::release_runtime::original_witness(&old).unwrap(),parent.runtime_binding.intent_witness());old.close().unwrap();
    value.close(&parent.public,&parent.installation,op,pair,&guard).unwrap();assert_eq!(parent_jobs_fds(&f),before);parent_code_close(locks,parent,view,swap);
}
#[test]#[ignore="isolated prepared and restored pairs cannot authenticate the applied parent-read purpose"]
fn macos_parent_auth_root_requires_actual_applied_names(){
    let(f,locks,parent,mut view,mut swap)=parent_view_fixture();let v:serde_json::Value=serde_json::from_slice(&fs::read(f.path().join(crate::proxy::service_launchd::RELEASE_MUTATION)).unwrap()).unwrap();let op=serde_json::from_value(v["operation"].clone()).unwrap();let r=parent.runtime_binding.replacement().unwrap();let pair=(r.previous(),r.commitment());let before=parent_jobs_fds(&f);
    assert!(runtime::AppliedReadParent::capture(&parent.public,&parent.installation,op,pair,&||Ok(())).is_err());assert_eq!(parent_jobs_fds(&f),before);view.observe_prepared(&parent).unwrap();swap.apply(&||view.check(&parent),&||Ok(())).unwrap();view.observe_applied(&parent).unwrap();swap.rollback(&||view.check(&parent),&||Ok(())).unwrap();view.observe_restored(&parent).unwrap();assert!(runtime::AppliedReadParent::capture(&parent.public,&parent.installation,op,pair,&||Ok(())).is_err());parent_view_close(locks,parent,view,swap);
}
#[test]#[ignore="isolated malformed signed/bootstrap/runtime/origin/mutation records refuse without repair"]
fn macos_parent_auth_root_hostile_records_refuse_without_repair(){
    for role in 0..7{let(f,locks,parent,view,swap,op,pair)=parent_auth_fixture(None);let path=parent_auth_paths(&f)[role].clone();fs::write(&path,b"\x89PNG\r\n").unwrap();let node=fs::metadata(&path).unwrap().ino();let before=parent_jobs_fds(&f);
        assert!(runtime::AppliedReadParent::capture(&parent.public,&parent.installation,op,pair,&||Ok(())).is_err());assert_eq!(parent_jobs_fds(&f),before);assert_eq!(fs::metadata(&path).unwrap().ino(),node);assert_eq!(fs::read(&path).unwrap(),b"\x89PNG\r\n");parent_auth_poison_close(locks,parent,view,swap);
    }
}
#[test]#[ignore="isolated equal-byte foreign nodes for each fixed pair record cannot be adopted"]
fn macos_parent_auth_root_foreign_record_nodes_are_terminal(){
    for role in 0..7{let(f,locks,parent,view,swap,op,pair)=parent_auth_fixture(None);let before=parent_jobs_fds(&f);let value=runtime::AppliedReadParent::capture(&parent.public,&parent.installation,op,pair,&||Ok(())).unwrap();let path=parent_auth_paths(&f)[role].clone();retire_replace(&path);let node=fs::metadata(&path).unwrap().ino();
        assert!(value.check(&parent.public,&parent.installation,op,pair,&||Ok(())).is_err());let called=Cell::new(false);assert!(value.fixture_inspect(&parent.public,&parent.installation,op,pair,&|_|{called.set(true);Ok(())},&||Ok(())).is_err());assert!(!called.get());assert!(value.close(&parent.public,&parent.installation,op,pair,&||Ok(())).is_err());assert_eq!(parent_jobs_fds(&f),before);assert_eq!(fs::metadata(path).unwrap().ino(),node);parent_auth_poison_close(locks,parent,view,swap);
    }
}
#[test]#[ignore="isolated operation, release pair and exact account/bootstrap data remain bound"]
fn macos_parent_auth_root_foreign_context_and_account_are_refused(){
    for role in 0..4{let(f,locks,parent,view,swap,op,pair)=parent_auth_fixture(None);let mut wanted_op=op;let mut wanted=pair;
        match role{0=>wanted_op=uuid::Uuid::new_v4(),1=>wanted.0[0]^=1,2=>wanted.1[0]^=1,_=>{let path=f.installation().join("runtime-bootstrap.json");let mut v:serde_json::Value=serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();v["account"]["uid"]=1.into();fs::write(path,serde_json::to_vec(&v).unwrap()).unwrap();}}
        let before=parent_jobs_fds(&f);assert!(runtime::AppliedReadParent::capture(&parent.public,&parent.installation,wanted_op,wanted,&||Ok(())).is_err());assert_eq!(parent_jobs_fds(&f),before);if role==3{parent_auth_poison_close(locks,parent,view,swap);}else{parent_code_close(locks,parent,view,swap);}
    }
}
#[test]#[ignore="isolated failed peer inspection or restored callback cannot rearm the proof"]
fn macos_parent_auth_root_inspector_and_guard_losses_are_terminal(){
    for guard_failure in [false,true]{let(f,locks,parent,view,swap,op,pair)=parent_auth_fixture(None);let before=parent_jobs_fds(&f);let value=runtime::AppliedReadParent::capture(&parent.public,&parent.installation,op,pair,&||Ok(())).unwrap();
        if guard_failure{assert!(value.check(&parent.public,&parent.installation,op,pair,&||Err(refused())).is_err());}else{assert!(value.fixture_inspect(&parent.public,&parent.installation,op,pair,&|_|Err(refused()),&||Ok(())).is_err());}
        let called=Cell::new(false);assert!(value.fixture_inspect(&parent.public,&parent.installation,op,pair,&|_|{called.set(true);Ok(())},&||Ok(())).is_err());assert!(!called.get());assert!(value.close(&parent.public,&parent.installation,op,pair,&||Ok(())).is_err());assert_eq!(parent_jobs_fds(&f),before);parent_code_close(locks,parent,view,swap);
    }
}
#[test]#[ignore="isolated metadata alone and a repeated inspection cannot succeed at final close"]
fn macos_parent_auth_root_no_inspection_or_repeated_inspection_refuses(){
    for repeat in [false,true]{let(f,locks,parent,view,swap,op,pair)=parent_auth_fixture(None);let before=parent_jobs_fds(&f);let value=runtime::AppliedReadParent::capture(&parent.public,&parent.installation,op,pair,&||Ok(())).unwrap();
        if repeat{value.fixture_inspect(&parent.public,&parent.installation,op,pair,&|_|Ok(()),&||Ok(())).unwrap();let called=Cell::new(false);assert!(value.fixture_inspect(&parent.public,&parent.installation,op,pair,&|_|{called.set(true);Ok(())},&||Ok(())).is_err());assert!(!called.get());}
        assert!(value.close(&parent.public,&parent.installation,op,pair,&||Ok(())).is_err());assert_eq!(parent_jobs_fds(&f),before);let current=parent.public.record_exact("runtime.json",16384,0o644).unwrap();assert!(files::release_runtime::original_witness(&current).is_err());current.close().unwrap();parent_code_close(locks,parent,view,swap);
    }
}
#[test]#[ignore="isolated original observation expiry survives inspection and all final descriptor closes"]
fn macos_parent_auth_root_original_expiry_never_renews(){
    let(f,locks,parent,view,swap,op,pair)=parent_auth_fixture(Some(std::time::Duration::from_secs(4)));let before=parent_jobs_fds(&f);let guard=||view.check_applied(&parent);let value=runtime::AppliedReadParent::capture(&parent.public,&parent.installation,op,pair,&guard).unwrap();value.fixture_inspect(&parent.public,&parent.installation,op,pair,&|_|Ok(()),&guard).unwrap();std::thread::sleep(std::time::Duration::from_millis(4100));assert!(value.close(&parent.public,&parent.installation,op,pair,&guard).is_err());assert_eq!(parent_jobs_fds(&f),before);swap.close().unwrap();assert!(view.close().is_err());parent.finish().unwrap();for lock in locks{files::close(lock).unwrap();}
}
#[test]#[ignore="isolated another genuine protected root pair cannot replace the captured scope"]
fn macos_parent_auth_root_foreign_roots_cannot_rebind(){
    let(f,locks,parent,view,swap,op,pair)=parent_auth_fixture(None);let before=parent_jobs_fds(&f);let value=runtime::AppliedReadParent::capture(&parent.public,&parent.installation,op,pair,&||Ok(())).unwrap();let(_other,ol,oi,ov,os,_,_)=parent_auth_fixture(None);assert!(value.check(&oi.public,&oi.installation,op,pair,&||Ok(())).is_err());assert!(value.close(&parent.public,&parent.installation,op,pair,&||Ok(())).is_err());assert_eq!(parent_jobs_fds(&f),before);parent_code_close(ol,oi,ov,os);parent_code_close(locks,parent,view,swap);
}
