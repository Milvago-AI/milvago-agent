// Real job producers/readers and file descriptions; Apple signing observations
// are substituted and no fixture program or launchd job is executed.
fn parent_jobs_apply(swap:&mut release_runtime::RuntimeSwap){
    release_metadata_prepare_layouts(swap).unwrap();release_metadata_apply_layouts(swap).unwrap();
    swap.prepare_job_metadata(&||Ok(()),&||Ok(())).unwrap();swap.apply_job_metadata(&||Ok(()),&||Ok(())).unwrap();
}
fn parent_jobs_fds(f:&Fixture)->std::collections::BTreeSet<i32>{
    fs::read_dir("/proc/self/fd").unwrap().filter_map(|e|{
        let e=e.ok()?;let fd=e.file_name().to_str()?.parse().ok()?;let path=fs::read_link(e.path()).ok()?;
        path.starts_with(f.path()).then_some(fd)
    }).collect()
}
#[test]#[ignore="isolated genuinely future signed data derives jobs while ordinary binding and bundle admissions stay current"]
fn macos_parent_metadata_root_future_job_data_never_becomes_current(){
    let(f,_)=parent_retirement_fixture();let source=f.source().unwrap();let admission=release_transition::Admission::open(&source).unwrap();
    let(_,expected)=admission.parent_requirements(&source).unwrap();let future=expected.prospective().unwrap();let version=future.version_for(future.bytes()).unwrap();assert_ne!(version,env!("CARGO_PKG_VERSION"));
    let pins=crate::proxy::runtime::prospective_client_bytes(expected.runtime(),&future).unwrap();let(team,_,_)=pins.agent().worker_parts();
    let actual=crate::proxy::service_jobs::Bundle::prospective(&future,source.account.uid,source.account.gid).unwrap();
    let ordinary=crate::proxy::service_jobs::Bundle::new(pins.digest(),team,source.account.uid,source.account.gid).unwrap();assert_ne!(actual.context(),ordinary.context());assert_ne!(actual.commitment(),ordinary.commitment());
    assert!(crate::proxy::runtime::bound_client_bytes(expected.runtime(),&source.runtime_binding.retained()).is_err());
    assert!(runtime::Binding::load(&source.installation,expected.runtime(),source.account,&source.machine).is_err());
    source.check().unwrap();admission.close().unwrap();source.finish().unwrap();
}
#[test]#[ignore="isolated prospective data accepts only the exact signed runtime document and original service UID"]
fn macos_parent_metadata_root_foreign_documents_and_uid_are_refused(){
    let(f,_)=parent_retirement_fixture();let source=f.source().unwrap();let admission=release_transition::Admission::open(&source).unwrap();let(_,expected)=admission.parent_requirements(&source).unwrap();let future=expected.prospective().unwrap();
    let mut changed:serde_json::Value=serde_json::from_slice(expected.runtime()).unwrap();changed["release"]="9.99.9".into();
    for bytes in [Vec::new(),b"\x89PNG\r\n".to_vec(),source.runtime_record.bytes().to_vec(),serde_json::to_vec(&changed).unwrap()]{
        assert!(future.version_for(&bytes).is_err());assert!(crate::proxy::runtime::prospective_client_bytes(&bytes,&future).is_err());
    }
    for(uid,gid)in [(0,source.account.gid),(source.account.uid+1,source.account.gid),(source.account.uid,0)]{assert!(crate::proxy::service_jobs::Bundle::prospective(&future,uid,gid).is_err());}
    source.check().unwrap();admission.close().unwrap();source.finish().unwrap();
}
#[test]#[ignore="isolated parent retains actual freshly published jobs and source intent with checked descriptor close"]
fn macos_parent_metadata_root_real_jobs_match_future_signed_expectations(){
    let(f,locks,parent,view,mut swap)=parent_code_fixture_metadata(None,true);let ctl=ParentCodeControl::default();
    let mut code=release_parent::code::Retained::open(&view,&parent,|_|Ok(ParentCodeObservation::open(&f,ctl.clone())),&||Ok(())).unwrap();parent_jobs_apply(&mut swap);let before=parent_jobs_fds(&f);
    let jobs=release_parent::metadata::observe_jobs(&view,&parent,&mut code,&||Ok(())).unwrap();let retained=parent_jobs_fds(&f);assert!(retained.len()>before.len());
    let witness=jobs.witness(&view,&||Ok(())).unwrap();assert_ne!(witness,[0;32]);assert_eq!(jobs.witness(&view,&||Ok(())).unwrap(),witness);jobs.check(&view,&||Ok(())).unwrap();
    jobs.close(&view,&||Ok(())).unwrap();assert_eq!(parent_jobs_fds(&f),before);code.close(&view,&||Ok(())).unwrap();parent_code_closed(&ctl);parent_code_close(locks,parent,view,swap);
}
#[test]#[ignore="isolated previous job metadata cannot stand for the successor and a failed capture cannot be retried"]
fn macos_parent_metadata_root_old_jobs_and_reopen_are_refused(){
    let(f,locks,parent,view,mut swap)=parent_code_fixture_metadata(None,true);let ctl=ParentCodeControl::default();let mut code=release_parent::code::Retained::open(&view,&parent,|_|Ok(ParentCodeObservation::open(&f,ctl.clone())),&||Ok(())).unwrap();let before=parent_jobs_fds(&f);
    assert!(release_parent::metadata::observe_jobs(&view,&parent,&mut code,&||Ok(())).is_err());assert_eq!(parent_jobs_fds(&f),before);
    parent_jobs_apply(&mut swap);assert!(release_parent::metadata::observe_jobs(&view,&parent,&mut code,&||Ok(())).is_err());
    code.close(&view,&||Ok(())).unwrap();parent_code_closed(&ctl);parent_code_close(locks,parent,view,swap);
}
#[test]#[ignore="isolated PNG, extra entry and FIFO job metadata are refused untouched without blocking or repair"]
fn macos_parent_metadata_root_hostile_job_tree_is_not_repaired(){
    for kind in 0..3{
        let(f,locks,parent,view,mut swap)=parent_code_fixture_metadata(None,true);let ctl=ParentCodeControl::default();let mut code=release_parent::code::Retained::open(&view,&parent,|_|Ok(ParentCodeObservation::open(&f,ctl.clone())),&||Ok(())).unwrap();parent_jobs_apply(&mut swap);
        let path=if kind==1{jobs_output(&f).join("foreign")}else{jobs_output(&f).join("agent.plist")};
        if kind==0{fs::write(&path,b"\x89PNG\r\n").unwrap();}else if kind==1{fs::write(&path,b"unrecognized").unwrap();}else{fs::remove_file(&path).unwrap();let name=std::ffi::CString::new(path.to_str().unwrap()).unwrap();assert_eq!(unsafe{libc::mkfifo(name.as_ptr(),0o600)},0);}
        let metadata=fs::symlink_metadata(&path).unwrap();let before=parent_jobs_fds(&f);assert!(release_parent::metadata::observe_jobs(&view,&parent,&mut code,&||Ok(())).is_err());assert_eq!(parent_jobs_fds(&f),before);
        let after=fs::symlink_metadata(&path).unwrap();assert_eq!((after.dev(),after.ino(),after.mode(),after.len()),(metadata.dev(),metadata.ino(),metadata.mode(),metadata.len()));
        code.close(&view,&||Ok(())).unwrap();parent_code_closed(&ctl);assert!(swap.close().is_err());view.close().unwrap();parent.finish().unwrap();for lock in locks{files::close(lock).unwrap();}
    }
}
#[test]#[ignore="isolated same-byte foreign job or private intent inode cannot replace an already retained parent proof"]
fn macos_parent_metadata_root_same_bytes_foreign_jobs_are_refused(){
    for intent in [false,true]{
        let(f,locks,parent,view,mut swap)=parent_code_fixture_metadata(None,true);let ctl=ParentCodeControl::default();let mut code=release_parent::code::Retained::open(&view,&parent,|_|Ok(ParentCodeObservation::open(&f,ctl.clone())),&||Ok(())).unwrap();parent_jobs_apply(&mut swap);let before=parent_jobs_fds(&f);
        let jobs=release_parent::metadata::observe_jobs(&view,&parent,&mut code,&||Ok(())).unwrap();retire_replace(&if intent{jobs_intent(&f)}else{jobs_output(&f).join("agent.plist")});assert!(jobs.check(&view,&||Ok(())).is_err());assert!(jobs.witness(&view,&||Ok(())).is_err());assert!(jobs.close(&view,&||Ok(())).is_err());assert_eq!(parent_jobs_fds(&f),before);
        code.close(&view,&||Ok(())).unwrap();parent_code_closed(&ctl);assert!(swap.close().is_err());view.close().unwrap();parent.finish().unwrap();for lock in locks{files::close(lock).unwrap();}
    }
}
#[test]#[ignore="isolated malformed publication, wrong persistent node and source intent never become parent evidence"]
fn macos_parent_metadata_root_false_receipts_and_source_are_refused(){
    for mode in 0..3{
        let(f,locks,parent,view,mut swap)=parent_code_fixture_metadata(None,true);let ctl=ParentCodeControl::default();let mut code=release_parent::code::Retained::open(&view,&parent,|_|Ok(ParentCodeObservation::open(&f,ctl.clone())),&||Ok(())).unwrap();parent_jobs_apply(&mut swap);
        let path=if mode==2{jobs_intent(&f)}else{jobs_output(&f).join("publication.json")};
        if mode==0{fs::write(&path,b"\x89PNG\r\n").unwrap();}else{let mut value:serde_json::Value=serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();if mode==1{value["node"]["inode"]=serde_json::json!(u64::MAX);}else{value["source"]=serde_json::to_value([91u8;32]).unwrap();}fs::write(&path,serde_json::to_vec(&value).unwrap()).unwrap();}
        let before=fs::read(&path).unwrap();let fds=parent_jobs_fds(&f);assert!(release_parent::metadata::observe_jobs(&view,&parent,&mut code,&||Ok(())).is_err());assert_eq!(fs::read(path).unwrap(),before);assert_eq!(parent_jobs_fds(&f),fds);
        code.close(&view,&||Ok(())).unwrap();parent_code_closed(&ctl);assert!(swap.close().is_err());view.close().unwrap();parent.finish().unwrap();for lock in locks{files::close(lock).unwrap();}
    }
}
#[test]#[ignore="isolated original guard failure remains terminal even when the callback recovers"]
fn macos_parent_metadata_root_guard_failure_cannot_be_erased(){
    let(f,locks,parent,view,mut swap)=parent_code_fixture_metadata(None,true);let ctl=ParentCodeControl::default();let mut code=release_parent::code::Retained::open(&view,&parent,|_|Ok(ParentCodeObservation::open(&f,ctl.clone())),&||Ok(())).unwrap();parent_jobs_apply(&mut swap);let before=parent_jobs_fds(&f);
    let jobs=release_parent::metadata::observe_jobs(&view,&parent,&mut code,&||Ok(())).unwrap();assert!(jobs.check(&view,&||Err(refused())).is_err());assert!(jobs.check(&view,&||Ok(())).is_err());assert!(jobs.close(&view,&||Ok(())).is_err());assert_eq!(parent_jobs_fds(&f),before);
    code.close(&view,&||Ok(())).unwrap();parent_code_closed(&ctl);parent_code_close(locks,parent,view,swap);
}
#[test]#[ignore="isolated foreign parent scope cannot rebind a retained job proof or refresh its original budgets"]
fn macos_parent_metadata_root_foreign_view_is_terminal(){
    let(f,locks,parent,view,mut swap)=parent_code_fixture_metadata(None,true);let ctl=ParentCodeControl::default();let mut code=release_parent::code::Retained::open(&view,&parent,|_|Ok(ParentCodeObservation::open(&f,ctl.clone())),&||Ok(())).unwrap();parent_jobs_apply(&mut swap);
    let jobs=release_parent::metadata::observe_jobs(&view,&parent,&mut code,&||Ok(())).unwrap();let(_other,other_locks,other_parent,other_view,other_swap)=parent_code_fixture(None);
    assert!(jobs.check(&other_view,&||Ok(())).is_err());assert!(jobs.check(&view,&||Ok(())).is_err());assert!(jobs.close(&view,&||Ok(())).is_err());
    code.close(&view,&||Ok(())).unwrap();parent_code_closed(&ctl);parent_code_close(other_locks,other_parent,other_view,other_swap);parent_code_close(locks,parent,view,swap);
}
#[test]#[ignore="isolated original observation expiry still rejects a valid retained job tree and closes all proof handles"]
fn macos_parent_metadata_root_original_expiry_is_not_renewed(){
    let(f,locks,parent,view,mut swap)=parent_code_fixture_metadata(Some(std::time::Duration::from_secs(8)),true);let ctl=ParentCodeControl::default();let mut code=release_parent::code::Retained::open(&view,&parent,|_|Ok(ParentCodeObservation::open(&f,ctl.clone())),&||Ok(())).unwrap();parent_jobs_apply(&mut swap);let before=parent_jobs_fds(&f);
    let jobs=release_parent::metadata::observe_jobs(&view,&parent,&mut code,&||Ok(())).unwrap();std::thread::sleep(std::time::Duration::from_millis(8100));assert!(jobs.witness(&view,&||Ok(())).is_err());assert!(jobs.close(&view,&||Ok(())).is_err());assert_eq!(parent_jobs_fds(&f),before);
    assert!(code.close(&view,&||Ok(())).is_err());parent_code_closed(&ctl);swap.close().unwrap();assert!(view.close().is_err());parent.finish().unwrap();for lock in locks{files::close(lock).unwrap();}
}
#[test]#[ignore="isolated late same-byte runtime/bootstrap locator replacement is refused even after Applied was observed"]
fn macos_parent_metadata_root_applied_runtime_names_remain_exact(){
    for role in 0..4{
        let(f,locks,parent,view,mut swap)=parent_code_fixture_metadata(None,true);let ctl=ParentCodeControl::default();let mut code=release_parent::code::Retained::open(&view,&parent,|_|Ok(ParentCodeObservation::open(&f,ctl.clone())),&||Ok(())).unwrap();parent_jobs_apply(&mut swap);let before=parent_jobs_fds(&f);
        let jobs=release_parent::metadata::observe_jobs(&view,&parent,&mut code,&||Ok(())).unwrap();
        let path=match role{0=>f.path().join("runtime.json"),1=>f.installation().join("runtime-bootstrap.json"),2=>f.path().join(files::release_runtime::RUNTIME_OLD),_=>f.installation().join(files::release_runtime::BOOTSTRAP_OLD)};retire_replace(&path);
        view.check(&parent).unwrap();assert!(view.check_applied(&parent).is_err());assert!(code.revalidate(&view,&||Ok(())).is_err());assert!(jobs.witness(&view,&||Ok(())).is_err());assert!(jobs.close(&view,&||Ok(())).is_err());assert_eq!(parent_jobs_fds(&f),before);
        assert!(code.close(&view,&||Ok(())).is_err());parent_code_closed(&ctl);assert!(swap.close().is_err());view.close().unwrap();parent.finish().unwrap();for lock in locks{files::close(lock).unwrap();}
    }
}
#[test]#[ignore="isolated final code close cannot hide a runtime locator change after its first check"]
fn macos_parent_metadata_root_final_code_close_rechecks_names(){
    let(f,locks,parent,view,mut swap)=parent_code_fixture_metadata(None,true);let ctl=ParentCodeControl::default();let mut code=release_parent::code::Retained::open(&view,&parent,|_|Ok(ParentCodeObservation::open(&f,ctl.clone())),&||Ok(())).unwrap();parent_jobs_apply(&mut swap);
    let jobs=release_parent::metadata::observe_jobs(&view,&parent,&mut code,&||Ok(())).unwrap();jobs.close(&view,&||Ok(())).unwrap();
    *ctl.replace_on_close.borrow_mut()=Some(f.path().join("runtime.json"));assert!(code.close(&view,&||Ok(())).is_err());parent_code_closed(&ctl);view.check(&parent).unwrap();assert!(view.check_applied(&parent).is_err());
    assert!(swap.close().is_err());view.close().unwrap();parent.finish().unwrap();for lock in locks{files::close(lock).unwrap();}
}
