// Real file producers/readers and persistent nodes; native authorities are fixtures.
fn parent_components_fixture(old:bool,short:Option<std::time::Duration>)->(Fixture,[File;2],Identity,release_parent::View,release_runtime::RuntimeSwap,release_parent::metadata::Layouts,release_parent::metadata::Components){
    let captured=std::cell::RefCell::new(None);
    let(f,locks,parent,view,swap)=parent_code_fixture_capture(short,true,|f,source,operation,observation,publication|{
        if old{
            let bytes=components::prepared_record_data(source,uuid::Uuid::new_v4(),&||Ok(())).unwrap();
            for(index,bytes)in bytes.into_iter().enumerate(){components_record(source,index==1,&bytes);}
        }
        let current=source.runtime_binding.replacement().unwrap().requests().unwrap().1;let expected=source.runtime_binding.successor_requirements(&current).unwrap();let before=parent_jobs_fds(f);
        let layouts=release_parent::metadata::capture_layouts(source,operation,&expected,observation,publication,&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap();
        let global=release_parent::metadata::capture_components(source,operation,&expected,observation,publication,&||Ok(())).unwrap();assert_eq!(parent_jobs_fds(f),before);*captured.borrow_mut()=Some((layouts,global));
    });
    let(layouts,global)=captured.into_inner().unwrap();(f,locks,parent,view,swap,layouts,global)
}
fn components_record(source:&Source,complete:bool,bytes:&[u8]){files::components::publish(source,complete,bytes,&||Ok(())).unwrap().close().unwrap();}
fn parent_components_apply(swap:&mut release_runtime::RuntimeSwap,global:bool){
    parent_layout_apply(swap);swap.prepare_job_metadata(&||Ok(()),&||Ok(())).unwrap();swap.apply_job_metadata(&||Ok(()),&||Ok(())).unwrap();
    if global{swap.prepare_component_metadata(&||Ok(()),&||Ok(())).unwrap();swap.apply_component_metadata(&||Ok(()),&||Ok(())).unwrap();}
}
fn parent_components_proofs<'a>(f:&Fixture,parent:&'a Identity,view:&release_parent::View,layouts:&mut release_parent::metadata::Layouts)->(ParentCodeControl,release_parent::code::Retained<'a,ParentCodeObservation>,release_parent::metadata::Jobs<'a>){
    let ctl=ParentCodeControl::default();let mut code=release_parent::code::Retained::open(view,parent,|_|Ok(ParentCodeObservation::open(f,ctl.clone())),&||Ok(())).unwrap();
    layouts.observe(parent,view,&mut code,&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap();
    let jobs=release_parent::metadata::observe_jobs(view,parent,&mut code,&||Ok(())).unwrap();(ctl,code,jobs)
}
#[test]#[ignore="isolated actual parent global completion binds all real files and original optional coordinator records"]
fn macos_parent_components_root_real_records_and_checked_closes(){
    for old in [false,true]{
        let(f,locks,parent,view,mut swap,mut layouts,mut global)=parent_components_fixture(old,None);parent_components_apply(&mut swap,true);
        let(ctl,mut code,jobs)=parent_components_proofs(&f,&parent,&view,&mut layouts);let before=parent_jobs_fds(&f);
        global.observe(&parent,&view,&mut code,&jobs,&layouts,&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap();let held=parent_jobs_fds(&f);assert!(held.len()>before.len());
        let witness=global.witness(&parent,&view,&code,&jobs,&layouts,&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap();assert_ne!(witness,[0;32]);assert_eq!(witness,global.witness(&parent,&view,&code,&jobs,&layouts,&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap());assert_eq!(parent_jobs_fds(&f),held);
        global.close(&parent,&view,&code,&jobs,&layouts,&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap();assert_eq!(parent_jobs_fds(&f),before);
        jobs.close(&view,&||Ok(())).unwrap();layouts.close(&parent,&view,&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap();code.close(&view,&||Ok(())).unwrap();parent_code_closed(&ctl);parent_code_close(locks,parent,view,swap);
    }
}
#[test]#[ignore="isolated old or interrupted global metadata cannot be accepted or retried"]
fn macos_parent_components_root_old_and_partial_records_are_terminal(){
    for partial in [false,true]{
        let(f,locks,parent,view,mut swap,mut layouts,mut global)=parent_components_fixture(true,None);parent_components_apply(&mut swap,false);let(ctl,mut code,jobs)=parent_components_proofs(&f,&parent,&view,&mut layouts);
        if partial{swap.prepare_component_metadata(&||Ok(()),&||Ok(())).unwrap();let fired=Cell::new(false);let stop=||{if f.installation().join(".release-components-intent.original").exists()&&!f.installation().join(".release-components-complete.original").exists(){fired.set(true);Err(refused())}else{Ok(())}};assert!(swap.apply_component_metadata(&stop,&||Ok(())).is_err());assert!(fired.get());}
        let before=parent_jobs_fds(&f);assert!(global.observe(&parent,&view,&mut code,&jobs,&layouts,&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());assert!(global.observe(&parent,&view,&mut code,&jobs,&layouts,&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());assert!(global.close(&parent,&view,&code,&jobs,&layouts,&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());assert_eq!(parent_jobs_fds(&f),before);
        jobs.close(&view,&||Ok(())).unwrap();layouts.close(&parent,&view,&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap();code.close(&view,&||Ok(())).unwrap();parent_code_closed(&ctl);parent_code_close(locks,parent,view,swap);
    }
}
#[test]#[ignore="isolated same bytes on a foreign coordinator, component or publication node are never adopted"]
fn macos_parent_components_root_foreign_nodes_are_refused(){
    for role in 0..5{
        let(f,locks,parent,view,mut swap,mut layouts,mut global)=parent_components_fixture(true,None);parent_components_apply(&mut swap,true);let(ctl,mut code,jobs)=parent_components_proofs(&f,&parent,&view,&mut layouts);let before=parent_jobs_fds(&f);
        global.observe(&parent,&view,&mut code,&jobs,&layouts,&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap();
        let path=match role{0=>f.installation().join(files::components::COMPLETE),1=>f.installation().join("service-binaries.intent.json"),2=>f.path().join("application-runtime.expected"),3=>jobs_output(&f).join("publication.json"),_=>f.installation().join(".release-components-complete.original")};retire_replace(&path);let node=fs::metadata(&path).unwrap().ino();
        assert!(global.check(&parent,&view,&code,&jobs,&layouts,&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());assert!(global.witness(&parent,&view,&code,&jobs,&layouts,&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());assert!(global.close(&parent,&view,&code,&jobs,&layouts,&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());assert_eq!(parent_jobs_fds(&f),before);assert_eq!(fs::metadata(path).unwrap().ino(),node);
        // A dependent proof may be poisoned too; every close must still run.
        let _=jobs.close(&view,&||Ok(()));let _=layouts.close(&parent,&view,&|uid|Ok(review_identity(uid)),&||Ok(()));let _=code.close(&view,&||Ok(()));parent_code_closed(&ctl);assert!(swap.close().is_err());view.close().unwrap();parent.finish().unwrap();for lock in locks{files::close(lock).unwrap();}
    }
}
#[test]#[ignore="isolated false hashes, PNG, symlink and FIFO metadata refuse without repair or blocking"]
fn macos_parent_components_root_hostile_metadata_is_preserved(){
    for kind in 0..4{
        let(f,locks,parent,view,mut swap,mut layouts,mut global)=parent_components_fixture(false,None);parent_components_apply(&mut swap,true);let(ctl,mut code,jobs)=parent_components_proofs(&f,&parent,&view,&mut layouts);let path=f.installation().join(files::components::COMPLETE);
        if kind==0{let mut value:serde_json::Value=serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();value["files"][0]["sha256"]="0".repeat(64).into();fs::write(&path,serde_json::to_vec(&value).unwrap()).unwrap();}else if kind==1{fs::write(&path,b"\x89PNG\r\n").unwrap();}else{fs::remove_file(&path).unwrap();if kind==2{symlink("missing",&path).unwrap();}else{let name=std::ffi::CString::new(path.to_str().unwrap()).unwrap();assert_eq!(unsafe{libc::mkfifo(name.as_ptr(),0o600)},0);}}
        let before=parent_jobs_fds(&f);let node=fs::symlink_metadata(&path).unwrap();assert!(global.observe(&parent,&view,&mut code,&jobs,&layouts,&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());assert!(global.close(&parent,&view,&code,&jobs,&layouts,&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());assert_eq!(parent_jobs_fds(&f),before);let after=fs::symlink_metadata(&path).unwrap();assert_eq!((after.ino(),after.mode(),after.len()),(node.ino(),node.mode(),node.len()));
        jobs.close(&view,&||Ok(())).unwrap();layouts.close(&parent,&view,&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap();code.close(&view,&||Ok(())).unwrap();parent_code_closed(&ctl);assert!(swap.close().is_err());view.close().unwrap();parent.finish().unwrap();for lock in locks{files::close(lock).unwrap();}
    }
}
#[test]#[ignore="isolated restored callbacks cannot erase a parent component proof failure"]
fn macos_parent_components_root_guard_failure_cannot_retry(){
    let(f,locks,parent,view,mut swap,mut layouts,mut global)=parent_components_fixture(false,None);parent_components_apply(&mut swap,true);let(ctl,mut code,jobs)=parent_components_proofs(&f,&parent,&view,&mut layouts);let before=parent_jobs_fds(&f);
    global.observe(&parent,&view,&mut code,&jobs,&layouts,&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap();assert!(global.check(&parent,&view,&code,&jobs,&layouts,&|uid|Ok(review_identity(uid)),&||Err(refused())).is_err());assert!(global.check(&parent,&view,&code,&jobs,&layouts,&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());assert!(global.close(&parent,&view,&code,&jobs,&layouts,&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());assert_eq!(parent_jobs_fds(&f),before);
    jobs.close(&view,&||Ok(())).unwrap();layouts.close(&parent,&view,&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap();code.close(&view,&||Ok(())).unwrap();parent_code_closed(&ctl);parent_code_close(locks,parent,view,swap);
}
#[test]#[ignore="isolated actual metadata alone cannot substitute for an unobserved delegated layout proof"]
fn macos_parent_components_root_requires_actual_dependencies(){
    let(f,locks,parent,view,mut swap,mut layouts,mut global)=parent_components_fixture(false,None);parent_components_apply(&mut swap,true);let ctl=ParentCodeControl::default();let mut code=release_parent::code::Retained::open(&view,&parent,|_|Ok(ParentCodeObservation::open(&f,ctl.clone())),&||Ok(())).unwrap();let jobs=release_parent::metadata::observe_jobs(&view,&parent,&mut code,&||Ok(())).unwrap();let before=parent_jobs_fds(&f);
    assert!(global.observe(&parent,&view,&mut code,&jobs,&layouts,&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());layouts.observe(&parent,&view,&mut code,&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap();assert!(global.observe(&parent,&view,&mut code,&jobs,&layouts,&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());assert!(global.close(&parent,&view,&code,&jobs,&layouts,&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());assert_eq!(parent_jobs_fds(&f),before);
    jobs.close(&view,&||Ok(())).unwrap();layouts.close(&parent,&view,&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap();code.close(&view,&||Ok(())).unwrap();parent_code_closed(&ctl);parent_code_close(locks,parent,view,swap);
}
#[test]#[ignore="isolated original observation expiry survives capture, checks and final descriptor closes"]
fn macos_parent_components_root_original_expiry_is_terminal(){
    let(f,locks,parent,view,mut swap,mut layouts,mut global)=parent_components_fixture(false,Some(std::time::Duration::from_secs(8)));parent_components_apply(&mut swap,true);let(ctl,mut code,jobs)=parent_components_proofs(&f,&parent,&view,&mut layouts);let before=parent_jobs_fds(&f);global.observe(&parent,&view,&mut code,&jobs,&layouts,&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(8100));assert!(global.check(&parent,&view,&code,&jobs,&layouts,&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());assert!(global.close(&parent,&view,&code,&jobs,&layouts,&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());assert_eq!(parent_jobs_fds(&f),before);
    assert!(jobs.close(&view,&||Ok(())).is_err());assert!(layouts.close(&parent,&view,&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());assert!(code.close(&view,&||Ok(())).is_err());parent_code_closed(&ctl);swap.close().unwrap();assert!(view.close().is_err());parent.finish().unwrap();for lock in locks{files::close(lock).unwrap();}
}
#[test]#[ignore="isolated another genuine parent view cannot replace the captured original context"]
fn macos_parent_components_root_foreign_scope_cannot_rebind(){
    let(f,locks,parent,view,mut swap,mut layouts,mut global)=parent_components_fixture(false,None);parent_components_apply(&mut swap,true);let(ctl,mut code,jobs)=parent_components_proofs(&f,&parent,&view,&mut layouts);let before=parent_jobs_fds(&f);global.observe(&parent,&view,&mut code,&jobs,&layouts,&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap();
    let(_other,other_locks,other_parent,other_view,other_swap)=parent_code_fixture(None);assert!(global.check(&other_parent,&other_view,&code,&jobs,&layouts,&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());assert!(global.close(&parent,&view,&code,&jobs,&layouts,&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());assert_eq!(parent_jobs_fds(&f),before);
    jobs.close(&view,&||Ok(())).unwrap();layouts.close(&parent,&view,&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap();code.close(&view,&||Ok(())).unwrap();parent_code_closed(&ctl);parent_code_close(other_locks,other_parent,other_view,other_swap);parent_code_close(locks,parent,view,swap);
}
