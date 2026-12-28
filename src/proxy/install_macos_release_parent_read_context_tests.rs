// Actual retained enrollment/TLS files and runtime moves. No native service
// result is fabricated: preparing a request remains read-only expectation data.
fn parent_context_fixture_capture(tls:bool,short:Option<std::time::Duration>,capture:impl FnOnce(&Fixture,&Source,uuid::Uuid,ObservationBudget,runtime::PublicationBudget))->(Fixture,[File;2],Identity,release_parent::View,release_runtime::RuntimeSwap){
    parent_context_fixture_configured(tls,short,false,capture)
}
fn parent_context_fixture_configured(tls:bool,short:Option<std::time::Duration>,prepared:bool,capture:impl FnOnce(&Fixture,&Source,uuid::Uuid,ObservationBudget,runtime::PublicationBudget))->(Fixture,[File;2],Identity,release_parent::View,release_runtime::RuntimeSwap){
    parent_context_fixture_preparation(tls,short,prepared,false,capture)
}
fn parent_context_fixture_preparation(tls:bool,short:Option<std::time::Duration>,prepared:bool,old_preparation:bool,capture:impl FnOnce(&Fixture,&Source,uuid::Uuid,ObservationBudget,runtime::PublicationBudget))->(Fixture,[File;2],Identity,release_parent::View,release_runtime::RuntimeSwap){
    parent_context_fixture_discovery(tls,short,prepared,old_preparation,false,None,capture)
}
fn parent_context_fixture_discovery(tls:bool,short:Option<std::time::Duration>,prepared:bool,old_preparation:bool,discovery:bool,start:Option<(usize,bool)>,capture:impl FnOnce(&Fixture,&Source,uuid::Uuid,ObservationBudget,runtime::PublicationBudget))->(Fixture,[File;2],Identity,release_parent::View,release_runtime::RuntimeSwap){
    parent_context_fixture_network(tls,short,prepared,old_preparation,discovery,start,0,false,capture)
}
fn parent_context_fixture_network(tls:bool,short:Option<std::time::Duration>,prepared:bool,old_preparation:bool,discovery:bool,start:Option<(usize,bool)>,coordinator:u8,lifecycle:bool,capture:impl FnOnce(&Fixture,&Source,uuid::Uuid,ObservationBudget,runtime::PublicationBudget))->(Fixture,[File;2],Identity,release_parent::View,release_runtime::RuntimeSwap){
    parent_context_fixture_network_budget(tls,short,prepared,old_preparation,discovery,start,coordinator,lifecycle,None,capture)
}
fn parent_context_fixture_network_budget(tls:bool,short:Option<std::time::Duration>,prepared:bool,old_preparation:bool,discovery:bool,start:Option<(usize,bool)>,coordinator:u8,lifecycle:bool,budget:Option<BootstrapBudget>,capture:impl FnOnce(&Fixture,&Source,uuid::Uuid,ObservationBudget,runtime::PublicationBudget))->(Fixture,[File;2],Identity,release_parent::View,release_runtime::RuntimeSwap){
    let held=std::cell::RefCell::new(None);
    let(f,locks,mut swap,parts,operation)=release_binary_fixture_coordinator_budget(true,true,true,true,true,tls,old_preparation,discovery,start,coordinator,budget,|f,i,op|{
        if lifecycle{let bytes=release_lifecycle_state(i,true);i.installation.create_leased("network-lifecycle.json",&bytes,0o600,&||i.check()).unwrap().close().unwrap();}
        let current=i.runtime_binding.replacement().unwrap().requests().unwrap().1;
        let locks=[i._enrollment_lock.try_clone().unwrap(),i._state_lock.try_clone().unwrap()];
        let source=match budget{Some(budget)=>successor_historical_source_budget(f,&current,&locks,budget),None=>successor_historical_source(f,&current,&locks)}.unwrap();for lock in locks{files::close(lock).unwrap();}
        let mut observation=ObservationBudget::capture(&source).unwrap();
        if let Some(limit)=short{observation.started=BootstrapBudget::from_started(Instant::now(),limit).unwrap();}
        let publication=source.runtime_binding.replacement().unwrap().budget(source.operation()).unwrap();
        let expected=source.runtime_binding.successor_requirements(&current).unwrap();
        let view=release_parent::View::capture_pair(&source,op,expected,observation,publication).unwrap();
        capture(f,&source,op,observation,publication);
        let Source{identity,policy}=source;policy.close().unwrap();*held.borrow_mut()=Some((identity,view));
    },|_,_|{let mut held=held.borrow_mut();let(i,view)=held.as_mut().unwrap();view.observe_prepared(i).unwrap();});
    let(parent,mut view)=held.into_inner().unwrap();view.observe_applied(&parent).unwrap();
    if prepared{
        release_binary_prepare(&f,&mut swap,parts,operation,&|_|Ok(()),&||view.check(&parent)).unwrap();swap.apply_binaries(&|_|Ok(()),&||view.check(&parent),&||Ok(())).unwrap();
        release_review_prepare(&f,&mut swap,parts,operation,RbCtl::default(),&|_|Ok(()),&||view.check(&parent)).unwrap();swap.apply_review(&|_|Ok(()),&||view.check(&parent),&||Ok(())).unwrap();
        release_application_prepare(&f,&mut swap,parts,operation,AbCtl::default(),&|_|Ok(()),&|e|release_application_staged(&f,e),&||view.check(&parent)).unwrap();swap.apply_application(&|_|Ok(()),&||view.check(&parent),&||Ok(())).unwrap();
        parent_jobs_apply(&mut swap);
    }
    (f,locks,parent,view,swap)
}
fn parent_context_fixture(tls:bool,short:Option<std::time::Duration>,tls_cap:Option<std::time::Duration>)->(Fixture,[File;2],Identity,release_parent::View,release_runtime::RuntimeSwap,release_parent::metadata::ReadContext,std::collections::BTreeSet<i32>){
    let held=std::cell::RefCell::new(None);
    let(f,locks,parent,view,swap)=parent_context_fixture_capture(tls,short,|f,source,op,observation,publication|{
        let current=source.runtime_binding.replacement().unwrap().requests().unwrap().1;let expected=source.runtime_binding.successor_requirements(&current).unwrap();
        let before=parent_jobs_fds(f);if let Some(cap)=tls_cap{tls_renewal::Budget::cap_next_for_test(cap);}
        let context=release_parent::metadata::capture_read_context(source,op,&expected,observation,publication,|_|Ok(if tls{vec!["a.example.com".into(),"b.example.com".into()]}else{vec![]}),&||Ok(())).unwrap();
        if tls_cap.is_some(){assert!(tls_renewal::Budget::cap_consumed_for_test());}
        let owned=parent_jobs_fds(f).difference(&before).copied().collect();*held.borrow_mut()=Some((context,owned));
    });let(context,owned)=held.into_inner().unwrap();(f,locks,parent,view,swap,context,owned)
}
fn parent_context_closed(f:&Fixture,owned:&std::collections::BTreeSet<i32>){
    assert!(!owned.is_empty());assert!(parent_jobs_fds(f).is_disjoint(owned));
    for fd in owned{assert_eq!(unsafe{libc::fcntl(*fd,libc::F_GETFD)},-1);assert_eq!(std::io::Error::last_os_error().raw_os_error(),Some(libc::EBADF));}
}
#[test]#[ignore="isolated original policy/TLS captures produce only exact future request data after real runtime rename"]
fn macos_parent_context_root_original_inputs_survive_applied_runtime(){
    for tls in [false,true]{
        let(f,locks,parent,view,swap,mut context,owned)=parent_context_fixture(tls,None,None);assert!(parent.check().is_err());assert!(f.source().is_err());
        context.check(&parent,&view,&||Ok(())).unwrap();assert!(context.request(&parent,&view,&||Ok(())).is_err());context.prepare(&parent,&view,123456789,&||Ok(())).unwrap();
        let request=context.request(&parent,&view,&||Ok(())).unwrap();let facts=request.expected();
        assert_eq!(facts.runtime,crate::proxy::service_check::public_digest(view.expected_runtime().unwrap()));assert_ne!(facts.runtime,crate::proxy::service_check::public_digest(parent.runtime_record.bytes()));
        assert_eq!(facts.anchor,crate::proxy::service_check::public_digest(&fs::read(f.private()).unwrap()));assert_eq!(facts.uid,parent.account.uid);assert_eq!(facts.tls.is_some(),tls);
        let(op,previous,current)=request.mutation_context();assert!(!op.is_nil());assert_eq!(previous,parent.runtime_binding.release_commitment());
        let next=parent.runtime_binding.replacement().unwrap().requests().unwrap().1;assert_eq!(current,parent.runtime_binding.successor_requirements(&next).unwrap().commitment());
        let parsed=crate::proxy::service_check::ParentReleaseRequest::parse(&request.bytes().unwrap()).unwrap();assert_eq!(parsed.expected(),facts);
        context.close(&parent,&view,&||Ok(())).unwrap();parent_context_closed(&f,&owned);parent_code_close(locks,parent,view,swap);
    }
}
#[test]#[ignore="isolated request preparation is single-use even when the first wire end is invalid"]
fn macos_parent_context_root_preparation_is_single_use(){
    for invalid in [false,true]{let(f,locks,parent,view,swap,mut context,owned)=parent_context_fixture(false,None,None);
        assert_eq!(context.prepare(&parent,&view,if invalid{0}else{123456789},&||Ok(())).is_ok(),!invalid);
        assert!(context.prepare(&parent,&view,123456789,&||Ok(())).is_err());assert!(context.request(&parent,&view,&||Ok(())).is_err());assert!(context.close(&parent,&view,&||Ok(())).is_err());parent_context_closed(&f,&owned);parent_code_close(locks,parent,view,swap);
    }
}
#[test]#[ignore="isolated restored guards cannot erase failure and every retained descriptor still closes"]
fn macos_parent_context_root_guard_failure_is_sticky(){
    let(f,locks,parent,view,swap,context,owned)=parent_context_fixture(true,None,None);
    assert!(context.check(&parent,&view,&||Err(refused())).is_err());assert!(context.check(&parent,&view,&||Ok(())).is_err());assert!(context.close(&parent,&view,&||Ok(())).is_err());parent_context_closed(&f,&owned);parent_code_close(locks,parent,view,swap);
}
#[test]#[ignore="isolated a genuine foreign parent cannot replace the original root/account/operation context"]
fn macos_parent_context_root_foreign_scope_is_terminal(){
    let(f,locks,parent,view,swap,context,owned)=parent_context_fixture(false,None,None);let(_other,other_locks,other_parent,other_view,other_swap)=parent_code_fixture(None);
    assert!(context.check(&other_parent,&other_view,&||Ok(())).is_err());assert!(context.close(&parent,&view,&||Ok(())).is_err());parent_context_closed(&f,&owned);parent_code_close(other_locks,other_parent,other_view,other_swap);parent_code_close(locks,parent,view,swap);
}
#[test]#[ignore="isolated the pre-Go TLS monotonic ceiling is never recaptured after runtime replacement"]
fn macos_parent_context_root_original_tls_expiry_is_terminal(){
    let(f,locks,parent,view,swap,mut context,owned)=parent_context_fixture(true,None,Some(std::time::Duration::from_secs(2)));context.prepare(&parent,&view,123456789,&||Ok(())).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(2100));assert!(context.check(&parent,&view,&||Ok(())).is_err());assert!(context.request(&parent,&view,&||Ok(())).is_err());assert!(context.close(&parent,&view,&||Ok(())).is_err());parent_context_closed(&f,&owned);parent_code_close(locks,parent,view,swap);
}
#[test]#[ignore="isolated original observation expiry still applies through final context closure"]
fn macos_parent_context_root_original_observation_expiry_is_terminal(){
    let(f,locks,parent,view,swap,mut context,owned)=parent_context_fixture(false,Some(std::time::Duration::from_secs(8)),None);context.prepare(&parent,&view,123456789,&||Ok(())).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(8100));assert!(context.request(&parent,&view,&||Ok(())).is_err());assert!(context.close(&parent,&view,&||Ok(())).is_err());parent_context_closed(&f,&owned);
    swap.close().unwrap();assert!(view.close().is_err());parent.finish().unwrap();for lock in locks{files::close(lock).unwrap();}
}
#[test]#[ignore="isolated PNG, symlink, FIFO and same-byte foreign enrollment nodes refuse without repair"]
fn macos_parent_context_root_hostile_anchor_nodes_are_preserved(){
    for kind in 0..4{let(f,locks,parent,view,swap,context,owned)=parent_context_fixture(true,None,None);let path=f.private();let backup=path.with_extension("context-original");fs::rename(&path,&backup).unwrap();
        match kind{0=>fs::write(&path,b"\x89PNG\r\n").unwrap(),1=>symlink("absent",&path).unwrap(),2=>{let name=std::ffi::CString::new(path.to_str().unwrap()).unwrap();assert_eq!(unsafe{libc::mkfifo(name.as_ptr(),0o600)},0);},_=>fs::write(&path,fs::read(&backup).unwrap()).unwrap()}
        let before=fs::symlink_metadata(&path).unwrap();assert!(context.check(&parent,&view,&||Ok(())).is_err());assert!(context.close(&parent,&view,&||Ok(())).is_err());parent_context_closed(&f,&owned);let after=fs::symlink_metadata(&path).unwrap();assert_eq!((before.ino(),before.len(),before.mode()),(after.ino(),after.len(),after.mode()));
        // A substituted enrollment object poisons the transaction too. Keep it
        // intact and close all owners; never model repair as successful rollback.
        assert!(swap.close().is_err());view.close().unwrap();parent.finish().unwrap();for lock in locks{files::close(lock).unwrap();}
    }
}
#[test]#[ignore="isolated original policy absence and TLS scope remain exact after capture"]
fn macos_parent_context_root_new_policy_or_tls_artifacts_cannot_be_adopted(){
    for name in ["tls-policy.json",".tls-policy.pending","tls-import.intent.json"]{
        let(f,locks,parent,view,swap,context,owned)=parent_context_fixture(false,None,None);let path=f.installation().join(name);fs::write(&path,b"\x89PNG\r\n").unwrap();
        assert!(context.check(&parent,&view,&||Ok(())).is_err());assert!(context.close(&parent,&view,&||Ok(())).is_err());parent_context_closed(&f,&owned);assert_eq!(fs::read(&path).unwrap(),b"\x89PNG\r\n");fs::remove_file(path).unwrap();parent_code_close(locks,parent,view,swap);
    }
}
#[test]#[ignore="isolated malformed or uncovered selected hosts refuse before Go without retaining descriptors"]
fn macos_parent_context_root_invalid_scope_capture_closes_readers(){
    let cases=vec![vec!["b.example.com".into(),"a.example.com".into()],vec!["a.example.com".into();2],vec!["*.example.com".into()],vec!["outside.example.com".into()],(0..33).map(|i|format!("{i:02}.example.com")).collect()];
    for hosts in cases{let(_f,locks,parent,view,swap)=parent_context_fixture_capture(true,None,|f,source,op,observation,publication|{
        let current=source.runtime_binding.replacement().unwrap().requests().unwrap().1;let expected=source.runtime_binding.successor_requirements(&current).unwrap();let before=parent_jobs_fds(f);
        assert!(release_parent::metadata::capture_read_context(source,op,&expected,observation,publication,|_|Ok(hosts),&||Ok(())).is_err());assert_eq!(parent_jobs_fds(f),before);source.check().unwrap();
    });parent_code_close(locks,parent,view,swap);}
}
