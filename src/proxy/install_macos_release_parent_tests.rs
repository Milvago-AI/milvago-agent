fn parent_view_fixture()->(Fixture,[File;2],Identity,release_parent::View,release_runtime::RuntimeSwap){
    parent_view_fixture_with_budget(None)
}
fn parent_view_fixture_with_budget(short:Option<std::time::Duration>)->(Fixture,[File;2],Identity,release_parent::View,release_runtime::RuntimeSwap){
    let(f,current,_)=successor_historical_fixture();let locks=successor_historical_locks(&f);
    let source=successor_historical_source(&f,&current,&locks).unwrap();origin_prepare(&source).close().unwrap();source.finish().unwrap();
    let source=successor_historical_source(&f,&current,&locks).unwrap();let mut observation=ObservationBudget::capture(&source).unwrap();
    if let Some(short)=short{observation.started=BootstrapBudget::from_started(Instant::now(),short).unwrap();}
    let replacement=source.runtime_binding.replacement().unwrap();let publication=replacement.budget(source.operation()).unwrap();
    let expected=source.runtime_binding.successor_requirements(&current).unwrap();let operation=uuid::Uuid::new_v4();
    let view=release_parent::View::capture_pair(&source,operation,expected,observation,publication).unwrap();
    let Source{identity:parent,policy}=source;policy.close().unwrap();
    let Source{identity:child,policy}=successor_historical_source(&f,&current,&locks).unwrap();policy.close().unwrap();
    let swap=release_runtime::RuntimeSwap::prepare(child,operation,&||view.check(&parent),&||Ok(())).unwrap();(f,locks,parent,view,swap)
}
fn parent_view_close(locks:[File;2],parent:Identity,view:release_parent::View,swap:release_runtime::RuntimeSwap){
    swap.close().unwrap();view.close().unwrap();parent.finish().unwrap();for file in locks{files::close(file).unwrap();}
}
#[test]#[ignore="isolated old parent checks actual child runtime/bootstrap moves and rollback under its original leases"]
fn macos_release_parent_root_real_swap_and_restore_use_captured_objects(){
    let(f,locks,parent,mut view,mut swap)=parent_view_fixture();let before=runtime_swap_originals(&f);
    view.observe_prepared(&parent).unwrap();swap.apply(&||view.check(&parent),&||Ok(())).unwrap();
    assert!(parent.check().is_err());view.observe_applied(&parent).unwrap();view.check(&parent).unwrap();
    assert_eq!(view.expected_runtime().unwrap(),fs::read(f.path().join("runtime.json")).unwrap());
    assert!(view.check(swap.identity().unwrap()).is_err());
    swap.rollback(&||view.check(&parent),&||Ok(())).unwrap();view.observe_restored(&parent).unwrap();view.check(&parent).unwrap();
    runtime_swap_unchanged(&before);assert!(f.path().join(crate::proxy::service_launchd::RELEASE_MUTATION).exists());
    parent_view_close(locks,parent,view,swap);
}
#[test]#[ignore="isolated parent IO guards cover absent locators between each exclusive child rename"]
fn macos_release_parent_root_each_partial_move_can_be_observed_then_restored(){
    for phase in ["bootstrap-old","bootstrap-new","runtime-old","runtime-new"]{
        let(f,locks,parent,mut view,mut swap)=parent_view_fixture();let before=runtime_swap_originals(&f);view.observe_prepared(&parent).unwrap();let fired=Cell::new(false);
        let guard=||->Result<()>{view.check(&parent)?;
            let bootstrap=f.installation().join("runtime-bootstrap.json").exists();let old_bootstrap=f.installation().join(files::release_runtime::BOOTSTRAP_OLD).exists();
            let runtime=f.path().join("runtime.json").exists();let old_runtime=f.path().join(files::release_runtime::RUNTIME_OLD).exists();
            let stop=match phase{"bootstrap-old"=>old_bootstrap&&!bootstrap,"bootstrap-new"=>old_bootstrap&&bootstrap&&!old_runtime,"runtime-old"=>old_runtime&&!runtime,_=>old_runtime&&runtime};
            if stop{fired.set(true);return Err(refused());}Ok(())
        };
        assert!(swap.apply(&guard,&||Ok(())).is_err());assert!(fired.get());view.check(&parent).unwrap();
        swap.rollback(&||view.check(&parent),&||Ok(())).unwrap();view.observe_restored(&parent).unwrap();runtime_swap_unchanged(&before);
        parent_view_close(locks,parent,view,swap);
    }
}
#[test]#[ignore="isolated same-byte replacement inode cannot replace an old or newly captured runtime node"]
fn macos_release_parent_root_same_bytes_foreign_inode_is_rejected(){
    for which in ["old","next","applied"]{
        let(f,locks,parent,mut view,mut swap)=parent_view_fixture();view.observe_prepared(&parent).unwrap();
        if which=="applied"{swap.apply(&||view.check(&parent),&||Ok(())).unwrap();}
        let name=if which=="next"{files::release_runtime::RUNTIME_NEXT}else{"runtime.json"};retire_replace(&f.path().join(name));
        // A rename may leave the original inode linked at another locator.
        // IO guards retain that object; only a phase boundary requires its name.
        view.check(&parent).unwrap();
        if which=="applied"{assert!(view.observe_applied(&parent).is_err());}else{assert!(view.observe_restored(&parent).is_err());}
        assert!(view.check(&parent).is_err());assert!(view.observe_applied(&parent).is_err());assert!(view.observe_restored(&parent).is_err());
        assert!(swap.close().is_err());view.close().unwrap();parent.finish().unwrap();for file in locks{files::close(file).unwrap();}
    }
}
#[test]#[ignore="isolated PNG metadata in a child stage is refused before the parent captures future objects"]
fn macos_release_parent_root_png_and_foreign_fence_poison_the_observation(){
    for(private,name)in [(false,files::release_runtime::RUNTIME_NEXT),(true,files::release_runtime::BOOTSTRAP_NEXT),(false,crate::proxy::service_launchd::RELEASE_MUTATION),(true,"release-mutation.intent.json")]{
        let(f,locks,parent,mut view,swap)=parent_view_fixture();let path=if private{f.installation().join(name)}else{f.path().join(name)};
        fs::write(&path,b"\x89PNG\r\n").unwrap();assert!(view.observe_prepared(&parent).is_err());assert!(view.check(&parent).is_err());assert!(view.observe_prepared(&parent).is_err());
        assert!(swap.close().is_err());view.close().unwrap();parent.finish().unwrap();for file in locks{files::close(file).unwrap();}
    }
}
#[test]#[ignore="isolated parent refuses entry order changes or reentry without clearing the actual fence"]
fn macos_release_parent_root_phase_order_failures_are_terminal(){
    for which in 0..3{
        let(f,locks,parent,mut view,swap)=parent_view_fixture();
        if which==0{assert!(view.observe_applied(&parent).is_err());}
        else if which==1{assert!(view.observe_restored(&parent).is_err());}
        else{view.observe_prepared(&parent).unwrap();assert!(view.observe_prepared(&parent).is_err());}
        assert!(view.check(&parent).is_err());assert!(view.observe_prepared(&parent).is_err());assert!(f.path().join(crate::proxy::service_launchd::RELEASE_MUTATION).exists());
        parent_view_close(locks,parent,view,swap);
    }
}
#[test]#[ignore="isolated a new parent clock or altered enrollment inode cannot rebind retained observation"]
fn macos_release_parent_root_same_identity_and_original_clock_are_required(){
    for change in ["clock","key","state","provision"]{
        let(f,locks,mut parent,view,swap)=parent_view_fixture();
        match change{"clock"=>parent.started=Instant::now(),"key"=>retire_replace(&f.registration().join("state.key")),"state"=>retire_replace(&f.registration().join("state.bin")),_=>retire_replace(&f.installation().join("provision.json"))}
        assert!(view.check(&parent).is_err());
        if change=="clock"{swap.close().unwrap();}else{assert!(swap.close().is_err());}
        view.close().unwrap();parent.finish().unwrap();for file in locks{files::close(file).unwrap();}
    }
}
#[test]#[ignore="isolated retained duplicate lock descriptions prevent a fresh administrative acquisition"]
fn macos_release_parent_root_original_lock_descriptions_survive_other_owners(){
    let(f,locks,parent,view,swap)=parent_view_fixture();swap.close().unwrap();parent.finish().unwrap();for file in locks{files::close(file).unwrap();}
    retained_retirement_locks(&f,true);view.close().unwrap();retained_retirement_locks(&f,false);
}
#[test]#[ignore="isolated a fresh callback or still-valid identity cannot rearm the captured parent observation ceiling"]
fn macos_release_parent_root_expired_original_observation_closes_without_rearming(){
    let(f,locks,parent,mut view,swap)=parent_view_fixture_with_budget(Some(std::time::Duration::from_secs(3)));
    let before=runtime_swap_originals(&f);std::thread::sleep(std::time::Duration::from_millis(3100));
    parent.operation().check().unwrap();assert!(view.check(&parent).is_err());assert!(view.observe_prepared(&parent).is_err());runtime_swap_unchanged(&before);
    swap.close().unwrap();assert!(view.close().is_err());parent.finish().unwrap();for file in locks{files::close(file).unwrap();}retained_retirement_locks(&f,false);
}
#[test]#[ignore="isolated bounded parent metadata cannot relax ordinary compiled-current runtime admission"]
fn macos_release_parent_root_future_metadata_does_not_become_an_active_binding(){
    let(f,_)=parent_retirement_fixture();let source=f.source().unwrap();
    // Administrative metadata describes the actual later signed admission.
    let observation=ObservationBudget::capture(&source).unwrap();
    let admission=release_transition::Admission::open(&source).unwrap();
    let publication=admission.publication_budget_at(milvago_browser_agent::Timestamp::now(), Instant::now(), source.operation()).unwrap();
    let(operation,expected)=admission.parent_requirements(&source).unwrap();admission.close().unwrap();
    let mut view=release_parent::View::capture(&source,observation,publication).unwrap();
    let Source{identity:parent,policy}=source;policy.close().unwrap();
    let mut old_runtime=parent.public.record_exact("runtime.json",16384,0o644).unwrap();let mut old_bootstrap=parent.installation.record_exact("runtime-bootstrap.json",16384,0o600).unwrap();
    let(previous,current)=expected.requests().unwrap();let bytes=release_runtime::intent_bytes(operation,parent.origin.as_ref().unwrap().witness(),old_runtime.witness(),old_bootstrap.witness(),previous,current).unwrap();
    let intent=parent.installation.create_leased("release-mutation.intent.json",&bytes,0o600,&||Ok(())).unwrap();
    let mut runtime=parent.public.create_leased(files::release_runtime::RUNTIME_NEXT,expected.runtime(),0o644,&||Ok(())).unwrap();
    let mut bootstrap=parent.installation.create_leased(files::release_runtime::BOOTSTRAP_NEXT,expected.intent(),0o600,&||Ok(())).unwrap();
    let bytes=release_runtime::fence_bytes(operation,intent.witness(),expected.previous(),expected.commitment()).unwrap();
    let fence=parent.public.create_leased(crate::proxy::service_launchd::RELEASE_MUTATION,&bytes,0o644,&||Ok(())).unwrap();
    view.observe_prepared(&parent).unwrap();
    for(root,record,to)in [(&parent.installation,&mut old_bootstrap,files::release_runtime::BOOTSTRAP_OLD),(&parent.installation,&mut bootstrap,"runtime-bootstrap.json"),(&parent.public,&mut old_runtime,files::release_runtime::RUNTIME_OLD),(&parent.public,&mut runtime,"runtime.json")]{
        files::release_runtime::move_record(root,record,to,&||view.check(&parent)).unwrap();
    }
    view.observe_applied(&parent).unwrap();assert!(runtime::Binding::load(&parent.installation,expected.runtime(),parent.account,&parent.machine).is_err());
    assert!(crate::proxy::runtime::read_client(parent.public.directory()).is_err());view.check(&parent).unwrap();
    for record in [old_runtime,old_bootstrap,runtime,bootstrap,intent,fence]{record.close().unwrap();}view.close().unwrap();parent.finish().unwrap();
}
