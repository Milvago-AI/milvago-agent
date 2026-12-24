fn runtime_swap_fixture()->(Fixture,[File;2],Identity){
    let(f,current,_)=successor_historical_fixture();let locks=successor_historical_locks(&f);
    let source=successor_historical_source(&f,&current,&locks).unwrap();origin_prepare(&source).close().unwrap();source.finish().unwrap();
    let Source{identity,policy}=successor_historical_source(&f,&current,&locks).unwrap();policy.close().unwrap();(f,locks,identity)
}
fn runtime_swap_originals(f:&Fixture)->Vec<(std::path::PathBuf,u64,Vec<u8>)>{
    [f.path().join("runtime.json"),f.installation().join("runtime-bootstrap.json"),f.registration().join("state.key"),f.registration().join("state.bin"),
        f.installation().join("provision.json"),f.private(),f.public(),f.installation().join(release_origin::NAME)]
        .into_iter().map(|p|{let m=fs::metadata(&p).unwrap();let bytes=fs::read(&p).unwrap();(p,m.ino(),bytes)}).collect()
}
fn runtime_swap_unchanged(values:&[(std::path::PathBuf,u64,Vec<u8>)]){
    for(path,inode,bytes)in values{assert_eq!(fs::metadata(path).unwrap().ino(),*inode);assert_eq!(fs::read(path).unwrap(),*bytes);}
}
#[test]#[ignore="isolated paired current runtime replacement retains original data and both original lock descriptions"]
fn macos_release_runtime_root_apply_changes_only_runtime_metadata_and_keeps_quota(){
    use std::os::fd::AsRawFd;
    let(f,locks,identity)=runtime_swap_fixture();let before=runtime_swap_originals(&f);let descriptors=[identity._enrollment_lock.as_raw_fd(),identity._state_lock.as_raw_fd()];
    let seed=dq::Seed::capture(&identity).unwrap();let initial=dq::Initialization::new(&seed,uuid::Uuid::new_v4()).unwrap();
    identity.installation.create_leased("network-job.intent.json",&serde_json::to_vec(&serde_json::json!({"schema":2,"operation":initial.id(),"quota":initial})).unwrap(),0o600,&||identity.check()).unwrap().close().unwrap();
    quota_initialize(&identity,&initial,true,&||identity.check()).unwrap().close().unwrap();let clock=QuotaClock::new();let run=uuid::Uuid::new_v4().to_string();
    let envelope=quota_signed(&identity,&clock,100,true,Some(&run));assert!(matches!(quota_consume(&identity,&initial,&envelope,&clock,true,&||identity.check(),|_,_|Ok(17)).unwrap(),dq::Outcome::Collected(17)));
    let quota=fs::read(f.installation().join(dq::CURRENT)).unwrap();let inode=fs::metadata(f.installation().join(dq::CURRENT)).unwrap().ino();let plain=quota_plain(&f,&identity,&initial);
    let mut swap=release_runtime::RuntimeSwap::prepare(identity,uuid::Uuid::new_v4(),&||Ok(()),&||Ok(())).unwrap();
    assert!(swap.identity().is_err());assert_eq!(fs::read(f.path().join("runtime.json")).unwrap(),before[0].2);swap.apply(&||Ok(()),&||Ok(())).unwrap();
    let current=swap.identity().unwrap();assert_eq!(current.runtime_binding.version(),env!("CARGO_PKG_VERSION"));assert_eq!(current.origin_version(),"0.0.0");
    assert_eq!([current._enrollment_lock.as_raw_fd(),current._state_lock.as_raw_fd()],descriptors);assert!(f.identity().is_err());
    initial.check(&dq::Seed::capture(current).unwrap(),initial.id()).unwrap();assert_eq!(quota_plain(&f,current,&initial),plain);
    assert_eq!(fs::read(f.installation().join(dq::CURRENT)).unwrap(),quota);assert_eq!(fs::metadata(f.installation().join(dq::CURRENT)).unwrap().ino(),inode);
    runtime_swap_unchanged(&before[2..]);assert_ne!(fs::read(f.path().join("runtime.json")).unwrap(),before[0].2);
    assert_eq!(fs::read(f.path().join(files::release_runtime::RUNTIME_OLD)).unwrap(),before[0].2);
    assert_eq!(fs::read(f.installation().join(files::release_runtime::BOOTSTRAP_OLD)).unwrap(),before[1].2);
    assert!(retirement::require_active(&current.public,&current.installation).is_err());assert!(swap.apply(&||Ok(()),&||Ok(())).is_err());
    swap.close().unwrap();for file in locks{files::close(file).unwrap();}
    let identity=f.identity().unwrap();assert_eq!(identity.runtime_binding.version(),env!("CARGO_PKG_VERSION"));assert_eq!(identity.origin_version(),"0.0.0");identity.finish().unwrap();assert!(f.source().is_err());
}
#[test]#[ignore="isolated rollback restores original metadata inodes but cannot clear the activation fence"]
fn macos_release_runtime_root_hot_rollback_preserves_original_objects(){
    let(f,locks,identity)=runtime_swap_fixture();let before=runtime_swap_originals(&f);let mut swap=release_runtime::RuntimeSwap::prepare(identity,uuid::Uuid::new_v4(),&||Ok(()),&||Ok(())).unwrap();
    swap.apply(&||Ok(()),&||Ok(())).unwrap();swap.rollback(&||Ok(()),&||Ok(())).unwrap();assert_eq!(swap.identity().unwrap().runtime_binding.version(),"0.0.0");runtime_swap_unchanged(&before);
    assert!(f.path().join(crate::proxy::service_launchd::RELEASE_MUTATION).exists());assert!(swap.apply(&||Ok(()),&||Ok(())).is_err());assert!(swap.rollback(&||Ok(()),&||Ok(())).is_err());
    swap.close().unwrap();for file in locks{files::close(file).unwrap();}
}
#[test]#[ignore="isolated interruption after each exclusive move preserves originals and admits exact hot rollback"]
fn macos_release_runtime_root_each_interrupted_move_keeps_fenced_originals(){
    for phase in ["bootstrap-old","bootstrap-new","runtime-old","runtime-new"]{
        let(f,locks,identity)=runtime_swap_fixture();let before=runtime_swap_originals(&f);let mut swap=release_runtime::RuntimeSwap::prepare(identity,uuid::Uuid::new_v4(),&||Ok(()),&||Ok(())).unwrap();let fired=Cell::new(false);
        let guard=||->Result<()>{
            let bootstrap=f.installation().join("runtime-bootstrap.json").exists();let old_bootstrap=f.installation().join(files::release_runtime::BOOTSTRAP_OLD).exists();
            let runtime=f.path().join("runtime.json").exists();let old_runtime=f.path().join(files::release_runtime::RUNTIME_OLD).exists();
            let stop=match phase{"bootstrap-old"=>old_bootstrap&&!bootstrap,"bootstrap-new"=>old_bootstrap&&bootstrap&&!old_runtime,"runtime-old"=>old_runtime&&!runtime,_=>old_runtime&&runtime};
            if stop{fired.set(true);return Err(refused());}Ok(())
        };
        assert!(swap.apply(&guard,&||Ok(())).is_err(),"{phase}");assert!(fired.get());assert!(swap.identity().is_err());assert!(f.path().join(crate::proxy::service_launchd::RELEASE_MUTATION).exists());
        swap.rollback(&||Ok(()),&||Ok(())).unwrap();runtime_swap_unchanged(&before);swap.close().unwrap();for file in locks{files::close(file).unwrap();}
    }
}
#[test]#[ignore="isolated replacement must be the exactly compiled side of a verified predecessor pair"]
fn macos_release_runtime_root_ordinary_binding_cannot_select_another_version(){
    let f=ab_fixture();f.publish().unwrap();let source=f.source().unwrap();origin_prepare(&source).close().unwrap();source.finish().unwrap();
    let identity=f.identity().unwrap();assert!(identity.runtime_binding.replacement().is_err());assert!(release_runtime::RuntimeSwap::prepare(identity,uuid::Uuid::new_v4(),&||Ok(()),&||Ok(())).is_err());
    assert!(!f.path().join(crate::proxy::service_launchd::RELEASE_MUTATION).exists());assert!(!f.installation().join("release-mutation.intent.json").exists());
}
#[test]#[ignore="isolated mutation rejects unknown existing stage/fence/intent objects without adoption or repair"]
fn macos_release_runtime_root_existing_objects_are_preserved(){
    for(private,name)in [(false,crate::proxy::service_launchd::RELEASE_MUTATION),(false,files::release_runtime::RUNTIME_NEXT),(false,files::release_runtime::RUNTIME_OLD),
        (true,"release-mutation.intent.json"),(true,files::release_runtime::BOOTSTRAP_NEXT),(true,files::release_runtime::BOOTSTRAP_OLD)]{
        let(f,locks,identity)=runtime_swap_fixture();let before=runtime_swap_originals(&f);let path=if private{f.installation().join(name)}else{f.path().join(name)};fs::write(&path,b"\x89PNG\r\n").unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(if private{0o600}else{0o644})).unwrap();let inode=fs::metadata(&path).unwrap().ino();
        assert!(release_runtime::RuntimeSwap::prepare(identity,uuid::Uuid::new_v4(),&||Ok(()),&||Ok(())).is_err());runtime_swap_unchanged(&before);assert_eq!(fs::read(&path).unwrap(),b"\x89PNG\r\n");assert_eq!(fs::metadata(path).unwrap().ino(),inode);for file in locks{files::close(file).unwrap();}
    }
}
#[test]#[ignore="isolated final owned fence replacement cannot authorize a runtime move"]
fn macos_release_runtime_root_substituted_fence_blocks_all_moves(){
    let(f,locks,identity)=runtime_swap_fixture();let before=runtime_swap_originals(&f);let mut swap=release_runtime::RuntimeSwap::prepare(identity,uuid::Uuid::new_v4(),&||Ok(()),&||Ok(())).unwrap();
    retire_replace(&f.path().join(crate::proxy::service_launchd::RELEASE_MUTATION));assert!(swap.apply(&||Ok(()),&||Ok(())).is_err());runtime_swap_unchanged(&before);assert!(swap.close().is_err());for file in locks{files::close(file).unwrap();}
}
#[test]#[ignore="isolated short original operation cannot be renewed by a fresh mutation lease"]
fn macos_release_runtime_root_expired_original_budget_creates_nothing(){
    let(f,locks,mut identity)=runtime_swap_fixture();let before=runtime_swap_originals(&f);identity.started=Instant::now()-std::time::Duration::from_secs(31);
    assert!(release_runtime::RuntimeSwap::prepare(identity,uuid::Uuid::new_v4(),&||Ok(()),&||Ok(())).is_err());runtime_swap_unchanged(&before);assert!(!f.path().join(crate::proxy::service_launchd::RELEASE_MUTATION).exists());for file in locks{files::close(file).unwrap();}
}
#[test]#[ignore="isolated fixed mutation roles are bounded and normalize the Root group"]
fn macos_release_runtime_root_fixed_file_roles_reject_broad_or_foreign_destinations(){
    struct Restore(libc::gid_t);impl Drop for Restore{fn drop(&mut self){assert_eq!(unsafe{libc::setegid(self.0)},0);}}
    let(f,locks,identity)=runtime_swap_fixture();
    for(name,private,limit)in [(crate::proxy::service_launchd::RELEASE_MUTATION,false,4096),("release-mutation.intent.json",true,49152),
        (files::release_runtime::RUNTIME_NEXT,false,16384),(files::release_runtime::BOOTSTRAP_NEXT,true,16384)]{
        let(right,wrong)=if private{(&identity.installation,&identity.public)}else{(&identity.public,&identity.installation)};let mode=if private{0o600}else{0o644};
        for(root,permissions,bytes)in [(wrong,mode,vec![1]),(right,if private{0o644}else{0o600},vec![1]),(right,mode,vec![1;limit+1])]{
            assert!(root.create_leased(name,&bytes,permissions,&||Ok(())).is_err());assert!(!root.has_entry(name).unwrap());
        }
    }
    let restore=Restore(unsafe{libc::getegid()});assert_eq!(unsafe{libc::setegid(80)},0);
    let swap=release_runtime::RuntimeSwap::prepare(identity,uuid::Uuid::new_v4(),&||Ok(()),&||Ok(())).unwrap();drop(restore);
    for path in [f.path().join(crate::proxy::service_launchd::RELEASE_MUTATION),f.path().join(files::release_runtime::RUNTIME_NEXT),f.installation().join("release-mutation.intent.json"),f.installation().join(files::release_runtime::BOOTSTRAP_NEXT)]{
        let m=fs::metadata(path).unwrap();assert_eq!((m.uid(),m.gid(),m.nlink()),(0,0,1));
    }
    swap.close().unwrap();for file in locks{files::close(file).unwrap();}
}
