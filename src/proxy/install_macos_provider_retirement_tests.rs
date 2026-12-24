// Real Root producer/archive and filesystem transitions; native observations
// alone are substituted inside the bounded, offline service-UID fixture.
fn lifecycle_path(f:&Fixture,staged:bool)->std::path::PathBuf {
    f.path().join("installation").join(if staged{".network-lifecycle.pending"}else{"network-lifecycle.json"})
}
fn lifecycle_context(f:&Fixture)->network_lifecycle::Context {
    let identity=f.identity().unwrap();let context=network_lifecycle::Context::capture(&identity).unwrap();
    identity.finish().unwrap();context
}
fn lifecycle_seed(f:&Fixture,bytes:&[u8],staged:bool) {
    let path=lifecycle_path(f,staged);fs::write(&path,bytes).unwrap();
    fs::set_permissions(path,fs::Permissions::from_mode(0o600)).unwrap();
}

#[test]#[ignore="isolated durable lifecycle fence preserves previously granted work"]
fn macos_provider_retirement_root_lifecycle_fence_preserves_pending_and_retries_readonly(){
    use network_lifecycle::{Caller,Operation,State};
    let(f,manager)=unpublish_ready();let context=lifecycle_context(&f);
    let caller=Caller::fixture([7;8],[8;32]);let ticket=uuid::Uuid::new_v4();let boot=manager.boot.get();
    let active=State::initial(context).unwrap().grant(context,Operation::Activation,caller,ticket,boot).unwrap();
    lifecycle_seed(&f,&active.encode(context).unwrap(),false);
    let old=fs::File::open(lifecycle_path(&f,false)).unwrap();let before=old.metadata().unwrap().ino();
    let archive=provider_archive_snapshot(&f);provider_request_run(&f,&manager).unwrap();
    let path=lifecycle_path(&f,false);let bytes=fs::read(&path).unwrap();let metadata=fs::metadata(&path).unwrap();
    assert_eq!((metadata.uid(),metadata.gid(),metadata.mode()&0o7777,metadata.nlink()),(0,0,0o600,1));
    assert_ne!(metadata.ino(),before);assert!(!lifecycle_path(&f,true).exists());
    let state=State::parse(&bytes,context).unwrap();assert_eq!(state,active.fence(context).unwrap());
    assert!(state.retiring()&&state.pending());
    assert!(state.grant(context,Operation::Retirement,caller,uuid::Uuid::new_v4(),boot).is_err());
    assert!(state.settle(context,caller,ticket,uuid::Uuid::new_v4()).is_err());
    provider_request_run(&f,&manager).unwrap();assert_eq!(fs::read(&path).unwrap(),bytes);
    assert_eq!(fs::metadata(path).unwrap().ino(),metadata.ino());preparation_retry_unchanged(&archive);
    assert!(manager.calls.borrow().is_empty()&&manager.process_calls.borrow().is_empty());
}

#[test]#[ignore="isolated corrupt or foreign lifecycle journal is preserved"]
fn macos_provider_retirement_root_lifecycle_foreign_types_paths_and_partial_state_refuse(){
    use network_lifecycle::State;
    for staged in [false,true]{for bad in [b"{}".to_vec(),b"\x89PNG\r\n".to_vec(),vec![b'x';4097],b"null".to_vec()]{
        let(f,manager)=unpublish_ready();lifecycle_seed(&f,&bad,staged);let path=lifecycle_path(&f,staged);
        let inode=fs::metadata(&path).unwrap().ino();let archive=provider_archive_snapshot(&f);
        assert!(provider_request_run(&f,&manager).is_err());assert_eq!(fs::read(&path).unwrap(),bad);
        assert_eq!(fs::metadata(path).unwrap().ino(),inode);assert!(!lifecycle_path(&f,!staged).exists());
        preparation_retry_unchanged(&archive);assert!(manager.calls.borrow().is_empty()&&manager.process_calls.borrow().is_empty());
    }}
    for variant in 0..5{
        let(f,manager)=unpublish_ready();let context=lifecycle_context(&f);let bytes=State::initial(context).unwrap().encode(context).unwrap();
        let path=lifecycle_path(&f,false);let target=f.path().join("foreign-lifecycle");
        match variant{
            0=>{let foreign=State::initial(network_lifecycle::Context::fixture([5;32])).unwrap();lifecycle_seed(&f,&foreign.encode(network_lifecycle::Context::fixture([5;32])).unwrap(),false);},
            1=>{lifecycle_seed(&f,&bytes,false);fs::set_permissions(&path,fs::Permissions::from_mode(0o644)).unwrap();},
            2=>{lifecycle_seed(&f,&bytes,false);fs::hard_link(&path,&target).unwrap();},
            3=>{fs::write(&target,&bytes).unwrap();fs::set_permissions(&target,fs::Permissions::from_mode(0o600)).unwrap();std::os::unix::fs::symlink(&target,&path).unwrap();},
            _=>{let mut altered=bytes.clone();altered.push(b'\n');lifecycle_seed(&f,&altered,false);},
        }
        let original=fs::read(&path).unwrap();let inode=fs::symlink_metadata(&path).unwrap().ino();
        assert!(provider_request_run(&f,&manager).is_err());assert_eq!(fs::read(&path).unwrap(),original);
        assert_eq!(fs::symlink_metadata(path).unwrap().ino(),inode);assert!(!lifecycle_path(&f,true).exists());
    }
    // Real authenticated installation inputs, not only synthetic Context values.
    let(a,manager_a)=unpublish_ready();let(b,manager_b)=unpublish_ready();
    let context_a=lifecycle_context(&a);let context_b=lifecycle_context(&b);assert_ne!(context_a,context_b);
    provider_request_run(&a,&manager_a).unwrap();let bytes=fs::read(lifecycle_path(&a,false)).unwrap();
    assert!(State::parse(&bytes,context_a).is_ok());assert!(State::parse(&bytes,context_b).is_err());
    lifecycle_seed(&b,&bytes,false);let path=lifecycle_path(&b,false);let inode=fs::metadata(&path).unwrap().ino();
    assert!(provider_request_run(&b,&manager_b).is_err());assert_eq!(fs::read(&path).unwrap(),bytes);assert_eq!(fs::metadata(&path).unwrap().ino(),inode);
    // Explicit fixture repair is outside the producer: it must not reset a foreign journal.
    lifecycle_seed(&b,&State::initial(context_b).unwrap().encode(context_b).unwrap(),false);
    provider_request_run(&b,&manager_b).unwrap();let state=State::parse(&fs::read(path).unwrap(),context_b).unwrap();
    assert!(state.retiring()&&!state.pending());
}

#[test]#[ignore="isolated lifecycle staging and acknowledgement recovery"]
fn macos_provider_retirement_root_lifecycle_faults_resume_exact_metadata_without_replaying_grants(){
    use network_lifecycle::{Caller,Operation,State};
    for fault in [files::Fault::LifecycleFenceStaged,files::Fault::LifecycleFenceBeforeRename,files::Fault::LifecycleFencePublished]{
        let(f,manager)=unpublish_ready();let context=lifecycle_context(&f);let caller=Caller::fixture([7;8],[8;32]);
        let ticket=uuid::Uuid::new_v4();let old_boot=manager.boot.get();
        let active=State::initial(context).unwrap().grant(context,Operation::Activation,caller,ticket,old_boot).unwrap();
        lifecycle_seed(&f,&active.encode(context).unwrap(),false);let expected=active.fence(context).unwrap();
        files::inject(fault);assert!(provider_request_run(&f,&manager).is_err());assert!(files::fault_consumed());
        let staged=!matches!(fault,files::Fault::LifecycleFencePublished);assert_eq!(lifecycle_path(&f,true).exists(),staged);
        let path=lifecycle_path(&f,staged);let before=fs::read(&path).unwrap();let held=fs::File::open(&path).unwrap();let inode=held.metadata().unwrap().ino();
        assert_eq!(State::parse(&before,context).unwrap(),expected);
        manager.boot.set(uuid::Uuid::new_v4());provider_request_run(&f,&manager).unwrap();
        let bytes=fs::read(lifecycle_path(&f,false)).unwrap();assert_ne!(fs::metadata(lifecycle_path(&f,false)).unwrap().ino(),inode);
        assert_eq!(bytes,expected.recover_after_boot(context,manager.boot.get()).unwrap().encode(context).unwrap());
        let mut retained=vec![0;before.len()];assert_eq!(std::os::unix::fs::FileExt::read_at(&held,&mut retained,0).unwrap(),before.len());assert_eq!(retained,before);
        let state=State::parse(&bytes,context).unwrap();assert!(!state.pending());
        assert!(state.settle(context,caller,ticket,manager.boot.get()).is_err());
        assert!(state.grant(context,Operation::Retirement,caller,uuid::Uuid::new_v4(),manager.boot.get()).unwrap().pending());
        assert!(!lifecycle_path(&f,true).exists());assert!(manager.calls.borrow().is_empty()&&manager.process_calls.borrow().is_empty());
    }
}

#[test]#[ignore="isolated lifecycle state transitions and hostile canonical inputs"]
fn macos_provider_retirement_root_lifecycle_single_pending_exact_caller_nonce_boot_and_bounds(){
    use network_lifecycle::{Caller,Context,Operation,State};
    let context=Context::fixture([6;32]);let foreign=Context::fixture([5;32]);
    let caller=Caller::fixture([7;8],[8;32]);let boot=uuid::Uuid::new_v4();let ticket=uuid::Uuid::new_v4();
    let initial=State::initial(context).unwrap();assert!(!initial.pending()&&!initial.retiring());
    assert!(initial.grant(context,Operation::Retirement,caller,ticket,boot).is_err());
    for bad in [uuid::Uuid::nil(),uuid::Uuid::max()]{
        assert!(initial.grant(context,Operation::Activation,caller,bad,boot).is_err());
        assert!(initial.grant(context,Operation::Activation,caller,ticket,bad).is_err());
    }
    for bad in [Caller::fixture([0;8],[8;32]),Caller::fixture([u32::MAX;8],[8;32]),Caller::fixture([7;8],[0;32]),Caller::fixture([7;8],[u8::MAX;32])]{
        assert!(initial.grant(context,Operation::Activation,bad,ticket,boot).is_err());
    }
    let pending=initial.grant(context,Operation::Activation,caller,ticket,boot).unwrap();
    assert!(pending.pending());let bytes=pending.encode(context).unwrap();assert_eq!(State::parse(&bytes,context).unwrap(),pending);
    assert!(pending.grant(context,Operation::Activation,caller,uuid::Uuid::new_v4(),uuid::Uuid::new_v4()).is_err());
    for i in 0..8{let mut audit=[7;8];audit[i]^=1;assert!(pending.settle(context,Caller::fixture(audit,[8;32]),ticket,boot).is_err());}
    assert!(pending.settle(context,Caller::fixture([7;8],[9;32]),ticket,boot).is_err());
    assert!(pending.settle(context,caller,uuid::Uuid::new_v4(),boot).is_err());assert!(pending.settle(context,caller,ticket,uuid::Uuid::new_v4()).is_err());
    let fenced=pending.fence(context).unwrap();assert!(fenced.pending()&&fenced.retiring());assert_eq!(fenced.fence(context).unwrap(),fenced);
    let settled=fenced.settle(context,caller,ticket,boot).unwrap();assert!(!settled.pending()&&settled.retiring());assert_eq!(settled.settle(context,caller,ticket,boot).unwrap(),settled);
    assert!(settled.grant(context,Operation::Activation,caller,uuid::Uuid::new_v4(),boot).is_err());
    assert!(settled.grant(context,Operation::Retirement,caller,ticket,boot).is_err());
    assert!(settled.grant(context,Operation::Retirement,caller,uuid::Uuid::new_v4(),boot).unwrap().pending());
    assert!(State::parse(&bytes,foreign).is_err());assert!(pending.fence(foreign).is_err());assert!(State::initial(Context::fixture([0;32])).is_err());
    for bad in [Vec::new(),b"\x89PNG".to_vec(),b"[]".to_vec(),vec![b'x';4097],{let mut b=bytes.clone();b.push(b'\n');b}]{assert!(State::parse(&bad,context).is_err());}
    let raw=String::from_utf8(bytes.clone()).unwrap();
    for(old,new)in [("\"schema\":2","\"schema\":3"),("\"schema\":2","\"schema\":2,\"schema\":2"),("\"revision\":1","\"revision\":0"),("\"phase\":\"pending\"","\"phase\":\"expired\""),("\"phase\":\"pending\"","\"phase\":true"),("\"mode\":\"active\"","\"mode\":\"removed\""),("\"kind\":\"macos-network-lifecycle\"","\"kind\":\"other\""),("\"request\":{","\"extra\":true,\"request\":{")]{
        assert!(raw.contains(old));assert!(State::parse(raw.replacen(old,new,1).as_bytes(),context).is_err());
    }
    let overflow=raw.replacen("\"revision\":1",&format!("\"revision\":{}",u64::MAX),1);let overflow=State::parse(overflow.as_bytes(),context).unwrap();
    assert!(overflow.fence(context).is_err());assert!(overflow.settle(context,caller,ticket,boot).is_err());
    let idle_overflow=String::from_utf8(settled.encode(context).unwrap()).unwrap().replacen("\"revision\":3",&format!("\"revision\":{}",u64::MAX),1);
    let idle_overflow=State::parse(idle_overflow.as_bytes(),context).unwrap();assert!(idle_overflow.grant(context,Operation::Retirement,caller,uuid::Uuid::new_v4(),boot).is_err());
}

#[test]#[ignore="isolated prior-boot request interruption retains original activation history"]
fn macos_provider_retirement_root_prior_boot_pending_can_yield_to_a_fresh_retirement_only(){
    use network_lifecycle::{Caller,Operation,State};
    for operation in [Operation::Activation,Operation::Retirement]{
        let(f,manager)=unpublish_ready();let context=lifecycle_context(&f);let caller=Caller::fixture([7;8],[8;32]);
        let old_boot=manager.boot.get();let ticket=uuid::Uuid::new_v4();
        let initial=State::initial(context).unwrap();let active=initial.grant(context,Operation::Activation,caller,ticket,old_boot).unwrap();
        let pending=if operation==Operation::Activation{active}else{
            active.settle(context,caller,ticket,old_boot).unwrap().fence(context).unwrap()
                .grant(context,Operation::Retirement,caller,uuid::Uuid::new_v4(),old_boot).unwrap()
        };
        lifecycle_seed(&f,&pending.encode(context).unwrap(),false);let original=provider_archive_snapshot(&f);
        manager.boot.set(uuid::Uuid::new_v4());provider_request_run(&f,&manager).unwrap();
        let expected=pending.fence(context).unwrap().recover_after_boot(context,manager.boot.get()).unwrap();
        let path=lifecycle_path(&f,false);assert_eq!(fs::read(&path).unwrap(),expected.encode(context).unwrap());
        assert_eq!(provider_request_json(&f,false)["boot"],manager.boot.get().to_string());
        let inode=fs::metadata(&path).unwrap().ino();provider_request_run(&f,&manager).unwrap();assert_eq!(fs::metadata(path).unwrap().ino(),inode);
        let fresh=uuid::Uuid::new_v4();let granted=expected.grant(context,Operation::Retirement,caller,fresh,manager.boot.get()).unwrap();
        assert!(granted.observe_retirement(context,caller,fresh,manager.boot.get()).unwrap().require_retirement_observed(context,manager.boot.get()).is_ok());
        preparation_retry_unchanged(&original);assert!(manager.calls.borrow().is_empty()&&manager.process_calls.borrow().is_empty());
    }
}
#[test]#[ignore="isolated interruption publication faults resume exact staged inode"]
fn macos_provider_retirement_root_interruption_faults_resume_without_rewriting_the_stage(){
    use network_lifecycle::{Caller,Operation,State};
    for fault in [files::Fault::LifecycleFenceStaged,files::Fault::LifecycleFenceBeforeRename,files::Fault::LifecycleFencePublished,files::Fault::ProviderRequestAck]{
        let(f,manager)=unpublish_ready();let context=lifecycle_context(&f);let who=Caller::fixture([7;8],[8;32]);
        let old_boot=manager.boot.get();let ticket=uuid::Uuid::new_v4();
        let pending=State::initial(context).unwrap().grant(context,Operation::Activation,who,ticket,old_boot).unwrap().fence(context).unwrap();
        lifecycle_seed(&f,&pending.encode(context).unwrap(),false);manager.boot.set(uuid::Uuid::new_v4());
        files::inject(fault);assert!(provider_request_run(&f,&manager).is_err());assert!(files::fault_consumed());
        let staged=matches!(fault,files::Fault::LifecycleFenceStaged|files::Fault::LifecycleFenceBeforeRename);
        let path=lifecycle_path(&f,staged);let before=fs::read(&path).unwrap();let held=fs::File::open(&path).unwrap();let inode=held.metadata().unwrap().ino();
        assert_eq!(before,pending.recover_after_boot(context,manager.boot.get()).unwrap().encode(context).unwrap());
        provider_request_run(&f,&manager).unwrap();assert_eq!(fs::read(lifecycle_path(&f,false)).unwrap(),before);
        assert_eq!(fs::metadata(lifecycle_path(&f,false)).unwrap().ino(),inode);assert!(!lifecycle_path(&f,true).exists());
        let mut retained=vec![0;before.len()];std::os::unix::fs::FileExt::read_at(&held,&mut retained,0).unwrap();assert_eq!(retained,before);
        assert!(manager.calls.borrow().is_empty()&&manager.process_calls.borrow().is_empty());
    }
}
#[test]#[ignore="isolated exact historical interruption and foreign stage preservation"]
fn macos_provider_retirement_root_interruption_preserves_foreign_stages_and_reconciles_exact_history(){
    use network_lifecycle::{Caller,Operation,State};
    for variant in 0..3{
        let(f,manager)=unpublish_ready();let context=lifecycle_context(&f);let who=Caller::fixture([7;8],[8;32]);
        let pending=State::initial(context).unwrap().fence(context).unwrap().grant(context,Operation::Retirement,who,uuid::Uuid::new_v4(),manager.boot.get()).unwrap();
        let original=pending.encode(context).unwrap();lifecycle_seed(&f,&original,false);
        manager.boot.set(uuid::Uuid::new_v4());
        let stage=match variant{
            0=>{lifecycle_seed(&f,&pending.recover_after_boot(context,uuid::Uuid::new_v4()).unwrap().encode(context).unwrap(),true);lifecycle_path(&f,true)},
            1=>{lifecycle_seed(&f,b"\x89PNG",true);lifecycle_path(&f,true)},
            _=>{let p=provider_request_path(&f,true);fs::write(&p,b"{}").unwrap();fs::set_permissions(&p,fs::Permissions::from_mode(0o644)).unwrap();p},
        };
        let inode=fs::metadata(&stage).unwrap().ino();let bytes=fs::read(&stage).unwrap();
        if variant==0{
            provider_request_run(&f,&manager).unwrap();assert_eq!(fs::read(lifecycle_path(&f,false)).unwrap(),bytes);
            assert_eq!(fs::metadata(lifecycle_path(&f,false)).unwrap().ino(),inode);assert!(!stage.exists());continue;
        }
        assert!(provider_request_run(&f,&manager).is_err());assert_eq!(fs::read(lifecycle_path(&f,false)).unwrap(),original);
        assert_eq!(fs::read(&stage).unwrap(),bytes);assert_eq!(fs::metadata(stage).unwrap().ino(),inode);
    }
}
#[test]#[ignore="isolated original lifecycle descriptor is retained across callbacks"]
fn macos_provider_retirement_root_interruption_refuses_a_late_equal_bytes_inode_substitution(){
    use network_lifecycle::{Caller,Operation,State};
    let(f,manager)=unpublish_ready();let identity=f.identity().unwrap();let context=network_lifecycle::Context::capture(&identity).unwrap();
    let pending=State::initial(context).unwrap().fence(context).unwrap().grant(context,Operation::Retirement,Caller::fixture([7;8],[8;32]),uuid::Uuid::new_v4(),manager.boot.get()).unwrap();
    let bytes=pending.encode(context).unwrap();lifecycle_seed(&f,&bytes,false);
    let path=lifecycle_path(&f,false);let held=fs::File::open(&path).unwrap();let old_inode=held.metadata().unwrap().ino();let calls=std::cell::Cell::new(0);
    let lease=||->Result<()>{let n=calls.get()+1;calls.set(n);if n==2{
        let replacement=f.path().join("installation/replacement-lifecycle");fs::write(&replacement,&bytes)?;fs::set_permissions(&replacement,fs::Permissions::from_mode(0o600))?;fs::rename(replacement,&path)?;
    }Ok(())};
    assert!(files::network_lifecycle::fence_for_boot(&identity.installation,&identity._enrollment_lock,context,uuid::Uuid::new_v4(),&lease).is_err());
    assert!(calls.get()>=2);assert_ne!(fs::metadata(&path).unwrap().ino(),old_inode);assert_eq!(fs::read(path).unwrap(),bytes);assert!(!lifecycle_path(&f,true).exists());identity.finish().unwrap();
}

#[test]#[ignore="isolated exact historical replacement retains both original publication handles"]
fn macos_provider_retirement_root_historical_current_then_stage_then_next_boot_keeps_archive(){
    let(f,manager)=unpublish_ready();let archive=provider_archive_snapshot(&f);provider_request_run(&f,&manager).unwrap();
    let path=provider_request_path(&f,false);let first=fs::read(&path).unwrap();let old=fs::File::open(&path).unwrap();
    manager.boot.set(uuid::Uuid::new_v4());let historical=manager.boot.get();
    files::inject(files::Fault::ProviderRequestBeforeRename);assert!(provider_request_run(&f,&manager).is_err());assert!(files::fault_consumed());
    let stage=provider_request_path(&f,true);let bytes=fs::read(&stage).unwrap();let held=fs::File::open(&stage).unwrap();let inode=held.metadata().unwrap().ino();
    manager.boot.set(uuid::Uuid::new_v4());files::inject(files::Fault::ProviderRequestPublished);
    assert!(provider_request_run(&f,&manager).is_err());assert!(files::fault_consumed());assert_eq!(fs::read(&path).unwrap(),bytes);
    assert_eq!(fs::metadata(&path).unwrap().ino(),inode);assert_eq!(provider_request_json(&f,false)["boot"],historical.to_string());assert!(!stage.exists());
    provider_request_run(&f,&manager).unwrap();assert_eq!(provider_request_json(&f,false)["boot"],manager.boot.get().to_string());
    for(file,expected)in [(&old,first),(&held,bytes)]{let mut actual=vec![0;expected.len()];std::os::unix::fs::FileExt::read_at(file,&mut actual,0).unwrap();assert_eq!(actual,expected);}
    preparation_retry_unchanged(&archive);assert!(manager.calls.borrow().is_empty()&&manager.process_calls.borrow().is_empty());
}
#[test]#[ignore="isolated current-boot metadata and live caller remain protected"]
fn macos_provider_retirement_root_historical_stage_never_supersedes_current_boot_views_or_pending(){
    use network_lifecycle::{Caller,Operation,State};
    for public in [false,true]{
        let(f,manager)=unpublish_ready();provider_request_run(&f,&manager).unwrap();let context=lifecycle_context(&f);
        let path=if public{provider_request_path(&f,false)}else{lifecycle_path(&f,false)};
        let stage=if public{provider_request_path(&f,true)}else{lifecycle_path(&f,true)};
        if public{
            let text=fs::read_to_string(&path).unwrap();let old=manager.boot.get().to_string();let new=uuid::Uuid::new_v4().to_string();
            fs::write(&stage,text.replacen(&old,&new,1)).unwrap();fs::set_permissions(&stage,fs::Permissions::from_mode(0o644)).unwrap();
        }else{
            let pending=State::initial(context).unwrap().grant(context,Operation::Activation,Caller::fixture([7;8],[8;32]),uuid::Uuid::new_v4(),manager.boot.get()).unwrap().fence(context).unwrap();
            lifecycle_seed(&f,&pending.encode(context).unwrap(),false);
            lifecycle_seed(&f,&pending.recover_after_boot(context,uuid::Uuid::new_v4()).unwrap().encode(context).unwrap(),true);
        }
        let before=fs::read(&path).unwrap();let inode=fs::metadata(&path).unwrap().ino();let staged=fs::read(&stage).unwrap();let staged_inode=fs::metadata(&stage).unwrap().ino();
        assert!(provider_request_run(&f,&manager).is_err());assert_eq!(fs::read(&path).unwrap(),before);assert_eq!(fs::metadata(&path).unwrap().ino(),inode);
        assert_eq!(fs::read(&stage).unwrap(),staged);assert_eq!(fs::metadata(&stage).unwrap().ino(),staged_inode);
    }
}
#[test]#[ignore="isolated historical recovery cannot promote observation or foreign ownership"]
fn macos_provider_retirement_root_historical_lifecycle_refuses_other_legal_transitions_and_owners(){
    use network_lifecycle::{Caller,Operation,State};
    for variant in 0..3{
        let(f,manager)=unpublish_ready();let context=lifecycle_context(&f);let caller=Caller::fixture([7;8],[8;32]);let old=manager.boot.get();let t=uuid::Uuid::new_v4();
        let active=State::initial(context).unwrap().grant(context,Operation::Activation,caller,t,old).unwrap().settle(context,caller,t,old).unwrap();
        let ticket=uuid::Uuid::new_v4();let pending=active.fence(context).unwrap().grant(context,Operation::Retirement,caller,ticket,old).unwrap();
        let selected=match variant{
            0=>pending.settle(context,caller,ticket,old).unwrap(),
            1=>pending.observe_retirement(context,caller,ticket,old).unwrap(),
            _=>State::initial(context).unwrap().grant(context,Operation::Activation,Caller::fixture_owner([9;8],[10;32],502,uuid::Uuid::from_bytes([6;16])),uuid::Uuid::new_v4(),old).unwrap()
                .fence(context).unwrap().recover_after_boot(context,uuid::Uuid::new_v4()).unwrap(),
        };
        lifecycle_seed(&f,&pending.encode(context).unwrap(),false);lifecycle_seed(&f,&selected.encode(context).unwrap(),true);manager.boot.set(uuid::Uuid::new_v4());
        let path=lifecycle_path(&f,true);let inode=fs::metadata(&path).unwrap().ino();
        assert!(provider_request_run(&f,&manager).is_err());assert_eq!(fs::read(lifecycle_path(&f,false)).unwrap(),pending.encode(context).unwrap());
        assert_eq!(fs::read(&path).unwrap(),selected.encode(context).unwrap());assert_eq!(fs::metadata(path).unwrap().ino(),inode);
    }
}
#[test]#[ignore="isolated original intermediate publication cannot become a fresh authority source"]
fn macos_provider_retirement_root_historical_intermediate_originals_and_host_drift_refuse(){
    for variant in ["current","stage","archive","boot","account"]{
        let(f,manager)=unpublish_ready();let historical=manager.boot.get();files::inject(files::Fault::ProviderRequestStaged);
        assert!(provider_request_run(&f,&manager).is_err());assert!(files::fault_consumed());manager.boot.set(uuid::Uuid::new_v4());let changed=Cell::new(false);
        let result=provider_request_observe(&f,&manager,BootstrapBudget::capture(Duration::from_secs(30)).unwrap(),||{
            if provider_request_path(&f,false).exists()&&!changed.get(){
                assert_eq!(provider_request_json(&f,false)["boot"],historical.to_string());changed.set(true);
                match variant{
                    "current"=>retire_replace(&provider_request_path(&f,false)),
                    "stage"=>{let path=provider_request_path(&f,true);fs::write(&path,b"{}").unwrap();fs::set_permissions(path,fs::Permissions::from_mode(0o644)).unwrap();},
                    "archive"=>retire_replace(&retire_marker(&f)),"boot"=>manager.boot.set(uuid::Uuid::new_v4()),_=>{},
                }
            }
            Ok((if variant=="account"&&changed.get(){changed_record(false)}else{ACCOUNT},MACHINE.into()))
        });
        assert!(changed.get()&&result.is_err(),"{variant}");assert_eq!(provider_request_json(&f,false)["boot"],historical.to_string());
        assert_eq!(provider_request_path(&f,true).exists(),variant=="stage");
    }
}
#[test]#[ignore="isolated captured absence is preserved across final callbacks"]
fn macos_provider_retirement_root_historical_captured_current_absence_cannot_be_replaced(){
    let(baseline,reference)=unpublish_ready();files::inject(files::Fault::ProviderRequestStaged);
    assert!(provider_request_run(&baseline,&reference).is_err());assert!(files::fault_consumed());reference.boot.set(uuid::Uuid::new_v4());
    let calls=Cell::new(0);let last_absent=Cell::new(0);
    provider_request_observe(&baseline,&reference,BootstrapBudget::capture(Duration::from_secs(30)).unwrap(),||{
        calls.set(calls.get()+1);if !provider_request_path(&baseline,false).exists(){last_absent.set(calls.get());}Ok((ACCOUNT,MACHINE.into()))
    }).unwrap();assert!(last_absent.get()>3);
    let(f,manager)=unpublish_ready();files::inject(files::Fault::ProviderRequestStaged);
    assert!(provider_request_run(&f,&manager).is_err());assert!(files::fault_consumed());manager.boot.set(uuid::Uuid::new_v4());
    let stage=provider_request_path(&f,true);let original=fs::read(&stage).unwrap();let stage_inode=fs::metadata(&stage).unwrap().ino();let calls=Cell::new(0);let changed=Cell::new(false);
    let result=provider_request_observe(&f,&manager,BootstrapBudget::capture(Duration::from_secs(30)).unwrap(),||{
        calls.set(calls.get()+1);if calls.get()==last_absent.get(){
            let path=provider_request_path(&f,false);assert!(!path.exists());fs::write(&path,&original).unwrap();fs::set_permissions(path,fs::Permissions::from_mode(0o644)).unwrap();changed.set(true);
        }Ok((ACCOUNT,MACHINE.into()))
    });
    assert!(changed.get()&&result.is_err());assert_eq!(fs::read(&stage).unwrap(),original);assert_eq!(fs::metadata(&stage).unwrap().ino(),stage_inode);
    assert_eq!(fs::read(provider_request_path(&f,false)).unwrap(),original);
}

fn provider_request_path(f:&Fixture,staged:bool)->std::path::PathBuf {
    f.path().join(if staged{crate::proxy::service_launchd::PROVIDER_RETIREMENT_STAGE}else{crate::proxy::service_launchd::PROVIDER_RETIREMENT})
}
fn provider_request_observe(f:&Fixture,manager:&RetireManager<'_>,budget:BootstrapBudget,
    observe:impl FnMut()->Result<(Account,String)>)->Result<()> {
    struct Borrowed<'a,'b>(&'a RetireManager<'b>);
    impl retirement::Manager for Borrowed<'_,'_>{
        fn boot_session(&self)->Result<uuid::Uuid>{retirement::Manager::boot_session(self.0)}
        fn unregister(&self,j:StartJob,l:&dyn Fn()->Result<()>)->Result<()>{retirement::Manager::unregister(self.0,j,l)}
        fn service_processes_absent(&self,u:u32,l:&dyn Fn()->Result<()>)->Result<()>{retirement::Manager::service_processes_absent(self.0,u,l)}
    }
    provider_retirement::perform(f.identity()?,launchd_directory(f),budget,observe,Borrowed(manager))
}
fn provider_request_run(f:&Fixture,manager:&RetireManager<'_>)->Result<()> {
    provider_request_observe(f,manager,BootstrapBudget::capture(std::time::Duration::from_secs(30))?,||Ok((ACCOUNT,MACHINE.into())))
}
fn provider_archive_snapshot(f:&Fixture)->Vec<(std::path::PathBuf,(u64,u64),Vec<u8>)>{
    let mut paths=vec![retire_marker(f),retire_done(f),retire_record(f,"service-retirement.intent.json")];
    for job in StartJob::ALL {paths.push(retire_intent(f,job));paths.push(retire_ack(f,job));}
    paths.into_iter().map(|p|{let m=fs::metadata(&p).unwrap();let b=fs::read(&p).unwrap();(p,(m.dev(),m.ino()),b)}).collect()
}
fn provider_request_json(f:&Fixture,staged:bool)->serde_json::Value {
    serde_json::from_slice(&fs::read(provider_request_path(f,staged)).unwrap()).unwrap()
}

#[test]#[ignore="isolated actual provider-only Root request"]
fn macos_provider_retirement_root_publishes_current_request_without_changing_historical_archive(){
    let(f,manager)=unpublish_ready();let snapshot=finish_snapshot(&f);let archive=provider_archive_snapshot(&f);
    provider_request_run(&f,&manager).unwrap();preparation_retry_unchanged(&snapshot);preparation_retry_unchanged(&archive);
    let p=provider_request_path(&f,false);let m=fs::metadata(&p).unwrap();assert_eq!((m.uid(),m.gid(),m.mode()&0o7777,m.nlink()),(0,0,0o644,1));
    let bytes=fs::read(p).unwrap();milvago_macos_artifact_identity::ApplicationRetirementRequest::from_bytes(&bytes).unwrap();
    let request=provider_request_json(&f,false);let old:serde_json::Value=serde_json::from_slice(&fs::read(retire_marker(&f)).unwrap()).unwrap();
    assert_eq!(request["boot"],manager.boot.get().to_string());assert_ne!(request["operation"],old["operation"]);
    for key in ["schema","kind","edition","source","release","publication"]{assert_eq!(request[key],old[key]);}
    assert!(!provider_request_path(&f,true).exists());assert!(manager.calls.borrow().is_empty()&&manager.process_calls.borrow().is_empty());
}

#[test]#[ignore="isolated cross-boot request after discovery withdrawal"]
fn macos_provider_retirement_root_after_reboot_and_unpublish_preserves_original_boot_proofs(){
    let(f,manager)=unpublish_ready();unpublish_run(&f,&manager).unwrap();let original=provider_archive_snapshot(&f);let historic=manager.boot.get();
    manager.boot.set(uuid::Uuid::new_v4());provider_request_run(&f,&manager).unwrap();preparation_retry_unchanged(&original);
    assert_ne!(manager.boot.get(),historic);assert_eq!(provider_request_json(&f,false)["boot"],manager.boot.get().to_string());
    assert_eq!(serde_json::from_slice::<serde_json::Value>(&fs::read(retire_marker(&f)).unwrap()).unwrap()["boot"],historic.to_string());
    for job in StartJob::ALL{assert!(!unpublish_payload(&f,job,false).exists());assert!(unpublish_payload(&f,job,true).exists());}
    assert!(manager.calls.borrow().is_empty()&&manager.process_calls.borrow().is_empty());
}

#[test]#[ignore="isolated same-boot final replay is readonly"]
fn macos_provider_retirement_root_same_boot_retry_reuses_original_nonce_and_inode(){
    let(f,manager)=unpublish_ready();provider_request_run(&f,&manager).unwrap();let p=provider_request_path(&f,false);let bytes=fs::read(&p).unwrap();let ino=fs::metadata(&p).unwrap().ino();
    provider_request_run(&f,&manager).unwrap();assert_eq!(fs::read(&p).unwrap(),bytes);assert_eq!(fs::metadata(p).unwrap().ino(),ino);
}

#[test]#[ignore="isolated next-boot replacement changes only the administrative view"]
fn macos_provider_retirement_root_next_boot_replaces_view_without_rewriting_archive(){
    let(f,manager)=unpublish_ready();provider_request_run(&f,&manager).unwrap();let p=provider_request_path(&f,false);let held=fs::File::open(&p).unwrap();
    let before=provider_request_json(&f,false);let ino=held.metadata().unwrap().ino();let archive=provider_archive_snapshot(&f);
    manager.boot.set(uuid::Uuid::new_v4());provider_request_run(&f,&manager).unwrap();let after=provider_request_json(&f,false);
    assert_ne!(before["operation"],after["operation"]);assert_ne!(before["boot"],after["boot"]);assert_ne!(fs::metadata(p).unwrap().ino(),ino);
    preparation_retry_unchanged(&archive);assert!(manager.calls.borrow().is_empty()&&manager.process_calls.borrow().is_empty());
}

#[test]#[ignore="isolated durable pending continuation"]
fn macos_provider_retirement_root_exact_pending_resumes_without_new_operation(){
    let(f,manager)=unpublish_ready();files::inject(files::Fault::ProviderRequestStaged);assert!(provider_request_run(&f,&manager).is_err());assert!(files::fault_consumed());
    let bytes=fs::read(provider_request_path(&f,true)).unwrap();let inode=fs::metadata(provider_request_path(&f,true)).unwrap().ino();
    assert!(!provider_request_path(&f,false).exists());provider_request_run(&f,&manager).unwrap();
    assert_eq!(fs::read(provider_request_path(&f,false)).unwrap(),bytes);assert_eq!(fs::metadata(provider_request_path(&f,false)).unwrap().ino(),inode);
}

#[test]#[ignore="isolated historical administrative metadata precedes fresh current authority"]
fn macos_provider_retirement_root_old_boot_pending_reconciles_before_fresh_current_view(){
    let(f,manager)=unpublish_ready();files::inject(files::Fault::ProviderRequestStaged);assert!(provider_request_run(&f,&manager).is_err());assert!(files::fault_consumed());
    let p=provider_request_path(&f,true);let before=fs::read(&p).unwrap();let held=fs::File::open(&p).unwrap();let ino=held.metadata().unwrap().ino();manager.boot.set(uuid::Uuid::new_v4());
    files::inject(files::Fault::ProviderRequestPublished);assert!(provider_request_run(&f,&manager).is_err());assert!(files::fault_consumed());
    let current=provider_request_path(&f,false);assert_eq!(fs::read(&current).unwrap(),before);assert_eq!(fs::metadata(&current).unwrap().ino(),ino);assert!(!p.exists());
    let inspector=CoordinatorInspector::new();let request=coordinator_request(lifecycle_wire::Kind::Retire,Some(uuid::Uuid::new_v4()));
    assert!(coordinator_run(&f,&manager,&inspector,&request).is_err());
    provider_request_run(&f,&manager).unwrap();assert_eq!(provider_request_json(&f,false)["boot"],manager.boot.get().to_string());
    assert_ne!(fs::metadata(&current).unwrap().ino(),ino);assert!(coordinator_run(&f,&manager,&inspector,&request).is_ok());
    let mut original=vec![0;before.len()];std::os::unix::fs::FileExt::read_at(&held,&mut original,0).unwrap();assert_eq!(original,before);
}

#[test]#[ignore="isolated every publication fault and lost acknowledgement"]
fn macos_provider_retirement_root_faults_preserve_exact_request_for_same_boot_retry(){
    for fault in [files::Fault::ProviderRequestStaged,files::Fault::ProviderRequestBeforeRename,files::Fault::ProviderRequestPublished,files::Fault::ProviderRequestAck]{
        let(f,manager)=unpublish_ready();files::inject(fault);assert!(provider_request_run(&f,&manager).is_err());assert!(files::fault_consumed());
        let before_rename=matches!(fault,files::Fault::ProviderRequestStaged|files::Fault::ProviderRequestBeforeRename);
        assert_eq!(provider_request_path(&f,true).exists(),before_rename);assert_eq!(provider_request_path(&f,false).exists(),!before_rename);
        let p=provider_request_path(&f,before_rename);let bytes=fs::read(&p).unwrap();let ino=fs::metadata(p).unwrap().ino();
        provider_request_run(&f,&manager).unwrap();assert_eq!(fs::read(provider_request_path(&f,false)).unwrap(),bytes);assert_eq!(fs::metadata(provider_request_path(&f,false)).unwrap().ino(),ino);
    }
}

#[test]#[ignore="isolated foreign current or pending is preserved"]
fn macos_provider_retirement_root_foreign_or_malformed_views_are_never_overwritten(){
    for staged in [false,true]{for bad in [b"{}".to_vec(),b"\x89PNG\r\n".to_vec(),vec![b'x';4097]]{
        let(f,manager)=unpublish_ready();let p=provider_request_path(&f,staged);fs::write(&p,&bad).unwrap();fs::set_permissions(&p,fs::Permissions::from_mode(0o644)).unwrap();let ino=fs::metadata(&p).unwrap().ino();
        assert!(provider_request_run(&f,&manager).is_err());assert_eq!(fs::read(&p).unwrap(),bad);assert_eq!(fs::metadata(p).unwrap().ino(),ino);
        assert!(!provider_request_path(&f,!staged).exists());
    }}
    // Valid canonical wire objects with foreign archive fields must also refuse.
    for staged in [false,true]{for field in ["source","release","publication"]{
        let(f,manager)=unpublish_ready();provider_request_run(&f,&manager).unwrap();
        let current=provider_request_path(&f,false);let path=provider_request_path(&f,staged);
        if staged{fs::rename(&current,&path).unwrap();}
        let original=fs::read_to_string(&path).unwrap();let value:serde_json::Value=serde_json::from_str(&original).unwrap();
        let old=serde_json::to_string(&value[field]).unwrap();let mut changed=value[field].clone();
        if field=="publication"{changed[0][0]=serde_json::json!(changed[0][0].as_u64().unwrap()^1);}else{changed[0]=serde_json::json!(changed[0].as_u64().unwrap()^1);}
        let needle=format!("\"{field}\":{old}");assert_eq!(original.matches(&needle).count(),1);
        let mutant=original.replacen(&needle,&format!("\"{field}\":{}",serde_json::to_string(&changed).unwrap()),1);
        assert_ne!(mutant,original);milvago_macos_artifact_identity::ApplicationRetirementRequest::from_bytes(mutant.as_bytes()).unwrap();
        fs::write(&path,&mutant).unwrap();let inode=fs::metadata(&path).unwrap().ino();
        assert!(provider_request_run(&f,&manager).is_err(),"foreign {field}, staged={staged}");
        assert_eq!(fs::read_to_string(&path).unwrap(),mutant);assert_eq!(fs::metadata(&path).unwrap().ino(),inode);
        assert!(!provider_request_path(&f,!staged).exists());
        fs::write(&path,&original).unwrap();provider_request_run(&f,&manager).unwrap();
        assert_eq!(fs::read_to_string(&current).unwrap(),original);assert!(!provider_request_path(&f,true).exists());
    }}
}

#[test]#[ignore="isolated fresh Root wheel normalization"]
fn macos_provider_retirement_root_group80_creation_normalizes_both_public_names_to_wheel(){
    let(f,manager)=unpublish_ready();struct Reset;impl Drop for Reset{fn drop(&mut self){unsafe{libc::setfsgid(0);}}}
    unsafe{libc::setfsgid(80);}let reset=Reset;assert_eq!(unsafe{libc::setfsgid(!0)},80);
    files::inject(files::Fault::ProviderRequestStaged);assert!(provider_request_run(&f,&manager).is_err());assert!(files::fault_consumed());
    let m=fs::metadata(provider_request_path(&f,true)).unwrap();assert_eq!((m.uid(),m.gid(),m.mode()&0o7777),(0,0,0o644));
    files::inject(files::Fault::LifecycleFenceStaged);assert!(provider_request_run(&f,&manager).is_err());assert!(files::fault_consumed());
    let m=fs::metadata(lifecycle_path(&f,true)).unwrap();assert_eq!((m.uid(),m.gid(),m.mode()&0o7777),(0,0,0o600));
    provider_request_run(&f,&manager).unwrap();drop(reset);let m=fs::metadata(provider_request_path(&f,false)).unwrap();assert_eq!((m.uid(),m.gid(),m.mode()&0o7777),(0,0,0o644));
    let m=fs::metadata(lifecycle_path(&f,false)).unwrap();assert_eq!((m.uid(),m.gid(),m.mode()&0o7777),(0,0,0o600));
    for staged in [false,true]{
        let(f,manager)=unpublish_ready();let context=lifecycle_context(&f);
        let bytes=network_lifecycle::State::initial(context).unwrap().fence(context).unwrap().encode(context).unwrap();
        lifecycle_seed(&f,&bytes,staged);let path=lifecycle_path(&f,staged);
        std::os::unix::fs::chown(&path,None,Some(80)).unwrap();let inode=fs::metadata(&path).unwrap().ino();
        assert!(provider_request_run(&f,&manager).is_err());assert_eq!(fs::read(&path).unwrap(),bytes);
        let m=fs::metadata(path).unwrap();assert_eq!((m.ino(),m.gid(),m.mode()&0o7777),(inode,80,0o600));
        assert!(!lifecycle_path(&f,!staged).exists());
    }
}

#[test]#[ignore="isolated original FD and current boot guards after actual staging"]
fn macos_provider_retirement_root_observer_changes_after_stage_prevent_publication(){
    for target in ["marker","key","stage","boot","account"]{
        let(f,manager)=unpublish_ready();let changed=Cell::new(false);
        let result=provider_request_observe(&f,&manager,BootstrapBudget::capture(std::time::Duration::from_secs(30)).unwrap(),||{
            if provider_request_path(&f,true).exists()&&!changed.get(){
                match target {
                    "marker"=>retire_replace(&retire_marker(&f)),"key"=>retire_replace(&f.registration().join("state.key")),
                    "stage"=>retire_replace(&provider_request_path(&f,true)),"boot"=>manager.boot.set(uuid::Uuid::new_v4()),_=>{},
                }
                changed.set(true);
            }
            Ok((if target=="account"&&changed.get(){changed_record(false)}else{ACCOUNT},MACHINE.into()))
        });
        assert!(changed.get(),"change never reached: {target}");assert!(result.is_err(),"{target}");assert!(!provider_request_path(&f,false).exists());
    }
}

#[test]#[ignore="isolated archive durability remains an original prerequisite"]
fn macos_provider_retirement_root_archive_sync_failure_creates_neither_request_file(){
    for kind in 0..2{
        let(f,manager)=unpublish_ready();let p=if kind==0{retire_done(&f)}else{launchd_receipt(&f)};let m=fs::metadata(p).unwrap();files::inject_sync_fault(m.dev(),m.ino());
        assert!(provider_request_run(&f,&manager).is_err());assert!(files::sync_fault_consumed());assert!(!provider_request_path(&f,false).exists()&&!provider_request_path(&f,true).exists());
    }
}

#[test]#[ignore="isolated closed writer namespace and orphan active denial"]
fn macos_provider_retirement_root_only_two_public_names_and_orphan_markers_deny_active_source(){
    for name in [crate::proxy::service_launchd::PROVIDER_RETIREMENT,crate::proxy::service_launchd::PROVIDER_RETIREMENT_STAGE]{
        let f=policy_fixture();let public=RootDirectory::fixture(f.path(),false).unwrap();let private=RootDirectory::fixture(&f.installation(),true).unwrap();
        assert!(private.create_leased(name,b"{}",0o644,&||Ok(())).is_err());assert!(public.create_leased(name,b"{}",0o600,&||Ok(())).is_err());
        assert!(public.create_leased(name,&vec![b'x';4097],0o644,&||Ok(())).is_err());assert!(!public.has_entry(name).unwrap());
        f.source().unwrap().finish().unwrap();public.create_leased(name,b"{}",0o644,&||Ok(())).unwrap().close().unwrap();
        assert!(f.source().is_err());assert!(retirement::require_active(&public,&private).is_err());
        public.close().unwrap();private.close().unwrap();
    }
}


#[test]#[ignore="isolated every Host still holds original installation locks"]
fn macos_provider_retirement_root_no_observer_runs_after_original_locks_close(){
    let(f,manager)=unpublish_ready();let count=Cell::new(0);let final_seen=Cell::new(false);
    provider_request_observe(&f,&manager,BootstrapBudget::capture(std::time::Duration::from_secs(30)).unwrap(),||{
        for path in [f.installation().join("enrollment.lock"),f.registration().join("state.lock")]{
            let file=fs::File::open(path).unwrap();assert!(fs2::FileExt::try_lock_exclusive(&file).is_err());
        }
        if provider_request_path(&f,false).exists(){final_seen.set(true);}count.set(count.get()+1);Ok((ACCOUNT,MACHINE.into()))
    }).unwrap();assert!(count.get()>3&&final_seen.get());f.identity().unwrap().finish().unwrap();
}
#[test]#[ignore="isolated original deadline crosses after final file checks before rename"]
fn macos_provider_retirement_root_expired_last_pure_lease_never_promotes_pending(){
    let(f,manager)=unpublish_ready();files::inject(files::Fault::ProviderRequestBeforeRenameDelay);
    let budget=BootstrapBudget::capture(std::time::Duration::from_secs(3)).unwrap();
    assert!(provider_request_observe(&f,&manager,budget,||Ok((ACCOUNT,MACHINE.into()))).is_err());assert!(files::fault_consumed());
    assert!(provider_request_path(&f,true).exists());assert!(!provider_request_path(&f,false).exists());
    milvago_macos_artifact_identity::ApplicationRetirementRequest::from_bytes(&fs::read(provider_request_path(&f,true)).unwrap()).unwrap();
}
