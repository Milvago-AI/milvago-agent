// Included in the root-only installation fixture module.
impl Fixture{
    fn handoff(&self)->Result<()>{handoff_source(self.source()?,||Ok((ACCOUNT,MACHINE.into())))}
    fn staged(&self)->std::path::PathBuf{self.path().join(".state.pending")}
    fn journal(&self,name:&str)->std::path::PathBuf{self.installation().join(format!("service-state.{name}.json"))}
}
fn handoff_fail(fixture:&Fixture,point:files::Fault){
    files::inject(point);assert!(fixture.handoff().is_err());assert!(files::fault_consumed());
}
#[test]#[ignore="isolated root CAP_CHOWN-only fixture"]
fn macos_handoff_root_seed_is_a_positive_list_without_deployment_or_history(){
    let fixture=fixture();
    fixture.update_state(|s|{
        s.authorization_generation=7;s.shadow_online=true;s.shadow_synced_at=Some(milvago_browser_agent::Timestamp::now());
        s.extension_data=serde_json::json!({"secret":"root-only-history"});
        s.detection.health.push(serde_json::json!({"root":"health"}));s.detection.event_receipts.push(serde_json::json!({"root":"receipt"}));
        s.detection.attempted_at=Some(milvago_browser_agent::Timestamp::now());s.enforcement_attempts.insert("chrome".into(),milvago_browser_agent::Timestamp::now());
    });
    let source=fixture.source().unwrap();let(key,data)=seed::prepare(&source).unwrap();
    let cipher=Aes256Gcm::new_from_slice(&key).unwrap();
    let plain=Zeroizing::new(cipher.decrypt((&data[1..13]).try_into().unwrap(),Payload{msg:&data[13..],aad:crate::AAD}).unwrap());
    let state:State=serde_json::from_slice(&plain).unwrap();
    assert_eq!(state.device_id,source.state.0.device_id);assert_eq!(state.credential,source.state.0.credential);
    assert_eq!(state.authorization_generation,7);assert_eq!(state.shadow_revision,source.state.0.shadow_revision);
    assert_eq!(state.detection.content_hash,source.state.0.detection.content_hash);
    assert!(state.machine.as_ref().unwrap().provision.is_none());assert_eq!(state.machine.as_ref().unwrap().fingerprint,MACHINE);
    assert!(!state.shadow_online&&state.shadow_synced_at.is_none()&&state.detection.attempted_at.is_none());
    assert!(state.detection.health.is_empty()&&state.detection.event_receipts.is_empty()&&state.queue.is_empty()&&state.shadow_queue.is_empty());
    assert!(state.pending_installation.is_none()&&state.pending_reinstallation.is_none()&&state.proxy_authority_floor.is_none());
    assert!(state.enforcement_attempts.is_empty());assert!(!String::from_utf8_lossy(&plain).contains("root-only-history"));
    assert!(!String::from_utf8_lossy(&plain).contains(&source.provision.0.bootstrap_token));
    super::super::documents(&state,&state.public_key,milvago_browser_agent::Timestamp::now()).unwrap();
}
#[test]#[ignore="isolated root CAP_CHOWN-only fixture"]
fn macos_handoff_root_seed_uses_independent_key_and_authenticated_ciphertext(){
    let fixture=fixture();let source=fixture.source().unwrap();let(a,x)=seed::prepare(&source).unwrap();let(b,y)=seed::prepare(&source).unwrap();
    assert_ne!(a.as_slice(),source.key_record.bytes());assert_ne!(a,b);assert_ne!(x,y);
    let cipher=Aes256Gcm::new_from_slice(source.key_record.bytes()).unwrap();
    assert!(cipher.decrypt((&x[1..13]).try_into().unwrap(),Payload{msg:&x[13..],aad:crate::AAD}).is_err());
}
#[test]#[ignore="isolated root CAP_CHOWN-only fixture"]
fn macos_handoff_root_publishes_real_ownership_and_keeps_registration_unchanged(){
    let fixture=fixture();fixture.publish().unwrap();let old=fs::read(fixture.registration().join("state.bin")).unwrap();
    let key=fs::read(fixture.registration().join("state.key")).unwrap();fixture.handoff().unwrap();
    let state=fixture.path().join("state");let meta=fs::symlink_metadata(&state).unwrap();
    assert_eq!((meta.uid(),meta.gid(),meta.mode()&0o7777),(ACCOUNT.uid,ACCOUNT.gid,0o700));
    assert_eq!(fs::read(&state.join("state.key")).unwrap_err().kind(),std::io::ErrorKind::PermissionDenied);
    assert!(!fixture.staged().exists());assert!(fixture.journal("complete").exists());
    assert_eq!(old,fs::read(fixture.registration().join("state.bin")).unwrap());assert_eq!(key,fs::read(fixture.registration().join("state.key")).unwrap());
}
#[test]#[ignore="isolated root CAP_CHOWN-only fixture"]
fn macos_handoff_root_recreated_account_refuses_each_delegation_phase(){
    for group in [false,true]{for phase in 0..7{
        let fixture=fixture();fixture.publish().unwrap();let state=fs::read(fixture.registration().join("state.bin")).unwrap();let mut called=false;
        let result=handoff_source(fixture.source().unwrap(),||{
            let trigger=match phase{0=>true,1=>fixture.journal("intent").exists(),2=>fixture.journal("prepared").exists(),
                3=>fixture.journal("delegating").exists(),4=>fs::metadata(fixture.staged()).is_ok_and(|m|m.uid()==ACCOUNT.uid),
                5=>fixture.path().join("state").exists(),_=>fixture.journal("complete").exists()};
            if trigger{called=true;Ok((changed_record(group),MACHINE.into()))}else{Ok((ACCOUNT,MACHINE.into()))}
        });
        assert!(called&&result.is_err());assert_eq!(fs::read(fixture.registration().join("state.bin")).unwrap(),state);
        assert_eq!(fixture.journal("intent").exists(),phase!=0);assert_eq!(fixture.journal("prepared").exists(),phase>=2);
        assert_eq!(fixture.journal("delegating").exists(),phase>=3);assert_eq!(fixture.path().join("state").exists(),phase>=5);
        assert_eq!(fixture.journal("complete").exists(),phase==6);
        assert_eq!(fixture.staged().exists(),(2..5).contains(&phase));
        if phase>=2{let path=if phase>=5{fixture.path().join("state")}else{fixture.staged()};
            assert_eq!(fs::metadata(path).unwrap().uid(),if phase>=4{ACCOUNT.uid}else{0});}
    }}
}
#[test]#[ignore="isolated root CAP_CHOWN-only fixture"]
fn macos_handoff_root_retry_keeps_same_directory_and_durable_records(){
    let fixture=fixture();fixture.publish().unwrap();fixture.handoff().unwrap();
    let inode=fs::metadata(fixture.path().join("state")).unwrap().ino();
    let intent=fs::read(fixture.journal("intent")).unwrap();let prepared=fs::read(fixture.journal("prepared")).unwrap();
    fixture.handoff().unwrap();assert_eq!(inode,fs::metadata(fixture.path().join("state")).unwrap().ino());
    assert_eq!(intent,fs::read(fixture.journal("intent")).unwrap());assert_eq!(prepared,fs::read(fixture.journal("prepared")).unwrap());
}
#[test]#[ignore="isolated root CAP_CHOWN-only fixture"]
fn macos_handoff_root_refuses_any_existing_service_store_without_reset(){
    for populated in [false,true]{let fixture=fixture();fixture.publish().unwrap();let path=fixture.path().join("state");
        fs::create_dir(&path).unwrap();if populated{fs::write(path.join("state.bin"),b"existing-floor-and-queue").unwrap();}
        let inode=fs::metadata(&path).unwrap().ino();assert!(fixture.handoff().is_err());assert!(!fixture.journal("intent").exists());
        assert_eq!(inode,fs::metadata(&path).unwrap().ino());if populated{assert_eq!(fs::read(path.join("state.bin")).unwrap(),b"existing-floor-and-queue");}
    }
}
#[test]#[ignore="isolated root CAP_CHOWN-only fixture"]
fn macos_handoff_root_requires_identical_published_private_and_public_anchor(){
    for published in [false,true]{let fixture=fixture();if published{fixture.publish().unwrap();
        let mut binding=Binding::parse(&fs::read(fixture.public()).unwrap(),crate::extension_update::EDITION).unwrap();
        binding.enrollment.installation_id=uuid::Uuid::new_v4().to_string();fs::write(fixture.public(),serde_json::to_vec(&binding).unwrap()).unwrap();}
        assert!(fixture.handoff().is_err());assert!(!fixture.journal("intent").exists());
    }
}
#[test]#[ignore="isolated root CAP_CHOWN-only fixture"]
fn macos_handoff_root_changed_source_never_regenerates_a_prepared_seed(){
    let fixture=fixture();fixture.publish().unwrap();handoff_fail(&fixture,files::Fault::HandoffStaged);
    let before=fs::read(fixture.staged().join("state.key")).unwrap();let intent=fs::read(fixture.journal("intent")).unwrap();
    fixture.update_state(|s|s.shadow_online=!s.shadow_online);assert!(fixture.handoff().is_err());
    assert_eq!(before,fs::read(fixture.staged().join("state.key")).unwrap());assert_eq!(intent,fs::read(fixture.journal("intent")).unwrap());
}
#[test]#[ignore="isolated root CAP_CHOWN-only fixture"]
fn macos_handoff_root_interrupted_intent_is_not_silently_restarted(){
    let fixture=fixture();fixture.publish().unwrap();handoff_fail(&fixture,files::Fault::HandoffIntent);
    let old=fs::read(fixture.journal("intent")).unwrap();assert!(!fixture.staged().exists());
    assert!(fixture.handoff().is_err());assert_eq!(old,fs::read(fixture.journal("intent")).unwrap());assert!(!fixture.path().join("state").exists());
}
#[test]#[ignore="isolated root CAP_CHOWN-only fixture"]
fn macos_handoff_root_phase_failures_resume_without_changing_identity(){
    for point in [files::Fault::HandoffStaged,files::Fault::HandoffPrepared,files::Fault::HandoffDelegating,
        files::Fault::HandoffDirectory,files::Fault::HandoffBeforeRename,files::Fault::HandoffAfterRename,files::Fault::HandoffComplete]{
        let fixture=fixture();fixture.publish().unwrap();handoff_fail(&fixture,point);
        let intent=fs::read(fixture.journal("intent")).unwrap();fixture.handoff().unwrap();
        assert_eq!(intent,fs::read(fixture.journal("intent")).unwrap());assert!(fixture.journal("complete").exists());
    }
}
#[test]#[ignore="isolated root CAP_CHOWN-only fixture"]
fn macos_handoff_root_partial_leaf_transfers_recover_only_before_delegation(){
    for point in [files::Fault::HandoffKey,files::Fault::HandoffData,files::Fault::HandoffLock]{
        let fixture=fixture();fixture.publish().unwrap();handoff_fail(&fixture,point);
        assert_eq!(fs::metadata(fixture.staged()).unwrap().uid(),0);assert!(!fixture.journal("delegating").exists());
        let prepared=fs::read(fixture.journal("prepared")).unwrap();fixture.handoff().unwrap();
        assert_eq!(prepared,fs::read(fixture.journal("prepared")).unwrap());
    }
}
#[test]#[ignore="isolated root CAP_CHOWN-only fixture"]
fn macos_handoff_root_delegating_recovery_never_reads_or_reclaims_leaf_bytes(){
    use std::os::fd::AsRawFd;
    let fixture=fixture();fixture.publish().unwrap();handoff_fail(&fixture,files::Fault::HandoffDelegating);
    let parent=File::open(fixture.staged()).unwrap();
    assert_eq!(unsafe{libc::fchownat(parent.as_raw_fd(),c"state.key".as_ptr(),0,0,libc::AT_SYMLINK_NOFOLLOW)},0);
    // A malformed key of the same size is no longer parsed by root after the
    // durable delegation marker. The service's AEAD reader will reject it.
    fs::write(fixture.staged().join("state.key"),[0u8;32]).unwrap();
    assert_eq!(unsafe{libc::fchownat(parent.as_raw_fd(),c"state.key".as_ptr(),ACCOUNT.uid,ACCOUNT.gid,libc::AT_SYMLINK_NOFOLLOW)},0);
    fixture.handoff().unwrap();assert!(fixture.journal("complete").exists());
}
#[test]#[ignore="isolated root CAP_CHOWN-only fixture"]
fn macos_handoff_root_linked_or_unexpected_staged_files_are_refused(){
    for kind in 0..3{let fixture=fixture();fixture.publish().unwrap();handoff_fail(&fixture,files::Fault::HandoffStaged);
        let stage=fixture.staged();match kind{
            0=>{fs::rename(stage.join("state.key"),fixture.installation().join("other.key")).unwrap();symlink(fixture.installation().join("other.key"),stage.join("state.key")).unwrap();},
            1=>{fs::hard_link(stage.join("state.key"),fixture.installation().join("other.key")).unwrap();},
            _=>{fs::write(stage.join("extra-secret"),b"unexpected").unwrap();},
        }
        assert!(fixture.handoff().is_err());assert!(!fixture.journal("prepared").exists());assert!(!fixture.path().join("state").exists());
    }
}
#[test]#[ignore="isolated root CAP_CHOWN-only fixture"]
fn macos_handoff_root_journal_corruption_never_overwrites_a_stage(){
    let fixture=fixture();fixture.publish().unwrap();handoff_fail(&fixture,files::Fault::HandoffPrepared);
    let key=fs::read(fixture.staged().join("state.key")).unwrap();fs::write(fixture.journal("prepared"),b"{").unwrap();
    assert!(fixture.handoff().is_err());assert_eq!(key,fs::read(fixture.staged().join("state.key")).unwrap());
}
#[test]#[ignore="isolated root CAP_CHOWN-only fixture"]
fn macos_handoff_root_respects_the_staged_store_lock(){
    let fixture=fixture();fixture.publish().unwrap();handoff_fail(&fixture,files::Fault::HandoffStaged);
    let lock=fs::OpenOptions::new().read(true).write(true).open(fixture.staged().join("state.lock")).unwrap();fs2::FileExt::try_lock_exclusive(&lock).unwrap();
    assert!(fixture.handoff().is_err());assert!(!fixture.journal("prepared").exists());drop(lock);fixture.handoff().unwrap();
}
#[test]#[ignore="isolated root CAP_CHOWN-only fixture"]
fn macos_handoff_root_never_replaces_a_destination_that_arrives_late(){
    let fixture=fixture();fixture.publish().unwrap();handoff_fail(&fixture,files::Fault::HandoffBeforeRename);
    let current=fixture.path().join("state");fs::create_dir(&current).unwrap();fs::write(current.join("sentinel"),b"preserved").unwrap();
    assert!(fixture.handoff().is_err());assert_eq!(fs::read(current.join("sentinel")).unwrap(),b"preserved");assert!(fixture.staged().exists());
}
#[test]#[ignore="isolated root CAP_CHOWN-only fixture"]
fn macos_handoff_root_capability_profile_denies_cross_parent_directory_rename(){
    use std::os::fd::AsRawFd;
    let fixture=fixture();let a=fixture.path().join("a");let b=fixture.path().join("b");fs::create_dir(&a).unwrap();fs::create_dir(&b).unwrap();
    let child=a.join("child");fs::create_dir(&child).unwrap();fs::set_permissions(&child,fs::Permissions::from_mode(0o700)).unwrap();
    let file=File::open(&child).unwrap();assert_eq!(unsafe{libc::fchown(file.as_raw_fd(),ACCOUNT.uid,ACCOUNT.gid)},0);drop(file);
    assert_eq!(fs::rename(&child,b.join("child")).unwrap_err().kind(),std::io::ErrorKind::PermissionDenied);
    fs::rename(&child,a.join("renamed")).unwrap();assert_eq!(File::open(a.join("renamed")).unwrap_err().kind(),std::io::ErrorKind::PermissionDenied);
}

// Learn the last callback from a successful real publication so this oracle
// follows the phase boundary rather than a hard-coded callback count.
fn anchor_final_callback(retry:bool)->usize{
    let f=fixture();if retry{f.publish().unwrap();}let mut calls=0;
    publish_source(f.source().unwrap(),||{calls+=1;Ok((ACCOUNT,MACHINE.into()))}).unwrap();assert!(calls>0);calls
}
fn handoff_final_callback()->usize{
    let f=fixture();f.publish().unwrap();let mut calls=0;
    handoff_source(f.source().unwrap(),||{calls+=1;Ok((ACCOUNT,MACHINE.into()))}).unwrap();assert!(calls>0);calls
}
fn replace_root_record(path:&Path){
    let bytes=fs::read(path).unwrap();let mode=fs::metadata(path).unwrap().mode()&0o7777;
    let kept=path.with_extension("retained-original");fs::rename(path,&kept).unwrap();fs::write(path,bytes).unwrap();fs::set_permissions(path,fs::Permissions::from_mode(mode)).unwrap();
    assert_ne!(fs::metadata(path).unwrap().ino(),fs::metadata(kept).unwrap().ino());
}
#[test]#[ignore="isolated root-only filesystem fixture"]
fn macos_install_root_last_callback_cannot_replace_either_original_anchor(){
    let last=anchor_final_callback(false);
    for private in [false,true]{let f=fixture();let mut calls=0;let mut changed=false;
        let result=publish_source(f.source().unwrap(),||{calls+=1;if calls==last{changed=true;replace_root_record(&if private{f.private()}else{f.public()});}Ok((ACCOUNT,MACHINE.into()))});
        assert!(changed&&result.is_err());assert!(f.private().exists()&&f.public().exists());
    }
}
#[test]#[ignore="isolated root-only filesystem fixture"]
fn macos_install_root_retry_last_callback_cannot_replace_the_public_anchor(){
    let last=anchor_final_callback(true);let f=fixture();f.publish().unwrap();let mut calls=0;let mut changed=false;
    let result=publish_source(f.source().unwrap(),||{calls+=1;if calls==last{changed=true;replace_root_record(&f.public());}Ok((ACCOUNT,MACHINE.into()))});
    assert!(changed&&result.is_err());
}
#[test]#[ignore="isolated root-only filesystem fixture"]
fn macos_install_root_retry_preserves_initial_public_and_pending_record_identities(){
    for pending in [false,true]{let f=fixture();if pending{files::inject(files::Fault::PublicStaged);assert!(f.publish().is_err());assert!(files::fault_consumed());}else{f.publish().unwrap();}
        let path=if pending{f.path().join(".anchor.pending")}else{f.public()};let mut calls=0;let mut changed=false;
        let result=publish_source(f.source().unwrap(),||{calls+=1;if calls==2{changed=true;replace_root_record(&path);}Ok((ACCOUNT,MACHINE.into()))});
        assert!(changed&&result.is_err());assert_eq!(f.public().exists(),!pending);
    }
}
#[test]#[ignore="isolated root-only filesystem fixture"]
fn macos_install_root_retained_anchor_detects_later_replacement_and_content_mutation(){
    for private in [false,true]{for replacement in [false,true]{let f=jobs_fixture();let source=f.source().unwrap();let budget=ComponentBudget::capture(&source).unwrap();
        let binding=candidate(&source,uuid::Uuid::new_v4().to_string()).unwrap();let anchor=publish_retained(&source,&budget,&binding,||Ok((ACCOUNT,MACHINE.into()))).unwrap();
        let path=if private{f.private()}else{f.public()};if replacement{replace_root_record(&path);}else{let mut bytes=fs::read(&path).unwrap();bytes[0]=b'!';fs::write(&path,bytes).unwrap();}
        assert!(anchor.check(&source).is_err());anchor.close().unwrap();source.finish().unwrap();
    }}
}
#[test]#[ignore="isolated root-only filesystem fixture"]
fn macos_install_root_planned_binding_refuses_other_account_or_enrollment_before_writing(){
    for which in 0..4{let f=jobs_fixture();let source=f.source().unwrap();let budget=ComponentBudget::capture(&source).unwrap();let mut binding=candidate(&source,uuid::Uuid::new_v4().to_string()).unwrap();
        match which{0=>binding.enrollment.agent_uid+=1,1=>binding.enrollment.device_id.push('x'),2=>binding.enrollment.installation_id=uuid::Uuid::nil().to_string(),_=>binding.enrollment.origin="https://other.invalid".into()}
        assert!(publish_retained(&source,&budget,&binding,||Ok((ACCOUNT,MACHINE.into()))).is_err());assert!(!f.private().exists()&&!f.public().exists());source.finish().unwrap();
    }
}
#[test]#[ignore="isolated root-only filesystem fixture"]
fn macos_install_root_planned_binding_refuses_previous_progress_instead_of_resuming(){
    for which in 0..3{let f=jobs_fixture();let source=f.source().unwrap();let budget=ComponentBudget::capture(&source).unwrap();let binding=candidate(&source,uuid::Uuid::new_v4().to_string()).unwrap();let bytes=serde_json::to_vec(&binding).unwrap();
        let path=match which{0=>f.private(),1=>f.public(),_=>f.path().join(".anchor.pending")};fs::write(&path,&bytes).unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(if which==0{0o600}else{0o644})).unwrap();
        let old=fs::metadata(&path).unwrap().ino();assert!(publish_retained(&source,&budget,&binding,||Ok((ACCOUNT,MACHINE.into()))).is_err());assert_eq!(fs::read(&path).unwrap(),bytes);assert_eq!(fs::metadata(&path).unwrap().ino(),old);assert_eq!(f.private().exists(),which==0);source.finish().unwrap();
    }
}
#[test]#[ignore="isolated root-only filesystem fixture"]
fn macos_install_root_planned_binding_refuses_pending_inserted_after_private_publication(){
    let f=jobs_fixture();let source=f.source().unwrap();let budget=ComponentBudget::capture(&source).unwrap();let binding=candidate(&source,uuid::Uuid::new_v4().to_string()).unwrap();let bytes=serde_json::to_vec(&binding).unwrap();let path=f.path().join(".anchor.pending");let mut changed=false;
    let result=publish_retained(&source,&budget,&binding,||{if f.private().exists()&&!changed{changed=true;fs::write(&path,&bytes).unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o644)).unwrap();}Ok((ACCOUNT,MACHINE.into()))});
    assert!(changed&&result.is_err());assert!(!f.public().exists());assert_eq!(fs::read(path).unwrap(),bytes);source.finish().unwrap();
}
#[test]#[ignore="isolated CHOWN-only retained phase fixture"]
fn macos_handoff_root_anchor_and_state_phases_keep_one_original_source_and_planned_id(){
    let f=jobs_fixture();let source=f.source().unwrap();let budget=ComponentBudget::capture(&source).unwrap();let binding=candidate(&source,uuid::Uuid::new_v4().to_string()).unwrap();let root=fs::read(f.registration().join("state.bin")).unwrap();let mut calls=0;
    let mut observe=||{calls+=1;assert!(f.source().is_err());Ok((ACCOUNT,MACHINE.into()))};
    let anchor=publish_retained(&source,&budget,&binding,&mut observe).unwrap();let handoff=handoff_retained(&source,&budget,&anchor,&mut observe).unwrap();assert!(calls>5);
    anchor.check(&source).unwrap();handoff.check(&source.public,&source.installation).unwrap();budget.check().unwrap();assert!(f.source().is_err());
    assert!(Binding::parse(&fs::read(f.public()).unwrap(),crate::extension_update::EDITION).unwrap()==binding);
    assert_eq!(fs::read(f.registration().join("state.bin")).unwrap(),root);assert_eq!(File::open(f.path().join("state/state.key")).unwrap_err().kind(),std::io::ErrorKind::PermissionDenied);
    handoff.close().unwrap();anchor.close().unwrap();source.finish().unwrap();budget.check().unwrap();f.source().unwrap().finish().unwrap();
}
#[test]#[ignore="isolated CHOWN-only retained phase fixture"]
fn macos_handoff_root_last_callback_cannot_replace_any_original_journal(){
    let last=handoff_final_callback();
    for name in ["intent","prepared","delegating","complete"]{let f=fixture();f.publish().unwrap();let mut calls=0;let mut changed=false;
        let result=handoff_source(f.source().unwrap(),||{calls+=1;if calls==last{changed=true;replace_root_record(&f.journal(name));}Ok((ACCOUNT,MACHINE.into()))});
        assert!(changed&&result.is_err());assert!(f.journal("complete").exists());
    }
}
#[test]#[ignore="isolated CHOWN-only retained phase fixture"]
fn macos_handoff_root_retained_witness_checks_each_original_journal_after_return(){
    for name in ["intent","prepared","delegating","complete"]{let f=jobs_fixture();f.publish().unwrap();let source=f.source().unwrap();let budget=ComponentBudget::capture(&source).unwrap();
        let anchor=Anchor::capture(&source).unwrap();let handoff=handoff_retained(&source,&budget,&anchor,||Ok((ACCOUNT,MACHINE.into()))).unwrap();handoff.check(&source.public,&source.installation).unwrap();replace_root_record(&f.journal(name));assert!(handoff.check(&source.public,&source.installation).is_err());handoff.close().unwrap();anchor.close().unwrap();source.finish().unwrap();
    }
}
#[test]#[ignore="isolated CHOWN-only retained phase fixture"]
fn macos_handoff_root_fresh_phase_refuses_completed_or_interrupted_handoff(){
    for complete in [false,true]{let f=jobs_fixture();f.publish().unwrap();if complete{f.handoff().unwrap();}else{handoff_fail(&f,files::Fault::HandoffPrepared);}
        let old=fs::read(f.journal("intent")).unwrap();let source=f.source().unwrap();let budget=ComponentBudget::capture(&source).unwrap();let anchor=Anchor::capture(&source).unwrap();assert!(handoff_retained(&source,&budget,&anchor,||Ok((ACCOUNT,MACHINE.into()))).is_err());assert_eq!(fs::read(f.journal("intent")).unwrap(),old);anchor.close().unwrap();source.finish().unwrap();
    }
}
#[test]#[ignore="isolated CHOWN-only retained phase fixture"]
fn macos_handoff_root_original_elapsed_publication_budget_cannot_be_recaptured(){
    let f=jobs_fixture();let source=f.source().unwrap();let mut budget=ComponentBudget::capture(&source).unwrap();budget.policy=budget.policy.elapsed_for_test();let binding=candidate(&source,uuid::Uuid::new_v4().to_string()).unwrap();
    assert!(ComponentBudget::capture(&source).is_ok());assert!(publish_retained(&source,&budget,&binding,||Ok((ACCOUNT,MACHINE.into()))).is_err());assert!(!f.private().exists());source.finish().unwrap();
    f.publish().unwrap();let source=f.source().unwrap();let mut budget=ComponentBudget::capture(&source).unwrap();budget.policy=budget.policy.elapsed_for_test();let anchor=Anchor::capture(&source).unwrap();assert!(ComponentBudget::capture(&source).is_ok());assert!(handoff_retained(&source,&budget,&anchor,||Ok((ACCOUNT,MACHINE.into()))).is_err());assert!(!f.journal("intent").exists());anchor.close().unwrap();source.finish().unwrap();
}
#[test]#[ignore="isolated CHOWN-only retained phase fixture"]
fn macos_handoff_root_fresh_handoff_cannot_recapture_a_replaced_original_anchor(){
    for private in [false,true]{let f=jobs_fixture();let source=f.source().unwrap();let budget=ComponentBudget::capture(&source).unwrap();let binding=candidate(&source,uuid::Uuid::new_v4().to_string()).unwrap();
        let anchor=publish_retained(&source,&budget,&binding,||Ok((ACCOUNT,MACHINE.into()))).unwrap();replace_root_record(&if private{f.private()}else{f.public()});
        Anchor::capture(&source).unwrap().close().unwrap();
        assert!(handoff_retained(&source,&budget,&anchor,||Ok((ACCOUNT,MACHINE.into()))).is_err());assert!(!f.journal("intent").exists()&&!f.staged().exists());anchor.close().unwrap();source.finish().unwrap();
    }
}
#[test]#[ignore="isolated CHOWN-only retained phase fixture"]
fn macos_handoff_root_standalone_historical_release_does_not_grant_fresh_preparation(){
    let f=jobs_fixture();binary_expiry(&f,-60);let source=f.source().unwrap();assert!(ComponentBudget::capture(&source).is_err());source.finish().unwrap();
    f.publish().unwrap();f.handoff().unwrap();let source=f.source().unwrap();assert!(ComponentBudget::capture(&source).is_err());source.finish().unwrap();
}
#[test]#[ignore="isolated CHOWN-only retained phase fixture"]
fn macos_handoff_root_pure_lease_failure_before_directory_delegation_keeps_root_custody(){
    let f=fixture();f.publish().unwrap();let source=f.source().unwrap();
    let lease_refused=std::cell::Cell::new(false);
    let result=files::handoff(&source.public,&source.installation,[27;32],ACCOUNT.uid,ACCOUNT.gid,true,||seed::prepare(&source),||Ok(()),||{
        if f.journal("delegating").exists(){lease_refused.set(true);Err(refused())}else{Ok(())}
    });
    assert!(lease_refused.get()&&result.is_err());assert!(!f.path().join("state").exists()&&!f.journal("complete").exists());assert_eq!(fs::metadata(f.staged()).unwrap().uid(),0);source.finish().unwrap();
}
#[test]#[ignore="isolated CHOWN-only retained phase fixture"]
fn macos_handoff_root_directory_delegation_checks_lease_immediately_before_chown(){
    let f=fixture();let path=f.path().join("delegation-oracle");fs::create_dir(&path).unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o700)).unwrap();let calls=std::cell::Cell::new(0);
    assert!(files::delegate_handoff_fixture(&path,ACCOUNT.uid,ACCOUNT.gid,||{calls.set(calls.get()+1);Err(refused())}).is_err());assert_eq!(calls.get(),1);assert_eq!(fs::metadata(&path).unwrap().uid(),0);File::open(&path).unwrap();
    files::delegate_handoff_fixture(&path,ACCOUNT.uid,ACCOUNT.gid,||Ok(())).unwrap();assert_eq!((fs::metadata(&path).unwrap().uid(),fs::metadata(&path).unwrap().gid()),(ACCOUNT.uid,ACCOUNT.gid));assert_eq!(File::open(&path).unwrap_err().kind(),std::io::ErrorKind::PermissionDenied);
}
#[test]#[ignore="isolated CHOWN-only retained phase fixture"]
fn macos_handoff_root_last_predelegation_guard_cannot_replace_a_transferred_leaf(){
    use std::os::fd::AsRawFd;
    for name in ["state.key","state.bin","state.lock"]{let f=fixture();f.publish().unwrap();let path=f.staged().join(name);let mut original=None;let mut changed=false;
        let result=handoff_source(f.source().unwrap(),||{
            if !changed&&fs::metadata(f.staged()).is_ok_and(|m|m.uid()==0){
                if let Ok(metadata)=fs::symlink_metadata(&path){
                    if metadata.uid()==0&&original.is_none(){original=Some(Zeroizing::new(fs::read(&path).unwrap()));}
                    if metadata.uid()==ACCOUNT.uid&&f.journal("delegating").exists(){
                        let kept=f.installation().join("transferred-original");fs::rename(&path,&kept).unwrap();
                        fs::write(&path,original.as_ref().unwrap().as_slice()).unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o600)).unwrap();
                        let file=File::open(&path).unwrap();assert_eq!(unsafe{libc::fchown(file.as_raw_fd(),ACCOUNT.uid,ACCOUNT.gid)},0);drop(file);
                        assert_ne!(metadata.ino(),fs::symlink_metadata(&path).unwrap().ino());changed=true;
                    }
                }
            }Ok((ACCOUNT,MACHINE.into()))
        });
        assert!(changed&&result.is_err());assert_eq!(fs::read(f.journal("delegating")).unwrap(),fs::read(f.journal("prepared")).unwrap());
        assert_eq!(fs::metadata(f.staged()).unwrap().uid(),0);assert!(!f.path().join("state").exists()&&!f.journal("complete").exists());
    }
}
#[test]#[ignore="isolated CHOWN-only retained phase fixture"]
fn macos_handoff_root_last_predelegation_guard_cannot_redirect_or_block_the_stage(){
    for which in 0..3{let f=fixture();f.publish().unwrap();let stage=f.staged();let moved=f.path().join("moved-stage");let current=f.path().join("state");let mut changed=false;let mut inode=0;
        let result=handoff_source(f.source().unwrap(),||{
            if !changed&&f.journal("delegating").exists(){
                let m=fs::metadata(&stage).unwrap();assert_eq!(m.uid(),0);inode=m.ino();
                if which<2{fs::rename(&stage,&moved).unwrap();if which==1{fs::create_dir(&stage).unwrap();fs::set_permissions(&stage,fs::Permissions::from_mode(0o700)).unwrap();}}
                else{fs::create_dir(&current).unwrap();fs::write(current.join("sentinel"),b"preserve").unwrap();}
                changed=true;
            }Ok((ACCOUNT,MACHINE.into()))
        });
        assert!(changed&&result.is_err());let retained=fs::metadata(if which<2{&moved}else{&stage}).unwrap();
        assert_eq!((retained.ino(),retained.uid(),retained.gid(),retained.mode()&0o7777),(inode,0,0,0o700));
        assert!(!f.journal("complete").exists());if which==2{assert_eq!(fs::read(current.join("sentinel")).unwrap(),b"preserve");}else{assert!(!current.exists());}
    }
}
