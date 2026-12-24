fn release_forward_fence(f:&Fixture){
    assert!(f.path().join(crate::proxy::service_launchd::RELEASE_MUTATION).exists());assert!(!application_activation_clear(f.path()));assert!(f.source().is_err());
}
fn release_forward_decision(f:&Fixture)->(u64,Vec<u8>){let path=f.installation().join(files::release_commit::NAME);(fs::metadata(&path).unwrap().ino(),fs::read(path).unwrap())}
#[test]#[ignore="isolated production publication requires a complete live held durable decision"]
fn macos_release_forward_root_requires_commit_before_any_publication(){
    let(f,locks,mut swap)=release_commit_ready();assert!(swap.publish_coordinator(&release_coordinator_clock(),&||Ok(()),&||Ok(())).is_err());assert!(!f.installation().join(ng::STORE).exists());assert!(swap.coordinator_publication_witness(&||Ok(()),&||Ok(())).is_err());
    swap.record_commit(&||Ok(()),&||Ok(())).unwrap();swap.publish_coordinator(&release_coordinator_clock(),&||Ok(()),&||Ok(())).unwrap();assert_ne!(swap.coordinator_publication_witness(&||Ok(()),&||Ok(())).unwrap(),[0;32]);release_forward_fence(&f);release_binary_close(swap,locks);
}
#[test]#[ignore="isolated durable commit precedes production generation publication and preserves quota and identity"]
fn macos_release_forward_root_committed_publication_keeps_history_quota_and_fence(){
    for mode in [1,2]{
        let(f,locks,mut swap)=release_commit_ready_mode(mode);let initial=release_coordinator_initial(&f);let before=quota_plain(&f,swap.identity().unwrap(),&initial);let original=commit_snapshot(&f);
        swap.record_commit(&||Ok(()),&||Ok(())).unwrap();let decision=release_forward_decision(&f);let witness=swap.decision_witness(&||Ok(()),&||Ok(())).unwrap();
        swap.publish_coordinator(&release_coordinator_clock(),&||Ok(()),&||Ok(())).unwrap();release_coordinator_reopen(&f,&swap,if mode==1{1}else{2});
        assert_eq!(swap.decision_witness(&||Ok(()),&||Ok(())).unwrap(),witness);assert_eq!(release_forward_decision(&f),decision);assert_eq!(before["ledger"],quota_plain(&f,swap.identity().unwrap(),&initial)["ledger"]);runtime_swap_unchanged(&original);
        assert!(swap.publish_coordinator(&release_coordinator_clock(),&||Ok(()),&||Ok(())).is_err());assert!(swap.rollback(&||Ok(()),&||Ok(())).is_err());assert!(swap.apply_lifecycle_metadata(&||Ok(()),&||Ok(())).is_err());release_forward_fence(&f);release_binary_close(swap,locks);
    }
}
#[test]#[ignore="isolated uninitialized legacy quota initializes once only after the durable choice"]
fn macos_release_forward_root_initial_quota_waits_for_decision(){
    let(f,locks,mut swap)=release_commit_ready_mode(4);assert!(!f.installation().join(dq::CURRENT).exists());assert!(swap.publish_coordinator(&release_coordinator_clock(),&||Ok(()),&||Ok(())).is_err());assert!(!f.installation().join(dq::CURRENT).exists());
    swap.record_commit(&||Ok(()),&||Ok(())).unwrap();swap.publish_coordinator(&release_coordinator_clock(),&||Ok(()),&||Ok(())).unwrap();release_coordinator_reopen(&f,&swap,1);let quota=fs::read(f.installation().join(dq::CURRENT)).unwrap();assert!(swap.publish_coordinator(&release_coordinator_clock(),&||Ok(()),&||Ok(())).is_err());assert_eq!(fs::read(f.installation().join(dq::CURRENT)).unwrap(),quota);release_forward_fence(&f);release_binary_close(swap,locks);
}
#[test]#[ignore="isolated a same-byte replacement cannot supply the held decision for publication"]
fn macos_release_forward_root_foreign_decision_inode_cannot_publish(){
    let(f,locks,mut swap)=release_commit_ready();swap.record_commit(&||Ok(()),&||Ok(())).unwrap();let path=f.installation().join(files::release_commit::NAME);retire_replace(&path);let foreign=release_forward_decision(&f);
    assert!(swap.publish_coordinator(&release_coordinator_clock(),&||Ok(()),&||Ok(())).is_err());assert!(!f.installation().join(ng::STORE).exists());assert_eq!(release_forward_decision(&f),foreign);assert!(swap.rollback(&||Ok(()),&||Ok(())).is_err());assert!(swap.close().is_err());for lock in locks{files::close(lock).unwrap();}release_forward_fence(&f);
}
#[test]#[ignore="isolated a failed original guard is latched even if a caller restores it"]
fn macos_release_forward_root_guard_loss_cannot_be_erased_by_retry(){
    let(f,locks,mut swap)=release_commit_ready();swap.record_commit(&||Ok(()),&||Ok(())).unwrap();let decision=release_forward_decision(&f);
    assert!(swap.publish_coordinator(&release_coordinator_clock(),&||Err(refused()),&||Ok(())).is_err());assert!(!f.installation().join(ng::STORE).exists());assert!(swap.publish_coordinator(&release_coordinator_clock(),&||Ok(()),&||Ok(())).is_err());assert!(swap.coordinator_publication_witness(&||Ok(()),&||Ok(())).is_err());assert_eq!(release_forward_decision(&f),decision);assert!(swap.rollback(&||Ok(()),&||Ok(())).is_err());release_forward_fence(&f);release_binary_close(swap,locks);
}
#[test]#[ignore="isolated partial forward publication retains the exact durable choice and forbids rollback"]
fn macos_release_forward_root_interrupted_publication_preserves_committed_choice(){
    for point in [files::Fault::GenerationPlanned,files::Fault::GenerationPrepared,files::Fault::GenerationPublished,files::Fault::GenerationBeforeHead]{
        let(f,locks,mut swap)=release_commit_ready();swap.record_commit(&||Ok(()),&||Ok(())).unwrap();let decision=release_forward_decision(&f);files::inject(point);
        assert!(swap.publish_coordinator(&release_coordinator_clock(),&||Ok(()),&||Ok(())).is_err());assert!(files::fault_consumed());assert_eq!(release_forward_decision(&f),decision);assert!(swap.publish_coordinator(&release_coordinator_clock(),&||Ok(()),&||Ok(())).is_err());assert!(swap.rollback(&||Ok(()),&||Ok(())).is_err());release_forward_fence(&f);release_binary_close(swap,locks);
    }
}
#[test]#[ignore="isolated committed publication never replaces a foreign global coordinator file"]
fn macos_release_forward_root_foreign_global_file_is_preserved(){
    let(f,locks,mut swap)=release_commit_ready();swap.record_commit(&||Ok(()),&||Ok(())).unwrap();let decision=release_forward_decision(&f);let path=launchd_path(&f).join(crate::proxy::service_jobs::CoordinatorJob::names().1);fs::write(&path,b"\x89PNG\r\n\x1a\n").unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o644)).unwrap();let inode=fs::metadata(&path).unwrap().ino();
    assert!(swap.publish_coordinator(&release_coordinator_clock(),&||Ok(()),&||Ok(())).is_err());assert_eq!(fs::metadata(&path).unwrap().ino(),inode);assert_eq!(fs::read(path).unwrap(),b"\x89PNG\r\n\x1a\n");assert_eq!(release_forward_decision(&f),decision);assert!(!f.installation().join(ng::STORE).exists());assert!(swap.rollback(&||Ok(()),&||Ok(())).is_err());release_forward_fence(&f);release_binary_close(swap,locks);
}
#[test]#[ignore="isolated loss after actual selection never returns success or reopens mutation"]
fn macos_release_forward_root_late_guard_loss_leaves_selection_and_fence(){
    let(f,locks,mut swap)=release_commit_ready();swap.record_commit(&||Ok(()),&||Ok(())).unwrap();let decision=release_forward_decision(&f);
    let guard=||{if f.installation().join(ng::CURRENT).exists(){Err(refused())}else{Ok(())}};
    assert!(swap.publish_coordinator(&release_coordinator_clock(),&guard,&||Ok(())).is_err());assert!(f.installation().join(ng::CURRENT).exists());assert_eq!(release_forward_decision(&f),decision);assert!(swap.coordinator_publication_witness(&||Ok(()),&||Ok(())).is_err());assert!(swap.publish_coordinator(&release_coordinator_clock(),&||Ok(()),&||Ok(())).is_err());assert!(swap.rollback(&||Ok(()),&||Ok(())).is_err());release_forward_fence(&f);release_binary_close(swap,locks);
}
