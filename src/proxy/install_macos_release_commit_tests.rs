fn release_commit_ready()->(Fixture,[File;2],release_runtime::RuntimeSwap){
    release_commit_ready_mode(1)
}
fn release_commit_ready_mode(mode:u8)->(Fixture,[File;2],release_runtime::RuntimeSwap){
    let(f,locks,mut swap)=release_ready_fixture_coordinator_with(false,true,true,Some((4,true)),mode,|_,i|{
        let bytes=release_lifecycle_state(i,true);i.installation.create_leased("network-lifecycle.json",&bytes,0o600,&||i.check()).unwrap().close().unwrap();
    });
    release_ready_observe(&f,&mut swap,false,"nonce-release-no-tls");swap.prepare_preparation_metadata(&||Ok(()),&||Ok(())).unwrap();swap.apply_preparation_metadata(&||Ok(()),&||Ok(())).unwrap();
    swap.prepare_launchd_metadata(&||Ok(()),&||Ok(())).unwrap();swap.apply_launchd_metadata(&||Ok(()),&||Ok(())).unwrap();swap.archive_start_records(&||Ok(()),&||Ok(())).unwrap();swap.prepare_coordinator_metadata(&||Ok(()),&||Ok(())).unwrap();
    swap.prepare_lifecycle_metadata(release_lifecycle_boot(),&||Ok(()),&||Ok(())).unwrap();swap.apply_lifecycle_metadata(&||Ok(()),&||Ok(())).unwrap();(f,locks,swap)
}
fn commit_snapshot(f:&Fixture)->Vec<(std::path::PathBuf,u64,Vec<u8>)>{
    [f.path().join("runtime.json"),f.installation().join("runtime-bootstrap.json"),f.installation().join("network-lifecycle.json"),f.registration().join("state.key"),f.registration().join("state.bin")]
        .map(|p|{let inode=fs::metadata(&p).unwrap().ino();let bytes=fs::read(&p).unwrap();(p,inode,bytes)}).into_iter().collect()
}
#[test]#[ignore="isolated real runtime readiness, jobs, coordinator and lifecycle decision remains fenced"]
fn macos_release_commit_root_records_exact_choice_and_refuses_further_mutation(){
    let(f,locks,mut swap)=release_commit_ready();let before=commit_snapshot(&f);let facts=swap.fixture_commit_facts(&||Ok(()),&||Ok(())).unwrap();assert!(swap.decision_witness(&||Ok(()),&||Ok(())).is_err());
    swap.record_commit(&||Ok(()),&||Ok(())).unwrap();let witness=swap.decision_witness(&||Ok(()),&||Ok(())).unwrap();assert_ne!(witness,[0;32]);assert!(!f.installation().join(files::release_commit::STAGE).exists());
    let path=f.installation().join(files::release_commit::NAME);let inode=fs::metadata(&path).unwrap().ino();let bytes=fs::read(&path).unwrap();let value:serde_json::Value=serde_json::from_slice(&bytes).unwrap();assert_eq!(value["schema"],1);assert_eq!(value["facts"],serde_json::to_value(&facts).unwrap());
    assert!(swap.record_commit(&||Ok(()),&||Ok(())).is_err());assert!(swap.rollback(&||Ok(()),&||Ok(())).is_err());assert!(swap.prepare_lifecycle_metadata(release_lifecycle_boot(),&||Ok(()),&||Ok(())).is_err());assert!(swap.apply_launchd_metadata(&||Ok(()),&||Ok(())).is_err());runtime_swap_unchanged(&before);
    let i=swap.identity().unwrap();let decision=files::release_commit::Decision::open(&i.installation,facts,&||i.check(),&||i.operation().check()).unwrap();assert_eq!(decision.witness(&i.installation).unwrap(),witness);decision.close(&i.installation).unwrap();
    assert_eq!(fs::metadata(path).unwrap().ino(),inode);assert_eq!(fs::read(f.installation().join(files::release_commit::NAME)).unwrap(),bytes);assert!(f.path().join(crate::proxy::service_launchd::RELEASE_MUTATION).exists());swap.close().unwrap();for file in locks{files::close(file).unwrap();}
}
#[test]#[ignore="isolated incomplete current proofs cannot publish a decision or poison ordinary rollback"]
fn macos_release_commit_root_requires_all_current_readiness_and_lifecycle(){
    let(f,locks,mut swap)=release_coordinator_ready(1);swap.prepare_coordinator_metadata(&||Ok(()),&||Ok(())).unwrap();assert!(swap.record_commit(&||Ok(()),&||Ok(())).is_err());
    assert!(!f.installation().join(files::release_commit::NAME).exists());assert!(!f.installation().join(files::release_commit::STAGE).exists());swap.rollback(&||Ok(()),&||Ok(())).unwrap();swap.close().unwrap();for file in locks{files::close(file).unwrap();}
    let(f,locks,i)=runtime_swap_fixture();let mut swap=release_runtime::RuntimeSwap::prepare(i,uuid::Uuid::new_v4(),&||Ok(()),&||Ok(())).unwrap();swap.apply(&||Ok(()),&||Ok(())).unwrap();assert!(swap.record_commit(&||Ok(()),&||Ok(())).is_err());assert!(!f.installation().join(files::release_commit::NAME).exists());swap.rollback(&||Ok(()),&||Ok(())).unwrap();swap.close().unwrap();for file in locks{files::close(file).unwrap();}
}
fn release_commit_interrupted(point:files::Fault,published:bool){
    let(f,locks,mut swap)=release_commit_ready();let before=commit_snapshot(&f);files::inject(point);assert!(swap.record_commit(&||Ok(()),&||Ok(())).is_err());assert!(files::fault_consumed());
    assert_eq!(f.installation().join(files::release_commit::NAME).exists(),published);assert_eq!(f.installation().join(files::release_commit::STAGE).exists(),!published);assert!(swap.rollback(&||Ok(()),&||Ok(())).is_err());assert!(swap.decision_witness(&||Ok(()),&||Ok(())).is_err());runtime_swap_unchanged(&before);assert!(f.path().join(crate::proxy::service_launchd::RELEASE_MUTATION).exists());swap.close().unwrap();for file in locks{files::close(file).unwrap();}
}
#[test]#[ignore="isolated synced staging without publication cannot be reported as a committed decision"]
fn macos_release_commit_root_interrupted_before_rename_retains_stage_and_blocks_guessing(){release_commit_interrupted(files::Fault::ReleaseCommitBeforeRename,false);}
#[test]#[ignore="isolated post-rename I/O failure cannot trigger rollback of a visible decision"]
fn macos_release_commit_root_interrupted_after_rename_retains_choice_and_blocks_rollback(){release_commit_interrupted(files::Fault::ReleaseCommitAfterRename,true);}
#[test]#[ignore="isolated same-byte foreign decision inode cannot replace the live retained record"]
fn macos_release_commit_root_detects_same_byte_foreign_decision_inode(){
    let(f,locks,mut swap)=release_commit_ready();swap.record_commit(&||Ok(()),&||Ok(())).unwrap();let path=f.installation().join(files::release_commit::NAME);retire_replace(&path);let inode=fs::metadata(&path).unwrap().ino();let bytes=fs::read(&path).unwrap();
    assert!(swap.decision_witness(&||Ok(()),&||Ok(())).is_err());assert!(swap.rollback(&||Ok(()),&||Ok(())).is_err());assert_eq!(fs::metadata(path).unwrap().ino(),inode);assert_eq!(fs::read(f.installation().join(files::release_commit::NAME)).unwrap(),bytes);assert!(swap.close().is_err());for file in locks{files::close(file).unwrap();}
}
#[test]#[ignore="isolated preexisting decision namespace and fixed creation role cannot be widened"]
fn macos_release_commit_root_preserves_foreign_roles_and_rejects_direct_publication(){
    for name in [files::release_commit::NAME,files::release_commit::STAGE]{let(f,locks,i)=runtime_swap_fixture();let path=f.installation().join(name);fs::write(&path,b"\x89PNG\r\n").unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o600)).unwrap();let inode=fs::metadata(&path).unwrap().ino();assert!(release_runtime::RuntimeSwap::prepare(i,uuid::Uuid::new_v4(),&||Ok(()),&||Ok(())).is_err());assert_eq!(fs::metadata(path).unwrap().ino(),inode);assert_eq!(fs::read(f.installation().join(name)).unwrap(),b"\x89PNG\r\n");for file in locks{files::close(file).unwrap();}}
    let(_f,locks,i)=runtime_swap_fixture();assert!(i.installation.create_leased(files::release_commit::NAME,b"x",0o600,&||Ok(())).is_err());
    for(root,mode,bytes)in [(&i.public,0o600,vec![1]),(&i.installation,0o644,vec![1]),(&i.installation,0o600,vec![1;4097])]{assert!(root.create_leased(files::release_commit::STAGE,&bytes,mode,&||Ok(())).is_err());assert!(!root.has_entry(files::release_commit::STAGE).unwrap());}i.finish().unwrap();for file in locks{files::close(file).unwrap();}
}
#[test]#[ignore="isolated guard loss during staging or after publication cannot claim a successful decision"]
fn macos_release_commit_root_guard_loss_retains_fence_and_prohibits_live_rollback(){
    for published in [false,true]{let(f,locks,mut swap)=release_commit_ready();let before=commit_snapshot(&f);let name=if published{files::release_commit::NAME}else{files::release_commit::STAGE};
        let guard=||->Result<()>{if f.installation().join(name).exists(){Err("fixture original peer guard lost".into())}else{Ok(())}};
        assert!(swap.record_commit(&guard,&||Ok(())).is_err());assert!(f.installation().join(name).exists());assert!(swap.decision_witness(&||Ok(()),&||Ok(())).is_err());assert!(swap.rollback(&||Ok(()),&||Ok(())).is_err());runtime_swap_unchanged(&before);assert!(f.path().join(crate::proxy::service_launchd::RELEASE_MUTATION).exists());swap.close().unwrap();for file in locks{files::close(file).unwrap();}
    }
}
#[test]#[ignore="isolated decision data rejects changed expected facts, malformed bytes and noncanonical envelopes"]
fn macos_release_commit_root_readback_rejects_forged_facts_png_and_noncanonical_bytes(){
    let(f,locks,mut swap)=release_commit_ready();let facts=swap.fixture_commit_facts(&||Ok(()),&||Ok(())).unwrap();swap.record_commit(&||Ok(()),&||Ok(())).unwrap();let i=swap.identity().unwrap();
    for n in 0..7{let mut bad=facts.clone();match n{0=>bad.operation=uuid::Uuid::nil(),1=>bad.operation=uuid::Uuid::new_v4(),2=>bad.current=bad.previous,3=>bad.lifecycle=[0;32],4=>bad.origin[0]^=1,5=>bad.coordinator[0]^=1,_=>bad.roots.swap(0,1)};assert!(files::release_commit::Decision::open(&i.installation,bad,&||i.check(),&||i.operation().check()).is_err(),"{n}");}
    let path=f.installation().join(files::release_commit::NAME);let original=fs::read(&path).unwrap();let mut spaced=original.clone();spaced.push(b' ');let mut unknown:serde_json::Value=serde_json::from_slice(&original).unwrap();unknown["extra"]=true.into();
    for bytes in [b"\x89PNG\r\n".to_vec(),b"null".to_vec(),vec![1;4097],spaced,serde_json::to_vec(&unknown).unwrap()]{fs::write(&path,bytes).unwrap();assert!(files::release_commit::Decision::open(&i.installation,facts.clone(),&||i.check(),&||i.operation().check()).is_err());}
    assert!(swap.close().is_err());for file in locks{files::close(file).unwrap();}
}
