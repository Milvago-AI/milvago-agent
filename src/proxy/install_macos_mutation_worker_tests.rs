fn mutation_policy_fds(path:&Path)->Vec<i32>{
    let mut result=fs::read_dir("/proc/self/fd").unwrap().filter_map(|e|{
        let e=e.ok()?;if fs::read_link(e.path()).ok()?.as_path()!=path{return None;}e.file_name().to_str()?.parse::<i32>().ok()
    }).collect::<Vec<_>>();result.sort_unstable();result
}
fn mutation_admin_fixture(snapshot:bool)->(Fixture,files::release_store::Parts,uuid::Uuid){
    let(f,parts,operation)=release_store_fixture();if snapshot{f.refresh_policy(&f.policy_request(8,4)).unwrap();}prepare_executable(&f,parts).unwrap();(f,parts,operation)
}
#[test]#[ignore="isolated actual retained Source policy closes before administrative ownership and cannot be reactivated"]
fn macos_mutation_admin_root_closes_real_policy_and_keeps_original_identity_locks(){
    use std::os::fd::AsRawFd;
    let(f,parts,operation)=mutation_admin_fixture(true);let before=successor_originals(&f,operation);let source=f.source().unwrap();let started=source.started;let locks=[source._enrollment_lock.as_raw_fd(),source._state_lock.as_raw_fd()];
    let held=retain_release(&f,source,parts,&mut|_,_,_,_,_,_,_|Ok(())).unwrap();let policy=mutation_policy_fds(&f.policy_file());assert_eq!(policy.len(),1);
    let administrative=held.administrative(&||Ok(())).unwrap();assert!(mutation_policy_fds(&f.policy_file()).is_empty());for fd in policy{assert_eq!(unsafe{libc::fcntl(fd,libc::F_GETFD)},-1);}
    let i=administrative.identity().unwrap();assert!(i.withdrawn&&!i.recovery);assert_eq!(i.started,started);assert_eq!([i._enrollment_lock.as_raw_fd(),i._state_lock.as_raw_fd()],locks);retained_retirement_locks(&f,true);unchanged_successor(&before);
    let(i,observation,publication)=administrative.into_parts(&||Ok(())).unwrap();assert_eq!(observation.started.started,started);assert!(Source::from_identity(i).is_err());observation.check().unwrap();publication.check().unwrap();retained_retirement_locks(&f,false);f.source().unwrap().finish().unwrap();
}
#[test]#[ignore="isolated post-policy-close guard refusal cannot return administrative ownership or retain locks"]
fn macos_mutation_admin_root_failed_guard_after_close_never_transfers_ownership(){
    let(f,parts,operation)=mutation_admin_fixture(true);let before=successor_originals(&f,operation);let held=retain_release(&f,f.source().unwrap(),parts,&mut|_,_,_,_,_,_,_|Ok(())).unwrap();let calls=Cell::new(0);
    let guard=||{calls.set(calls.get()+1);if calls.get()>=2{Err(refused())}else{Ok(())}};
    assert!(held.administrative(&guard).is_err());assert!(calls.get()>=2);assert!(mutation_policy_fds(&f.policy_file()).is_empty());retained_retirement_locks(&f,false);unchanged_successor(&before);f.source().unwrap().finish().unwrap();
}
#[test]#[ignore="isolated administrative phase keeps the original admission deadline across waiting for Go"]
fn macos_mutation_admin_root_original_deadline_is_not_renewed_by_conversion(){
    let(f,parts,operation)=mutation_admin_fixture(false);let before=successor_originals(&f,operation);let mut source=f.source().unwrap();source.identity.operation_limit=std::time::Duration::from_secs(5);let end=source.operation().deadline;
    let held=retain_release(&f,source,parts,&mut|_,_,_,_,_,_,_|Ok(())).unwrap();let administrative=held.administrative(&||Ok(())).unwrap();assert!(Instant::now()<end);
    std::thread::sleep(end.saturating_duration_since(Instant::now())+std::time::Duration::from_millis(1));assert!(administrative.into_parts(&||Ok(())).is_err());retained_retirement_locks(&f,false);unchanged_successor(&before);f.source().unwrap().finish().unwrap();
}
#[test]#[ignore="isolated administrative shared lock descriptions do not grant fresh recovery authority"]
fn macos_mutation_admin_root_withdrawal_never_becomes_a_recovery_claim(){
    let(f,parts,_)=mutation_admin_fixture(false);let held=retain_release(&f,f.source().unwrap(),parts,&mut|_,_,_,_,_,_,_|Ok(())).unwrap();let administrative=held.administrative(&||Ok(())).unwrap();let i=administrative.identity().unwrap();
    assert!(files::retirement_ownership::recover(i,uuid::Uuid::new_v4(),&||Ok(())).is_err());assert!(!i.recovery);assert!(i.withdrawn);assert!(recovery_identity(&f).is_err());administrative.close().unwrap();retained_retirement_locks(&f,false);
}
#[test]#[ignore="isolated original enrollment object substitution is checked before policy withdrawal"]
fn macos_mutation_admin_root_foreign_context_is_refused_without_repair(){
    let(f,parts,_)=mutation_admin_fixture(false);let path=f.registration().join("state.key");let before=fs::read(&path).unwrap();let held=retain_release(&f,f.source().unwrap(),parts,&mut|_,_,_,_,_,_,_|Ok(())).unwrap();let changed=Cell::new(false);
    assert!(held.administrative(&||{if !changed.replace(true){retire_replace(&path);}Ok(())}).is_err());assert!(changed.get());assert_eq!(fs::read(path).unwrap(),before);retained_retirement_locks(&f,false);assert!(!retire_marker(&f).exists());
}
#[test]#[ignore="isolated owned stage closes its own protected directory and cannot become a producer"]
fn macos_mutation_stage_root_owned_reader_closes_all_directory_ownership(){
    let(f,parts,operation)=mutation_admin_fixture(false);let before=successor_originals(&f,operation);assert!(mutation_policy_fds(&f.installation()).is_empty());let source=f.source().unwrap();let admission=release_transition::Admission::open(&source).unwrap();let artifacts=admission.artifacts(&source).unwrap();admission.close().unwrap();source.finish().unwrap();
    let root=RootDirectory::fixture(&f.installation(),true).unwrap();let tree=files::release_store::Tree::staged_owned(root,operation,files::release_store::Layout::new(&artifacts,parts).unwrap(),&||Ok(())).unwrap();assert!(!mutation_policy_fds(&f.installation()).is_empty());tree.revalidate(&||Ok(())).unwrap();assert_eq!(tree.parts(),parts);assert!(tree.copy(&||Ok(())).is_err());tree.close().unwrap();assert!(mutation_policy_fds(&f.installation()).is_empty());unchanged_successor(&before);
}
#[test]#[ignore="isolated owned reader never recreates or removes a missing or foreign stage namespace"]
fn macos_mutation_stage_root_owned_reader_preserves_unknown_namespace(){
    use std::os::unix::fs::symlink;
    for kind in 0..3{
        let(f,parts,operation)=mutation_admin_fixture(false);let source=f.source().unwrap();let admission=release_transition::Admission::open(&source).unwrap();let artifacts=admission.artifacts(&source).unwrap();admission.close().unwrap();source.finish().unwrap();let path=f.installation().join("release-staging");fs::rename(&path,f.installation().join("kept-staging")).unwrap();
        if kind==1{fs::write(&path,b"\x89PNG\r\n").unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o600)).unwrap();}else if kind==2{symlink("kept-staging",&path).unwrap();}
        let node=fs::symlink_metadata(&path).ok().map(|m|(m.ino(),m.mode()));let root=RootDirectory::fixture(&f.installation(),true).unwrap();assert!(files::release_store::Tree::staged_owned(root,operation,files::release_store::Layout::new(&artifacts,parts).unwrap(),&||Ok(())).is_err());assert_eq!(fs::symlink_metadata(&path).ok().map(|m|(m.ino(),m.mode())),node);assert!(mutation_policy_fds(&f.installation()).is_empty());
    }
}
