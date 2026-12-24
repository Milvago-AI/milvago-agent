fn release_lifecycle_boot()->uuid::Uuid{uuid::Uuid::from_bytes([17;16])}
fn release_lifecycle_state(i:&Identity,sealed:bool)->Vec<u8>{
    use network_lifecycle::{Context,State,Caller,Operation};
    let context=Context::capture(i).unwrap();let boot=release_lifecycle_boot();
    let caller=Caller::fixture_owner([19;8],[19;32],501,uuid::Uuid::from_bytes([19;16]));let a=uuid::Uuid::new_v4();let r=uuid::Uuid::new_v4();
    let state=State::initial(context).unwrap().grant(context,Operation::Activation,caller,a,boot).unwrap().settle(context,caller,a,boot).unwrap()
        .fence(context).unwrap().grant(context,Operation::Retirement,caller,r,boot).unwrap().observe_retirement(context,caller,r,boot).unwrap();
    (if sealed{state.seal(context,boot).unwrap()}else{state}).encode(context).unwrap()
}
fn release_lifecycle_fixture()->(Fixture,[File;2],release_runtime::RuntimeSwap,network_lifecycle::Context,Vec<u8>,u64){
    let(f,locks,i)=runtime_swap_fixture();let context=network_lifecycle::Context::capture(&i).unwrap();let bytes=release_lifecycle_state(&i,true);
    i.installation.create_leased("network-lifecycle.json",&bytes,0o600,&||i.check()).unwrap().close().unwrap();let inode=fs::metadata(f.installation().join("network-lifecycle.json")).unwrap().ino();
    let mut swap=release_runtime::RuntimeSwap::prepare(i,uuid::Uuid::new_v4(),&||Ok(()),&||Ok(())).unwrap();swap.apply(&||Ok(()),&||Ok(())).unwrap();(f,locks,swap,context,bytes,inode)
}
#[test]#[ignore="isolated signed runtime transition retains lifecycle history, original inode and lock ownership"]
fn macos_release_lifecycle_root_transfers_history_and_rolls_back_exact_original(){
    let(f,locks,mut swap,old_context,old,inode)=release_lifecycle_fixture();let data=[f.registration().join("state.key"),f.registration().join("state.bin"),f.installation().join("provision.json")].map(|p|{let bytes=fs::read(&p).unwrap();let inode=fs::metadata(&p).unwrap().ino();(p,inode,bytes)});
    swap.prepare_lifecycle_metadata(release_lifecycle_boot(),&||Ok(()),&||Ok(())).unwrap();assert!(swap.lifecycle_witness(&||Ok(()),&||Ok(())).is_err());swap.apply_lifecycle_metadata(&||Ok(()),&||Ok(())).unwrap();assert_ne!(swap.lifecycle_witness(&||Ok(()),&||Ok(())).unwrap(),[0;32]);
    let i=swap.identity().unwrap();let current=network_lifecycle::Context::capture(i).unwrap();assert_ne!(old_context,current);
    let snapshot=files::network_lifecycle::capture(&i.installation,&i._enrollment_lock,current,&||i.operation().check()).unwrap();assert!(!snapshot.state().retiring());snapshot.close().unwrap();
    let bytes=fs::read(f.installation().join("network-lifecycle.json")).unwrap();assert!(network_lifecycle::State::parse(&bytes,old_context).is_err());
    let value:serde_json::Value=serde_json::from_slice(&bytes).unwrap();let previous:serde_json::Value=serde_json::from_slice(&old).unwrap();assert_eq!(value["schema"],4);assert_eq!(value["revision"].as_u64().unwrap(),previous["revision"].as_u64().unwrap()+1);assert_eq!(value["owners"],previous["owners"]);
    let witness=crate::proxy::policy::digest(b"milvago.macos.lifecycle-release-history.v1",&[&old]);assert_eq!(value["release"]["previous_state"],serde_json::json!(witness));
    assert_eq!(fs::metadata(f.installation().join(".release-lifecycle.original")).unwrap().ino(),inode);assert_eq!(fs::read(f.installation().join(".release-lifecycle.original")).unwrap(),old);
    swap.rollback(&||Ok(()),&||Ok(())).unwrap();assert_eq!(fs::metadata(f.installation().join("network-lifecycle.json")).unwrap().ino(),inode);assert_eq!(fs::read(f.installation().join("network-lifecycle.json")).unwrap(),old);assert!(f.path().join(crate::proxy::service_launchd::RELEASE_MUTATION).exists());
    runtime_swap_unchanged(&data);swap.close().unwrap();for file in locks{files::close(file).unwrap();}
}
#[test]#[ignore="isolated different boot cannot import an old App observation as fresh authority"]
fn macos_release_lifecycle_root_wrong_boot_writes_no_next_and_can_restore(){
    let(f,locks,mut swap,_,old,inode)=release_lifecycle_fixture();assert!(swap.prepare_lifecycle_metadata(uuid::Uuid::new_v4(),&||Ok(()),&||Ok(())).is_err());assert!(!f.installation().join(".release-lifecycle.next").exists());
    swap.rollback(&||Ok(()),&||Ok(())).unwrap();assert_eq!(fs::read(f.installation().join("network-lifecycle.json")).unwrap(),old);assert_eq!(fs::metadata(f.installation().join("network-lifecycle.json")).unwrap().ino(),inode);swap.close().unwrap();for file in locks{files::close(file).unwrap();}
}
#[test]#[ignore="isolated interrupted lifecycle moves remain fenced and restore the original inode"]
fn macos_release_lifecycle_root_each_interrupted_move_has_exact_rollback(){
    for after_both in [false,true]{let(f,locks,mut swap,_,old,inode)=release_lifecycle_fixture();swap.prepare_lifecycle_metadata(release_lifecycle_boot(),&||Ok(()),&||Ok(())).unwrap();let hit=Cell::new(false);
        let guard=||->Result<()>{let original=f.installation().join(".release-lifecycle.original").exists();let current=f.installation().join("network-lifecycle.json").exists();if original&&current==after_both&&!hit.replace(true){return Err("fixture interrupted lifecycle move".into());}Ok(())};
        assert!(swap.apply_lifecycle_metadata(&guard,&||Ok(())).is_err());assert!(hit.get());assert!(f.path().join(crate::proxy::service_launchd::RELEASE_MUTATION).exists());
        swap.rollback(&||Ok(()),&||Ok(())).unwrap();assert_eq!(fs::read(f.installation().join("network-lifecycle.json")).unwrap(),old);assert_eq!(fs::metadata(f.installation().join("network-lifecycle.json")).unwrap().ino(),inode);swap.close().unwrap();for file in locks{files::close(file).unwrap();}
    }
}
#[test]#[ignore="isolated same-byte replacement cannot substitute the retained next lifecycle inode"]
fn macos_release_lifecycle_root_foreign_same_bytes_cannot_be_adopted(){
    let(f,locks,mut swap,_,old,inode)=release_lifecycle_fixture();swap.prepare_lifecycle_metadata(release_lifecycle_boot(),&||Ok(()),&||Ok(())).unwrap();let path=f.installation().join(".release-lifecycle.next");retire_replace(&path);let foreign=fs::metadata(&path).unwrap().ino();let bytes=fs::read(&path).unwrap();
    assert!(swap.apply_lifecycle_metadata(&||Ok(()),&||Ok(())).is_err());assert!(swap.rollback(&||Ok(()),&||Ok(())).is_err());assert_eq!(fs::metadata(path).unwrap().ino(),foreign);assert_eq!(fs::read(f.installation().join(".release-lifecycle.next")).unwrap(),bytes);assert_eq!(fs::read(f.installation().join("network-lifecycle.json")).unwrap(),old);assert_eq!(fs::metadata(f.installation().join("network-lifecycle.json")).unwrap().ino(),inode);assert!(swap.close().is_err());for file in locks{files::close(file).unwrap();}
}
#[test]#[ignore="isolated foreign lifecycle staging and archive roles are preserved before mutation"]
fn macos_release_lifecycle_root_foreign_roles_and_broad_file_modes_are_refused(){
    for name in [".release-lifecycle.next",".release-lifecycle.original",".network-lifecycle.pending"]{
        let(f,locks,i)=runtime_swap_fixture();let bytes=release_lifecycle_state(&i,true);i.installation.create_leased("network-lifecycle.json",&bytes,0o600,&||i.check()).unwrap().close().unwrap();let path=f.installation().join(name);fs::write(&path,b"\x89PNG\r\n").unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o600)).unwrap();let inode=fs::metadata(&path).unwrap().ino();
        assert!(release_runtime::RuntimeSwap::prepare(i,uuid::Uuid::new_v4(),&||Ok(()),&||Ok(())).is_err());assert_eq!(fs::metadata(path).unwrap().ino(),inode);assert_eq!(fs::read(f.installation().join(name)).unwrap(),b"\x89PNG\r\n");assert!(!f.path().join(crate::proxy::service_launchd::RELEASE_MUTATION).exists());for file in locks{files::close(file).unwrap();}
    }
    let(_f,locks,i)=runtime_swap_fixture();for(root,mode,bytes)in [(&i.public,0o600,vec![1]),(&i.installation,0o644,vec![1]),(&i.installation,0o600,vec![1;4097])]{assert!(root.create_leased(".release-lifecycle.next",&bytes,mode,&||Ok(())).is_err());assert!(!root.has_entry(".release-lifecycle.next").unwrap());}i.finish().unwrap();for file in locks{files::close(file).unwrap();}
}
#[test]#[ignore="isolated unsealed, malformed or absent history cannot mint a fresh lifecycle state"]
fn macos_release_lifecycle_root_requires_complete_sealed_history_instead_of_initializing(){
    for mode in 0..3{let(f,locks,i)=runtime_swap_fixture();let context=network_lifecycle::Context::capture(&i).unwrap();let bytes=match mode{0=>network_lifecycle::State::initial(context).unwrap().encode(context).unwrap(),1=>release_lifecycle_state(&i,false),_=>b"\x89PNG\r\n".to_vec()};i.installation.create_leased("network-lifecycle.json",&bytes,0o600,&||i.check()).unwrap().close().unwrap();
        assert!(release_runtime::RuntimeSwap::prepare(i,uuid::Uuid::new_v4(),&||Ok(()),&||Ok(())).is_err());assert_eq!(fs::read(f.installation().join("network-lifecycle.json")).unwrap(),bytes);assert!(!f.path().join(crate::proxy::service_launchd::RELEASE_MUTATION).exists());for file in locks{files::close(file).unwrap();}
    }
    let(f,locks,i)=runtime_swap_fixture();let mut swap=release_runtime::RuntimeSwap::prepare(i,uuid::Uuid::new_v4(),&||Ok(()),&||Ok(())).unwrap();swap.apply(&||Ok(()),&||Ok(())).unwrap();assert!(swap.prepare_lifecycle_metadata(release_lifecycle_boot(),&||Ok(()),&||Ok(())).is_err());assert!(!f.installation().join("network-lifecycle.json").exists());swap.rollback(&||Ok(()),&||Ok(())).unwrap();swap.close().unwrap();for file in locks{files::close(file).unwrap();}
}
