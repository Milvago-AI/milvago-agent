// The actual private staging topology feeds the existing Review copier.
// Dummy old/new executable bytes are not Apple signature qualification.
fn release_review_fixture()->(Fixture,[File;2],release_runtime::RuntimeSwap,files::release_store::Parts,uuid::Uuid,Vec<(std::path::PathBuf,u64,Option<Vec<u8>>)>) {
    let(f,locks,mut swap,parts,operation)=release_binary_fixture_with_review(true);let before=release_binary_originals(&f);
    release_binary_prepare(&f,&mut swap,parts,operation,&|_|Ok(()),&||Ok(())).unwrap();swap.apply_binaries(&|_|Ok(()),&||Ok(()),&||Ok(())).unwrap();(f,locks,swap,parts,operation,before)
}
fn release_review_originals(f:&Fixture)->Vec<(std::path::PathBuf,u64,Option<Vec<u8>>)>{
    let root=f.path().join("Milvago Review.app");let mut paths=vec![root.clone(),rb_intent(f),rb_complete(f)];paths.extend(RI_DIRS.iter().chain(RI_FILES.iter()).map(|name|root.join(name)));
    paths.into_iter().map(|p|{let m=fs::metadata(&p).unwrap();let bytes=m.is_file().then(||fs::read(&p).unwrap());(p,m.ino(),bytes)}).collect()
}
fn release_review_input(f:&Fixture,expected:&milvago_macos_artifact_identity::ExpectedInstalledReview,location:&milvago_macos_artifact_identity::ReleaseLocation,operation:uuid::Uuid,control:RbCtl)->Result<RbInput>{
    use std::os::fd::{AsRawFd,FromRawFd};
    assert_eq!(*location,milvago_macos_artifact_identity::ReleaseLocation::new(&operation.to_string(),milvago_macos_artifact_identity::ReleaseStage::Staging).unwrap());
    assert!(expected.release_path(location).unwrap().to_string_lossy().contains("release-staging/"));
    let path=f.installation().join("release-staging").join(operation.to_string()).join("Milvago Review.app");let root=File::open(&path)?;let mut fds=[-1;8];
    if unsafe{mlv_review_source_tree_open(root.as_raw_fd(),fds.as_mut_ptr())}!=1{assert_eq!(unsafe{mlv_review_delivery_tree_close(fds.as_mut_ptr())},1);return Err(refused());}
    let files=fds.into_iter().map(|fd|unsafe{File::from_raw_fd(fd)}).collect::<Vec<_>>();let nodes=files.iter().map(|f|Ok(ri_stamp(&f.metadata()?))).collect::<Result<Vec<_>>>()?;
    let parts=[rb_hash(&files[3])?,rb_hash(&files[4])?,rb_hash(&files[5])?,rb_hash(&files[6])?,rb_hash(&files[7])?];let root_node=ri_stamp(&root.metadata()?);
    let value=RbInput{root,files,path,nodes,root_node,parts,control};review_bundle::Input::check(&value)?;Ok(value)
}
fn release_review_prepare(f:&Fixture,swap:&mut release_runtime::RuntimeSwap,parts:files::release_store::Parts,operation:uuid::Uuid,control:RbCtl,old:&impl Fn(&milvago_macos_artifact_identity::ExpectedInstalledReview)->Result<()>,guard:&impl Fn()->Result<()>)->Result<()>{
    let installation=RootDirectory::fixture(&f.installation(),true)?;let expected=release_binary_artifacts(swap.identity()?,operation);let layout=files::release_store::Layout::new(&expected,parts)?;
    let tree=files::release_store::Tree::staged(&installation,operation,layout,&||Ok(()))?;
    let result=swap.prepare_review(&tree,|e,l|release_review_input(f,e,l,operation,control),old,guard,&||Ok(()));result.and(tree.close()).and(installation.close())
}
#[test]#[ignore="isolated actual Review replacement copies all five parts including distinct public ticket"]
fn macos_release_review_root_replaces_actual_bundle_and_retains_old_code(){
    let(f,locks,mut swap,parts,operation,_)=release_review_fixture();let before=release_review_originals(&f);let control=RbCtl::default();
    release_review_prepare(&f,&mut swap,parts,operation,control.clone(),&|_|Ok(()),&||Ok(())).unwrap();assert_eq!(control.closes.get(),1);release_binary_unchanged(&before);
    let calls=Cell::new(0);swap.apply_review(&|_|{calls.set(calls.get()+1);Ok(())},&||Ok(()),&||Ok(())).unwrap();assert_eq!(calls.get(),1);
    for name in RI_FILES{assert_eq!(fs::read(f.path().join("Milvago Review.app").join(name)).unwrap(),fs::read(rb_source(&f).join(name)).unwrap());}
    assert_eq!(fs::read(f.path().join(".release-review.original/Contents/MacOS/milvago-macos-review")).unwrap(),vec![b'Q';4096]);
    assert_eq!(fs::metadata(f.path().join(".release-review.original")).unwrap().ino(),before[0].1);
    assert_ne!(fs::read(f.path().join("Milvago Review.app/Contents/CodeResources")).unwrap(),fs::read(f.path().join("Milvago Review.app/Contents/_CodeSignature/CodeResources")).unwrap());assert!(f.source().is_err());release_binary_close(swap,locks);
}
#[test]#[ignore="isolated combined rollback restores original Review, binaries, receipts and runtime"]
fn macos_release_review_root_combined_rollback_restores_exact_objects(){
    let(f,locks,mut swap,parts,operation,binaries)=release_review_fixture();let before=release_review_originals(&f);
    release_review_prepare(&f,&mut swap,parts,operation,RbCtl::default(),&|_|Ok(()),&||Ok(())).unwrap();swap.apply_review(&|_|Ok(()),&||Ok(()),&||Ok(())).unwrap();swap.rollback(&||Ok(()),&||Ok(())).unwrap();
    release_binary_unchanged(&before);release_binary_unchanged(&binaries);assert_eq!(swap.identity().unwrap().runtime_binding.version(),"0.0.0");release_binary_close(swap,locks);
}
#[test]#[ignore="isolated every interrupted Review/receipt move restores the whole original code set"]
fn macos_release_review_root_each_interrupted_move_preserves_whole_rollback(){
    for phase in 0..6{let(f,locks,mut swap,parts,operation,binaries)=release_review_fixture();let before=release_review_originals(&f);release_review_prepare(&f,&mut swap,parts,operation,RbCtl::default(),&|_|Ok(()),&||Ok(())).unwrap();let fired=Cell::new(false);
        let guard=||{let a=f.installation().join(".release-review-intent.original").exists();let b=f.installation().join(".release-review-complete.original").exists();let c=f.path().join(".release-review.original").exists();let d=f.path().join("Milvago Review.app").exists();let e=rb_intent(&f).exists();let g=rb_complete(&f).exists();
            if match phase{0=>a&&!b,1=>b&&!c,2=>c&&!d,3=>c&&d&&!e,4=>c&&d&&e&&!g,_=>c&&d&&e&&g}{fired.set(true);Err(refused())}else{Ok(())}};
        assert!(swap.apply_review(&|_|Ok(()),&guard,&||Ok(())).is_err(),"{phase}");assert!(fired.get());swap.rollback(&||Ok(()),&||Ok(())).unwrap();release_binary_unchanged(&before);release_binary_unchanged(&binaries);release_binary_close(swap,locks);
    }
}
#[test]#[ignore="isolated subsequent runtime rollback interruption retains already restored Review and binaries"]
fn macos_release_review_root_interrupted_runtime_rollback_continues_owned_objects(){
    let(f,locks,mut swap,parts,operation,binaries)=release_review_fixture();let before=release_review_originals(&f);release_review_prepare(&f,&mut swap,parts,operation,RbCtl::default(),&|_|Ok(()),&||Ok(())).unwrap();swap.apply_review(&|_|Ok(()),&||Ok(()),&||Ok(())).unwrap();let fired=Cell::new(false);
    assert!(swap.rollback(&||{if !f.path().join("runtime.json").exists(){fired.set(true);Err(refused())}else{Ok(())}},&||Ok(())).is_err());assert!(fired.get());release_binary_unchanged(&before);release_binary_unchanged(&binaries);
    swap.rollback(&||Ok(()),&||Ok(())).unwrap();release_binary_unchanged(&before);release_binary_unchanged(&binaries);release_binary_close(swap,locks);
}
#[test]#[ignore="isolated unknown fixed next/backup slots are never adopted or overwritten"]
fn macos_release_review_root_preserves_existing_slots(){
    for(private,name)in [(false,".release-review.next"),(false,".release-review.original"),(false,".review-app.pending"),(true,".release-review-intent.next"),(true,".release-review-complete.next"),(true,".release-review-intent.original"),(true,".release-review-complete.original")]{
        let(f,locks,mut swap,parts,operation,binaries)=release_review_fixture();let before=release_review_originals(&f);let path=if private{f.installation().join(name)}else{f.path().join(name)};fs::write(&path,b"\x89PNG\r\n").unwrap();let ino=fs::metadata(&path).unwrap().ino();
        assert!(release_review_prepare(&f,&mut swap,parts,operation,RbCtl::default(),&|_|Ok(()),&||Ok(())).is_err());assert_eq!(fs::read(&path).unwrap(),b"\x89PNG\r\n");assert_eq!(fs::metadata(path).unwrap().ino(),ino);release_binary_unchanged(&before);swap.rollback(&||Ok(()),&||Ok(())).unwrap();release_binary_unchanged(&binaries);release_binary_close(swap,locks);
    }
}
#[test]#[ignore="isolated failed old/current native observations cannot acknowledge the new bundle"]
fn macos_release_review_root_signature_failures_keep_exact_rollback(){
    for old in [true,false]{let(f,locks,mut swap,parts,operation,binaries)=release_review_fixture();let before=release_review_originals(&f);
        if old{assert!(release_review_prepare(&f,&mut swap,parts,operation,RbCtl::default(),&|_|Err(refused()),&||Ok(())).is_err());assert!(!f.path().join(".release-review.next").exists());}
        else{release_review_prepare(&f,&mut swap,parts,operation,RbCtl::default(),&|_|Ok(()),&||Ok(())).unwrap();assert!(swap.apply_review(&|_|Err(refused()),&||Ok(()),&||Ok(())).is_err());}
        swap.rollback(&||Ok(()),&||Ok(())).unwrap();release_binary_unchanged(&before);release_binary_unchanged(&binaries);release_binary_close(swap,locks);
    }
}
#[test]#[ignore="isolated source short/overcount reads and failed close cannot move originals"]
fn macos_release_review_root_input_read_and_close_failures_refuse(){
    for which in 0..3{let(f,locks,mut swap,parts,operation,binaries)=release_review_fixture();let before=release_review_originals(&f);let control=RbCtl::default();match which{0=>control.eof.set(true),1=>control.overcount.set(true),_=>control.close_error.set(true)};
        assert!(release_review_prepare(&f,&mut swap,parts,operation,control.clone(),&|_|Ok(()),&||Ok(())).is_err());assert_eq!(control.closes.get(),1);release_binary_unchanged(&before);swap.rollback(&||Ok(()),&||Ok(())).unwrap();release_binary_unchanged(&binaries);release_binary_close(swap,locks);
    }
}
#[test]#[ignore="isolated measured source parts must match the retained staged tree including resource/ticket separation"]
fn macos_release_review_root_measured_parts_must_match_staged_tree(){
    for index in [0,3,4]{let(f,locks,mut swap,parts,operation,binaries)=release_review_fixture();let before=release_review_originals(&f);let installation=RootDirectory::fixture(&f.installation(),true).unwrap();let expected=release_binary_artifacts(swap.identity().unwrap(),operation);
        let tree=files::release_store::Tree::staged(&installation,operation,files::release_store::Layout::new(&expected,parts).unwrap(),&||Ok(())).unwrap();let control=RbCtl::default();
        assert!(swap.prepare_review(&tree,|e,l|{let mut input=release_review_input(&f,e,l,operation,control.clone())?;input.parts[index].sha256[0]^=1;Ok(input)},&|_|Ok(()),&||Ok(()),&||Ok(())).is_err());assert_eq!(control.closes.get(),1);assert!(!f.path().join(".release-review.next").exists());tree.close().unwrap();installation.close().unwrap();release_binary_unchanged(&before);swap.rollback(&||Ok(()),&||Ok(())).unwrap();release_binary_unchanged(&binaries);release_binary_close(swap,locks);
    }
}
#[test]#[ignore="isolated replacing prepared ticket inode cannot authorize publication"]
fn macos_release_review_root_substituted_prepared_ticket_refuses(){
    let(f,locks,mut swap,parts,operation,_)=release_review_fixture();let before=release_review_originals(&f);release_review_prepare(&f,&mut swap,parts,operation,RbCtl::default(),&|_|Ok(()),&||Ok(())).unwrap();
    retire_replace(&f.path().join(".release-review.next/Contents/CodeResources"));assert!(swap.apply_review(&|_|Ok(()),&||Ok(()),&||Ok(())).is_err());release_binary_unchanged(&before);assert!(swap.rollback(&||Ok(()),&||Ok(())).is_err());assert!(swap.close().is_err());for lock in locks{files::close(lock).unwrap();}
}
#[test]#[ignore="isolated final Review observer cannot corrupt previously published binary component"]
fn macos_release_review_root_last_observer_checks_other_code_components(){
    let(f,locks,mut swap,parts,operation,_)=release_review_fixture();release_review_prepare(&f,&mut swap,parts,operation,RbCtl::default(),&|_|Ok(()),&||Ok(())).unwrap();
    assert!(swap.apply_review(&|_|{fs::write(jobs_agent(&f),b"changed").unwrap();Ok(())},&||Ok(()),&||Ok(())).is_err());assert!(f.path().join(".release-review.original").exists());assert!(f.path().join(".release-bin.original").exists());assert!(f.path().join(crate::proxy::service_launchd::RELEASE_MUTATION).exists());assert!(swap.close().is_err());for lock in locks{files::close(lock).unwrap();}
}
#[test]#[ignore="isolated release preparation failure leaves the complete original Review in place"]
fn macos_release_review_root_partial_preparation_keeps_original_bundle(){
    for point in [files::Fault::ReviewBundleCopied,files::Fault::ReviewBundlePrivatePublished,files::Fault::ReviewBundleComplete]{
        let(f,locks,mut swap,parts,operation,binaries)=release_review_fixture();let before=release_review_originals(&f);files::inject(point);assert!(release_review_prepare(&f,&mut swap,parts,operation,RbCtl::default(),&|_|Ok(()),&||Ok(())).is_err());assert!(files::fault_consumed());release_binary_unchanged(&before);swap.rollback(&||Ok(()),&||Ok(())).unwrap();release_binary_unchanged(&binaries);release_binary_close(swap,locks);
    }
}
#[test]#[ignore="isolated Review cannot precede successful binary publication or renew a failed lease"]
fn macos_release_review_root_requires_applied_binaries_and_live_lease(){
    let(f,locks,mut swap,parts,operation)=release_binary_fixture_with_review(true);let before=release_review_originals(&f);assert!(release_review_prepare(&f,&mut swap,parts,operation,RbCtl::default(),&|_|Ok(()),&||Ok(())).is_err());release_binary_unchanged(&before);assert!(!f.path().join(".release-review.next").exists());swap.rollback(&||Ok(()),&||Ok(())).unwrap();release_binary_close(swap,locks);
    let(f,locks,mut swap,parts,operation,binaries)=release_review_fixture();let before=release_review_originals(&f);release_review_prepare(&f,&mut swap,parts,operation,RbCtl::default(),&|_|Ok(()),&||Ok(())).unwrap();assert!(swap.apply_review(&|_|Ok(()),&||Ok(()),&||Err(refused())).is_err());release_binary_unchanged(&before);swap.rollback(&||Ok(()),&||Ok(())).unwrap();release_binary_unchanged(&binaries);release_binary_close(swap,locks);
}
