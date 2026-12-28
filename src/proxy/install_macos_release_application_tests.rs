// Real file descriptors, C topology, fixed moves and full rollback. Linux
// substitutes Apple signature/immutable operations; dummy programs never run.
unsafe extern "C"{fn mlv_application_activation_markers_absent(parent:i32)->i32;}
fn application_activation_clear(path:&Path)->bool{use std::os::fd::AsRawFd;let f=File::open(path).unwrap();unsafe{mlv_application_activation_markers_absent(f.as_raw_fd())==1}}
#[test]fn macos_release_application_native_activation_gate_refuses_every_marker_type(){
    use std::os::fd::AsRawFd;
    let f=tempfile::tempdir().unwrap();let root=File::open(f.path()).unwrap();assert_eq!(unsafe{mlv_application_activation_markers_absent(root.as_raw_fd())},1);
    for name in ["release-mutation.json","service-retirement.json","provider-retirement.json",".provider-retirement.pending"]{for kind in 0..4{let p=f.path().join(name);match kind{0=>fs::write(&p,b"\x89PNG\r\n").unwrap(),1=>fs::create_dir(&p).unwrap(),2=>symlink("missing-target",&p).unwrap(),_=>{let c=std::ffi::CString::new(p.to_str().unwrap()).unwrap();assert_eq!(unsafe{libc::mkfifo(c.as_ptr(),0o600)},0);}}
        assert_eq!(unsafe{mlv_application_activation_markers_absent(root.as_raw_fd())},0);if kind==1{fs::remove_dir(&p).unwrap();}else{fs::remove_file(&p).unwrap();}assert_eq!(unsafe{mlv_application_activation_markers_absent(root.as_raw_fd())},1);
    }}
}
#[test]fn macos_release_application_native_activation_gate_rejects_invalid_parent(){
    use std::os::fd::AsRawFd;assert_eq!(unsafe{mlv_application_activation_markers_absent(-1)},0);let f=tempfile::NamedTempFile::new().unwrap();assert_eq!(unsafe{mlv_application_activation_markers_absent(f.as_raw_fd())},0);
}
#[test]fn macos_release_application_native_activation_gate_is_scoped_to_exact_names(){
    let f=tempfile::tempdir().unwrap();let a=f.path().join("one");let b=f.path().join("two");fs::create_dir(&a).unwrap();fs::create_dir(&b).unwrap();fs::write(a.join("release-mutation.json"),b"present").unwrap();fs::write(b.join(".release-mutation.json"),b"unrelated").unwrap();assert!(!application_activation_clear(&a));assert!(application_activation_clear(&b));
}
fn release_application_originals(f:&Fixture)->Vec<(std::path::PathBuf,u64,Option<Vec<u8>>)>{
    let root=ab_bundle(f);let mut paths=vec![root.clone(),ab_intent(f),ab_complete(f),f.path().join("application-runtime.expected")];paths.extend(ab_layout_paths(&ab_seed_expected(),&root).unwrap());
    paths.into_iter().map(|p|{let m=fs::metadata(&p).unwrap();let bytes=m.is_file().then(||fs::read(&p).unwrap());(p,m.ino(),bytes)}).collect()
}
fn release_application_fixture()->(Fixture,[File;2],release_runtime::RuntimeSwap,files::release_store::Parts,uuid::Uuid,Vec<(std::path::PathBuf,u64,Option<Vec<u8>>)>) {
    let(f,locks,mut swap,parts,operation)=release_binary_fixture_components(true,true);let mut before=release_binary_originals(&f);before.extend(release_review_originals(&f));before.extend(release_application_originals(&f));
    release_binary_prepare(&f,&mut swap,parts,operation,&|_|Ok(()),&||Ok(())).unwrap();swap.apply_binaries(&|_|Ok(()),&||Ok(()),&||Ok(())).unwrap();release_review_prepare(&f,&mut swap,parts,operation,RbCtl::default(),&|_|Ok(()),&||Ok(())).unwrap();swap.apply_review(&|_|Ok(()),&||Ok(()),&||Ok(())).unwrap();(f,locks,swap,parts,operation,before)
}
fn release_application_input(f:&Fixture,expected:&ExpectedInstalledApplication,location:&milvago_macos_artifact_identity::ReleaseLocation,operation:uuid::Uuid,control:AbCtl)->Result<AbInput>{
    use std::os::fd::{AsRawFd,FromRawFd};assert_eq!(*location,milvago_macos_artifact_identity::ReleaseLocation::new(&operation.to_string(),milvago_macos_artifact_identity::ReleaseStage::Staging).unwrap());
    let path=f.installation().join("release-staging").join(operation.to_string()).join(ab_name());let root=File::open(&path)?;let mut fds=[-1;milvago_macos_artifact_identity::APPLICATION_NODES];if unsafe{mlv_application_source_tree_open(root.as_raw_fd(),ab_edition(),fds.as_mut_ptr())}!=1{assert_eq!(unsafe{mlv_application_delivery_tree_close(fds.as_mut_ptr())},1);return Err(refused());}
    let files=fds.into_iter().map(|fd|unsafe{File::from_raw_fd(fd)}).collect::<Vec<_>>();let nodes=files.iter().map(|f|Ok(ri_stamp(&f.metadata()?))).collect::<Result<Vec<_>>>()?;let mut parts=[application_bundle::Part{bytes:0,sha256:[0;32]};milvago_macos_artifact_identity::APPLICATION_FILES];let mut indices=[0;milvago_macos_artifact_identity::APPLICATION_FILES];for(i,n)in expected.nodes().map_err(|_|refused())?.iter().enumerate(){if let Some(p)=n.file(){parts[p.index()]=ab_part(&files[i])?;indices[p.index()]=i;}}
    let root_node=ri_stamp(&root.metadata()?);let paths=ab_layout_paths(expected,&path)?;let input=AbInput{root,files,path,paths,nodes,root_node,parts,indices,control};application_bundle::Input::check(&input)?;Ok(input)
}
fn release_application_prepare(f:&Fixture,swap:&mut release_runtime::RuntimeSwap,parts:files::release_store::Parts,operation:uuid::Uuid,control:AbCtl,old:&impl Fn(&ExpectedInstalledApplication)->Result<()>,staged:&impl Fn(&ExpectedInstalledApplication)->Result<()>,guard:&impl Fn()->Result<()>)->Result<()>{
    let installation=RootDirectory::fixture(&f.installation(),true)?;let expected=release_binary_artifacts(swap.identity()?,operation);let tree=files::release_store::Tree::staged(&installation,operation,files::release_store::Layout::new(&expected,parts)?,&||Ok(()))?;
    let result=swap.prepare_application(&tree,ab_apps(f),|e,l|release_application_input(f,e,l,operation,control),old,staged,guard,&||Ok(()));result.and(tree.close()).and(installation.close())
}
fn release_application_staged(f:&Fixture,e:&ExpectedInstalledApplication)->Result<()>{use review_layout::Admission;let mut h=AbNativeStandIn::open(f,e,true,AbCtl::default())?;let result=h.check().and_then(|_|h.revalidate()).and_then(|_|h.check());result.and(h.close())}
fn release_application_next()->&'static str{if ab_edition()==0{".milvago-community-application.next"}else{".milvago-commercial-application.next"}}
fn release_application_old()->&'static str{if ab_edition()==0{".milvago-community-application.original"}else{".milvago-commercial-application.original"}}
#[test]#[ignore="isolated whole containing App replacement retains all53parts, originals and contexts without activation"]
fn macos_release_application_root_replaces_real_app_and_context_without_activation(){
    let(f,locks,mut swap,parts,operation,_)=release_application_fixture();let before=release_application_originals(&f);let c=AbCtl::default();release_application_prepare(&f,&mut swap,parts,operation,c.clone(),&|_|Ok(()),&|e|release_application_staged(&f,e),&||Ok(())).unwrap();assert_eq!(c.closes.get(),1);release_binary_unchanged(&before);
    let calls=Cell::new(0);swap.apply_application(&|e|{calls.set(calls.get()+1);use review_layout::Admission;let h=AbNativeStandIn::open(&f,e,false,AbCtl::default())?;h.check().and(h.close())},&||Ok(()),&||Ok(())).unwrap();assert_eq!(calls.get(),1);
    let edition=if ab_edition()==0{milvago_macos_artifact_identity::Edition::Community}else{milvago_macos_artifact_identity::Edition::Commercial};for p in ApplicationFile::ALL{let rel=p.relative_path(edition).unwrap();assert_eq!(fs::read(ab_bundle(&f).join(&rel)).unwrap(),fs::read(ab_source(&f).join(rel)).unwrap());}
    assert_eq!(fs::metadata(ab_parent(&f).join(release_application_old())).unwrap().ino(),before[0].1);assert_eq!(fs::read(ab_parent(&f).join(release_application_old()).join("Contents/MacOS/milvago-safari-app")).unwrap(),vec![b'P';4096]);assert_ne!(fs::read(f.path().join("application-runtime.expected")).unwrap(),*before[3].2.as_ref().unwrap());assert!(!application_activation_clear(f.path()));assert!(f.source().is_err());release_binary_close(swap,locks);
}
#[test]#[ignore="isolated combined full code rollback restores exact App/Review/binary/receipt/context inodes"]
fn macos_release_application_root_combined_rollback_restores_all_original_objects(){
    let(f,locks,mut swap,parts,operation,before)=release_application_fixture();release_application_prepare(&f,&mut swap,parts,operation,AbCtl::default(),&|_|Ok(()),&|e|release_application_staged(&f,e),&||Ok(())).unwrap();swap.apply_application(&|_|Ok(()),&||Ok(()),&||Ok(())).unwrap();swap.rollback(&||Ok(()),&||Ok(())).unwrap();release_binary_unchanged(&before);assert_eq!(swap.identity().unwrap().runtime_binding.version(),"0.0.0");assert!(!application_activation_clear(f.path()));release_binary_close(swap,locks);
}
#[test]#[ignore="isolated every App,receipt and operational-context move is hot rollbackable"]
fn macos_release_application_root_each_interrupted_move_restores_all_code(){
    for phase in 0..8{let(f,locks,mut swap,parts,operation,before)=release_application_fixture();release_application_prepare(&f,&mut swap,parts,operation,AbCtl::default(),&|_|Ok(()),&|e|release_application_staged(&f,e),&||Ok(())).unwrap();let fired=Cell::new(false);
        let guard=||{let a=f.installation().join(".release-application-intent.original").exists();let b=f.installation().join(".release-application-complete.original").exists();let c=f.path().join(".release-application-runtime.original").exists();let d=ab_parent(&f).join(release_application_old()).exists();let e=ab_bundle(&f).exists();let g=f.path().join("application-runtime.expected").exists();let h=ab_intent(&f).exists();let j=ab_complete(&f).exists();if match phase{0=>a&&!b,1=>b&&!c,2=>c&&!d,3=>d&&!e,4=>d&&e&&!g,5=>d&&e&&g&&!h,6=>d&&e&&g&&h&&!j,_=>d&&e&&g&&h&&j}{fired.set(true);Err(refused())}else{Ok(())}};
        assert!(swap.apply_application(&|_|Ok(()),&guard,&||Ok(())).is_err(),"{phase}");assert!(fired.get());swap.rollback(&||Ok(()),&||Ok(())).unwrap();release_binary_unchanged(&before);release_binary_close(swap,locks);
    }
}
#[test]#[ignore="isolated interruption around immutable flag transitions keeps an explicit owned moving state"]
fn macos_release_application_root_unseal_and_reseal_interruptions_restore_originals(){
    for point in [files::Fault::ReleaseApplicationUnsealed,files::Fault::ReleaseApplicationResealed]{let(f,locks,mut swap,parts,operation,before)=release_application_fixture();release_application_prepare(&f,&mut swap,parts,operation,AbCtl::default(),&|_|Ok(()),&|e|release_application_staged(&f,e),&||Ok(())).unwrap();files::inject(point);assert!(swap.apply_application(&|_|Ok(()),&||Ok(()),&||Ok(())).is_err());assert!(files::fault_consumed());swap.rollback(&||Ok(()),&||Ok(())).unwrap();release_binary_unchanged(&before);release_binary_close(swap,locks);}
}
#[test]#[ignore="isolated later runtime rollback can continue with App and other code already restored"]
fn macos_release_application_root_interrupted_runtime_rollback_retains_full_code(){
    let(f,locks,mut swap,parts,operation,before)=release_application_fixture();release_application_prepare(&f,&mut swap,parts,operation,AbCtl::default(),&|_|Ok(()),&|e|release_application_staged(&f,e),&||Ok(())).unwrap();swap.apply_application(&|_|Ok(()),&||Ok(()),&||Ok(())).unwrap();let fired=Cell::new(false);assert!(swap.rollback(&||{if !f.path().join("runtime.json").exists(){fired.set(true);Err(refused())}else{Ok(())}},&||Ok(())).is_err());assert!(fired.get());release_binary_unchanged(&before);swap.rollback(&||Ok(()),&||Ok(())).unwrap();release_binary_unchanged(&before);release_binary_close(swap,locks);
}
#[test]#[ignore="isolated native old/staged/current refusal preserves exact whole code rollback"]
fn macos_release_application_root_native_failure_never_acknowledges_new_app(){
    for which in 0..3{let(f,locks,mut swap,parts,operation,before)=release_application_fixture();if which<2{assert!(release_application_prepare(&f,&mut swap,parts,operation,AbCtl::default(),&|_|if which==0{Err(refused())}else{Ok(())},&|e|if which==1{Err(refused())}else{release_application_staged(&f,e)},&||Ok(())).is_err());}else{release_application_prepare(&f,&mut swap,parts,operation,AbCtl::default(),&|_|Ok(()),&|e|release_application_staged(&f,e),&||Ok(())).unwrap();assert!(swap.apply_application(&|_|Err(refused()),&||Ok(()),&||Ok(())).is_err());}swap.rollback(&||Ok(()),&||Ok(())).unwrap();release_binary_unchanged(&before);release_binary_close(swap,locks);}
}
#[test]#[ignore="isolated short/overcount source reads and checked close errors cannot move the installed App"]
fn macos_release_application_root_input_read_and_close_failures_refuse(){
    for which in 0..3{let(f,locks,mut swap,parts,operation,before)=release_application_fixture();let app=release_application_originals(&f);let c=AbCtl::default();match which{0=>c.eof.set(true),1=>c.overcount.set(true),_=>c.close_error.set(true)};assert!(release_application_prepare(&f,&mut swap,parts,operation,c.clone(),&|_|Ok(()),&|e|release_application_staged(&f,e),&||Ok(())).is_err());assert_eq!(c.closes.get(),1);release_binary_unchanged(&app);swap.rollback(&||Ok(()),&||Ok(())).unwrap();release_binary_unchanged(&before);release_binary_close(swap,locks);}
}
#[test]#[ignore="isolated unknown fixed App/receipt/context slots remain untouched"]
fn macos_release_application_root_preserves_unknown_next_and_backup_objects(){
    for role in 0..9{let(f,locks,mut swap,parts,operation,before)=release_application_fixture();let path=match role{0=>ab_parent(&f).join(release_application_old()),1=>ab_parent(&f).join(release_application_next()),2=>ab_stage(&f),3=>f.installation().join(".release-application-intent.original"),4=>f.installation().join(".release-application-complete.original"),5=>f.installation().join(".release-application-intent.next"),6=>f.installation().join(".release-application-complete.next"),7=>f.path().join(".release-application-runtime.original"),_=>f.path().join(".release-application-runtime.next")};fs::write(&path,b"\x89PNG\r\n").unwrap();let ino=fs::metadata(&path).unwrap().ino();assert!(release_application_prepare(&f,&mut swap,parts,operation,AbCtl::default(),&|_|Ok(()),&|e|release_application_staged(&f,e),&||Ok(())).is_err());assert_eq!(fs::read(&path).unwrap(),b"\x89PNG\r\n");assert_eq!(fs::metadata(path).unwrap().ino(),ino);swap.rollback(&||Ok(()),&||Ok(())).unwrap();release_binary_unchanged(&before);release_binary_close(swap,locks);}
}
#[test]#[ignore="isolated prepared public ticket substitution prevents promotion and repair/adoption"]
fn macos_release_application_root_substituted_prepared_ticket_is_refused(){
    let(f,locks,mut swap,parts,operation,_)=release_application_fixture();let app=release_application_originals(&f);release_application_prepare(&f,&mut swap,parts,operation,AbCtl::default(),&|_|Ok(()),&|e|release_application_staged(&f,e),&||Ok(())).unwrap();retire_replace(&ab_parent(&f).join(release_application_next()).join("Contents/CodeResources"));assert!(swap.apply_application(&|_|Ok(()),&||Ok(()),&||Ok(())).is_err());release_binary_unchanged(&app);assert!(swap.rollback(&||Ok(()),&||Ok(())).is_err());assert!(swap.close().is_err());for lock in locks{files::close(lock).unwrap();}
}
#[test]#[ignore="isolated final App observer cannot change the previously published Review component"]
fn macos_release_application_root_last_observer_rechecks_all_code(){
    let(f,locks,mut swap,parts,operation,_)=release_application_fixture();release_application_prepare(&f,&mut swap,parts,operation,AbCtl::default(),&|_|Ok(()),&|e|release_application_staged(&f,e),&||Ok(())).unwrap();assert!(swap.apply_application(&|_|{fs::write(f.path().join("Milvago Review.app/Contents/MacOS/milvago-macos-review"),b"changed").unwrap();Ok(())},&||Ok(()),&||Ok(())).is_err());assert!(ab_parent(&f).join(release_application_old()).exists());assert!(!application_activation_clear(f.path()));assert!(swap.close().is_err());for lock in locks{files::close(lock).unwrap();}
}
#[test]#[ignore="isolated failed copy/seal/context publication leaves original App and all original data retained"]
fn macos_release_application_root_partial_preparation_preserves_original_app(){
    for point in [files::Fault::ApplicationCopied,files::Fault::ApplicationSealed,files::Fault::ApplicationExpectedPublished]{let(f,locks,mut swap,parts,operation,before)=release_application_fixture();let app=release_application_originals(&f);files::inject(point);assert!(release_application_prepare(&f,&mut swap,parts,operation,AbCtl::default(),&|_|Ok(()),&|e|release_application_staged(&f,e),&||Ok(())).is_err());assert!(files::fault_consumed());release_binary_unchanged(&app);swap.rollback(&||Ok(()),&||Ok(())).unwrap();release_binary_unchanged(&before);release_binary_close(swap,locks);}
}
#[test]#[ignore="isolated original pure lease prevents every App move and cannot be renewed by retry"]
fn macos_release_application_root_expired_lease_prevents_moves_and_retry(){
    let(f,locks,mut swap,parts,operation,before)=release_application_fixture();let app=release_application_originals(&f);release_application_prepare(&f,&mut swap,parts,operation,AbCtl::default(),&|_|Ok(()),&|e|release_application_staged(&f,e),&||Ok(())).unwrap();assert!(swap.apply_application(&|_|Ok(()),&||Ok(()),&||Err(refused())).is_err());release_binary_unchanged(&app);assert!(swap.apply_application(&|_|Ok(()),&||Ok(()),&||Ok(())).is_err());swap.rollback(&||Ok(()),&||Ok(())).unwrap();release_binary_unchanged(&before);release_binary_close(swap,locks);
}
