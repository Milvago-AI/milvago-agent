// Actual protected/delegated resource metadata and exclusive metadata moves.
// Native user/signing authorities are fixtures; no private user data is opened.
fn parent_layout_fixture(short:Option<std::time::Duration>)->(Fixture,[File;2],Identity,release_parent::View,release_runtime::RuntimeSwap,release_parent::metadata::Layouts){
    let value=std::cell::RefCell::new(None);
    let(f,locks,parent,view,swap)=parent_code_fixture_capture(short,true,|f,source,operation,observation,publication|{
        let current=source.runtime_binding.replacement().unwrap().requests().unwrap().1;let expected=source.runtime_binding.successor_requirements(&current).unwrap();let before=parent_jobs_fds(f);
        let plan=release_parent::metadata::capture_layouts(source,operation,&expected,observation,publication,&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap();
        assert_eq!(parent_jobs_fds(f),before);*value.borrow_mut()=Some(plan);
    });
    (f,locks,parent,view,swap,value.into_inner().unwrap())
}
fn parent_layout_apply(swap:&mut release_runtime::RuntimeSwap){release_metadata_prepare_layouts(swap).unwrap();release_metadata_apply_layouts(swap).unwrap();}
#[test]#[ignore="isolated parent preimages preserve actual service and every Review resource while successor metadata is verified"]
fn macos_parent_layout_root_real_metadata_preserves_original_resources(){
    let(f,locks,parent,view,mut swap,mut layouts)=parent_layout_fixture(None);let ctl=ParentCodeControl::default();let mut code=release_parent::code::Retained::open(&view,&parent,|_|Ok(ParentCodeObservation::open(&f,ctl.clone())),&||Ok(())).unwrap();let before=release_metadata_originals(&f);
    parent_layout_apply(&mut swap);let fds=parent_jobs_fds(&f);layouts.observe(&parent,&view,&mut code,&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap();assert_eq!(parent_jobs_fds(&f),fds);
    let witness=layouts.witness(&parent,&view,&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap();assert_ne!(witness,[0;32]);assert_eq!(witness,layouts.witness(&parent,&view,&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap());
    for(path,node,_)in before.iter().filter(|(path,_,_)|path.is_dir()||path.file_name().unwrap().to_string_lossy().ends_with(".lock")){assert_eq!(fs::metadata(path).unwrap().ino(),*node);}
    layouts.close(&parent,&view,&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap();assert_eq!(parent_jobs_fds(&f),fds);code.close(&view,&||Ok(())).unwrap();parent_code_closed(&ctl);parent_code_close(locks,parent,view,swap);
}
#[test]#[ignore="isolated old or partially applied metadata never stands for the complete expected set and failures cannot retry"]
fn macos_parent_layout_root_old_and_incomplete_metadata_are_terminal(){
    for partial in [false,true]{
        let(f,locks,parent,view,mut swap,mut layouts)=parent_layout_fixture(None);let ctl=ParentCodeControl::default();let mut code=release_parent::code::Retained::open(&view,&parent,|_|Ok(ParentCodeObservation::open(&f,ctl.clone())),&||Ok(())).unwrap();
        if partial{
            release_metadata_prepare_layouts(&mut swap).unwrap();let fired=Cell::new(false);
            let stop=||{if f.installation().join(".release-layout-complete.original").exists()&&f.installation().join("service-layout.complete.json").exists(){fired.set(true);Err(refused())}else{Ok(())}};
            assert!(swap.apply_layout_metadata(&|uid|Ok(review_identity(uid)),&stop,&||Ok(())).is_err());assert!(fired.get());
        }
        assert!(layouts.observe(&parent,&view,&mut code,&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());assert!(layouts.check(&parent,&view,&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());assert!(layouts.observe(&parent,&view,&mut code,&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());assert!(layouts.close(&parent,&view,&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());
        code.close(&view,&||Ok(())).unwrap();parent_code_closed(&ctl);parent_code_close(locks,parent,view,swap);
    }
}
#[test]#[ignore="isolated same-byte old backup or current layout metadata inode cannot replace the captured actual record"]
fn macos_parent_layout_root_foreign_metadata_nodes_are_refused(){
    for role in 0..4{
        let(f,locks,parent,view,mut swap,mut layouts)=parent_layout_fixture(None);let ctl=ParentCodeControl::default();let mut code=release_parent::code::Retained::open(&view,&parent,|_|Ok(ParentCodeObservation::open(&f,ctl.clone())),&||Ok(())).unwrap();parent_layout_apply(&mut swap);layouts.observe(&parent,&view,&mut code,&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap();
        let path=match role{0=>f.path().join("service/layout.json"),1=>f.installation().join("service-layout.complete.json"),2=>review_journal(&f,2000).join(".release-layout-complete.original"),_=>f.path().join("review-2002/.release-layout.original")};retire_replace(&path);
        let fds=parent_jobs_fds(&f);assert!(layouts.check(&parent,&view,&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());assert!(layouts.witness(&parent,&view,&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());assert!(layouts.close(&parent,&view,&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());assert_eq!(parent_jobs_fds(&f),fds);
        code.close(&view,&||Ok(())).unwrap();parent_code_closed(&ctl);assert!(swap.close().is_err());view.close().unwrap();parent.finish().unwrap();for lock in locks{files::close(lock).unwrap();}
    }
}
#[test]#[ignore="isolated recreated resource directories are refused without reclaiming or replacing delegated resources"]
fn macos_parent_layout_root_recreated_resources_are_not_adopted(){
    for review in [false,true]{
        let(f,locks,parent,view,mut swap,mut layouts)=parent_layout_fixture(None);let ctl=ParentCodeControl::default();let mut code=release_parent::code::Retained::open(&view,&parent,|_|Ok(ParentCodeObservation::open(&f,ctl.clone())),&||Ok(())).unwrap();parent_layout_apply(&mut swap);
        let path=if review{f.path().join("review-2000/slot-0")}else{f.path().join("service/flow-service")};let old=path.with_extension("owned-old-layout");fs::rename(&path,&old).unwrap();fs::create_dir(&path).unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o755)).unwrap();let node=fs::metadata(&path).unwrap().ino();
        assert!(layouts.observe(&parent,&view,&mut code,&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());assert_eq!(fs::metadata(&path).unwrap().ino(),node);assert!(old.exists());
        code.close(&view,&||Ok(())).unwrap();parent_code_closed(&ctl);assert!(swap.close().is_err());view.close().unwrap();parent.finish().unwrap();for lock in locks{files::close(lock).unwrap();}
    }
}
#[test]#[ignore="isolated PNG, symlink and FIFO current layout records are refused without blocking or repair"]
fn macos_parent_layout_root_hostile_metadata_is_not_repaired(){
    for kind in 0..3{
        let(f,locks,parent,view,mut swap,mut layouts)=parent_layout_fixture(None);let ctl=ParentCodeControl::default();let mut code=release_parent::code::Retained::open(&view,&parent,|_|Ok(ParentCodeObservation::open(&f,ctl.clone())),&||Ok(())).unwrap();parent_layout_apply(&mut swap);let path=review_journal(&f,2000).join("review-layout.complete.json");
        if kind==0{fs::write(&path,b"\x89PNG\r\n").unwrap();}else{fs::remove_file(&path).unwrap();if kind==1{symlink("missing",&path).unwrap();}else{let name=std::ffi::CString::new(path.to_str().unwrap()).unwrap();assert_eq!(unsafe{libc::mkfifo(name.as_ptr(),0o600)},0);}}
        let before=fs::symlink_metadata(&path).unwrap();let fds=parent_jobs_fds(&f);assert!(layouts.observe(&parent,&view,&mut code,&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());assert_eq!(parent_jobs_fds(&f),fds);let after=fs::symlink_metadata(&path).unwrap();assert_eq!((after.ino(),after.mode(),after.len()),(before.ino(),before.mode(),before.len()));
        code.close(&view,&||Ok(())).unwrap();parent_code_closed(&ctl);assert!(swap.close().is_err());view.close().unwrap();parent.finish().unwrap();for lock in locks{files::close(lock).unwrap();}
    }
}
#[test]#[ignore="isolated a changed native user UUID or restored callback cannot rearm an observed layout set"]
fn macos_parent_layout_root_review_identity_and_guard_losses_are_terminal(){
    for identity in [false,true]{
        let(f,locks,parent,view,mut swap,mut layouts)=parent_layout_fixture(None);let ctl=ParentCodeControl::default();let mut code=release_parent::code::Retained::open(&view,&parent,|_|Ok(ParentCodeObservation::open(&f,ctl.clone())),&||Ok(())).unwrap();parent_layout_apply(&mut swap);layouts.observe(&parent,&view,&mut code,&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap();
        if identity{assert!(layouts.check(&parent,&view,&|uid|Ok(crate::proxy::review_user::Identity::fixture(uid,REVIEW_GID,99)),&||Ok(())).is_err());}else{assert!(layouts.check(&parent,&view,&|uid|Ok(review_identity(uid)),&||Err(refused())).is_err());}
        assert!(layouts.check(&parent,&view,&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());assert!(layouts.close(&parent,&view,&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());
        code.close(&view,&||Ok(())).unwrap();parent_code_closed(&ctl);parent_code_close(locks,parent,view,swap);
    }
}
#[test]#[ignore="isolated the exact complete captured Review profile set cannot grow after mutation begins"]
fn macos_parent_layout_root_extra_review_profile_is_refused(){
    let(f,locks,parent,view,mut swap,mut layouts)=parent_layout_fixture(None);let ctl=ParentCodeControl::default();let mut code=release_parent::code::Retained::open(&view,&parent,|_|Ok(ParentCodeObservation::open(&f,ctl.clone())),&||Ok(())).unwrap();parent_layout_apply(&mut swap);
    for(private,mode)in [(false,0o755),(true,0o700)]{let path=if private{f.installation().join("review-2004")}else{f.path().join("review-2004")};fs::create_dir(&path).unwrap();fs::set_permissions(path,fs::Permissions::from_mode(mode)).unwrap();}
    assert!(layouts.observe(&parent,&view,&mut code,&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());assert!(f.path().join("review-2004").exists());
    code.close(&view,&||Ok(())).unwrap();parent_code_closed(&ctl);assert!(swap.close().is_err());view.close().unwrap();parent.finish().unwrap();for lock in locks{files::close(lock).unwrap();}
}
#[test]#[ignore="isolated exact future layout parsing stays separate from ordinary compiled-current receipt parsing"]
fn macos_parent_layout_root_future_receipts_are_data_only(){
    let(f,_)=parent_retirement_fixture();let source=f.source().unwrap();let admission=release_transition::Admission::open(&source).unwrap();let(_,expected)=admission.parent_requirements(&source).unwrap();let future=expected.prospective().unwrap();
    let pins=crate::proxy::runtime::prospective_client_bytes(future.bytes(),&future).unwrap();let mut receipt:crate::proxy::service_layout::Receipt=serde_json::from_slice(&fs::read(f.path().join("service/layout.json")).unwrap()).unwrap();receipt.release=future.version_for(future.bytes()).unwrap().into();receipt.runtime=pins.digest();let bytes=serde_json::to_vec(&receipt).unwrap();
    crate::proxy::service_layout::Receipt::parse_prospective(&bytes,&future,source.account.uid,source.account.gid,crate::proxy::service_layout::Kind::Service,None).unwrap();assert!(crate::proxy::service_layout::Receipt::parse_for(&bytes,pins.digest(),source.account.uid,source.account.gid,crate::proxy::service_layout::Kind::Service,None).is_err());
    source.check().unwrap();admission.close().unwrap();source.finish().unwrap();
}
#[test]#[ignore="isolated original captured observation budget survives all layout checks and is never recaptured"]
fn macos_parent_layout_root_original_expiry_is_terminal(){
    let(f,locks,parent,view,mut swap,mut layouts)=parent_layout_fixture(Some(std::time::Duration::from_secs(8)));let ctl=ParentCodeControl::default();let mut code=release_parent::code::Retained::open(&view,&parent,|_|Ok(ParentCodeObservation::open(&f,ctl.clone())),&||Ok(())).unwrap();parent_layout_apply(&mut swap);layouts.observe(&parent,&view,&mut code,&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap();let fds=parent_jobs_fds(&f);
    std::thread::sleep(std::time::Duration::from_millis(8100));assert!(layouts.witness(&parent,&view,&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());assert!(layouts.close(&parent,&view,&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());assert_eq!(parent_jobs_fds(&f),fds);
    assert!(code.close(&view,&||Ok(())).is_err());parent_code_closed(&ctl);swap.close().unwrap();assert!(view.close().is_err());parent.finish().unwrap();for lock in locks{files::close(lock).unwrap();}
}
#[test]#[ignore="isolated another real parent scope cannot replace the pre-mutation layout capture"]
fn macos_parent_layout_root_foreign_scope_is_refused(){
    let(f,locks,parent,view,mut swap,mut layouts)=parent_layout_fixture(None);let ctl=ParentCodeControl::default();let mut code=release_parent::code::Retained::open(&view,&parent,|_|Ok(ParentCodeObservation::open(&f,ctl.clone())),&||Ok(())).unwrap();parent_layout_apply(&mut swap);layouts.observe(&parent,&view,&mut code,&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap();
    let(_other,other_locks,other_parent,other_view,other_swap)=parent_code_fixture(None);assert!(layouts.check(&other_parent,&other_view,&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());assert!(layouts.check(&parent,&view,&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());assert!(layouts.close(&parent,&view,&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());
    code.close(&view,&||Ok(())).unwrap();parent_code_closed(&ctl);parent_code_close(other_locks,other_parent,other_view,other_swap);parent_code_close(locks,parent,view,swap);
}
