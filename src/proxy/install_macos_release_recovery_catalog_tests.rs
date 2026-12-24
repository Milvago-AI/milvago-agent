fn recovery_catalog_fixture(old:bool,limit:std::time::Duration)->(Fixture,Identity,runtime::RecoveryRuntime,[[u8;32];2]){
    let(f,locks,parent,view,mut swap,mut layouts,mut global)=parent_components_fixture(old,None);parent_components_apply(&mut swap,true);
    let(ctl,mut code,jobs)=parent_components_proofs(&f,&parent,&view,&mut layouts);
    global.observe(&parent,&view,&mut code,&jobs,&layouts,&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap();
    let expected=[layouts.witness(&parent,&view,&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap(),global.witness(&parent,&view,&code,&jobs,&layouts,&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap()];
    global.close(&parent,&view,&code,&jobs,&layouts,&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap();jobs.close(&view,&||Ok(())).unwrap();layouts.close(&parent,&view,&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap();code.close(&view,&||Ok(())).unwrap();parent_code_closed(&ctl);
    swap.close().unwrap();view.close().unwrap();parent.finish().unwrap();for lock in locks{files::close(lock).unwrap();}
    let i=recovery_runtime_load(&f,BootstrapBudget::capture(limit).unwrap()).unwrap();let runtime=runtime::RecoveryRuntime::capture(&i,&||Ok(())).unwrap();(f,i,runtime,expected)
}
fn recovery_catalog_default()->(Fixture,Identity,runtime::RecoveryRuntime,[[u8;32];2]){recovery_catalog_fixture(true,std::time::Duration::from_secs(30))}
#[test]#[ignore="isolated bounded inner leases retain sticky guard errors and the original deadline after their last callback"]
fn macos_recovery_catalog_root_inner_lease_keeps_original_guards(){
    for timeout in [false,true]{
        let(f,i,runtime,_)=recovery_catalog_fixture(true,std::time::Duration::from_secs(8));let ctl=ParentCodeControl::default();let mut code=release_parent::code::Recovered::open(&runtime,&i,|_|Ok(ParentCodeObservation::open(&f,ctl.clone())),&||Ok(())).unwrap();let context=code.begin_metadata(&||Ok(())).unwrap();context.lease(&code,&||Ok(())).unwrap();
        let guard=||->Result<()>{if timeout{std::thread::sleep(std::time::Duration::from_millis(8100));Ok(())}else{Err(refused())}};
        assert!(context.lease(&code,&guard).is_err());assert!(context.lease(&code,&||Ok(())).is_err());assert!(context.check(&code,&||Ok(())).is_err());assert!(code.close(&||Ok(())).is_err());parent_code_closed(&ctl);assert!(runtime.close(&i,&||Ok(())).is_err());assert_eq!(i.finish().is_err(),timeout);
    }
}
#[test]#[ignore="isolated cold layout/component witnesses equal actual old-parent witnesses after all old owners close"]
fn macos_recovery_catalog_root_real_witnesses_match_original_parent(){
    for old in [false,true]{
        let(f,i,runtime,expected)=recovery_catalog_fixture(old,std::time::Duration::from_secs(30));let snapshot=release_metadata_originals(&f);let ctl=ParentCodeControl::default();let mut code=release_parent::code::Recovered::open(&runtime,&i,|_|Ok(ParentCodeObservation::open(&f,ctl.clone())),&||Ok(())).unwrap();let prepared=release_parent::recovery_metadata::Prepared::open(&mut code,&||Ok(())).unwrap();let before=parent_jobs_fds(&f);
        let catalog=release_parent::recovery_metadata::Catalog::open(&prepared,&mut code,&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap();assert!(parent_jobs_fds(&f).len()>before.len());assert_eq!(catalog.witnesses(&mut code,&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap(),expected);catalog.check(&code,&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap();catalog.close(&mut code,&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap();assert_eq!(parent_jobs_fds(&f),before);
        prepared.close(&mut code,&||Ok(())).unwrap();code.close(&||Ok(())).unwrap();parent_code_closed(&ctl);runtime.close(&i,&||Ok(())).unwrap();i.finish().unwrap();for(path,node,bytes)in snapshot{assert_eq!(fs::metadata(&path).unwrap().ino(),node);if let Some(bytes)=bytes{assert_eq!(fs::read(path).unwrap(),bytes);}}assert!(f.source().is_err());
    }
}
#[test]#[ignore="isolated missing current data or pending replacements refuse, and a second catalog attempt cannot rearm"]
fn macos_recovery_catalog_root_incomplete_or_pending_cannot_retry(){
    for role in 0..4{
        let(f,i,runtime,_)=recovery_catalog_default();let path=match role{0=>f.installation().join(files::components::COMPLETE),1=>review_journal(&f,2000).join("review-layout.complete.json"),2=>f.installation().join(".release-components-intent.next"),_=>f.path().join("review-2002/.release-layout.next")};if role<2{fs::remove_file(&path).unwrap();}else{fs::write(&path,b"foreign").unwrap();}
        let ctl=ParentCodeControl::default();let mut code=release_parent::code::Recovered::open(&runtime,&i,|_|Ok(ParentCodeObservation::open(&f,ctl.clone())),&||Ok(())).unwrap();let prepared=release_parent::recovery_metadata::Prepared::open(&mut code,&||Ok(())).unwrap();let before=parent_jobs_fds(&f);assert!(release_parent::recovery_metadata::Catalog::open(&prepared,&mut code,&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());assert_eq!(parent_jobs_fds(&f),before);assert!(release_parent::recovery_metadata::Catalog::open(&prepared,&mut code,&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());assert!(prepared.close(&mut code,&||Ok(())).is_err());
        if role<2{assert!(!path.exists());}else{assert_eq!(fs::read(path).unwrap(),b"foreign");}code.close(&||Ok(())).unwrap();parent_code_closed(&ctl);runtime.close(&i,&||Ok(())).unwrap();i.finish().unwrap();
    }
}
#[test]#[ignore="isolated PNG, missing-target symlink and FIFO current layout/component records are preserved without blocking"]
fn macos_recovery_catalog_root_hostile_records_are_not_repaired(){
    for role in 0..3{
        let(f,i,runtime,_)=recovery_catalog_default();let path=if role==0{f.installation().join(files::components::COMPLETE)}else{review_journal(&f,2000).join("review-layout.complete.json")};if role==0{fs::write(&path,b"\x89PNG\r\n").unwrap();}else{fs::remove_file(&path).unwrap();if role==1{symlink("missing",&path).unwrap();}else{let p=std::ffi::CString::new(path.to_str().unwrap()).unwrap();assert_eq!(unsafe{libc::mkfifo(p.as_ptr(),0o600)},0);}}
        let node=fs::symlink_metadata(&path).unwrap();let ctl=ParentCodeControl::default();let mut code=release_parent::code::Recovered::open(&runtime,&i,|_|Ok(ParentCodeObservation::open(&f,ctl.clone())),&||Ok(())).unwrap();let prepared=release_parent::recovery_metadata::Prepared::open(&mut code,&||Ok(())).unwrap();let before=parent_jobs_fds(&f);assert!(release_parent::recovery_metadata::Catalog::open(&prepared,&mut code,&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());assert_eq!(parent_jobs_fds(&f),before);let after=fs::symlink_metadata(&path).unwrap();assert_eq!((after.ino(),after.mode(),after.len()),(node.ino(),node.mode(),node.len()));
        prepared.close(&mut code,&||Ok(())).unwrap();code.close(&||Ok(())).unwrap();parent_code_closed(&ctl);runtime.close(&i,&||Ok(())).unwrap();i.finish().unwrap();
    }
}
#[test]#[ignore="isolated captured current, old layout, component and underlying completion nodes cannot be substituted"]
fn macos_recovery_catalog_root_foreign_nodes_stay_terminal(){
    for role in 0..5{
        let(f,i,runtime,_)=recovery_catalog_default();let ctl=ParentCodeControl::default();let mut code=release_parent::code::Recovered::open(&runtime,&i,|_|Ok(ParentCodeObservation::open(&f,ctl.clone())),&||Ok(())).unwrap();let prepared=release_parent::recovery_metadata::Prepared::open(&mut code,&||Ok(())).unwrap();let before=parent_jobs_fds(&f);let catalog=release_parent::recovery_metadata::Catalog::open(&prepared,&mut code,&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap();let path=match role{0=>f.path().join("service/layout.json"),1=>review_journal(&f,2000).join(".release-layout-complete.original"),2=>f.installation().join(files::components::COMPLETE),3=>f.installation().join("service-binaries.intent.json"),_=>f.installation().join(".release-components-complete.original")};retire_replace(&path);let node=fs::metadata(&path).unwrap().ino();let bytes=fs::read(&path).unwrap();
        assert!(catalog.check(&code,&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());assert!(catalog.witnesses(&mut code,&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());assert!(catalog.close(&mut code,&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());assert_eq!(parent_jobs_fds(&f),before);assert_eq!(fs::metadata(&path).unwrap().ino(),node);assert_eq!(fs::read(path).unwrap(),bytes);
        prepared.close(&mut code,&||Ok(())).unwrap();code.close(&||Ok(())).unwrap();parent_code_closed(&ctl);runtime.close(&i,&||Ok(())).unwrap();i.finish().unwrap();
    }
}
#[test]#[ignore="isolated recreated service/Review delegated resources cannot be reclaimed or adopted"]
fn macos_recovery_catalog_root_delegated_nodes_are_not_adopted(){
    for review in [false,true]{
        let(f,i,runtime,_)=recovery_catalog_default();let path=f.path().join(if review{"review-2000/slot-0"}else{"service/flow-service"});let old=path.with_extension("kept-original");fs::rename(&path,&old).unwrap();fs::create_dir(&path).unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o755)).unwrap();let node=fs::metadata(&path).unwrap().ino();
        let ctl=ParentCodeControl::default();let mut code=release_parent::code::Recovered::open(&runtime,&i,|_|Ok(ParentCodeObservation::open(&f,ctl.clone())),&||Ok(())).unwrap();let prepared=release_parent::recovery_metadata::Prepared::open(&mut code,&||Ok(())).unwrap();let before=parent_jobs_fds(&f);assert!(release_parent::recovery_metadata::Catalog::open(&prepared,&mut code,&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());assert_eq!(parent_jobs_fds(&f),before);assert_eq!(fs::metadata(path).unwrap().ino(),node);assert!(old.exists());prepared.close(&mut code,&||Ok(())).unwrap();code.close(&||Ok(())).unwrap();parent_code_closed(&ctl);runtime.close(&i,&||Ok(())).unwrap();i.finish().unwrap();
    }
}
#[test]#[ignore="isolated the complete profile set and actual native user identity stay bound after capture"]
fn macos_recovery_catalog_root_profiles_and_user_identity_are_bound(){
    for mode in 0..2{
        let(f,i,runtime,_)=recovery_catalog_default();let ctl=ParentCodeControl::default();let mut code=release_parent::code::Recovered::open(&runtime,&i,|_|Ok(ParentCodeObservation::open(&f,ctl.clone())),&||Ok(())).unwrap();let prepared=release_parent::recovery_metadata::Prepared::open(&mut code,&||Ok(())).unwrap();let before=parent_jobs_fds(&f);let catalog=release_parent::recovery_metadata::Catalog::open(&prepared,&mut code,&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap();
        if mode==0{for(private,perm)in [(false,0o755),(true,0o700)]{let path=if private{f.installation().join("review-2004")}else{f.path().join("review-2004")};fs::create_dir(&path).unwrap();fs::set_permissions(path,fs::Permissions::from_mode(perm)).unwrap();}assert!(catalog.check(&code,&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());}else{assert!(catalog.check(&code,&|uid|Ok(crate::proxy::review_user::Identity::fixture(uid,REVIEW_GID,99)),&||Ok(())).is_err());}
        assert!(catalog.check(&code,&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());assert!(catalog.close(&mut code,&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());assert_eq!(parent_jobs_fds(&f),before);prepared.close(&mut code,&||Ok(())).unwrap();code.close(&||Ok(())).unwrap();parent_code_closed(&ctl);runtime.close(&i,&||Ok(())).unwrap();i.finish().unwrap();
    }
}
#[test]#[ignore="isolated wrong signed-history projection, source, completion or fence operation cannot become current facts"]
fn macos_recovery_catalog_root_false_receipts_and_operation_refuse(){
    for mode in 0..4{
        let(f,i,runtime,_)=recovery_catalog_default();let path=match mode{0=>f.path().join("service/.release-layout.original"),1=>review_journal(&f,2000).join("review-layout.intent.json"),2=>f.installation().join(files::components::INTENT),_=>f.installation().join(files::components::COMPLETE)};let mut value:serde_json::Value=serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();match mode{0=>value["release"]="untrusted-old-version".into(),1=>value["source"]=serde_json::json!(vec![17u8;32]),2=>value["operation"]=uuid::Uuid::new_v4().to_string().into(),_=>value["files"][0]["sha256"]="0".repeat(64).into()};let bytes=serde_json::to_vec(&value).unwrap();fs::write(&path,&bytes).unwrap();
        let ctl=ParentCodeControl::default();let mut code=release_parent::code::Recovered::open(&runtime,&i,|_|Ok(ParentCodeObservation::open(&f,ctl.clone())),&||Ok(())).unwrap();let prepared=release_parent::recovery_metadata::Prepared::open(&mut code,&||Ok(())).unwrap();let before=parent_jobs_fds(&f);assert!(release_parent::recovery_metadata::Catalog::open(&prepared,&mut code,&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());assert_eq!(parent_jobs_fds(&f),before);assert_eq!(fs::read(path).unwrap(),bytes);prepared.close(&mut code,&||Ok(())).unwrap();code.close(&||Ok(())).unwrap();parent_code_closed(&ctl);runtime.close(&i,&||Ok(())).unwrap();i.finish().unwrap();
    }
}
#[test]#[ignore="isolated final callback after all catalog descriptors close cannot replace the retained recovery fence"]
fn macos_recovery_catalog_root_fence_changed_after_closes_refuses(){
    let(f,i,runtime,_)=recovery_catalog_default();let ctl=ParentCodeControl::default();let mut code=release_parent::code::Recovered::open(&runtime,&i,|_|Ok(ParentCodeObservation::open(&f,ctl.clone())),&||Ok(())).unwrap();let prepared=release_parent::recovery_metadata::Prepared::open(&mut code,&||Ok(())).unwrap();let before=parent_jobs_fds(&f);let catalog=release_parent::recovery_metadata::Catalog::open(&prepared,&mut code,&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap();let changed=Cell::new(false);let guard=||->Result<()>{if parent_jobs_fds(&f)==before&&!changed.replace(true){retire_replace(&f.path().join(crate::proxy::service_launchd::RELEASE_MUTATION));}Ok(())};
    assert!(catalog.close(&mut code,&|uid|Ok(review_identity(uid)),&guard).is_err());assert!(changed.get());assert_eq!(parent_jobs_fds(&f),before);assert!(prepared.close(&mut code,&||Ok(())).is_err());assert!(code.close(&||Ok(())).is_err());parent_code_closed(&ctl);assert!(runtime.close(&i,&||Ok(())).is_err());i.finish().unwrap();
}
#[test]#[ignore="isolated original recovery deadline survives complete layouts, components and every checked close"]
fn macos_recovery_catalog_root_original_deadline_is_never_rearmed(){
    let(f,i,runtime,_)=recovery_catalog_fixture(true,std::time::Duration::from_secs(8));let ctl=ParentCodeControl::default();let mut code=release_parent::code::Recovered::open(&runtime,&i,|_|Ok(ParentCodeObservation::open(&f,ctl.clone())),&||Ok(())).unwrap();let prepared=release_parent::recovery_metadata::Prepared::open(&mut code,&||Ok(())).unwrap();let before=parent_jobs_fds(&f);let catalog=release_parent::recovery_metadata::Catalog::open(&prepared,&mut code,&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap();std::thread::sleep(std::time::Duration::from_millis(8100));assert!(catalog.witnesses(&mut code,&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());assert!(catalog.close(&mut code,&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());assert_eq!(parent_jobs_fds(&f),before);assert!(prepared.close(&mut code,&||Ok(())).is_err());assert!(code.close(&||Ok(())).is_err());parent_code_closed(&ctl);assert!(runtime.close(&i,&||Ok(())).is_err());assert!(i.finish().is_err());
}
#[test]#[ignore="isolated another genuine code context and a second successful capture cannot replace this catalog"]
fn macos_recovery_catalog_root_foreign_context_and_repeated_capture_refuse(){
    for foreign in [false,true]{
        let(f,i,runtime,_)=recovery_catalog_default();let ctl=ParentCodeControl::default();let mut code=release_parent::code::Recovered::open(&runtime,&i,|_|Ok(ParentCodeObservation::open(&f,ctl.clone())),&||Ok(())).unwrap();let prepared=release_parent::recovery_metadata::Prepared::open(&mut code,&||Ok(())).unwrap();let catalog=release_parent::recovery_metadata::Catalog::open(&prepared,&mut code,&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap();
        if foreign{let(other,j,other_runtime,_)=recovery_catalog_default();let other_ctl=ParentCodeControl::default();let mut other_code=release_parent::code::Recovered::open(&other_runtime,&j,|_|Ok(ParentCodeObservation::open(&other,other_ctl.clone())),&||Ok(())).unwrap();assert!(catalog.witnesses(&mut other_code,&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());assert!(catalog.close(&mut code,&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());assert!(other_code.close(&||Ok(())).is_err());parent_code_closed(&other_ctl);other_runtime.close(&j,&||Ok(())).unwrap();j.finish().unwrap();assert!(prepared.close(&mut code,&||Ok(())).is_err());}else{catalog.close(&mut code,&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap();assert!(release_parent::recovery_metadata::Catalog::open(&prepared,&mut code,&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());assert!(prepared.close(&mut code,&||Ok(())).is_err());}
        code.close(&||Ok(())).unwrap();parent_code_closed(&ctl);runtime.close(&i,&||Ok(())).unwrap();i.finish().unwrap();
    }
}

#[test]
#[ignore = "isolated installed inspection with fresh locks and retained code"]
fn macos_recovery_catalog_root_installed_inspection_preserves_fence() {
    for reject_user in [false, true] {
        let (f, i, runtime, _) = recovery_catalog_default();
        let ctl = ParentCodeControl::default();
        let mut code = release_parent::code::Recovered::open(&runtime, &i,
            |_| Ok(ParentCodeObservation::open(&f, ctl.clone())), &|| Ok(())).unwrap();
        let users = |uid| if reject_user { Err(refused()) } else { Ok(review_identity(uid)) };
        let fence = f.path().join(crate::proxy::service_launchd::RELEASE_MUTATION);
        let before = (fs::metadata(&fence).unwrap().ino(), fs::read(&fence).unwrap());
        assert_eq!(release_staging::inspect_updated_catalog(&mut code, &users, &|| Ok(()), |_, _| Ok(())).is_ok(), !reject_user);
        let closed = code.close(&|| Ok(()));
        if !reject_user { closed.unwrap(); }
        parent_code_closed(&ctl);
        runtime.close(&i, &|| Ok(())).unwrap();
        i.finish().unwrap();
        assert_eq!((fs::metadata(&fence).unwrap().ino(), fs::read(&fence).unwrap()), before);
        assert!(f.source().is_err());
    }
}
