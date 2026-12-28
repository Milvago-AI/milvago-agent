fn recovery_final_fixture(tls:bool,mode:u8)->(Fixture,Identity,runtime::RecoveryRuntime,[[u8;32];2]){
    let(f,locks,mut swap)=release_ready_fixture_coordinator_with(tls,true,true,Some((4,true)),mode,|_,i|{i.installation.create_leased("network-lifecycle.json",&release_lifecycle_state(i,true),0o600,&||i.check()).unwrap().close().unwrap();});release_ready_observe(&f,&mut swap,tls,if tls{"nonce-release-tls"}else{"nonce-release-no-tls"});parent_preparation_apply(&mut swap);parent_launchd_apply(&mut swap,true);parent_final_apply(&mut swap);
    let expected=[swap.coordinator_plan_witness(&||Ok(()),&||Ok(())).unwrap(),swap.lifecycle_witness(&||Ok(()),&||Ok(())).unwrap()];release_binary_close(swap,locks);
    let i=recovery_runtime_load(&f,BootstrapBudget::capture(std::time::Duration::from_secs(30)).unwrap()).unwrap();let runtime=runtime::RecoveryRuntime::capture(&i,&||Ok(())).unwrap();(f,i,runtime,expected)
}
macro_rules! recovery_final_case{
    ($tls:expr,$mode:expr,|$f:ident,$i:ident,$code:ident,$ready:ident,$cap:ident,$ctl:ident,$publication:ident,$expected:ident,$before:ident,$healthy:ident,$pub_healthy:ident|$body:block)=>{{
        let($f,$i,runtime,$expected)=recovery_final_fixture($tls,$mode);let $cap=recovery_service_cap();let $ctl=ParentCodeControl::default();let mut $code=release_parent::code::Recovered::open(&runtime,&$i,|_|Ok(ParentCodeObservation::open(&$f,$ctl.clone())),&||Ok(())).unwrap();let prepared=release_parent::recovery_metadata::Prepared::open(&mut $code,&||Ok(())).unwrap();let catalog=release_parent::recovery_metadata::Catalog::open(&prepared,&mut $code,&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap();
        let mut launcher=RecoveryServiceLauncher::new(&$f,if $tls{"nonce-release-tls"}else{"nonce-release-no-tls"});let mut $ready=release_parent::recovery_metadata::Ready::open(&catalog,&mut $code,&$cap,|_|Ok(if $tls{vec!["a.example.com".into(),"b.example.com".into()]}else{vec![]}),||Ok((ACCOUNT,MACHINE.into())),&mut launcher,&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap();$ready.observe_preparation(&mut $code,&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap();
        let $publication=release_parent::recovery_metadata::Publications::open(&$ready,&mut $code,launchd_directory(&$f),&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap();let $before=parent_jobs_fds(&$f);#[allow(unused_mut)]let mut $healthy=true;#[allow(unused_mut)]let mut $pub_healthy=true;let _=&$expected;let _=$healthy;let _=$pub_healthy;
        $body
        assert_eq!(parent_jobs_fds(&$f),$before);assert_eq!($publication.close(&mut $code,&|uid|Ok(review_identity(uid)),&||Ok(())).is_ok(),$pub_healthy);assert_eq!($ready.close(&mut $code,&|uid|Ok(review_identity(uid)),&||Ok(())).is_ok(),$healthy);
        let a=catalog.close(&mut $code,&|uid|Ok(review_identity(uid)),&||Ok(()));let b=prepared.close(&mut $code,&||Ok(()));let c=$code.close(&||Ok(()));parent_code_closed(&$ctl);let d=runtime.close(&$i,&||Ok(()));if $healthy{a.unwrap();b.unwrap();c.unwrap();d.unwrap();}$i.finish().unwrap();assert!(parent_jobs_fds(&$f).is_empty());$cap.close();assert!($f.source().is_err());
    }};
}
fn recovery_final_plan(f:&Fixture)->ng::Plan{let document:serde_json::Value=serde_json::from_slice(&fs::read(f.installation().join(files::coordinator_freeze::release::PLAN)).unwrap()).unwrap();serde_json::from_value(document["plan"].clone()).unwrap()}
#[test]#[ignore="isolated fresh recovery reproduces real legacy, generation, initialization and TLS producer witnesses while preserving used quota"]
fn macos_recovery_final_root_real_records_and_quota_match(){
    for(tls,mode)in[(false,1),(false,2),(false,4),(true,2)]{recovery_final_case!(tls,mode,|f,i,code,ready,cap,ctl,publication,expected,before,healthy,pub_healthy|{
        let path=f.installation().join(dq::CURRENT);let quota=fs::read(&path).ok();let node=fs::metadata(&path).ok().map(|m|m.ino());let plain=if mode!=4{Some(quota_plain(&f,&i,&release_coordinator_initial(&f)))}else{None};if mode==1{assert_eq!(plain.as_ref().unwrap()["ledger"]["used_runs"].as_object().unwrap().len(),1);}
        let value=release_parent::recovery_metadata::FinalMetadata::open(&publication,&mut code,launchd_directory(&f),&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap();assert_eq!(value.witnesses(&mut code,&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap(),expected);value.close(&mut code,&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap();assert_eq!(fs::read(&path).ok(),quota);assert_eq!(fs::metadata(&path).ok().map(|m|m.ino()),node);if let Some(plain)=plain{assert_eq!(quota_plain(&f,&i,&release_coordinator_initial(&f)),plain);}assert!(!application_activation_clear(f.path()));
    });}
}
#[test]#[ignore="isolated canonical forged plan context, signed-pair lineage or generation head cannot select a predecessor"]
fn macos_recovery_final_root_forged_canonical_plans_refuse(){
    for mode in 0..3{recovery_final_case!(false,2,|f,i,code,ready,cap,ctl,publication,expected,before,healthy,pub_healthy|{
        let mut plan=recovery_final_plan(&f);match mode{0=>plan.context.preparation=[7;32],1=>plan.release.as_mut().unwrap().lineage=[7;32],_=>{let ng::Predecessor::Generation{head,..}=&mut plan.predecessor else{panic!("generation")};*head=[7;32];}}plan.validate().unwrap();let path=f.installation().join(files::coordinator_freeze::release::PLAN);let bytes=parent_final_plan_bytes(&plan);fs::write(&path,&bytes).unwrap();
        assert!(release_parent::recovery_metadata::FinalMetadata::open(&publication,&mut code,launchd_directory(&f),&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());pub_healthy=false;assert_eq!(fs::read(path).unwrap(),bytes);
    });}
}
#[test]#[ignore="isolated missing plan/original lifecycle or staged metadata is preserved and cannot be adopted"]
fn macos_recovery_final_root_partial_metadata_refuses(){
    for mode in 0..3{recovery_final_case!(false,1,|f,i,code,ready,cap,ctl,publication,expected,before,healthy,pub_healthy|{
        let path=f.installation().join(match mode{0=>files::coordinator_freeze::release::PLAN,1=>".release-lifecycle.original",_=>".release-lifecycle.next"});if mode<2{fs::remove_file(&path).unwrap();}else{fs::write(&path,b"pending").unwrap();}
        assert!(release_parent::recovery_metadata::FinalMetadata::open(&publication,&mut code,launchd_directory(&f),&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());if mode==0{pub_healthy=false;}assert_eq!(path.exists(),mode==2);
    });}
}
#[test]#[ignore="isolated PNG, symlink and FIFO lifecycle files refuse with bounded reads and no repair"]
fn macos_recovery_final_root_hostile_lifecycle_files_refuse(){
    for mode in 0..3{recovery_final_case!(false,1,|f,i,code,ready,cap,ctl,publication,expected,before,healthy,pub_healthy|{
        let path=f.installation().join("network-lifecycle.json");if mode==0{fs::write(&path,b"\x89PNG\r\n").unwrap();}else{fs::remove_file(&path).unwrap();if mode==1{std::os::unix::fs::symlink(f.installation().join(".release-lifecycle.original"),&path).unwrap();}else{let c=std::ffi::CString::new(path.to_str().unwrap()).unwrap();assert_eq!(unsafe{libc::mkfifo(c.as_ptr(),0o600)},0);}}let m=fs::symlink_metadata(&path).unwrap();
        assert!(release_parent::recovery_metadata::FinalMetadata::open(&publication,&mut code,launchd_directory(&f),&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());let now=fs::symlink_metadata(path).unwrap();assert_eq!((m.ino(),m.mode(),m.len()),(now.ino(),now.mode(),now.len()));
    });}
}
#[test]#[ignore="isolated valid but unexpected lifecycle state cannot replace the exact transfer of sealed history"]
fn macos_recovery_final_root_unexpected_lifecycle_semantics_refuse(){
    recovery_final_case!(false,1,|f,i,code,ready,cap,ctl,publication,expected,before,healthy,pub_healthy|{
        let path=f.installation().join("network-lifecycle.json");let context=network_lifecycle::Context::capture(&i).unwrap();let state=network_lifecycle::State::parse(&fs::read(&path).unwrap(),context).unwrap().fence(context).unwrap();let bytes=state.encode(context).unwrap();fs::write(&path,&bytes).unwrap();
        assert!(release_parent::recovery_metadata::FinalMetadata::open(&publication,&mut code,launchd_directory(&f),&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());assert_eq!(fs::read(path).unwrap(),bytes);
    });
}
#[test]#[ignore="isolated quota AEAD corruption and pending quota requests are refused without resetting the original ledger"]
fn macos_recovery_final_root_hostile_quota_is_preserved(){
    for pending in [false,true]{recovery_final_case!(false,1,|f,i,code,ready,cap,ctl,publication,expected,before,healthy,pub_healthy|{
        let path=f.installation().join(if pending{dq::REQUEST}else{dq::CURRENT});if pending{fs::write(&path,b"incomplete").unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o600)).unwrap();}else{let mut bytes=fs::read(&path).unwrap();let last=bytes.len()-1;bytes[last]^=1;fs::write(&path,&bytes).unwrap();}let bytes=fs::read(&path).unwrap();let inode=fs::metadata(&path).unwrap().ino();
        assert!(release_parent::recovery_metadata::FinalMetadata::open(&publication,&mut code,launchd_directory(&f),&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());pub_healthy=false;assert_eq!(fs::read(&path).unwrap(),bytes);assert_eq!(fs::metadata(path).unwrap().ino(),inode);
    });}
}
#[test]#[ignore="isolated an initialization plan cannot adopt an unexpected already present quota"]
fn macos_recovery_final_root_unexpected_initialization_is_preserved(){
    recovery_final_case!(false,4,|f,i,code,ready,cap,ctl,publication,expected,before,healthy,pub_healthy|{
        let path=f.installation().join(dq::CURRENT);assert!(!path.exists());fs::write(&path,b"foreign-preserve").unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o600)).unwrap();let inode=fs::metadata(&path).unwrap().ino();
        assert!(release_parent::recovery_metadata::FinalMetadata::open(&publication,&mut code,launchd_directory(&f),&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());pub_healthy=false;assert_eq!(fs::read(&path).unwrap(),b"foreign-preserve");assert_eq!(fs::metadata(path).unwrap().ino(),inode);
    });
}
#[test]#[ignore="isolated equal-byte substitutions of plan, lifecycle, original lifecycle, quota and selected head invalidate retained observations"]
fn macos_recovery_final_root_substituted_physical_nodes_refuse(){
    for mode in 0..5{recovery_final_case!(false,2,|f,i,code,ready,cap,ctl,publication,expected,before,healthy,pub_healthy|{
        let value=release_parent::recovery_metadata::FinalMetadata::open(&publication,&mut code,launchd_directory(&f),&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap();let path=f.installation().join(match mode{0=>files::coordinator_freeze::release::PLAN,1=>"network-lifecycle.json",2=>".release-lifecycle.original",3=>dq::CURRENT,_=>ng::CURRENT});retire_replace(&path);
        assert!(value.check(&code,&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());assert!(value.witnesses(&mut code,&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());assert!(value.close(&mut code,&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());
    });}
}
#[test]#[ignore="isolated frozen proof without observed retirement or with a global coordinator is not a stopped original"]
fn macos_recovery_final_root_unobserved_or_live_coordinator_refuses(){
    for live in [false,true]{recovery_final_case!(false,1,|f,i,code,ready,cap,ctl,publication,expected,before,healthy,pub_healthy|{
        let path=if live{launchd_path(&f).join(crate::proxy::service_jobs::CoordinatorJob::names().1)}else{f.installation().join("network-freeze.observed.json")};if live{fs::write(&path,b"foreign-preserve").unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o644)).unwrap();}else{fs::remove_file(&path).unwrap();}
        assert!(release_parent::recovery_metadata::FinalMetadata::open(&publication,&mut code,launchd_directory(&f),&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());pub_healthy=false;assert_eq!(path.exists(),live);
    });}
}
#[test]#[ignore="isolated original code or continuous cap failure refuses before final metadata can escape"]
fn macos_recovery_final_root_original_guards_precede_capture(){
    for bad_code in [false,true]{recovery_final_case!(false,1,|f,i,code,ready,cap,ctl,publication,expected,before,healthy,pub_healthy|{
        if bad_code{ctl.binary_bad.set(true);}else{cap.close();}assert!(release_parent::recovery_metadata::FinalMetadata::open(&publication,&mut code,launchd_directory(&f),&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());healthy=false;pub_healthy=false;ctl.binary_bad.set(false);
    });}
}
#[test]#[ignore="isolated a consumed final observation cannot be captured again under the same publications"]
fn macos_recovery_final_root_second_capture_refuses(){
    recovery_final_case!(false,1,|f,i,code,ready,cap,ctl,publication,expected,before,healthy,pub_healthy|{
        let value=release_parent::recovery_metadata::FinalMetadata::open(&publication,&mut code,launchd_directory(&f),&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap();value.close(&mut code,&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap();assert!(release_parent::recovery_metadata::FinalMetadata::open(&publication,&mut code,launchd_directory(&f),&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());pub_healthy=false;
    });
}
#[test]#[ignore="isolated original cap closure after every final observation FD closes is rejected"]
fn macos_recovery_final_root_final_close_guard_refuses(){
    recovery_final_case!(false,1,|f,i,code,ready,cap,ctl,publication,expected,before,healthy,pub_healthy|{
        let value=release_parent::recovery_metadata::FinalMetadata::open(&publication,&mut code,launchd_directory(&f),&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap();let fired=Cell::new(false);let guard=||->Result<()>{if parent_jobs_fds(&f)==before&&!fired.replace(true){cap.close();}Ok(())};assert!(value.close(&mut code,&|uid|Ok(review_identity(uid)),&guard).is_err());assert!(fired.get());healthy=false;pub_healthy=false;
    });
}
#[test]#[ignore="isolated the last caller callback cannot replace the final plan after its last observation"]
fn macos_recovery_final_root_last_callback_cannot_replace_plan(){
    recovery_final_case!(false,1,|f,i,code,ready,cap,ctl,publication,expected,before,healthy,pub_healthy|{
        let value=release_parent::recovery_metadata::FinalMetadata::open(&publication,&mut code,launchd_directory(&f),&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap();let count=Cell::new(0);value.check(&code,&|uid|Ok(review_identity(uid)),&||{count.set(count.get()+1);Ok(())}).unwrap();let limit=count.get();count.set(0);let changed=Cell::new(false);let guard=||->Result<()>{count.set(count.get()+1);if count.get()==limit{retire_replace(&f.installation().join(files::coordinator_freeze::release::PLAN));changed.set(true);}Ok(())};assert!(value.check(&code,&|uid|Ok(review_identity(uid)),&guard).is_err());assert!(changed.get());assert!(value.close(&mut code,&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());
    });
}
