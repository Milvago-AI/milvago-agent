fn recovery_publication_fixture(tls:bool,old:bool,count:usize)->(Fixture,Identity,runtime::RecoveryRuntime,([[u8;32];2],[u8;32])){
    let(f,locks,mut swap)=release_ready_fixture_start(tls,old,true,if old{Some((count,true))}else{None});
    release_ready_observe(&f,&mut swap,tls,if tls{"nonce-release-tls"}else{"nonce-release-no-tls"});parent_preparation_apply(&mut swap);parent_launchd_apply(&mut swap,true);
    let expected=(swap.launchd_witnesses(&||Ok(()),&||Ok(())).unwrap(),swap.start_archive_witness(&||Ok(()),&||Ok(())).unwrap());release_binary_close(swap,locks);
    let i=recovery_runtime_load(&f,BootstrapBudget::capture(std::time::Duration::from_secs(30)).unwrap()).unwrap();let runtime=runtime::RecoveryRuntime::capture(&i,&||Ok(())).unwrap();(f,i,runtime,expected)
}
macro_rules! recovery_publication_case{
    ($tls:expr,$old:expr,$count:expr,|$f:ident,$i:ident,$code:ident,$ready:ident,$cap:ident,$ctl:ident,$expected:ident,$before:ident,$healthy:ident|$(before $tamper:block)?$body:block)=>{{
        let($f,$i,runtime,$expected)=recovery_publication_fixture($tls,$old,$count);let _=&$expected;let $cap=recovery_service_cap();let $ctl=ParentCodeControl::default();
        $($tamper)?
        let mut $code=release_parent::code::Recovered::open(&runtime,&$i,|_|Ok(ParentCodeObservation::open(&$f,$ctl.clone())),&||Ok(())).unwrap();let prepared=release_parent::recovery_metadata::Prepared::open(&mut $code,&||Ok(())).unwrap();let catalog=release_parent::recovery_metadata::Catalog::open(&prepared,&mut $code,&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap();
        let mut launcher=RecoveryServiceLauncher::new(&$f,if $tls{"nonce-release-tls"}else{"nonce-release-no-tls"});let mut $ready=release_parent::recovery_metadata::Ready::open(&catalog,&mut $code,&$cap,|_|Ok(if $tls{vec!["a.example.com".into(),"b.example.com".into()]}else{vec![]}),||Ok((ACCOUNT,MACHINE.into())),&mut launcher,&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap();$ready.observe_preparation(&mut $code,&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap();let $before=parent_jobs_fds(&$f);#[allow(unused_mut,unused_assignments)]let mut $healthy=true;
        $body
        assert_eq!(parent_jobs_fds(&$f),$before);assert_eq!($ready.close(&mut $code,&|uid|Ok(review_identity(uid)),&||Ok(())).is_ok(),$healthy);
        let a=catalog.close(&mut $code,&|uid|Ok(review_identity(uid)),&||Ok(()));let b=prepared.close(&mut $code,&||Ok(()));let c=$code.close(&||Ok(()));parent_code_closed(&$ctl);let d=runtime.close(&$i,&||Ok(()));
        if $healthy{a.unwrap();b.unwrap();c.unwrap();d.unwrap();}$i.finish().unwrap();assert!(parent_jobs_fds(&$f).is_empty());$cap.close();assert!($f.source().is_err());
    }};
}
#[test]#[ignore="isolated cold discovery and every archived startup prefix reproduce actual producer witnesses without writes"]
fn macos_recovery_publication_root_real_publication_and_archive_match(){
    for(tls,old,count)in [(false,false,0),(false,true,0),(false,true,1),(false,true,2),(false,true,3),(true,true,4)]{
        recovery_publication_case!(tls,old,count,|f,i,code,ready,cap,ctl,expected,before,healthy|{
            let snapshot=release_launchd_before(&f);let value=release_parent::recovery_metadata::Publications::open(&ready,&mut code,launchd_directory(&f),&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap();
            assert_eq!(value.witnesses(&mut code,&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap(),expected);value.close(&mut code,&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap();
            assert_eq!(release_launchd_before(&f),snapshot);assert!(!application_activation_clear(f.path()));
        });
    }
}
#[test]#[ignore="isolated partial originals, active startup and pending discovery are preserved without adoption"]
fn macos_recovery_publication_root_partial_namespaces_refuse(){
    for mode in 0..4{recovery_publication_case!(false,true,4,|f,i,code,ready,cap,ctl,expected,before,healthy|{
        let path=match mode{0=>release_launchd_slots(&f,false)[3].clone(),1=>release_launchd_names(&f)[4].clone(),2=>release_start_names(&f,false)[0].clone(),_=>release_launchd_slots(&f,true)[1].clone()};
        if mode<2{fs::remove_file(&path).unwrap();}else{fs::write(&path,b"pending").unwrap();}let state=fs::symlink_metadata(&path).ok().map(|m|(m.ino(),m.mode(),m.len()));
        assert!(release_parent::recovery_metadata::Publications::open(&ready,&mut code,launchd_directory(&f),&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());healthy=false;
        assert_eq!(fs::symlink_metadata(&path).ok().map(|m|(m.ino(),m.mode(),m.len())),state);
    });}
}
#[test]#[ignore="isolated PNG, symlink and FIFO discovery inputs refuse with bounded reads and no repair"]
fn macos_recovery_publication_root_hostile_file_types_refuse(){
    for mode in 0..3{recovery_publication_case!(false,true,4,|f,i,code,ready,cap,ctl,expected,before,healthy|{
        let path=release_launchd_names(&f)[1].clone();if mode==0{fs::write(&path,b"\x89PNG\r\n").unwrap();}else{fs::remove_file(&path).unwrap();if mode==1{std::os::unix::fs::symlink(&release_launchd_slots(&f,false)[1],&path).unwrap();}else{let c=std::ffi::CString::new(path.to_str().unwrap()).unwrap();assert_eq!(unsafe{libc::mkfifo(c.as_ptr(),0o644)},0);}}
        let m=fs::symlink_metadata(&path).unwrap();assert!(release_parent::recovery_metadata::Publications::open(&ready,&mut code,launchd_directory(&f),&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());healthy=false;let after=fs::symlink_metadata(&path).unwrap();assert_eq!((m.ino(),m.mode(),m.len()),(after.ino(),after.mode(),after.len()));
    });}
}
#[test]#[ignore="isolated canonical JSON with forged current, predecessor or historical job source is rejected"]
fn macos_recovery_publication_root_forged_publication_sources_refuse(){
    for mode in 0..3{recovery_publication_case!(false,true,4,|f,i,code,ready,cap,ctl,expected,before,healthy|{
        let path=match mode{0=>release_launchd_names(&f)[0].clone(),1=>release_launchd_slots(&f,false)[0].clone(),_=>f.installation().join(".release-service-jobs-intent.original")};
        let raw=fs::read(&path).unwrap();let needle=b"\"source\":[";let pos=raw.windows(needle.len()).position(|p|p==needle).unwrap()+needle.len();let mut bytes=raw.clone();bytes[pos]=if bytes[pos]==b'1'{b'2'}else{b'1'};fs::write(&path,&bytes).unwrap();
        assert!(release_parent::recovery_metadata::Publications::open(&ready,&mut code,launchd_directory(&f),&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());healthy=false;assert_eq!(fs::read(path).unwrap(),bytes);
    });}
}
#[test]#[ignore="isolated archived startup gaps and mismatched historical boots cannot form a completed archive"]
fn macos_recovery_publication_root_gapped_or_foreign_boot_refuses(){
    for gap in [false,true]{recovery_publication_case!(false,true,4,|f,i,code,ready,cap,ctl,expected,before,healthy|{
        let paths=release_start_names(&f,true);if gap{fs::remove_file(&paths[1]).unwrap();}else{let raw=fs::read_to_string(&paths[2]).unwrap();let old:serde_json::Value=serde_json::from_str(&raw).unwrap();let changed=raw.replace(old["boot"].as_str().unwrap(),&uuid::Uuid::new_v4().to_string());fs::write(&paths[2],changed).unwrap();}
        assert!(release_parent::recovery_metadata::Publications::open(&ready,&mut code,launchd_directory(&f),&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());healthy=false;
    });}
}
#[test]#[ignore="isolated old readiness facts, intent or zero process cannot substitute for authenticated archived acknowledgement"]
fn macos_recovery_publication_root_forged_acknowledgements_refuse(){
    for field in ["facts","intent","process"]{recovery_publication_case!(false,true,4,|f,i,code,ready,cap,ctl,expected,before,healthy|{
        let path=release_start_names(&f,true)[1].clone();let raw=fs::read_to_string(&path).unwrap();let needle=format!("\"{field}\":[");let start=raw.find(&needle).unwrap()+needle.len()-1;let end=start+raw[start..].find(']').unwrap()+1;let mut bytes=raw.clone();bytes.replace_range(start..end,&serde_json::to_string(&[0u8;32]).unwrap());fs::write(&path,bytes).unwrap();
        assert!(release_parent::recovery_metadata::Publications::open(&ready,&mut code,launchd_directory(&f),&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());healthy=false;
    });}
}
#[test]#[ignore="isolated predecessor preparation is authenticated rather than accepted by presence alone"]
fn macos_recovery_publication_root_forged_original_preparation_refuses(){
    recovery_publication_case!(false,true,4,|f,i,code,ready,cap,ctl,expected,before,healthy| before {
        let path=f.installation().join(".release-preparation-intent.original");let raw=fs::read(&path).unwrap();let needle=b"\"release\":[";let pos=raw.windows(needle.len()).position(|p|p==needle).unwrap()+needle.len();let mut bytes=raw.clone();bytes[pos]=if bytes[pos]==b'1'{b'2'}else{b'1'};fs::write(&path,bytes).unwrap();
    }{
        assert!(release_parent::recovery_metadata::Publications::open(&ready,&mut code,launchd_directory(&f),&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());healthy=false;
    });
}
#[test]#[ignore="isolated equal-byte substitutions of current/original globals, archive or old prepared tree remain sticky failures"]
fn macos_recovery_publication_root_substituted_nodes_refuse(){
    for mode in 0..5{recovery_publication_case!(false,true,4,|f,i,code,ready,cap,ctl,expected,before,healthy|{
        let value=release_parent::recovery_metadata::Publications::open(&ready,&mut code,launchd_directory(&f),&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap();let path=match mode{0=>release_launchd_names(&f)[1].clone(),1=>release_launchd_slots(&f,false)[1].clone(),2=>release_start_names(&f,true)[1].clone(),3=>f.path().join(".release-service-jobs.original/agent.plist"),_=>f.installation().join(".release-service-jobs-intent.original")};retire_replace(&path);
        assert!(value.check(&code,&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());assert!(value.witnesses(&mut code,&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());assert!(value.close(&mut code,&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());
    });}
}
#[test]#[ignore="isolated a closed original clock or failed code observation cannot start discovery capture"]
fn macos_recovery_publication_root_original_guards_precede_capture(){
    for bad_code in [false,true]{recovery_publication_case!(false,true,4,|f,i,code,ready,cap,ctl,expected,before,healthy|{
        if bad_code{ctl.binary_bad.set(true);}else{cap.close();}assert!(release_parent::recovery_metadata::Publications::open(&ready,&mut code,launchd_directory(&f),&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());healthy=false;ctl.binary_bad.set(false);
    });}
}
#[test]#[ignore="isolated one successful consumed discovery capture cannot be replayed under the same readiness"]
fn macos_recovery_publication_root_second_capture_refuses(){
    recovery_publication_case!(false,true,4,|f,i,code,ready,cap,ctl,expected,before,healthy|{
        let value=release_parent::recovery_metadata::Publications::open(&ready,&mut code,launchd_directory(&f),&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap();value.close(&mut code,&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap();
        assert!(release_parent::recovery_metadata::Publications::open(&ready,&mut code,launchd_directory(&f),&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());healthy=false;
    });
}
#[test]#[ignore="isolated original cap closure or runtime fence replacement after all publication FDs close is rejected"]
fn macos_recovery_publication_root_final_close_guard_refuses(){
    for fence in [false,true]{recovery_publication_case!(false,true,4,|f,i,code,ready,cap,ctl,expected,before,healthy|{
        let value=release_parent::recovery_metadata::Publications::open(&ready,&mut code,launchd_directory(&f),&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap();let fired=Cell::new(false);
        let guard=||->Result<()>{if parent_jobs_fds(&f)==before&&!fired.replace(true){if fence{retire_replace(&f.path().join(crate::proxy::service_launchd::RELEASE_MUTATION));}else{cap.close();}}Ok(())};
        assert!(value.close(&mut code,&|uid|Ok(review_identity(uid)),&guard).is_err());assert!(fired.get());healthy=false;
    });}
}
#[test]#[ignore="isolated last caller guard cannot replace a global plist after the final file observation"]
fn macos_recovery_publication_root_last_callback_cannot_replace_global(){
    recovery_publication_case!(false,true,4,|f,i,code,ready,cap,ctl,expected,before,healthy|{
        let value=release_parent::recovery_metadata::Publications::open(&ready,&mut code,launchd_directory(&f),&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap();let count=Cell::new(0);
        value.check(&code,&|uid|Ok(review_identity(uid)),&||{count.set(count.get()+1);Ok(())}).unwrap();let limit=count.get();assert!(limit>0);count.set(0);let changed=Cell::new(false);
        let guard=||->Result<()>{count.set(count.get()+1);if count.get()==limit{retire_replace(&release_launchd_names(&f)[1]);changed.set(true);}Ok(())};
        assert!(value.check(&code,&|uid|Ok(review_identity(uid)),&guard).is_err());assert!(changed.get());assert!(value.close(&mut code,&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());
    });
}
#[test]#[ignore="isolated replacing the global discovery directory cannot retain the old observation by open FD alone"]
fn macos_recovery_publication_root_foreign_global_directory_refuses(){
    recovery_publication_case!(false,true,4,|f,i,code,ready,cap,ctl,expected,before,healthy|{
        let value=release_parent::recovery_metadata::Publications::open(&ready,&mut code,launchd_directory(&f),&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap();let path=launchd_path(&f);let saved=path.with_extension("original-directory");fs::rename(&path,&saved).unwrap();fs::create_dir(&path).unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o755)).unwrap();
        assert!(value.check(&code,&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());assert!(value.close(&mut code,&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());assert!(saved.exists());assert_eq!(fs::read_dir(path).unwrap().count(),0);
    });
}
