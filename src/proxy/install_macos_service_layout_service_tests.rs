// Actual credential changes are confined to the owned offline Linux sandbox.
#[cfg(target_os="linux")]
#[test]#[ignore="child-only actual service layout reader"]
fn macos_service_layout_service_worker(){
    let status=fs::read_to_string("/proc/self/status").unwrap();let fields:std::collections::BTreeMap<_,_>=status.lines().filter_map(|l|l.split_once(':')).collect();
    for key in ["Uid","Gid"]{let expected=if key=="Uid"{ACCOUNT.uid}else{ACCOUNT.gid};assert_eq!(fields[key].split_whitespace().map(|v|v.parse::<u32>().unwrap()).collect::<Vec<_>>(),vec![expected;4]);}
    for key in ["CapEff","CapPrm","CapInh","CapAmb"]{assert_eq!(u64::from_str_radix(fields[key].trim(),16).unwrap(),0);}assert_eq!(fields["NoNewPrivs"].trim(),"1");assert_eq!(fields["Seccomp"].trim(),"2");assert!(fields["Groups"].split_whitespace().next().is_none());
    let root=std::path::PathBuf::from(std::env::var_os("MILVAGO_TEST_LAYOUT_BASE").unwrap());let expected=std::env::var("MILVAGO_TEST_LAYOUT_EXPECT").unwrap();let directory=crate::protected_unix::Directory::open(&root,0,false).unwrap();
    let pins=crate::proxy::runtime::read_client(&directory).unwrap();let verify=||crate::proxy::service_layout::verify(&directory,pins.digest(),ACCOUNT.uid,ACCOUNT.gid);
    if expected.starts_with("launchd-"){
        let global=crate::protected_unix::Directory::open(&root.join("LaunchDaemons"),0,false).unwrap();
        let bundle=crate::proxy::service_jobs::Bundle::new(pins.digest(),"AAAAAAAAAA",ACCOUNT.uid,ACCOUNT.gid).unwrap();
        let verify_jobs=||crate::proxy::service_launchd::verify_at(&directory,&global,&bundle);
        if expected=="launchd-accept"{
            verify_jobs().unwrap();let name=crate::proxy::service_launchd::names()[0].1;
            assert!(fs::write(root.join("LaunchDaemons").join(name),b"foreign").is_err());assert!(fs::remove_file(root.join("LaunchDaemons").join(name)).is_err());
            assert!(fs::write(root.join(crate::proxy::service_launchd::RECEIPT),b"foreign").is_err());
            assert_eq!(fs::read(root.join("installation/service-binaries.complete.json")).unwrap_err().kind(),std::io::ErrorKind::PermissionDenied);
            assert_eq!(fs::read(root.join("installation/service-launchd.intent.json")).unwrap_err().kind(),std::io::ErrorKind::PermissionDenied);verify_jobs().unwrap();
        }else{assert!(verify_jobs().is_err());}
        println!("LAYOUT_ACTUAL_SERVICE_OK {expected}");return;
    }
    if expected.starts_with("jobs-"){
        let verify_jobs=||crate::proxy::service_jobs::verify(&directory,pins.digest(),"AAAAAAAAAA",ACCOUNT.uid,ACCOUNT.gid);
        if expected=="jobs-accept"{
            verify_jobs().unwrap();let root=root.join("service-jobs");
            assert!(fs::write(root.join("agent.plist"),b"foreign").is_err());assert!(fs::remove_file(root.join("agent.plist")).is_err());
            assert!(fs::write(root.join("publication.json"),b"foreign").is_err());assert_eq!(fs::read(root.parent().unwrap().join("installation/service-jobs.intent.json")).unwrap_err().kind(),std::io::ErrorKind::PermissionDenied);
            verify_jobs().unwrap();
        }else{assert!(verify_jobs().is_err());}
        println!("LAYOUT_ACTUAL_SERVICE_OK {expected}");return;
    }
    if expected=="wrong-receipt-mode"{assert!(verify().is_err());println!("LAYOUT_ACTUAL_SERVICE_OK {expected}");return;}verify().unwrap();
    let scratch=root.join("service/flow-service/slot-0/scratch");fs::write(scratch.join("delegated-data"),b"service data").unwrap();verify().unwrap();
    assert!(fs::write(root.join("service/layout.json"),b"foreign").is_err());assert!(fs::remove_file(root.join("service/layout.json")).is_err());assert!(fs::create_dir(root.join("service/flow-service/new-slot")).is_err());
    let tree=directory.directory("service",0,false).unwrap();let flow=tree.directory("flow-service",0,false).unwrap();let slot=flow.directory("slot-0",0,false).unwrap();assert!(slot.open_regular("service.lock",1,true).is_err());
    let lease=slot.service_slot_lock(ACCOUNT.uid,ACCOUNT.gid).unwrap();fs2::FileExt::try_lock_exclusive(&lease).unwrap();verify().unwrap();
    if expected=="replace-lock"{
        let lease=root.join("service/run/review.lock");fs::remove_file(&lease).unwrap();fs::write(&lease,b"").unwrap();fs::set_permissions(&lease,fs::Permissions::from_mode(0o600)).unwrap();assert!(verify().is_err());
    }else{
        assert_eq!(expected,"accept");let lease=root.join("service/run/review.lock");let file=fs::OpenOptions::new().write(true).open(&lease).unwrap();fs2::FileExt::try_lock_exclusive(&file).unwrap();verify().unwrap();
        fs::set_permissions(&scratch,fs::Permissions::from_mode(0o777)).unwrap();assert!(verify().is_err());fs::set_permissions(&scratch,fs::Permissions::from_mode(0o700)).unwrap();verify().unwrap();
    }
    println!("LAYOUT_ACTUAL_SERVICE_OK {expected}");
}
#[cfg(target_os="linux")]
fn actual_layout_read(f:&Fixture,expected:&str){
    use std::os::unix::{process::CommandExt,fs::OpenOptionsExt};use std::process::{Command,Stdio};use std::io::Read;
    let home=f.path().join("layout-service-home");fs::create_dir(&home).unwrap();fs::set_permissions(&home,fs::Permissions::from_mode(0o700)).unwrap();let name=std::ffi::CString::new(home.as_os_str().as_encoded_bytes()).unwrap();assert_eq!(unsafe{libc::chown(name.as_ptr(),ACCOUNT.uid,ACCOUNT.gid)},0);
    let path=f.path().join("layout-service.out");let output=fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path).unwrap();
    let mut command=Command::new(std::env::current_exe().unwrap());command.args(["--exact","proxy::policy::installation::tests::macos_service_layout_service_worker","--ignored","--nocapture","--test-threads=1"])
        .env_clear().env("PATH","/usr/bin:/bin").env("HOME",&home).env("TMPDIR",&home).env("LANG","C").env("MILVAGO_TEST_LAYOUT_BASE",f.path()).env("MILVAGO_TEST_LAYOUT_EXPECT",expected)
        .current_dir(f.path()).stdin(Stdio::null()).stdout(Stdio::from(output)).stderr(Stdio::null());
    unsafe{command.pre_exec(||{if libc::setgroups(0,std::ptr::null())!=0||libc::setgid(ACCOUNT.gid)!=0||libc::setuid(ACCOUNT.uid)!=0{return Err(std::io::Error::last_os_error());}Ok(())});}
    let mut child=command.spawn().unwrap();let deadline=Instant::now()+std::time::Duration::from_secs(5);loop{if let Some(status)=child.try_wait().unwrap(){assert!(status.success());break;}if Instant::now()>=deadline{child.kill().unwrap();child.wait().unwrap();panic!("owned layout reader exceeded deadline");}std::thread::sleep(std::time::Duration::from_millis(10));}
    let mut file=fs::File::open(path).unwrap();let m=file.metadata().unwrap();assert!(m.is_file()&&m.uid()==0&&m.nlink()==1&&m.len()<=16*1024);let mut bytes=Vec::new();Read::by_ref(&mut file).take(16*1024+1).read_to_end(&mut bytes).unwrap();assert!(bytes.len()<=16*1024);let output=std::str::from_utf8(&bytes).unwrap();assert!(output.contains(&format!("LAYOUT_ACTUAL_SERVICE_OK {expected}")),"{output}");
}
#[cfg(target_os="linux")]
#[test]#[ignore="isolated CHOWN+SETUID+SETGID layout qualification"]
fn macos_service_layout_service_root_real_identity_and_mutable_scratch(){
    for expected in ["accept","replace-lock","wrong-receipt-mode"]{let f=fixture();prepare_layout(&f).unwrap();let before=layout_nodes(&f);if expected=="wrong-receipt-mode"{fs::set_permissions(f.path().join("service/layout.json"),fs::Permissions::from_mode(0o444)).unwrap();}actual_layout_read(&f,expected);if expected=="accept"{prepare_layout(&f).unwrap();assert_eq!(before,layout_nodes(&f));}else{assert!(prepare_layout(&f).is_err());}}
    for expected in ["launchd-accept","launchd-missing-receipt","launchd-mode","launchd-content","launchd-replaced","launchd-partial"]{
        let f=launchd_fixture();publish_jobs(&f).unwrap();let path=launchd_path(&f).join(crate::proxy::service_launchd::names()[0].1);match expected{
            "launchd-missing-receipt"=>fs::remove_file(launchd_receipt(&f)).unwrap(),
            "launchd-mode"=>fs::set_permissions(&path,fs::Permissions::from_mode(0o444)).unwrap(),
            "launchd-content"=>fs::write(&path,b"foreign").unwrap(),
            "launchd-replaced"=>{let bytes=fs::read(&path).unwrap();fs::rename(&path,f.path().join("kept-old-job")).unwrap();fs::write(&path,bytes).unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o644)).unwrap();},
            "launchd-partial"=>fs::remove_file(launchd_path(&f).join(crate::proxy::service_launchd::names()[1].1)).unwrap(),_=>{},
        }actual_layout_read(&f,expected);
    }
    for expected in ["jobs-accept","jobs-mode","jobs-content","jobs-receipt","jobs-gid"]{
        let f=jobs_fixture();prepare_jobs(&f).unwrap();let path=jobs_output(&f).join("agent.plist");match expected{
            "jobs-mode"=>fs::set_permissions(&path,fs::Permissions::from_mode(0o444)).unwrap(),
            "jobs-content"=>fs::write(&path,b"foreign").unwrap(),
            "jobs-receipt"=>fs::set_permissions(jobs_output(&f).join("publication.json"),fs::Permissions::from_mode(0o444)).unwrap(),
            "jobs-gid"=>{let c=std::ffi::CString::new(path.to_str().unwrap()).unwrap();assert_eq!(unsafe{libc::chown(c.as_ptr(),0,2)},0);},
            _=>{},
        }actual_layout_read(&f,expected);
    }
}
