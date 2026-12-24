// Credential transitions are confined to the owned offline Linux fixture.
#[cfg(target_os="linux")]
#[test]#[ignore="child-only actual maintenance service writer"]
fn macos_tls_maintenance_service_worker(){
    use std::os::unix::fs::PermissionsExt;
    let status=fs::read_to_string("/proc/self/status").unwrap();let fields:std::collections::BTreeMap<_,_>=status.lines().filter_map(|line|line.split_once(':')).collect();
    for key in ["Uid","Gid"]{let expected=if key=="Uid"{ACCOUNT.uid}else{ACCOUNT.gid};assert_eq!(fields[key].split_whitespace().map(|value|value.parse::<u32>().unwrap()).collect::<Vec<_>>(),vec![expected;4]);}
    for key in ["CapEff","CapPrm","CapInh","CapAmb"]{assert_eq!(u64::from_str_radix(fields[key].trim(),16).unwrap(),0);}assert_eq!(fields["NoNewPrivs"].trim(),"1");assert_eq!(fields["Seccomp"].trim(),"2");assert!(fields["Groups"].split_whitespace().next().is_none());
    let root=std::path::PathBuf::from(std::env::var_os("MILVAGO_TEST_MAINT_BASE").unwrap());let expected=std::env::var("MILVAGO_TEST_MAINT_EXPECT").unwrap();let bytes=fs::read(root.join("request-fixture.json")).unwrap();let path=root.join("tls-policy.request.json");
    assert_eq!(fs::read(&path).unwrap_err().kind(),std::io::ErrorKind::PermissionDenied);assert!(fs::set_permissions(&path,fs::Permissions::from_mode(0o644)).is_err());assert!(fs::remove_file(&path).is_err());
    let directory=crate::protected_unix::Directory::open(&root,0,false).unwrap();
    if expected=="interrupted"{let marker=b",\"catalogue\":";let offset=bytes.windows(marker.len()).position(|part|part==marker).unwrap();crate::proxy::tls_policy_mailbox::interrupt_for_test(offset);}
    let result=crate::proxy::tls_policy_mailbox::publish(&directory,ACCOUNT.uid,ACCOUNT.gid,&bytes,||Ok(()));
    if expected=="publish"{result.unwrap();let before=fs::metadata(&path).unwrap();crate::proxy::tls_policy_mailbox::publish(&directory,ACCOUNT.uid,ACCOUNT.gid,&bytes,||Ok(())).unwrap();let after=fs::metadata(&path).unwrap();assert_eq!((before.mtime(),before.mtime_nsec(),before.ctime(),before.ctime_nsec()),(after.mtime(),after.mtime_nsec(),after.ctime(),after.ctime_nsec()));}
    else{assert!(matches!(expected.as_str(),"busy"|"wrong-group"|"interrupted"));assert!(result.is_err());}
    assert_eq!(fs::read(&path).unwrap_err().kind(),std::io::ErrorKind::PermissionDenied);directory.close().unwrap();println!("MAINTENANCE_ACTUAL_SERVICE_OK {expected}");
}
#[cfg(target_os="linux")]
fn actual_maintenance_write(f:&TlsIssueFixture,expected:&str){
    use std::os::unix::{process::CommandExt,fs::OpenOptionsExt};use std::process::{Command,Stdio};use std::io::Read;
    let home=f.fixture.path().join("maintenance-service-home");if !home.exists(){fs::create_dir(&home).unwrap();fs::set_permissions(&home,fs::Permissions::from_mode(0o700)).unwrap();let path=std::ffi::CString::new(home.as_os_str().as_encoded_bytes()).unwrap();assert_eq!(unsafe{libc::chown(path.as_ptr(),ACCOUNT.uid,ACCOUNT.gid)},0);}
    let path=f.fixture.path().join(format!("maintenance-service-{}.out",uuid::Uuid::new_v4()));let output=fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path).unwrap();
    let mut command=Command::new(std::env::current_exe().unwrap());command.args(["--exact","proxy::policy::installation::tests::macos_tls_maintenance_service_worker","--ignored","--nocapture","--test-threads=1"])
        .env_clear().env("PATH","/usr/bin:/bin").env("HOME",&home).env("TMPDIR",&home).env("LANG","C").env("MILVAGO_TEST_MAINT_BASE",f.fixture.path()).env("MILVAGO_TEST_MAINT_EXPECT",expected)
        .current_dir(f.fixture.path()).stdin(Stdio::null()).stdout(Stdio::from(output)).stderr(Stdio::null());
    unsafe{command.pre_exec(||{if libc::setgroups(0,std::ptr::null())!=0||libc::setgid(ACCOUNT.gid)!=0||libc::setuid(ACCOUNT.uid)!=0{return Err(std::io::Error::last_os_error());}Ok(())});}
    let mut child=command.spawn().unwrap();let deadline=Instant::now()+std::time::Duration::from_secs(5);loop{if let Some(status)=child.try_wait().unwrap(){assert!(status.success());break;}if Instant::now()>=deadline{child.kill().unwrap();child.wait().unwrap();panic!("owned maintenance writer exceeded deadline");}std::thread::sleep(std::time::Duration::from_millis(10));}
    let mut file=fs::File::open(path).unwrap();let metadata=file.metadata().unwrap();assert!(metadata.is_file()&&metadata.uid()==0&&metadata.nlink()==1&&metadata.len()<=16*1024);let mut bytes=Vec::new();Read::by_ref(&mut file).take(16*1024+1).read_to_end(&mut bytes).unwrap();assert!(bytes.len()<=16*1024);assert!(std::str::from_utf8(&bytes).unwrap().contains(&format!("MAINTENANCE_ACTUAL_SERVICE_OK {expected}")));
}
#[cfg(target_os="linux")]
#[test]#[ignore="isolated CHOWN+SETUID+SETGID maintenance qualification"]
fn macos_tls_maintenance_service_root_real_writer_busy_lock_and_verified_renewal(){
    fn frame(f:&TlsIssueFixture,revision:u64,catalogue:u64,now:milvago_browser_agent::Timestamp)->Vec<u8>{
        let raw=f.fixture.policy_request(revision,catalogue);let mut value:serde_json::Value=serde_json::from_slice(&raw).unwrap();
        for name in ["policy","catalogue"]{let envelope:crate::Envelope=serde_json::from_value(value[name].clone()).unwrap();let mut document=super::super::tests::decoded(&envelope);document["issued_at"]=serde_json::json!(now);document["expires_at"]=serde_json::json!(now+if name=="policy"{time::Duration::minutes(10)}else{time::Duration::hours(1)});value[name]=serde_json::to_value(super::super::tests::signed(&document)).unwrap();}tls_policy::canonical_request_for_test(value).unwrap()
    }
    let f=installed_renewal_fixture(true);prepare_maintenance(&f).unwrap();let now=milvago_browser_agent::Timestamp::now();let previous=frame(&f,8,4,now);let request=frame(&f,9,5,now);assert_eq!(previous.len(),request.len());
    let mut hybrid:serde_json::Value=serde_json::from_slice(&previous).unwrap();hybrid["policy"]=serde_json::from_slice::<serde_json::Value>(&request).unwrap()["policy"].clone();let hybrid=tls_policy::canonical_request_for_test(hybrid).unwrap();
    let identity=maintenance_identity(&f).unwrap();for bytes in [&previous,&request,&hybrid]{tls_policy::validate_request_for_test(&identity,bytes).unwrap();}identity.finish().unwrap();
    let fixture=f.fixture.path().join("request-fixture.json");fs::write(&fixture,&request).unwrap();fs::set_permissions(&fixture,fs::Permissions::from_mode(0o644)).unwrap();
    maintenance_request(&f,b"preserve busy data");let lock=fs::File::open(f.fixture.path().join("tls-policy.request.json")).unwrap();fs2::FileExt::try_lock_shared(&lock).unwrap();actual_maintenance_write(&f,"busy");assert_eq!(fs::read(f.fixture.path().join("tls-policy.request.json")).unwrap(),b"preserve busy data");drop(lock);
    let path=f.fixture.path().join("tls-policy.request.json");let name=std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();assert_eq!(unsafe{libc::chown(name.as_ptr(),0,ACCOUNT.gid+1)},0);actual_maintenance_write(&f,"wrong-group");assert_eq!(unsafe{libc::chown(name.as_ptr(),0,ACCOUNT.gid)},0);
    maintenance_request(&f,&previous);let original=fs::read(f.fixture.path().join("proxy-tls/generation.json")).unwrap();actual_maintenance_write(&f,"interrupted");assert!(maintain(&f).is_err());assert_eq!(fs::read(f.fixture.path().join("proxy-tls/generation.json")).unwrap(),original);assert!(!f.fixture.installation().join("tls-policy.json").exists());let marker=b",\"catalogue\":";let offset=request.windows(marker.len()).position(|part|part==marker).unwrap();assert_eq!(fs::read(&path).unwrap(),request[..offset]);
    actual_maintenance_write(&f,"publish");assert_eq!(fs::read(path).unwrap(),request);maintain(&f).unwrap();actual_service_read(&f,"accept");
}
