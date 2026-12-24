// Credential transitions are qualification-fixture-only, inside one bounded
// offline container. No installed service, host account or native app is run.
#[cfg(target_os="linux")]
#[test]#[ignore="child-only actual service identity reader"]
fn macos_tls_renew_service_worker(){
    assert_eq!((unsafe{libc::getuid()},unsafe{libc::geteuid()},unsafe{libc::getgid()},unsafe{libc::getegid()}),(ACCOUNT.uid,ACCOUNT.uid,ACCOUNT.gid,ACCOUNT.gid));
    let status=fs::read_to_string("/proc/self/status").unwrap();let fields:std::collections::BTreeMap<_,_>=status.lines().filter_map(|line|line.split_once(':')).collect();
    for key in ["CapEff","CapPrm","CapInh","CapAmb"]{assert_eq!(u64::from_str_radix(fields[key].trim(),16).unwrap(),0);}assert_eq!(fields["NoNewPrivs"].trim(),"1");assert_eq!(fields["Seccomp"].trim(),"2");
    assert!(fields["Groups"].split_whitespace().next().is_none());
    let path=std::path::PathBuf::from(std::env::var_os("MILVAGO_TEST_RENEW_BASE").unwrap());let installation=std::env::var("MILVAGO_TEST_RENEW_INSTALLATION").unwrap();let expected=std::env::var("MILVAGO_TEST_RENEW_EXPECT").unwrap();
    let result=crate::proxy::tls_material::read_actual_generation_for_test(&path,"a.example.com",&installation);
    if expected=="accept"{assert_ne!(result.unwrap().digest(),[0;32]);}else{assert_eq!(expected,"refuse");assert!(result.is_err());}
    assert_eq!(fs::read(path.join("installation/tls-issuer/issuer-ca.pk8")).unwrap_err().kind(),std::io::ErrorKind::PermissionDenied);println!("RENEW_ACTUAL_SERVICE_READER_OK {expected}");
}
#[cfg(target_os="linux")]
fn actual_service_read(f:&TlsIssueFixture,expected:&str){
    use std::os::unix::{process::CommandExt,fs::OpenOptionsExt};
    use std::{process::{Command,Stdio},io::Read};
    let directory=f.fixture.path().join("service-reader-home");if !directory.exists(){fs::create_dir(&directory).unwrap();fs::set_permissions(&directory,fs::Permissions::from_mode(0o700)).unwrap();let name=std::ffi::CString::new(directory.as_os_str().as_encoded_bytes()).unwrap();assert_eq!(unsafe{libc::chown(name.as_ptr(),ACCOUNT.uid,ACCOUNT.gid)},0);}
    let path=f.fixture.path().join(format!("service-reader-{}.out",uuid::Uuid::new_v4()));let output=fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path).unwrap();
    let mut command=Command::new(std::env::current_exe().unwrap());command.args(["--exact","proxy::policy::installation::tests::macos_tls_renew_service_worker","--ignored","--nocapture","--test-threads=1"])
        .env_clear().env("PATH","/usr/bin:/bin").env("HOME",&directory).env("TMPDIR",&directory).env("LANG","C")
        .env("MILVAGO_TEST_RENEW_BASE",f.fixture.path()).env("MILVAGO_TEST_RENEW_INSTALLATION",&f.installation).env("MILVAGO_TEST_RENEW_EXPECT",expected)
        .current_dir(f.fixture.path()).stdin(Stdio::null()).stdout(Stdio::from(output)).stderr(Stdio::null());
    unsafe{command.pre_exec(||{
        if libc::setgroups(0,std::ptr::null())!=0||libc::setgid(ACCOUNT.gid)!=0||libc::setuid(ACCOUNT.uid)!=0{return Err(std::io::Error::last_os_error());}Ok(())
    });}
    let mut child=command.spawn().unwrap();let deadline=Instant::now()+std::time::Duration::from_secs(5);
    loop{if let Some(status)=child.try_wait().unwrap(){assert!(status.success());break;}if Instant::now()>=deadline{child.kill().unwrap();child.wait().unwrap();panic!("owned service reader exceeded deadline");}std::thread::sleep(std::time::Duration::from_millis(10));}
    let mut file=fs::File::open(path).unwrap();let before=file.metadata().unwrap();assert!(before.is_file()&&before.nlink()==1&&before.uid()==0&&before.len()<=16*1024);let mut bytes=Vec::new();Read::by_ref(&mut file).take(16*1024+1).read_to_end(&mut bytes).unwrap();assert!(bytes.len()<=16*1024);let text=std::str::from_utf8(&bytes).unwrap();assert!(text.contains(&format!("RENEW_ACTUAL_SERVICE_READER_OK {expected}")));
}
#[cfg(target_os="linux")]
#[test]#[ignore="isolated CHOWN+SETUID+SETGID qualification fixture"]
fn macos_tls_renew_service_root_actual_uid_reads_new_generation_and_rejects_wrong_gid(){
    let f=installed_renewal_fixture(true);renew_installed(&f).unwrap();actual_service_read(&f,"accept");
    let keys=f.fixture.path().join("proxy-tls/keys");let name=std::ffi::CString::new(keys.as_os_str().as_encoded_bytes()).unwrap();assert_eq!(unsafe{libc::chown(name.as_ptr(),ACCOUNT.uid,ACCOUNT.gid+1)},0);actual_service_read(&f,"refuse");
    assert_eq!(unsafe{libc::chown(name.as_ptr(),ACCOUNT.uid,ACCOUNT.gid)},0);actual_service_read(&f,"accept");println!("RENEW_SERVICE_ROOT_QUALIFICATION_OK");
}
