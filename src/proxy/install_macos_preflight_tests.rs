use super::*;
use std::{fs,os::unix::fs::PermissionsExt};
fn fixture()->tempfile::TempDir{
    let root=tempfile::tempdir().unwrap();fs::set_permissions(root.path(),fs::Permissions::from_mode(0o700)).unwrap();
    let anchor=Binding{schema:1,platform:"macos".into(),enrollment:crate::installation_binding::Binding{version:1,edition:crate::extension_update::EDITION.into(),
        installation_id:"11111111-2222-4333-8444-555555555555".into(),agent_uid:1000,agent_gid:1001,device_id:"66666666-7777-4888-8999-000000000000".into(),origin:"https://server.example.test".into(),
        organization_anchor:{use base64::Engine as _;base64::engine::general_purpose::STANDARD.encode(ed25519_dalek::SigningKey::from_bytes(&[91;32]).verifying_key().as_bytes())}}};
    fs::write(root.path().join("anchor.json"),serde_json::to_vec(&anchor).unwrap()).unwrap();
    let runtime=serde_json::json!({"schema":2,"edition":crate::extension_update::EDITION,"release":env!("CARGO_PKG_VERSION"),"service_uid":1000,"team_id":"AAAAAAAAAA",
        "agent":{"cdhashes":["44".repeat(20)]},"helpers":{"verifier":{"cdhashes":["11".repeat(20)]},"review":{"cdhashes":["22".repeat(20)]},"flow":{"cdhashes":["33".repeat(20)]}}});
    fs::write(root.path().join("runtime.json"),serde_json::to_vec(&runtime).unwrap()).unwrap();root
}
#[test]fn macos_service_preflight_binds_public_anchor_runtime_and_original_directory(){
    let root=fixture();let directory=Directory::fixture(root.path()).unwrap();let expected=Expected::capture(&directory).unwrap();expected.check(&directory).unwrap();
    let other=fixture();assert!(expected.check(&Directory::fixture(other.path()).unwrap()).is_err());
    assert_eq!(fs::read(root.path().join("anchor.json")).unwrap(),expected.anchor);assert_eq!(fs::read(root.path().join("runtime.json")).unwrap(),expected.runtime);
}
#[test]fn macos_service_preflight_refuses_disagreeing_runtime_account_before_transition(){
    let root=fixture();let path=root.path().join("runtime.json");let mut value:serde_json::Value=serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();value["service_uid"]=serde_json::json!(1002);fs::write(path,serde_json::to_vec(&value).unwrap()).unwrap();
    assert!(Expected::capture(&Directory::fixture(root.path()).unwrap()).is_err());
}
#[test]fn macos_service_preflight_refuses_changed_public_requirements(){
    for leaf in ["anchor.json","runtime.json"]{let root=fixture();let directory=Directory::fixture(root.path()).unwrap();let expected=Expected::capture(&directory).unwrap();let mut bytes=fs::read(root.path().join(leaf)).unwrap();bytes.push(b' ');fs::write(root.path().join(leaf),bytes).unwrap();assert!(expected.check(&directory).is_err());}
}
#[test]fn macos_service_preflight_original_budget_cannot_be_rearmed(){
    assert!(remaining(Instant::now()+Duration::from_secs(30)).is_ok());
    let original = Instant::now()-Duration::from_millis(1);
    assert!(remaining(original).is_err());
    assert!(remaining(original).is_err());
}
#[cfg(target_os="linux")]
#[test]fn macos_service_preflight_invalid_ids_never_change_credentials(){
    let before=(unsafe{libc::getuid()},unsafe{libc::geteuid()},unsafe{libc::getgid()},unsafe{libc::getegid()});
    for(uid,gid)in [(0,1001),(1000,0),(u32::MAX,1001),(1000,i32::MAX as u32+1)]{assert!(native::fixture_drop_ids(uid,gid).is_err());assert_eq!((unsafe{libc::getuid()},unsafe{libc::geteuid()},unsafe{libc::getgid()},unsafe{libc::getegid()}),before);}
}

#[cfg(target_os="linux")]
#[test]fn macos_service_preflight_unwitnessed_credentials_are_refused(){
    assert!(native::verify_transition(unsafe{libc::getuid()},unsafe{libc::getgid()}).is_err());
    for(uid,gid)in [(0,1001),(1000,0),(1000,1001)]{assert!(native::verify_transition(uid,gid).is_err());}
}
#[cfg(target_os="linux")]
#[test]#[ignore="owned disposable child; never run in the parent process"]
fn macos_service_preflight_credentials_worker(){
    let mode=std::env::var("MILVAGO_TEST_PREFLIGHT_MODE").unwrap();
    if mode=="accept"{
        assert_eq!(unsafe{libc::setgroups(2,[1001,1002].as_ptr())},0);
        native::fixture_drop_ids(1000,1001).unwrap();
        native::verify_transition(1000,1001).unwrap();
        for(uid,gid)in [(0,1001),(1000,0),(1002,1001),(1000,1002)]{assert!(native::verify_transition(uid,gid).is_err());}
        let status=fs::read_to_string("/proc/self/status").unwrap();
        for line in status.lines(){if line.starts_with("Uid:"){assert_eq!(line.split_whitespace().skip(1).collect::<Vec<_>>(),vec!["1000";4]);}
            if line.starts_with("Gid:"){assert_eq!(line.split_whitespace().skip(1).collect::<Vec<_>>(),vec!["1001";4]);}
            if line.starts_with("Groups:"){assert!(line.split_whitespace().skip(1).next().is_none());}
            if ["CapEff:","CapPrm:","CapInh:","CapAmb:"].iter().any(|key|line.starts_with(key)){assert_eq!(u64::from_str_radix(line.split_whitespace().nth(1).unwrap(),16).unwrap(),0);}}
        assert_eq!(unsafe{libc::setuid(0)},-1);assert_eq!(unsafe{libc::setgid(0)},-1);
        assert!(native::fixture_drop_ids(1000,1001).is_err());
    }else{assert_eq!(mode,"nonroot");assert_ne!(unsafe{libc::getuid()},0);assert!(native::fixture_drop_ids(1000,1001).is_err());}
}
#[cfg(target_os="linux")]
#[test]#[ignore="isolated CHOWN+SETUID+SETGID qualification fixture"]
fn macos_service_preflight_root_actual_transition_is_permanent_and_clears_groups(){
    use std::os::unix::process::CommandExt;use std::process::{Command,Stdio};
    for mode in ["accept","nonroot"]{
        let root=tempfile::tempdir().unwrap();fs::set_permissions(root.path(),fs::Permissions::from_mode(0o755)).unwrap();
        let mut command=Command::new(std::env::current_exe().unwrap());command.args(["--exact","proxy::policy::installation::preflight::tests::macos_service_preflight_credentials_worker","--ignored","--test-threads=1"])
            .env_clear().env("PATH","/usr/bin:/bin").env("HOME",root.path()).env("TMPDIR",root.path()).env("LANG","C").env("MILVAGO_TEST_PREFLIGHT_MODE",mode)
            .current_dir(root.path()).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
        if mode=="nonroot"{unsafe{command.pre_exec(||{if libc::setgroups(0,std::ptr::null())!=0||libc::setgid(1001)!=0||libc::setuid(1000)!=0{return Err(std::io::Error::last_os_error());}Ok(())});}}
        let mut child=command.spawn().unwrap();let deadline=Instant::now()+Duration::from_secs(5);
        loop{if let Some(status)=child.try_wait().unwrap(){assert!(status.success());break;}if Instant::now()>=deadline{child.kill().unwrap();child.wait().unwrap();panic!("service preflight child exceeded deadline");}std::thread::sleep(Duration::from_millis(10));}
    }
}
