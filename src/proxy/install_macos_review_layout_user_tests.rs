// All credential switches and dummy users live only inside the owned sandbox.
#[cfg(target_os="linux")]
#[test]#[ignore="child-only real Review resource reader"]
fn macos_review_layout_user_worker(){
    let uid=std::env::var("MILVAGO_TEST_REVIEW_UID").unwrap().parse::<u32>().unwrap();let expected=std::env::var("MILVAGO_TEST_REVIEW_EXPECT").unwrap();let status=fs::read_to_string("/proc/self/status").unwrap();let fields:std::collections::BTreeMap<_,_>=status.lines().filter_map(|l|l.split_once(':')).collect();
    for key in ["Uid","Gid"]{let value=if key=="Uid"{uid}else{REVIEW_GID};assert_eq!(fields[key].split_whitespace().map(|s|s.parse::<u32>().unwrap()).collect::<Vec<_>>(),vec![value;4]);}
    for key in ["CapEff","CapPrm","CapInh","CapAmb"]{assert_eq!(u64::from_str_radix(fields[key].trim(),16).unwrap(),0);}assert_eq!(fields["NoNewPrivs"].trim(),"1");assert_eq!(fields["Seccomp"].trim(),"2");assert!(fields["Groups"].split_whitespace().next().is_none());
    let root=std::path::PathBuf::from(std::env::var_os("MILVAGO_TEST_REVIEW_BASE").unwrap());let directory=crate::protected_unix::Directory::open(&root,0,false).unwrap();
    if matches!(expected.as_str(),"metadata-seed"|"metadata-retain"){
        // Historical metadata is data for the retained administrative operation;
        // the ordinary current-release reader must still refuse it.
        assert!(!crate::proxy::runtime::read_client(&directory).is_ok_and(|pins|crate::proxy::review_layout::verify(&directory,&pins,&review_identity(uid)).is_ok()));
        let base=root.join(format!("review-{uid}"));let data=base.join("slot-0/scratch/retained-user-data");
        if expected=="metadata-seed"{fs::write(&data,b"retain after Root retry").unwrap();}else{assert_eq!(fs::read(&data).unwrap(),b"retain after Root retry");}
        let other=if uid==2000{2002}else{2000};assert_eq!(fs::read(root.join(format!("review-{other}/slot-0/scratch/retained-user-data"))).unwrap_err().kind(),std::io::ErrorKind::PermissionDenied);
        assert!(fs::write(base.join("layout.json"),b"foreign").is_err());assert!(fs::read(root.join(format!("installation/review-{uid}/review-layout.intent.json"))).is_err());
        println!("REVIEW_ACTUAL_USER_NODE {uid} {}",fs::metadata(&data).unwrap().ino());println!("REVIEW_ACTUAL_USER_OK {expected} {uid}");return;
    }
    let pins=crate::proxy::runtime::read_client(&directory).unwrap();let user=review_identity(uid);let verify=||crate::proxy::review_layout::verify(&directory,&pins,&user);
    if expected=="wrong-receipt-mode"{assert!(verify().is_err());println!("REVIEW_ACTUAL_USER_OK {expected} {uid}");return;}verify().unwrap();
    let base=root.join(format!("review-{uid}"));let scratch=base.join("slot-0/scratch");let data=scratch.join("retained-user-data");
    if expected=="retain"{assert_eq!(fs::read(&data).unwrap(),b"retain after Root retry");}
    else{fs::write(&data,b"retain after Root retry").unwrap();}
    verify().unwrap();assert!(fs::write(base.join("layout.json"),b"foreign").is_err());assert!(fs::remove_file(base.join("launcher.lock")).is_err());assert!(fs::create_dir(base.join("extra-slot")).is_err());assert!(fs::read(root.join(format!("installation/review-{uid}/review-layout.intent.json"))).is_err());
    let held=directory.directory(&format!("review-{uid}"),0,false).unwrap();assert!(held.open_regular("launcher.lock",1,true).is_err());let lease=held.review_slot_lock("launcher.lock",uid,REVIEW_GID).unwrap();fs2::FileExt::try_lock_exclusive(&lease).unwrap();let second=held.review_slot_lock("launcher.lock",uid,REVIEW_GID).unwrap();assert_eq!(fs2::FileExt::try_lock_exclusive(&second).unwrap_err().kind(),std::io::ErrorKind::WouldBlock);
    for name in ["state.key","layout.json","../ui.lock","service.lock"]{assert!(held.review_slot_lock(name,uid,REVIEW_GID).is_err());}
    let ui=held.review_slot_lock("ui.lock",uid,REVIEW_GID).unwrap();fs2::FileExt::try_lock_exclusive(&ui).unwrap();let slot=held.directory("slot-0",0,false).unwrap();let scratch_lease=slot.review_slot_lock("review.lock",uid,REVIEW_GID).unwrap();fs2::FileExt::try_lock_exclusive(&scratch_lease).unwrap();verify().unwrap();
    let changed=crate::proxy::review_user::Identity::fixture(uid,REVIEW_GID,23);assert!(crate::proxy::review_layout::verify(&directory,&pins,&changed).is_err());
    let other=if uid==2000{2002}else{2000};assert!(crate::proxy::review_layout::verify(&directory,&pins,&review_identity(other)).is_err());assert_eq!(fs::read(root.join(format!("review-{other}/slot-0/scratch/retained-user-data"))).unwrap_err().kind(),std::io::ErrorKind::PermissionDenied);
    assert!(crate::proxy::review_layout::verify(&directory,&pins,&crate::proxy::review_user::Identity::fixture(ACCOUNT.uid,ACCOUNT.gid,21)).is_err());
    println!("REVIEW_ACTUAL_USER_NODE {uid} {}",fs::metadata(&data).unwrap().ino());println!("REVIEW_ACTUAL_USER_OK {expected} {uid}");
}
#[cfg(target_os="linux")]
fn actual_review_user(f:&Fixture,uid:u32,expected:&str){
    let _=actual_review_user_observe(f,uid,expected);
}
#[cfg(target_os="linux")]
fn actual_review_user_observe(f:&Fixture,uid:u32,expected:&str)->Option<u64>{
    use std::os::unix::{process::CommandExt,fs::OpenOptionsExt};use std::process::{Command,Stdio};use std::io::Read;
    let home=f.path().join(format!("fixture-user-home-{uid}"));if !home.exists(){fs::create_dir(&home).unwrap();fs::set_permissions(&home,fs::Permissions::from_mode(0o700)).unwrap();let name=std::ffi::CString::new(home.as_os_str().as_encoded_bytes()).unwrap();assert_eq!(unsafe{libc::chown(name.as_ptr(),uid,REVIEW_GID)},0);}
    let path=f.path().join(format!("fixture-user-{}.out",uuid::Uuid::new_v4()));let output=fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path).unwrap();let errors=output.try_clone().unwrap();
    let mut command=Command::new(std::env::current_exe().unwrap());command.args(["--exact","proxy::policy::installation::tests::macos_review_layout_user_worker","--ignored","--nocapture","--test-threads=1"])
        .env_clear().env("PATH","/usr/bin:/bin").env("HOME",&home).env("TMPDIR",&home).env("LANG","C").env("MILVAGO_TEST_REVIEW_BASE",f.path()).env("MILVAGO_TEST_REVIEW_UID",uid.to_string()).env("MILVAGO_TEST_REVIEW_EXPECT",expected)
        .current_dir(f.path()).stdin(Stdio::null()).stdout(Stdio::from(output)).stderr(Stdio::from(errors));
    unsafe{command.pre_exec(move||{if libc::setgroups(0,std::ptr::null())!=0||libc::setgid(REVIEW_GID)!=0||libc::setuid(uid)!=0{return Err(std::io::Error::last_os_error());}Ok(())});}
    let mut child=command.spawn().unwrap();let deadline=Instant::now()+std::time::Duration::from_secs(5);let result=loop{if let Some(status)=child.try_wait().unwrap(){break status.success();}if Instant::now()>=deadline{child.kill().unwrap();child.wait().unwrap();panic!("owned Review user exceeded deadline");}std::thread::sleep(std::time::Duration::from_millis(10));};
    let mut file=fs::File::open(path).unwrap();let m=file.metadata().unwrap();assert!(m.is_file()&&m.uid()==0&&m.nlink()==1&&m.len()<=16*1024);let mut bytes=Vec::new();Read::by_ref(&mut file).take(16*1024+1).read_to_end(&mut bytes).unwrap();assert!(bytes.len()<=16*1024);let text=std::str::from_utf8(&bytes).unwrap();assert!(result,"{text}");assert!(text.contains(&format!("REVIEW_ACTUAL_USER_OK {expected} {uid}")),"{text}");
    let prefix=format!("REVIEW_ACTUAL_USER_NODE {uid} ");let nodes=text.lines().filter_map(|line|line.split_once(&prefix).map(|(_,value)|value)).map(|value|value.parse::<u64>().unwrap()).collect::<Vec<_>>();
    if expected=="wrong-receipt-mode"{assert!(nodes.is_empty());None}else{assert_eq!(nodes.len(),1,"{text}");assert_ne!(nodes[0],0);Some(nodes[0])}
}
#[cfg(target_os="linux")]
#[test]#[ignore="isolated CHOWN+SETUID+SETGID per-user Review qualification"]
fn macos_review_layout_user_root_two_real_users_same_group_and_root_retry(){
    let f=fixture();prepare_review(&f,2000).unwrap();prepare_review(&f,2002).unwrap();let before=review_nodes(&f,2000);let other=review_nodes(&f,2002);actual_review_user(&f,2000,"accept");actual_review_user(&f,2002,"accept");prepare_review(&f,2000).unwrap();prepare_review(&f,2002).unwrap();assert_eq!(before,review_nodes(&f,2000));assert_eq!(other,review_nodes(&f,2002));actual_review_user(&f,2000,"retain");actual_review_user(&f,2002,"retain");
    fs::set_permissions(f.path().join("review-2000/layout.json"),fs::Permissions::from_mode(0o444)).unwrap();actual_review_user(&f,2000,"wrong-receipt-mode");assert!(prepare_review(&f,2000).is_err());
}
