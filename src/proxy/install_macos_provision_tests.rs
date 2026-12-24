// Included only in the bounded root-only installation fixture module.
struct ProvisionFixture{fixture:Fixture,provision:InstallerProvision}
impl ProvisionFixture{
    fn context_at(&self,budget:BootstrapBudget)->Result<provision::Context>{provision::Context::load_at(
        RootDirectory::fixture(self.fixture.path(),false)?,RootDirectory::fixture(&self.fixture.installation(),true)?,
        RootDirectory::fixture(&self.fixture.registration(),true)?,ACCOUNT,MACHINE.into(),budget)}
    fn new()->Self{
        let fixture=fixture();let path=fixture.installation().join("provision.json");
        let mut provision:InstallerProvision=serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        provision.server_url="https://control.invalid".into();fs::remove_file(path).unwrap();
        for name in ["state.bin","state.key","state.lock"]{fs::remove_file(fixture.registration().join(name)).unwrap();}
        Self{fixture,provision}
    }
    fn bytes(&self)->Vec<u8>{serde_json::to_vec(&self.provision).unwrap()}
    fn final_path(&self)->std::path::PathBuf{self.fixture.installation().join("provision.json")}
    fn pending(&self)->std::path::PathBuf{self.fixture.installation().join(".provision.pending")}
    fn context(&self)->Result<provision::Context>{provision::Context::load(
        RootDirectory::fixture(self.fixture.path(),false)?,RootDirectory::fixture(&self.fixture.installation(),true)?,
        RootDirectory::fixture(&self.fixture.registration(),true)?,ACCOUNT,MACHINE.into())}
    fn run_data(&self,bytes:&[u8])->Result<()>{let value=provision::parse(bytes)?;provision::perform(self.context()?,&value,||Ok((ACCOUNT,MACHINE.into())))}
    fn run(&self)->Result<()>{self.run_data(&self.bytes())}
    fn no_identity(&self){
        assert!(!self.fixture.public().exists()&&!self.fixture.private().exists());
        assert_eq!(fs::read_dir(self.fixture.registration()).unwrap().count(),0);
        assert!(!self.fixture.installation().join("root-enrollment.intent.json").exists());
    }
    fn write(&self,path:&Path,bytes:&[u8]){fs::write(path,bytes).unwrap();fs::set_permissions(path,fs::Permissions::from_mode(0o600)).unwrap();}
}
fn bootstrap_expire(budget:BootstrapBudget){
    while Instant::now()<budget.deadline{std::thread::sleep(Duration::from_millis(1));}
}
#[test]#[ignore="isolated original caller budget must precede lock admission"]
fn macos_provision_import_inherits_expired_budget_without_creating_a_lock(){
    let f=ProvisionFixture::new();let lock=f.fixture.installation().join("enrollment.lock");assert!(!lock.exists());
    for limit in [Duration::ZERO,Duration::from_secs(46)]{assert!(BootstrapBudget::from_started(Instant::now(),limit).is_err());}
    assert!(BootstrapBudget::from_started(Instant::now()+Duration::from_secs(1),Duration::from_secs(45)).is_err());
    let budget=BootstrapBudget::capture(Duration::from_millis(20)).unwrap();bootstrap_expire(budget);
    assert!(f.context_at(budget).is_err());assert!(!lock.exists()&&!f.final_path().exists()&&!f.pending().exists());f.no_identity();
}
#[test]#[ignore="isolated original caller budget survives OS observations"]
fn macos_provision_import_preserves_shorter_budget_after_observation(){
    let f=ProvisionFixture::new();let budget=BootstrapBudget::capture(Duration::from_millis(100)).unwrap();let value=provision::parse(&f.bytes()).unwrap();
    let context=f.context_at(budget).unwrap();let observed=std::cell::Cell::new(false);
    assert!(provision::perform(context,&value,||{observed.set(true);bootstrap_expire(budget);Ok((ACCOUNT,MACHINE.into()))}).is_err());
    assert!(observed.get()&&!f.final_path().exists()&&!f.pending().exists());f.no_identity();
}
#[test]#[ignore="isolated lease lookup and first-write boundaries preserve exact effects"]
fn macos_provision_import_pure_lease_precedes_stage_creation_and_write(){
    for stop in [2,3]{
        let f=ProvisionFixture::new();let root=RootDirectory::fixture(&f.fixture.installation(),true).unwrap();
        let budget=BootstrapBudget::capture(Duration::from_millis(100)).unwrap();let calls=std::cell::Cell::new(0);
        let result=root.publish_provision(&f.bytes(),||Ok(()),&||{
            calls.set(calls.get()+1);if calls.get()==stop{bootstrap_expire(budget);}budget.check()
        });
        assert!(result.is_err()&&calls.get()==stop);assert!(!f.final_path().exists());
        assert_eq!(f.pending().exists(),stop==3);
        if stop==3{assert!(fs::read(f.pending()).unwrap().is_empty());}
        root.close().unwrap();f.no_identity();
    }
}
#[test]#[ignore="isolated lease before exclusive provision rename"]
fn macos_provision_import_pure_lease_preserves_original_stage_before_rename(){
    let f=ProvisionFixture::new();f.write(&f.pending(),&f.bytes());let original=fs::metadata(f.pending()).unwrap().ino();
    let root=RootDirectory::fixture(&f.fixture.installation(),true).unwrap();let calls=std::cell::Cell::new(0);
    let budget=BootstrapBudget::capture(Duration::from_millis(100)).unwrap();
    assert!(root.publish_provision(&f.bytes(),||Ok(()),&||{
        calls.set(calls.get()+1);if calls.get()==2{bootstrap_expire(budget);}budget.check()
    }).is_err());
    assert_eq!(calls.get(),2);assert!(!f.final_path().exists());assert_eq!(fs::metadata(f.pending()).unwrap().ino(),original);assert_eq!(fs::read(f.pending()).unwrap(),f.bytes());
    root.close().unwrap();f.no_identity();
}
#[test]#[ignore="isolated pure deadline before enrollment-lock creation with active control"]
fn macos_provision_import_lock_creation_requires_live_inherited_lease(){
    let f=ProvisionFixture::new();let root=RootDirectory::fixture(&f.fixture.installation(),true).unwrap();
    let path=f.fixture.installation().join("enrollment.lock");assert!(!path.exists());
    let budget=BootstrapBudget::capture(Duration::from_millis(10)).unwrap();bootstrap_expire(budget);
    assert!(root.enrollment_lock_leased(&||budget.check()).is_err());assert!(!path.exists());
    files::close(root.enrollment_lock_leased(&||Ok(())).unwrap()).unwrap();
    let m=fs::metadata(path).unwrap();assert_eq!((m.uid(),m.nlink(),m.mode()&0o7777,m.len()),(0,1,0o600,0));root.close().unwrap();
}
#[test]#[ignore="isolated root cap0 filesystem fixture"]
fn macos_provision_import_publishes_only_the_canonical_private_document(){
    let f=ProvisionFixture::new();let runtime=fs::read(f.fixture.path().join("runtime.json")).unwrap();f.run().unwrap();
    assert_eq!(fs::read(f.final_path()).unwrap(),f.bytes());let m=fs::metadata(f.final_path()).unwrap();assert_eq!(m.uid(),0);assert_eq!(m.mode()&0o7777,0o600);assert_eq!(m.nlink(),1);
    assert!(!f.pending().exists());assert_eq!(runtime,fs::read(f.fixture.path().join("runtime.json")).unwrap());f.no_identity();
}
#[test]#[ignore="isolated root cap0 filesystem fixture"]
fn macos_provision_import_identical_retry_keeps_the_same_file(){
    let f=ProvisionFixture::new();f.run().unwrap();let before=fs::metadata(f.final_path()).unwrap();f.run().unwrap();let after=fs::metadata(f.final_path()).unwrap();
    assert_eq!((before.dev(),before.ino(),before.mtime(),before.mtime_nsec(),before.ctime(),before.ctime_nsec()),(after.dev(),after.ino(),after.mtime(),after.mtime_nsec(),after.ctime(),after.ctime_nsec()));assert_eq!(fs::read(f.final_path()).unwrap(),f.bytes());
}
#[test]#[ignore="isolated root cap0 filesystem fixture"]
fn macos_provision_import_runtime_binding_refuses_recreated_records_between_commands(){for group in [false,true]{let f=ProvisionFixture::new();assert!(f.context().is_ok());let account=changed_record(group);assert!(provision::Context::load(RootDirectory::fixture(f.fixture.path(),false).unwrap(),RootDirectory::fixture(&f.fixture.installation(),true).unwrap(),RootDirectory::fixture(&f.fixture.registration(),true).unwrap(),account,MACHINE.into()).is_err());assert!(!f.final_path().exists()&&!f.pending().exists());f.no_identity();}}
#[test]#[ignore="isolated root cap0 filesystem fixture"]
fn macos_provision_import_refuses_release_key_changes_and_policy_key_substitution(){for policy in [false,true]{let mut f=ProvisionFixture::new();if policy{f.provision.policy_public_key=f.provision.update_public_key.clone();}else{f.provision.update_public_key=STANDARD.encode(ed25519_dalek::SigningKey::from_bytes(&[43;32]).verifying_key().to_bytes());}assert!(f.run().is_err());assert!(!f.final_path().exists()&&!f.pending().exists());f.no_identity();}}
#[test]#[ignore="isolated root cap0 filesystem fixture"]
fn macos_provision_import_json_whitespace_never_changes_published_bytes(){
    let f=ProvisionFixture::new();let pretty=serde_json::to_vec_pretty(&f.provision).unwrap();f.run_data(&pretty).unwrap();let inode=fs::metadata(f.final_path()).unwrap().ino();f.run().unwrap();assert_eq!(inode,fs::metadata(f.final_path()).unwrap().ino());assert_eq!(fs::read(f.final_path()).unwrap(),f.bytes());
}
#[test]#[ignore="isolated root cap0 filesystem fixture"]
fn macos_provision_import_schema_errors_never_echo_input_or_publish(){
    let f=ProvisionFixture::new();let mut cases=vec![b"null".to_vec(),b"true".to_vec(),b"[]".to_vec(),b"{\"image\":\"synthetic-secret-marker\"}".to_vec(),vec![b'x';16385]];
    let mut extra:serde_json::Value=serde_json::from_slice(&f.bytes()).unwrap();extra["synthetic-secret-marker"]=serde_json::json!("private");cases.push(serde_json::to_vec(&extra).unwrap());
    let raw=String::from_utf8(f.bytes()).unwrap();cases.push(raw.replacen('{',"{\"edition\":\"synthetic-secret-marker\",",1).into_bytes());
    for bytes in cases{let error=f.run_data(&bytes).unwrap_err().to_string();assert_eq!(error,"macOS provisioning import requires reconciliation");assert!(!error.contains("synthetic-secret-marker"));assert!(!f.final_path().exists()&&!f.pending().exists());}f.no_identity();
}
#[test]#[ignore="isolated root cap0 filesystem fixture"]
fn macos_provision_import_text_fields_refuse_images_and_non_scalar_values(){
    let f=ProvisionFixture::new();let original:serde_json::Value=serde_json::from_slice(&f.bytes()).unwrap();
    for field in ["server_url","policy_public_key","update_public_key","bootstrap_token","profile_id","edition","platform","version","expires_at"]{for wrong in [serde_json::json!({"image":"private"}),serde_json::json!(false),serde_json::Value::Null,serde_json::json!(["text"])]{let mut value=original.clone();value[field]=wrong;assert!(f.run_data(&serde_json::to_vec(&value).unwrap()).is_err());}}
    assert!(!f.final_path().exists()&&!f.pending().exists());f.no_identity();
}
#[test]#[ignore="isolated root cap0 filesystem fixture"]
fn macos_provision_import_requires_current_mac_edition_and_exact_version(){
    let f=ProvisionFixture::new();let original:serde_json::Value=serde_json::from_slice(&f.bytes()).unwrap();
    for(field,value)in [("platform","linux"),("platform","darwin"),("edition","foreign"),("version","1.2"),("version","01.2.3"),("version","65536.0.0"),("version","9.99.1")]{let mut v=original.clone();v[field]=value.into();assert!(f.run_data(&serde_json::to_vec(&v).unwrap()).is_err());}
    assert!(!f.final_path().exists()&&!f.pending().exists());
}
#[test]#[ignore="isolated root cap0 filesystem fixture"]
fn macos_provision_import_requires_https_even_in_the_http_fixture(){
    let mut f=ProvisionFixture::new();for url in ["http://127.0.0.1:12345","http://control.invalid","ftp://control.invalid","https://user:private@control.invalid","https://control.invalid/#private"]{f.provision.server_url=url.into();assert!(f.run().is_err());assert!(!f.final_path().exists()&&!f.pending().exists());}
    f.provision.server_url="https://control.invalid".into();f.run().unwrap();
}
#[test]#[ignore="isolated root cap0 filesystem fixture"]
fn macos_provision_import_token_encoding_and_length_are_canonical(){
    let mut f=ProvisionFixture::new();for token in [String::new(),URL_SAFE_NO_PAD.encode([1;31]),URL_SAFE_NO_PAD.encode([1;33]),format!("{}=",URL_SAFE_NO_PAD.encode([1;32])),"synthetic-secret-marker".into()]{f.provision.bootstrap_token=token;assert_eq!(f.run().unwrap_err().to_string(),"macOS provisioning import requires reconciliation");assert!(!f.final_path().exists()&&!f.pending().exists());}
}
#[test]#[ignore="isolated root cap0 filesystem fixture"]
fn macos_provision_import_requires_canonical_ed25519_key_captures(){
    let f=ProvisionFixture::new();let original:serde_json::Value=serde_json::from_slice(&f.bytes()).unwrap();
    for field in ["policy_public_key","update_public_key"]{for key in [String::new(),STANDARD.encode([1;31]),STANDARD.encode([1;33]),format!("{} ",f.provision.policy_public_key)]{let mut v=original.clone();v[field]=key.into();assert!(f.run_data(&serde_json::to_vec(&v).unwrap()).is_err());}}
    assert!(!f.final_path().exists()&&!f.pending().exists());
}
#[test]#[ignore="isolated root cap0 filesystem fixture"]
fn macos_provision_import_refuses_expired_and_reserved_profile_ids(){
    let mut f=ProvisionFixture::new();let original=f.provision.profile_id;
    for id in [uuid::Uuid::nil(),uuid::Uuid::max()]{f.provision.profile_id=id;assert!(f.run().is_err());}f.provision.profile_id=original;
    f.provision.expires_at=milvago_browser_agent::Timestamp::now()-time::Duration::seconds(1);assert!(f.run().is_err());assert!(!f.final_path().exists()&&!f.pending().exists());
}
#[test]#[ignore="isolated root cap0 filesystem fixture"]
fn macos_provision_import_never_overwrites_a_different_existing_document(){
    for which in 0..4{let f=ProvisionFixture::new();let mut old=f.provision.clone();match which{0=>old.server_url="https://foreign.invalid".into(),1=>old.bootstrap_token=URL_SAFE_NO_PAD.encode([91;32]),2=>old.policy_public_key=old.update_public_key.chars().rev().collect(),_=>old.expires_at+=time::Duration::minutes(1)}let bytes=serde_json::to_vec(&old).unwrap();f.write(&f.final_path(),&bytes);assert!(f.run().is_err());assert_eq!(fs::read(f.final_path()).unwrap(),bytes);assert!(!f.pending().exists());}
}
#[test]#[ignore="isolated root cap0 filesystem fixture"]
fn macos_provision_import_never_repairs_partial_or_foreign_staging(){
    for bytes in [Vec::new(),b"{\"bootstrap_token\":\"synthetic-secret-marker\"".to_vec(),b"foreign".to_vec()]{let f=ProvisionFixture::new();f.write(&f.pending(),&bytes);assert!(f.run().is_err());assert_eq!(fs::read(f.pending()).unwrap(),bytes);assert!(!f.final_path().exists());}
}
#[test]#[ignore="isolated root cap0 filesystem fixture"]
fn macos_provision_import_ambiguous_final_and_staging_are_not_adopted(){
    let f=ProvisionFixture::new();f.write(&f.final_path(),&f.bytes());f.write(&f.pending(),&f.bytes());assert!(f.run().is_err());assert_eq!(fs::read(f.final_path()).unwrap(),f.bytes());assert_eq!(fs::read(f.pending()).unwrap(),f.bytes());
}
#[test]#[ignore="isolated root cap0 filesystem fixture"]
fn macos_provision_import_refuses_started_enrollment_and_handoff_markers(){
    for name in ["anchor.json",".anchor.pending","state",".state.pending","proxy-installation.json","root-enrollment.intent.json","service-state.intent.json","service-state.prepared.json","service-state.delegating.json","service-state.complete.json"]{let f=ProvisionFixture::new();let path=if matches!(name,"anchor.json"|".anchor.pending"|"state"|".state.pending"){f.fixture.path().join(name)}else{f.fixture.installation().join(name)};f.write(&path,b"existing");assert!(f.run().is_err());assert_eq!(fs::read(path).unwrap(),b"existing");assert!(!f.final_path().exists()&&!f.pending().exists());}
}
#[test]#[ignore="isolated root cap0 filesystem fixture"]
fn macos_provision_import_registration_must_be_completely_empty(){
    for name in ["state.bin","state.key","state.lock","foreign"]{let f=ProvisionFixture::new();let path=f.fixture.registration().join(name);f.write(&path,b"existing");assert!(f.run().is_err());assert_eq!(fs::read(path).unwrap(),b"existing");assert!(!f.final_path().exists()&&!f.pending().exists());}
}
#[test]#[ignore="isolated root cap0 filesystem fixture"]
fn macos_provision_import_refuses_linked_special_or_public_leaves(){
    for staged in [false,true]{for case in 0..4{let f=ProvisionFixture::new();let target=f.fixture.path().join("outside");f.write(&target,&f.bytes());let leaf=if staged{f.pending()}else{f.final_path()};match case{0=>symlink(&target,&leaf).unwrap(),1=>fs::hard_link(&target,&leaf).unwrap(),2=>{f.write(&leaf,&f.bytes());fs::set_permissions(&leaf,fs::Permissions::from_mode(0o644)).unwrap();},_=>{use std::os::unix::ffi::OsStrExt;let p=std::ffi::CString::new(leaf.as_os_str().as_bytes()).unwrap();assert_eq!(unsafe{libc::mkfifo(p.as_ptr(),0o600)},0);}}
        assert!(f.run().is_err());assert_eq!(fs::read(target).unwrap(),f.bytes());}}
}
#[test]#[ignore="isolated root cap0 filesystem fixture"]
fn macos_provision_import_private_directory_permissions_are_not_repaired(){
    let f=ProvisionFixture::new();fs::set_permissions(f.fixture.installation(),fs::Permissions::from_mode(0o755)).unwrap();assert!(f.run().is_err());assert_eq!(fs::metadata(f.fixture.installation()).unwrap().mode()&0o7777,0o755);assert!(!f.final_path().exists()&&!f.pending().exists());
}
#[test]#[ignore="isolated root cap0 filesystem fixture"]
fn macos_provision_import_keeps_the_existing_enrollment_lock(){
    let f=ProvisionFixture::new();let held=f.context().unwrap();assert!(f.context().is_err());assert!(!f.final_path().exists());drop(held);f.run().unwrap();
}
#[test]#[ignore="isolated root cap0 filesystem fixture"]
fn macos_provision_import_rechecks_observed_identity_before_publication(){
    for phase in 0..3{for which in 0..5{let f=ProvisionFixture::new();let value=provision::parse(&f.bytes()).unwrap();let context=f.context().unwrap();let called=std::cell::Cell::new(false);
        let result=provision::perform(context,&value,||{
            let trigger=match phase{0=>true,1=>f.pending().exists(),_=>f.final_path().exists()};
            if !trigger{return Ok((ACCOUNT,MACHINE.into()));}called.set(true);
            match which{0=>Ok((Account{uid:ACCOUNT.uid+1,..ACCOUNT},MACHINE.into())),1=>Ok((ACCOUNT,"macos|ab123456-1234-4321-abcd-0123456789ac".into())),3=>Ok((changed_record(false),MACHINE.into())),4=>Ok((changed_record(true),MACHINE.into())),_=>{let path=f.fixture.path().join("runtime.json");let mut b=fs::read(&path)?;b.push(b' ');fs::write(path,b)?;Ok((ACCOUNT,MACHINE.into()))}}
        });
        assert!(called.get()&&result.is_err());
        assert_eq!(f.final_path().exists(),phase==2);assert_eq!(f.pending().exists(),phase==1);
        if phase==1{assert_eq!(fs::read(f.pending()).unwrap(),f.bytes());}if phase==2{assert_eq!(fs::read(f.final_path()).unwrap(),f.bytes());}
    }}
}
#[test]#[ignore="isolated root cap0 filesystem fixture"]
fn macos_provision_import_rechecks_expiry_after_the_os_observation(){
    for phase in 0..3{
        let mut f=ProvisionFixture::new();f.provision.expires_at=milvago_browser_agent::Timestamp::now()+time::Duration::seconds(2);let value=provision::parse(&f.bytes()).unwrap();let context=f.context().unwrap();let called=std::cell::Cell::new(false);
        let result=provision::perform(context,&value,||{
            let trigger=match phase{0=>true,1=>f.pending().exists(),_=>f.final_path().exists()};
            if trigger{called.set(true);std::thread::sleep(std::time::Duration::from_millis(2100));}Ok((ACCOUNT,MACHINE.into()))
        });
        assert!(called.get()&&result.is_err());assert_eq!(f.final_path().exists(),phase==2);assert_eq!(f.pending().exists(),phase==1);
        if phase==1{assert_eq!(fs::read(f.pending()).unwrap(),f.bytes());}if phase==2{assert_eq!(fs::read(f.final_path()).unwrap(),f.bytes());}
    }
}
#[test]#[ignore="isolated root cap0 filesystem fixture"]
fn macos_provision_import_io_faults_preserve_explicit_reconciliation_or_checked_retry(){
    for point in [files::Fault::ProvisionCreate,files::Fault::ProvisionWrite,files::Fault::ProvisionStaged,files::Fault::ProvisionBeforeRename,files::Fault::ProvisionAfterRename,files::Fault::ProvisionSynced,files::Fault::ProvisionClose]{let f=ProvisionFixture::new();files::inject(point);assert_eq!(f.run().unwrap_err().to_string(),"macOS provisioning import requires reconciliation");assert!(files::fault_consumed());
        if point==files::Fault::ProvisionCreate{assert_eq!(fs::read(f.pending()).unwrap(),Vec::<u8>::new());assert!(f.run().is_err());assert!(!f.final_path().exists());}else{f.run().unwrap();assert_eq!(fs::read(f.final_path()).unwrap(),f.bytes());assert!(!f.pending().exists());}f.no_identity();}
}
#[test]#[ignore="isolated root cap0 filesystem fixture"]
fn macos_provision_import_input_reader_is_bounded_and_deadline_aware(){
    use std::io::{Seek,SeekFrom};use std::os::fd::AsRawFd;
    let mut file=tempfile::tempfile_in(std::env::var_os("TMPDIR").unwrap()).unwrap();file.write_all(b"bounded").unwrap();file.seek(SeekFrom::Start(0)).unwrap();assert_eq!(&*provision::read_input(file.as_raw_fd(),Instant::now()+Duration::from_secs(1)).unwrap(),b"bounded");
    file.set_len(0).unwrap();file.seek(SeekFrom::Start(0)).unwrap();file.write_all(&vec![b'x';16385]).unwrap();file.seek(SeekFrom::Start(0)).unwrap();assert!(provision::read_input(file.as_raw_fd(),Instant::now()+Duration::from_secs(1)).is_err());
    let(a,_b)=std::os::unix::net::UnixStream::pair().unwrap();assert!(provision::read_input(a.as_raw_fd(),Instant::now()+Duration::from_millis(20)).is_err());assert!(provision::read_input(-1,Instant::now()+Duration::from_secs(1)).is_err());
}
#[test]#[ignore="isolated root cap0 filesystem fixture"]
fn macos_provision_import_never_connects_or_creates_registration_state(){
    let mut f=ProvisionFixture::new();let listener=TcpListener::bind("127.0.0.1:0").unwrap();listener.set_nonblocking(true).unwrap();f.provision.server_url=format!("https://{}",listener.local_addr().unwrap());f.run().unwrap();assert_eq!(listener.accept().unwrap_err().kind(),std::io::ErrorKind::WouldBlock);f.no_identity();
}
