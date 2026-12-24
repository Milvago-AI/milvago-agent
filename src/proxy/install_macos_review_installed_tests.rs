// These dummy files are never executed. Linux exercises the actual Root C
// topology; a named stand-in replaces only the unavailable Apple inspection.
unsafe extern "C"{
    fn mlv_review_installed_tree_open(root:i32,fds:*mut i32)->i32;
    fn mlv_review_installed_tree_valid(root:i32,fds:*const i32)->i32;
    fn mlv_review_tree_valid(root:i32,fds:*const i32)->i32;
    fn mlv_review_delivery_tree_close(fds:*mut i32)->i32;
}
const RI_DIRS:[&str;3]=["Contents","Contents/MacOS","Contents/_CodeSignature"];
const RI_FILES:[&str;5]=["Contents/Info.plist","Contents/MacOS/milvago-macos-review","Contents/MacOS/milvago-code-verifier","Contents/_CodeSignature/CodeResources","Contents/CodeResources"];
fn ri_bundle(f:&Fixture)->std::path::PathBuf{f.path().join("Milvago Review.app")}
fn ri_fixture()->Fixture{
    let f=fixture();let root=ri_bundle(&f);fs::create_dir(&root).unwrap();fs::set_permissions(&root,fs::Permissions::from_mode(0o755)).unwrap();
    for name in RI_DIRS{let p=root.join(name);fs::create_dir(&p).unwrap();fs::set_permissions(p,fs::Permissions::from_mode(0o755)).unwrap();}
    for (index,name)in RI_FILES.iter().enumerate(){let p=root.join(name);fs::write(&p,vec![b'R'+index as u8;64]).unwrap();fs::set_permissions(p,fs::Permissions::from_mode(if index==1||index==2{0o755}else{0o644})).unwrap();}f
}
type RiStamp=(u64,u64,u32,u32,u32,u64,u64,i64,i64,i64,i64);
fn ri_stamp(m:&fs::Metadata)->RiStamp{(m.dev(),m.ino(),m.mode(),m.uid(),m.gid(),m.nlink(),m.len(),m.mtime(),m.mtime_nsec(),m.ctime(),m.ctime_nsec())}
struct RiTree{root:File,fds:[i32;8],path:std::path::PathBuf,stamps:Vec<RiStamp>,hashes:Vec<String>}
impl RiTree{
    fn open(f:&Fixture)->Result<Self>{
        use std::os::fd::AsRawFd;
        let path=ri_bundle(f);let root=File::open(&path)?;let mut fds=[-1;8];
        if unsafe{mlv_review_installed_tree_open(root.as_raw_fd(),fds.as_mut_ptr())}!=1{assert_eq!(unsafe{mlv_review_delivery_tree_close(fds.as_mut_ptr())},1);return Err(refused());}
        let mut held=Self{root,fds,path,stamps:Vec::new(),hashes:Vec::new()};
        let names=std::iter::once("").chain(RI_DIRS).chain(RI_FILES);
        held.stamps=names.map(|name|Ok(ri_stamp(&fs::symlink_metadata(held.path.join(name))?))).collect::<Result<Vec<_>>>()?;
        held.hashes=RI_FILES.iter().map(|name|Ok(crate::sha256_hex(&fs::read(held.path.join(name))?))).collect::<Result<Vec<_>>>()?;
        held.check()?;Ok(held)
    }
    fn check(&self)->Result<()>{
        use std::os::fd::AsRawFd;
        if unsafe{mlv_review_installed_tree_valid(self.root.as_raw_fd(),self.fds.as_ptr())}!=1{return Err(refused());}
        for (index,name)in std::iter::once("").chain(RI_DIRS).chain(RI_FILES).enumerate(){if ri_stamp(&fs::symlink_metadata(self.path.join(name))?)!=self.stamps[index]{return Err(refused());}}
        for (index,name)in RI_FILES.iter().enumerate(){if crate::sha256_hex(&fs::read(self.path.join(name))?)!=self.hashes[index]{return Err(refused());}}Ok(())
    }
    fn close(mut self)->Result<()>{if unsafe{mlv_review_delivery_tree_close(self.fds.as_mut_ptr())}!=1{return Err(refused());}Ok(())}
}
impl Drop for RiTree{fn drop(&mut self){assert_eq!(unsafe{mlv_review_delivery_tree_close(self.fds.as_mut_ptr())},1);}}
type RiCalls=std::rc::Rc<std::cell::RefCell<Vec<&'static str>>>;
fn ri_calls()->RiCalls{std::rc::Rc::new(std::cell::RefCell::new(Vec::new()))}
struct RiNativeStandIn{tree:Option<RiTree>,calls:RiCalls,revalidation_error:bool,close_error:bool}
impl review_layout::Admission for RiNativeStandIn{
    fn check(&self)->Result<()>{self.calls.borrow_mut().push("check");self.tree.as_ref().ok_or_else(refused)?.check()}
    fn revalidate(&mut self)->Result<()>{self.calls.borrow_mut().push("revalidate");self.check()?;if self.revalidation_error{return Err(refused());}Ok(())}
    fn close(mut self)->Result<()>{self.calls.borrow_mut().push("close");self.tree.take().ok_or_else(refused)?.close()?;if self.close_error{return Err(refused());}Ok(())}
}
fn ri_open(f:&Fixture,calls:RiCalls,revalidation_error:bool,close_error:bool)->Result<RiNativeStandIn>{
    assert!(!review_journal(f,REVIEW_UID).exists());calls.borrow_mut().push("open");Ok(RiNativeStandIn{tree:Some(RiTree::open(f)?),calls,revalidation_error,close_error})
}
fn ri_prepare(f:&Fixture,calls:RiCalls,revalidation_error:bool,close_error:bool)->Result<()>{
    review_layout::perform(f.source()?,&review_request(REVIEW_UID),||Ok((ACCOUNT,MACHINE.into())),|uid|Ok(review_identity(uid)),|expected|{
        assert_eq!(expected.path(),Path::new("/Library/Application Support/Milvago").join(crate::extension_update::EDITION).join("Milvago Review.app"));
        ri_open(f,calls,revalidation_error,close_error)
    })
}
#[test]#[ignore="isolated CHOWN-only installed Review fixture"]
fn macos_review_installed_root_real_c_topology_is_distinct_from_factory_modes(){
    use std::os::fd::AsRawFd;let f=ri_fixture();let held=RiTree::open(&f).unwrap();held.check().unwrap();assert_eq!(unsafe{mlv_review_tree_valid(held.root.as_raw_fd(),held.fds.as_ptr())},0);held.close().unwrap();
}
#[test]#[ignore="isolated CHOWN-only installed Review fixture"]
fn macos_review_installed_root_c_topology_refuses_extra_and_missing_nodes(){
    for dir in ["","Contents","Contents/MacOS","Contents/_CodeSignature"]{let f=ri_fixture();fs::write(ri_bundle(&f).join(dir).join("foreign"),b"preserve").unwrap();assert!(RiTree::open(&f).is_err());}
    for name in RI_FILES{let f=ri_fixture();fs::remove_file(ri_bundle(&f).join(name)).unwrap();assert!(RiTree::open(&f).is_err());}
}
#[test]#[ignore="isolated CHOWN-only installed Review fixture"]
fn macos_review_installed_root_c_topology_refuses_modes_owners_groups_links_and_sizes(){
    for which in 0..13{let f=ri_fixture();let path=ri_bundle(&f).join(RI_FILES[1]);let name=std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();match which{
        0=>fs::set_permissions(&path,fs::Permissions::from_mode(0o600)).unwrap(),
        1=>{assert_eq!(unsafe{libc::chown(name.as_ptr(),1000,0)},0);},
        2=>{assert_eq!(unsafe{libc::chown(name.as_ptr(),0,1001)},0);},
        3=>fs::hard_link(&path,f.path().join("outside-link")).unwrap(),
        4=>{fs::remove_file(&path).unwrap();symlink("milvago-code-verifier",&path).unwrap();},
        5=>File::options().write(true).open(&path).unwrap().set_len(32).unwrap(),
        6=>File::options().write(true).open(&path).unwrap().set_len(128*1024*1024+1).unwrap(),
        7=>fs::set_permissions(ri_bundle(&f),fs::Permissions::from_mode(0o700)).unwrap(),
        8=>fs::set_permissions(ri_bundle(&f).join("Contents/MacOS"),fs::Permissions::from_mode(0o777)).unwrap(),
        9=>File::options().write(true).open(ri_bundle(&f).join(RI_FILES[0])).unwrap().set_len(65537).unwrap(),
        10=>File::options().write(true).open(ri_bundle(&f).join(RI_FILES[3])).unwrap().set_len(2*1024*1024+1).unwrap(),
        11=>{fs::remove_file(&path).unwrap();assert_eq!(unsafe{libc::mkfifo(name.as_ptr(),0o755)},0);},
        _=>fs::set_permissions(ri_bundle(&f).join(RI_FILES[0]),fs::Permissions::from_mode(0o755)).unwrap(),
    }assert!(RiTree::open(&f).is_err(),"mutation {which}");}
}
#[test]#[ignore="isolated CHOWN-only installed Review fixture"]
fn macos_review_installed_root_retained_c_descriptors_refuse_named_replacements(){
    use std::os::fd::AsRawFd;let f=ri_fixture();let held=RiTree::open(&f).unwrap();let path=ri_bundle(&f).join(RI_FILES[2]);fs::rename(&path,f.path().join("old-review-verifier")).unwrap();fs::write(&path,vec![b'V';64]).unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o755)).unwrap();assert_eq!(unsafe{mlv_review_installed_tree_valid(held.root.as_raw_fd(),held.fds.as_ptr())},0);assert!(held.check().is_err());held.close().unwrap();
}
#[test]#[ignore="isolated CHOWN-only installed Review fixture"]
fn macos_review_installed_root_production_has_no_portable_signature_success(){
    let f=ri_fixture();assert!(review_layout::prepare(f.source().unwrap(),&review_request(REVIEW_UID),||Ok((ACCOUNT,MACHINE.into())),|uid|Ok(review_identity(uid))).is_err());assert!(!review_journal(&f,REVIEW_UID).exists()&&!f.path().join("review-2000").exists());
}
#[test]#[ignore="isolated CHOWN-only installed Review fixture"]
fn macos_review_installed_root_opens_before_effects_and_revalidates_before_ack(){
    let f=ri_fixture();let calls=ri_calls();ri_prepare(&f,calls.clone(),false,false).unwrap();let events=calls.borrow();assert_eq!(events[0],"open");assert_eq!(events.iter().filter(|v|**v=="revalidate").count(),1);assert_eq!(events.last(),Some(&"close"));let revalidated=events.iter().position(|v|*v=="revalidate").unwrap();assert!(events[revalidated+1..].contains(&"check"));assert!(review_journal(&f,REVIEW_UID).join("review-layout.complete.json").exists());
}
#[test]#[ignore="isolated CHOWN-only installed Review fixture"]
fn macos_review_installed_root_failed_preflight_creates_no_journal(){
    let f=ri_fixture();let mut called=false;let result=review_layout::perform::<RiNativeStandIn>(f.source().unwrap(),&review_request(REVIEW_UID),||Ok((ACCOUNT,MACHINE.into())),|uid|Ok(review_identity(uid)),|_|{called=true;assert!(!review_journal(&f,REVIEW_UID).exists());Err(refused())});assert!(called&&result.is_err());assert!(!review_journal(&f,REVIEW_UID).exists()&&!f.path().join("review-2000").exists());
}
#[test]#[ignore="isolated CHOWN-only installed Review fixture"]
fn macos_review_installed_root_lookup_source_drift_prevents_native_open(){
    let f=ri_fixture();let mut opened=false;let result=review_layout::perform::<RiNativeStandIn>(f.source().unwrap(),&review_request(REVIEW_UID),||Ok((ACCOUNT,MACHINE.into())),|uid|{let path=f.path().join("runtime.json");let bytes=fs::read(&path).unwrap();let old=fs::metadata(&path).unwrap().ino();fs::rename(&path,f.path().join("retained-old-runtime.json")).unwrap();fs::write(&path,bytes).unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o644)).unwrap();assert_ne!(fs::metadata(&path).unwrap().ino(),old);let root=RootDirectory::fixture(f.path(),false).unwrap();assert!(crate::proxy::runtime::read_client(root.directory()).is_ok());Ok(review_identity(uid))},|_|{opened=true;Err(refused())});assert!(result.is_err()&&!opened);assert!(!review_journal(&f,REVIEW_UID).exists());
}
#[test]#[ignore="isolated CHOWN-only installed Review fixture"]
fn macos_review_installed_root_source_drift_during_native_open_closes_before_effects(){
    let f=ri_fixture();let calls=ri_calls();let result=review_layout::perform(f.source().unwrap(),&review_request(REVIEW_UID),||Ok((ACCOUNT,MACHINE.into())),|uid|Ok(review_identity(uid)),|_|{let held=ri_open(&f,calls.clone(),false,false)?;fs::write(f.path().join("runtime.json"),b"{}").unwrap();Ok(held)});assert!(result.is_err());assert_eq!(&*calls.borrow(),&["open","close"]);assert!(!review_journal(&f,REVIEW_UID).exists());
}
#[test]#[ignore="isolated CHOWN-only installed Review fixture"]
fn macos_review_installed_root_last_observer_cannot_mutate_after_reinspection(){
    let f=ri_fixture();let calls=ri_calls();let mut changed=false;let result=review_layout::perform(f.source().unwrap(),&review_request(REVIEW_UID),||{if calls.borrow().contains(&"revalidate"){fs::write(ri_bundle(&f).join(RI_FILES[2]),vec![b'X';64]).unwrap();changed=true;}Ok((ACCOUNT,MACHINE.into()))},|uid|Ok(review_identity(uid)),|_|ri_open(&f,calls.clone(),false,false));assert!(result.is_err()&&changed);assert!(review_journal(&f,REVIEW_UID).join("review-layout.complete.json").exists());assert_eq!(calls.borrow().iter().filter(|v|**v=="close").count(),1);
}
#[test]#[ignore="isolated CHOWN-only installed Review fixture"]
fn macos_review_installed_root_late_revalidation_or_close_failure_refuses_ack(){
    for close in [false,true]{let f=ri_fixture();let calls=ri_calls();assert!(ri_prepare(&f,calls.clone(),!close,close).is_err());assert!(review_journal(&f,REVIEW_UID).join("review-layout.complete.json").exists());assert_eq!(calls.borrow().iter().filter(|v|**v=="close").count(),1);assert_eq!(calls.borrow().iter().filter(|v|**v=="revalidate").count(),1);}
}
#[test]#[ignore="isolated CHOWN-only installed Review fixture"]
fn macos_review_installed_root_original_phase_deadline_prevents_lookup_and_open(){
    let f=ri_fixture();let mut source=f.source().unwrap();let started=Instant::now()-std::time::Duration::from_secs(30);let phase=Phase::ReviewLayout(Zeroizing::new(review_request(REVIEW_UID)),started);assert!(phase.restore_started(&mut source,started).is_err());let called=std::cell::Cell::new(false);let result=review_layout::perform::<RiNativeStandIn>(source,&review_request(REVIEW_UID),||Ok((ACCOUNT,MACHINE.into())),|uid|{called.set(true);Ok(review_identity(uid))},|_|{called.set(true);Err(refused())});assert!(result.is_err()&&!called.get());assert!(!review_journal(&f,REVIEW_UID).exists());
}
fn ri_change_release(f:&Fixture){
    use ed25519_dalek::Signer;
    let path=f.installation().join("runtime-bootstrap.json");let mut intent:serde_json::Value=serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();let mut request:serde_json::Value=serde_json::from_str(intent["release_request"].as_str().unwrap()).unwrap();let mut manifest:serde_json::Value=serde_json::from_slice(&STANDARD.decode(request["release_manifest"]["payload"].as_str().unwrap()).unwrap()).unwrap();manifest["source_sha256"]="22".repeat(32).into();
    let payload=serde_json::to_vec(&manifest).unwrap();let mut message=b"milvago.macos-runtime-release.v1\0".to_vec();message.extend_from_slice(&payload);let key=ed25519_dalek::SigningKey::from_bytes(&[42;32]);request["release_manifest"]["payload"]=STANDARD.encode(&payload).into();request["release_manifest"]["signature"]=STANDARD.encode(key.sign(&message).to_bytes()).into();intent["release_request"]=String::from_utf8(serde_json::to_vec(&request).unwrap()).unwrap().into();fs::write(path,serde_json::to_vec(&intent).unwrap()).unwrap();
}
#[test]#[ignore="isolated CHOWN-only installed Review fixture"]
fn macos_review_installed_root_full_release_commitment_refuses_old_resource_adoption(){
    let f=ri_fixture();prepare_review(&f,REVIEW_UID).unwrap();let before=review_nodes(&f,REVIEW_UID);let witness=fs::read(review_journal(&f,REVIEW_UID).join("review-layout.complete.json")).unwrap();let pins=fs::read(f.path().join("runtime.json")).unwrap();ri_change_release(&f);assert!(f.source().is_ok());assert!(prepare_review(&f,REVIEW_UID).is_err());assert_eq!(fs::read(f.path().join("runtime.json")).unwrap(),pins);assert_eq!(review_nodes(&f,REVIEW_UID),before);assert_eq!(fs::read(review_journal(&f,REVIEW_UID).join("review-layout.complete.json")).unwrap(),witness);
}
