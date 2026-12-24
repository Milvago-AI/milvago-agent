fn review_profiles_capture(f:&Fixture)->Result<files::review_profiles::Inventory>{
    let source=f.source()?;let result=files::review_profiles::Inventory::capture(&source.public,&source.installation,ACCOUNT.uid,&||source.operation().check());let closed=source.finish();let value=result?;closed?;Ok(value)
}
fn review_profiles_check(f:&Fixture,inventory:&files::review_profiles::Inventory)->Result<()>{
    let public=RootDirectory::fixture(f.path(),false)?;let private=RootDirectory::fixture(&f.installation(),true)?;let result=inventory.check(&public,&private,&||Ok(()));let closed=public.close().and(private.close());result.and(closed)
}
fn review_profiles_directory(path:&std::path::Path,private:bool){fs::create_dir(path).unwrap();fs::set_permissions(path,fs::Permissions::from_mode(if private{0o700}else{0o755})).unwrap();}
#[test]#[ignore="isolated complete paired Review profile namespace inventory"]
fn macos_review_profiles_root_inventories_all_existing_pairs_and_preserves_user_data(){
    let f=fixture();review_profiles_directory(&f.installation().join("review-source"),true);review_profiles_directory(&f.path().join(".review-app.pending"),true);for name in ["review-bundle.intent.json","review-bundle.complete.json"]{fs::write(f.installation().join(name),b"separate code receipt").unwrap();}let empty=review_profiles_capture(&f).unwrap();assert_eq!(empty.uids().count(),0);prepare_review(&f,2002).unwrap();prepare_review(&f,2000).unwrap();assert!(review_profiles_check(&f,&empty).is_err());let inventory=review_profiles_capture(&f).unwrap();assert_eq!(inventory.uids().collect::<Vec<_>>(),vec![2000,2002]);review_profiles_check(&f,&inventory).unwrap();actual_review_user(&f,2000,"accept");actual_review_user(&f,2002,"accept");review_profiles_check(&f,&inventory).unwrap();actual_review_user(&f,2000,"retain");actual_review_user(&f,2002,"retain");
}
#[test]#[ignore="isolated public/private partial profiles are preserved rather than omitted"]
fn macos_review_profiles_root_refuses_unpaired_public_or_private_namespaces(){
    for private in [false,true]{let f=fixture();let path=if private{f.installation().join("review-2000")}else{f.path().join("review-2000")};review_profiles_directory(&path,private);let inode=fs::metadata(&path).unwrap().ino();assert!(review_profiles_capture(&f).is_err());assert_eq!(fs::metadata(path).unwrap().ino(),inode);}
}
#[test]#[ignore="isolated noncanonical IDs and incomplete staging are never skipped"]
fn macos_review_profiles_root_refuses_invalid_uid_names_and_pending_profiles(){
    for name in ["review-0","review-02000","review-2147483648","review-4294967295","review-4294967296","review--1","review-+2000","review-2000.extra","review-","review-image.png","review-user-home-2000","review-user-synthetic.out","review-source","review-source.extra","review-bundle.intent.json.extra",".review-2000.pending",".review-02000.pending",".review-app.pending.extra"]{
        let f=fixture();let path=f.path().join(name);fs::write(&path,b"\x89PNG").unwrap();let inode=fs::metadata(&path).unwrap().ino();assert!(review_profiles_capture(&f).is_err(),"{name}");assert_eq!(fs::metadata(&path).unwrap().ino(),inode);assert_eq!(fs::read(path).unwrap(),b"\x89PNG");
    }
    let f=fixture();let name=format!("review-{}",ACCOUNT.uid);review_profiles_directory(&f.path().join(&name),false);review_profiles_directory(&f.installation().join(&name),true);assert!(review_profiles_capture(&f).is_err());
}
#[test]#[ignore="isolated profiles require Root-owned exact public/private directory types"]
fn macos_review_profiles_root_refuses_links_files_modes_and_groups_without_repair(){
    for kind in 0..5{let f=fixture();prepare_review(&f,2000).unwrap();let path=f.path().join("review-2000");let backup=f.path().join("kept-review-original");
        match kind{0=>{fs::rename(&path,&backup).unwrap();symlink(&backup,&path).unwrap();},1=>{fs::rename(&path,&backup).unwrap();fs::write(&path,b"\x89PNG").unwrap();},2=>fs::set_permissions(&path,fs::Permissions::from_mode(0o775)).unwrap(),3=>{let name=std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();assert_eq!(unsafe{libc::chown(name.as_ptr(),0,REVIEW_GID)},0);},_=>fs::set_permissions(review_journal(&f,2000),fs::Permissions::from_mode(0o755)).unwrap()}
        let inode=fs::symlink_metadata(&path).unwrap().ino();assert!(review_profiles_capture(&f).is_err());assert_eq!(fs::symlink_metadata(path).unwrap().ino(),inode);
    }
}
#[test]#[ignore="isolated retained inventory refuses added removed or substituted paired profiles"]
fn macos_review_profiles_root_pins_the_complete_namespace_and_original_nodes(){
    for kind in 0..3{let f=fixture();prepare_review(&f,2000).unwrap();let inventory=review_profiles_capture(&f).unwrap();match kind{
        0=>{prepare_review(&f,2002).unwrap();},1=>{fs::rename(f.path().join("review-2000"),f.path().join("kept-review-public")).unwrap();fs::rename(review_journal(&f,2000),f.installation().join("kept-review-private")).unwrap();},_=>{fs::rename(f.path().join("review-2000"),f.path().join("kept-review-public")).unwrap();review_profiles_directory(&f.path().join("review-2000"),false);}
    }assert!(review_profiles_check(&f,&inventory).is_err());}
}
#[test]#[ignore="isolated expired original inventory lease closes the directory reader and refuses results"]
fn macos_review_profiles_root_keeps_the_original_clock_during_enumeration(){
    let f=fixture();prepare_review(&f,2000).unwrap();let source=f.source().unwrap();let calls=Cell::new(0);let before=fs::read_dir("/proc/self/fd").unwrap().count();assert!(files::review_profiles::Inventory::capture(&source.public,&source.installation,ACCOUNT.uid,&||{calls.set(calls.get()+1);if calls.get()>=4{Err(refused())}else{Ok(())}}).is_err());assert_eq!(before,fs::read_dir("/proc/self/fd").unwrap().count());source.finish().unwrap();
}
#[test]#[ignore="isolated metadata application cannot omit an inventoried user"]
fn macos_release_metadata_root_omitted_profile_refuses_before_first_receipt_move(){
    let(f,locks,mut swap,before)=release_metadata_fixture();swap.prepare_service_metadata(&||Ok(()),&||Ok(())).unwrap();swap.prepare_review_metadata(review_identity(2000),&|uid|Ok(review_identity(uid)),&||Ok(()),&||Ok(())).unwrap();assert!(release_metadata_apply_layouts(&mut swap).is_err());assert!(!f.installation().join(".release-layout-intent.original").exists());assert!(!review_journal(&f,2000).join(".release-layout-intent.original").exists());assert!(swap.prepare_job_metadata(&||Ok(()),&||Ok(())).is_err());swap.rollback(&||Ok(()),&||Ok(())).unwrap();release_binary_unchanged(&before);release_binary_close(swap,locks);
}
#[test]#[ignore="isolated automatic user preparation observes every existing UID and no caller list"]
fn macos_release_metadata_root_prepares_every_inventoried_identity(){
    let(f,locks,mut swap,before)=release_metadata_fixture();swap.prepare_service_metadata(&||Ok(()),&||Ok(())).unwrap();let observed=std::cell::RefCell::new(std::collections::BTreeSet::new());swap.prepare_all_review_metadata(&|uid|{observed.borrow_mut().insert(uid);Ok(review_identity(uid))},&||Ok(()),&||Ok(())).unwrap();assert_eq!(*observed.borrow(),[2000,2002].into_iter().collect());release_metadata_apply_layouts(&mut swap).unwrap();swap.prepare_job_metadata(&||Ok(()),&||Ok(())).unwrap();swap.apply_job_metadata(&||Ok(()),&||Ok(())).unwrap();swap.rollback(&||Ok(()),&||Ok(())).unwrap();release_binary_unchanged(&before);release_binary_close(swap,locks);assert!(f.path().join("review-2000").exists());
}
#[test]#[ignore="isolated a profile introduced after retention blocks mutation without adoption"]
fn macos_release_metadata_root_new_profile_is_not_adopted_after_retention(){
    let(f,locks,mut swap,_)=release_metadata_fixture();let public=f.path().join("review-2004");let private=f.installation().join("review-2004");review_profiles_directory(&public,false);review_profiles_directory(&private,true);let inodes=[fs::metadata(&public).unwrap().ino(),fs::metadata(&private).unwrap().ino()];assert!(swap.prepare_service_metadata(&||Ok(()),&||Ok(())).is_err());assert_eq!([fs::metadata(public).unwrap().ino(),fs::metadata(private).unwrap().ino()],inodes);assert!(!f.installation().join(".release-layout-intent.next").exists());assert!(!application_activation_clear(f.path()));assert!(swap.close().is_err());for lock in locks{files::close(lock).unwrap();}
}
