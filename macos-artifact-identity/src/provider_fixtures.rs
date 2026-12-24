//! Inventory/descriptor predicates only; fixture bytes are not Apple profiles.
use std::{fs::{self,File},io::Write,os::{fd::AsRawFd,unix::{ffi::OsStrExt,fs::{OpenOptionsExt,PermissionsExt}}},path::PathBuf,sync::atomic::{AtomicU64,Ordering}};
unsafe extern "C"{fn mlv_provider_tree_open(root:i32,fds:*mut i32)->i32;fn mlv_provider_tree_valid(root:i32,fds:*const i32)->i32;fn mlv_provider_tree_close(fds:*mut i32)->i32;fn fcntl(fd:i32,command:i32,...)->i32;}
const DIRS:[&str;8]=["Contents","Contents/MacOS","Contents/Resources","Contents/_CodeSignature","Contents/Resources/en.lproj","Contents/Resources/fr.lproj","Contents/Resources/es.lproj","Contents/Resources/pt-BR.lproj"];
const FILES:[&str;9]=["Contents/Info.plist","Contents/MacOS/milvago-network-proxy","Contents/Resources/milvago-agent-pins.json","Contents/Resources/en.lproj/InfoPlist.strings","Contents/Resources/fr.lproj/InfoPlist.strings","Contents/Resources/es.lproj/InfoPlist.strings","Contents/Resources/pt-BR.lproj/InfoPlist.strings","Contents/embedded.provisionprofile","Contents/_CodeSignature/CodeResources"];
struct Fixture(PathBuf);
struct Held{root:File,fds:[i32;17]}
impl Held{fn valid(&self)->bool{(unsafe{mlv_provider_tree_valid(self.root.as_raw_fd(),self.fds.as_ptr())})==1}}
impl Drop for Held{fn drop(&mut self){let ok=unsafe{mlv_provider_tree_close(self.fds.as_mut_ptr())};if !std::thread::panicking(){assert_eq!(ok,1);}}}
impl Fixture{
    fn new()->Self{
        static NEXT:AtomicU64=AtomicU64::new(0);let scratch=PathBuf::from(std::env::var("MILVAGO_IDENTITY_TEST_SCRATCH").unwrap());let tmp=PathBuf::from(std::env::var("TMPDIR").unwrap());assert!(scratch.is_absolute()&&scratch.file_name()==Some(std::ffi::OsStr::new("scratch"))&&tmp.starts_with(&scratch));
        let path=tmp.join(format!("provider-tree-{}-{}",std::process::id(),NEXT.fetch_add(1,Ordering::Relaxed)));fs::create_dir(&path).unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o700)).unwrap();
        for dir in DIRS{fs::create_dir(path.join(dir)).unwrap();fs::set_permissions(path.join(dir),fs::Permissions::from_mode(0o700)).unwrap();}
        let fixture=Self(path);for file in FILES{fixture.write(file);}fixture
    }
    fn write(&self,name:&str){let mut file=fs::OpenOptions::new().create_new(true).write(true).mode(0o600).open(self.0.join(name)).unwrap();file.write_all(b"bounded synthetic capture").unwrap();}
    fn open(&self)->(Held,bool){let root=File::open(&self.0).unwrap();let mut held=Held{root,fds:[-1;17]};let ok=unsafe{mlv_provider_tree_open(held.root.as_raw_fd(),held.fds.as_mut_ptr())}==1;(held,ok)}
}
impl Drop for Fixture{fn drop(&mut self){fs::remove_dir_all(&self.0).unwrap();}}
#[test]fn provider_inventory_requires_all_nine_files_and_eight_directories(){let f=Fixture::new();let(h,ok)=f.open();assert!(ok&&h.valid());assert!(h.fds.iter().all(|fd|*fd>=0));}
#[test]fn provider_inventory_refuses_missing_and_extra_entries_at_every_level(){
    for missing in DIRS{let f=Fixture::new();fs::remove_dir_all(f.0.join(missing)).unwrap();let(_,ok)=f.open();assert!(!ok);}
    for missing in FILES{let f=Fixture::new();fs::remove_file(f.0.join(missing)).unwrap();let(_,ok)=f.open();assert!(!ok);}
    for dir in std::iter::once("").chain(DIRS){let f=Fixture::new();f.write(&format!("{dir}{}extra",if dir.is_empty(){""}else{"/"}));let(_,ok)=f.open();assert!(!ok);}
}
#[test]fn provider_inventory_refuses_links_modes_empty_and_oversized_profile(){
    for case in 0..7{let f=Fixture::new();let path=f.0.join(FILES[7]);match case{
        0=>{fs::remove_file(&path).unwrap();std::os::unix::fs::symlink("Info.plist",&path).unwrap();},
        1=>{fs::remove_file(&path).unwrap();fs::hard_link(f.0.join(FILES[0]),&path).unwrap();},
        2=>fs::set_permissions(&path,fs::Permissions::from_mode(0o644)).unwrap(),
        3=>File::options().write(true).open(&path).unwrap().set_len(0).unwrap(),
        4=>File::options().write(true).open(&path).unwrap().set_len(1048577).unwrap(),
        5=>fs::set_permissions(f.0.join(DIRS[6]),fs::Permissions::from_mode(0o755)).unwrap(),
        _=>fs::set_permissions(&f.0,fs::Permissions::from_mode(0o755)).unwrap(),
    }let(_,ok)=f.open();assert!(!ok);}
}
#[test]fn provider_inventory_refuses_fifo_without_waiting_for_a_writer(){
    let f=Fixture::new();let path=f.0.join(FILES[7]);fs::remove_file(&path).unwrap();let path=std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
    #[cfg(target_os="macos")]type Mode=u16;#[cfg(not(target_os="macos"))]type Mode=u32;
    unsafe extern "C"{fn mkfifo(path:*const std::ffi::c_char,mode:Mode)->i32;}
    assert_eq!(unsafe{mkfifo(path.as_ptr(),0o600)},0);let(_,ok)=f.open();assert!(!ok);
}
#[test]fn provider_inventory_detects_a_replaced_profile_with_original_fds_held(){
    let f=Fixture::new();let(h,ok)=f.open();assert!(ok);fs::rename(f.0.join(FILES[7]),f.0.join("old-profile")).unwrap();f.write(FILES[7]);fs::remove_file(f.0.join("old-profile")).unwrap();assert!(!h.valid());
}
#[test]fn provider_partial_open_and_close_release_every_retained_descriptor(){
    let f=Fixture::new();fs::remove_file(f.0.join(FILES[7])).unwrap();let(mut h,ok)=f.open();assert!(!ok);let opened=h.fds;assert!(opened.iter().any(|fd|*fd>=0));assert_eq!(unsafe{mlv_provider_tree_close(h.fds.as_mut_ptr())},1);assert!(h.fds.iter().all(|fd|*fd<0));for fd in opened.into_iter().filter(|fd|*fd>=0){assert_eq!(unsafe{fcntl(fd,1)},-1);}
}
#[cfg(not(target_os="macos"))]
#[test]fn provider_close_error_still_consumes_all_owned_descriptors_once(){
    let f=Fixture::new();let(mut h,ok)=f.open();assert!(ok);let opened=h.fds;let mut counts=[0u32;17];
    unsafe extern "C"{fn mlv_provider_tree_close_after_effect(fds:*mut i32,counts:*mut u32)->i32;}
    assert_eq!(unsafe{mlv_provider_tree_close_after_effect(h.fds.as_mut_ptr(),counts.as_mut_ptr())},0);
    assert_eq!(counts,[1;17]);assert!(h.fds.iter().all(|fd|*fd<0));for fd in opened{assert_eq!(unsafe{fcntl(fd,1)},-1);}
}

unsafe extern "C"{fn mlv_provider_unsigned_tree_open(root:i32,fds:*mut i32)->i32;fn mlv_provider_unsigned_tree_valid(root:i32,fds:*const i32)->i32;}
impl Fixture{
    fn unsigned()->Self{let f=Self::new();fs::remove_file(f.0.join(FILES[8])).unwrap();fs::remove_dir(f.0.join(DIRS[3])).unwrap();f}
    fn open_unsigned(&self)->(Held,bool){let root=File::open(&self.0).unwrap();let mut h=Held{root,fds:[-1;17]};let ok=unsafe{mlv_provider_unsigned_tree_open(h.root.as_raw_fd(),h.fds.as_mut_ptr())}==1;(h,ok)}
}
impl Held{fn valid_unsigned(&self)->bool{unsafe{mlv_provider_unsigned_tree_valid(self.root.as_raw_fd(),self.fds.as_ptr())==1}}}
#[test]fn provider_unsigned_inventory_requires_eight_payloads_and_no_signature_tree(){
    let f=Fixture::unsigned();let(h,ok)=f.open_unsigned();assert!(ok&&h.valid_unsigned());assert!(!h.valid());assert_eq!(h.fds.iter().filter(|fd|**fd>=0).count(),15);assert_eq!(h.fds[3],-1);assert_eq!(h.fds[16],-1);
    let signed=Fixture::new();let(_,ok)=signed.open_unsigned();assert!(!ok);
}
#[test]fn provider_unsigned_inventory_refuses_each_missing_or_extra_entry(){
    for missing in DIRS.into_iter().filter(|p|*p!=DIRS[3]){let f=Fixture::unsigned();fs::remove_dir_all(f.0.join(missing)).unwrap();let(_,ok)=f.open_unsigned();assert!(!ok);}
    for missing in FILES.into_iter().filter(|p|*p!=FILES[8]){let f=Fixture::unsigned();fs::remove_file(f.0.join(missing)).unwrap();let(_,ok)=f.open_unsigned();assert!(!ok);}
    for dir in std::iter::once("").chain(DIRS.into_iter().filter(|p|*p!=DIRS[3])){let f=Fixture::unsigned();f.write(&format!("{dir}{}extra",if dir.is_empty(){""}else{"/"}));let(_,ok)=f.open_unsigned();assert!(!ok);}
    let f=Fixture::unsigned();fs::create_dir(f.0.join(DIRS[3])).unwrap();fs::set_permissions(f.0.join(DIRS[3]),fs::Permissions::from_mode(0o700)).unwrap();let(_,ok)=f.open_unsigned();assert!(!ok);
}
#[test]fn provider_unsigned_inventory_detects_profile_replacement_with_original_fds_held(){
    let f=Fixture::unsigned();let(h,ok)=f.open_unsigned();assert!(ok&&h.valid_unsigned());fs::rename(f.0.join(FILES[7]),f.0.join("old-profile")).unwrap();f.write(FILES[7]);fs::remove_file(f.0.join("old-profile")).unwrap();assert!(!h.valid_unsigned());
}
#[test]fn provider_unsigned_partial_open_consumes_only_retained_descriptors(){
    let f=Fixture::unsigned();fs::remove_file(f.0.join(FILES[7])).unwrap();let(mut h,ok)=f.open_unsigned();assert!(!ok);let opened=h.fds;assert_eq!(opened[3],-1);assert_eq!(opened[16],-1);assert!(opened.iter().any(|fd|*fd>=0));assert_eq!(unsafe{mlv_provider_tree_close(h.fds.as_mut_ptr())},1);assert!(h.fds.iter().all(|fd|*fd<0));for fd in opened.into_iter().filter(|fd|*fd>=0){assert_eq!(unsafe{fcntl(fd,1)},-1);}
}
