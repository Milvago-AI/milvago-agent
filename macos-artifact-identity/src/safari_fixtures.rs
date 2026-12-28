use crate::{SAFARI_RESOURCES,SAFARI_RESOURCE_COUNT};
const NODES:usize=7+SAFARI_RESOURCE_COUNT;
const SEAL:usize=NODES-1;
use std::{fs::{self,File,OpenOptions},os::{fd::AsRawFd,unix::fs::{PermissionsExt,OpenOptionsExt,symlink}},path::PathBuf,sync::atomic::{AtomicU64,Ordering}};
unsafe extern "C"{fn mlv_safari_tree_open(root:i32,fds:*mut i32)->i32;fn mlv_safari_tree_valid(root:i32,fds:*const i32)->i32;fn mlv_safari_tree_close(fds:*mut i32)->i32;fn fcntl(fd:i32,command:i32,...)->i32;}
const DIRS:[&str;4]=["Contents","Contents/MacOS","Contents/Resources","Contents/_CodeSignature"];
struct Held{root:File,fds:[i32;NODES]}
impl Held{fn valid(&self)->bool{unsafe{mlv_safari_tree_valid(self.root.as_raw_fd(),self.fds.as_ptr())==1}}}
impl Drop for Held{fn drop(&mut self){let ok=unsafe{mlv_safari_tree_close(self.fds.as_mut_ptr())};if !std::thread::panicking(){assert_eq!(ok,1);}}}
struct Fixture(PathBuf);
impl Fixture{
    fn new()->Self{
        static NEXT:AtomicU64=AtomicU64::new(0);let scratch=PathBuf::from(std::env::var("MILVAGO_IDENTITY_TEST_SCRATCH").unwrap());let tmp=PathBuf::from(std::env::var("TMPDIR").unwrap());assert!(scratch.is_absolute()&&scratch.file_name()==Some(std::ffi::OsStr::new("scratch"))&&tmp.starts_with(scratch));
        let path=tmp.join(format!("safari-tree-{}-{}",std::process::id(),NEXT.fetch_add(1,Ordering::Relaxed)));fs::create_dir(&path).unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o700)).unwrap();
        let f=Self(path);for directory in DIRS{let p=f.0.join(directory);fs::create_dir(&p).unwrap();fs::set_permissions(p,fs::Permissions::from_mode(0o700)).unwrap();}
        for file in f.files(){let p=f.0.join(file);OpenOptions::new().write(true).create_new(true).mode(0o600).open(&p).unwrap();fs::write(p,b"fixture").unwrap();}f
    }
    fn files(&self)->Vec<String>{let mut files=vec!["Contents/Info.plist".into(),"Contents/MacOS/milvago-safari-extension".into()];files.extend(SAFARI_RESOURCES.iter().map(|n|format!("Contents/Resources/{n}")));files.push("Contents/_CodeSignature/CodeResources".into());files}
    fn open(&self)->(Held,bool){let root=File::open(&self.0).unwrap();let mut h=Held{root,fds:[-1;NODES]};let ok=unsafe{mlv_safari_tree_open(h.root.as_raw_fd(),h.fds.as_mut_ptr())==1};(h,ok)}
}
impl Drop for Fixture{fn drop(&mut self){fs::remove_dir_all(&self.0).unwrap();}}
#[test]fn safari_inventory_requires_every_index_including_high_bits(){let f=Fixture::new();let(h,ok)=f.open();assert!(ok&&h.valid());assert!(h.fds.iter().all(|fd|*fd>=0));for index in [SEAL-3,SEAL-2,SEAL]{assert!(h.fds[index]>=0);}}
#[test]fn safari_inventory_refuses_each_missing_payload_and_extra_entries(){
    let f=Fixture::new();for name in f.files(){let path=f.0.join(name);let original=fs::read(&path).unwrap();fs::remove_file(&path).unwrap();let(_,ok)=f.open();assert!(!ok);OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path).unwrap();fs::write(path,original).unwrap();}
    for directory in std::iter::once("").chain(DIRS){let path=f.0.join(directory).join("extra");fs::write(&path,b"foreign").unwrap();let(_,ok)=f.open();assert!(!ok);fs::remove_file(path).unwrap();}
    let(h,ok)=f.open();assert!(ok&&h.valid());
}
#[test]fn safari_inventory_refuses_each_missing_directory_without_accepting_a_partial_tree(){for directory in DIRS{let f=Fixture::new();fs::remove_dir_all(f.0.join(directory)).unwrap();let(_,ok)=f.open();assert!(!ok);}}
#[test]fn safari_inventory_refuses_symlinks_hardlinks_and_wrong_modes(){
    for kind in 0..4{let f=Fixture::new();let path=f.0.join("Contents/Resources/Inter-OFL.txt");match kind{
        0=>{fs::remove_file(&path).unwrap();symlink("Inter-latin.woff2",&path).unwrap();},
        1=>{fs::remove_file(&path).unwrap();fs::hard_link(f.0.join("Contents/Resources/Inter-latin.woff2"),&path).unwrap();},2=>fs::set_permissions(&path,fs::Permissions::from_mode(0o644)).unwrap(),_=>fs::set_permissions(f.0.join("Contents/Resources"),fs::Permissions::from_mode(0o755)).unwrap(),
    }let(_,ok)=f.open();assert!(!ok);}
}
#[test]fn safari_inventory_refuses_fifo_empty_and_unbounded_payloads(){
    use std::ffi::CString;
    #[cfg(target_os="macos")]type Mode=u16;
    #[cfg(not(target_os="macos"))]type Mode=u32;
    unsafe extern "C"{fn mkfifo(path:*const std::ffi::c_char,mode:Mode)->i32;}
    for kind in 0..3{let f=Fixture::new();let path=f.0.join("Contents/Resources/Inter-OFL.txt");if kind==0{fs::remove_file(&path).unwrap();let name=CString::new(path.as_os_str().as_encoded_bytes()).unwrap();assert_eq!(unsafe{mkfifo(name.as_ptr(),0o600)},0);}else{OpenOptions::new().write(true).open(&path).unwrap().set_len(if kind==1{0}else{2097153}).unwrap();}let(_,ok)=f.open();assert!(!ok);}
}
#[test]fn safari_inventory_detects_replacements_with_original_fds_retained(){for index in [NODES-8,NODES-7,NODES-5]{let f=Fixture::new();let(h,ok)=f.open();assert!(ok&&h.valid());let path=f.0.join(&f.files()[index]);fs::remove_file(&path).unwrap();OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path).unwrap();fs::write(&path,b"fixture").unwrap();assert!(!h.valid());}}
#[test]fn safari_partial_open_consumes_only_retained_descriptors_once(){
    let f=Fixture::new();fs::remove_file(f.0.join("Contents/_CodeSignature/CodeResources")).unwrap();let(mut h,ok)=f.open();assert!(!ok);let opened=h.fds;assert!(opened.iter().any(|fd|*fd>=0));assert_eq!(unsafe{mlv_safari_tree_close(h.fds.as_mut_ptr())},1);assert!(h.fds.iter().all(|fd|*fd<0));for fd in opened.into_iter().filter(|fd|*fd>=0){assert_eq!(unsafe{fcntl(fd,1)},-1);}
}
#[cfg(not(target_os="macos"))]
#[test]fn safari_close_error_consumes_all_retained_descriptors_once(){
    let f=Fixture::new();let(mut h,ok)=f.open();assert!(ok&&h.valid());let mut counts=[0u32;NODES];unsafe extern "C"{fn mlv_safari_tree_close_after_effect(fds:*mut i32,counts:*mut u32)->i32;}
    assert_eq!(unsafe{mlv_safari_tree_close_after_effect(h.fds.as_mut_ptr(),counts.as_mut_ptr())},0);assert!(counts.iter().all(|n|*n==1)&&h.fds.iter().all(|fd|*fd<0));
}

unsafe extern "C"{fn mlv_safari_unsigned_tree_open(root:i32,fds:*mut i32)->i32;fn mlv_safari_unsigned_tree_valid(root:i32,fds:*const i32)->i32;}
impl Fixture{
    fn unsigned()->Self{let f=Self::new();fs::remove_file(f.0.join("Contents/_CodeSignature/CodeResources")).unwrap();fs::remove_dir(f.0.join("Contents/_CodeSignature")).unwrap();f}
    fn open_unsigned(&self)->(Held,bool){let root=File::open(&self.0).unwrap();let mut h=Held{root,fds:[-1;NODES]};let ok=unsafe{mlv_safari_unsigned_tree_open(h.root.as_raw_fd(),h.fds.as_mut_ptr())==1};(h,ok)}
}
impl Held{fn valid_unsigned(&self)->bool{unsafe{mlv_safari_unsigned_tree_valid(self.root.as_raw_fd(),self.fds.as_ptr())==1}}}
#[test]fn safari_unsigned_inventory_retains_every_payload_and_only_three_directories(){let f=Fixture::unsigned();let(h,ok)=f.open_unsigned();assert!(ok&&h.valid_unsigned());assert_eq!(h.fds.iter().filter(|fd|**fd>=0).count(),NODES-2);assert_eq!((h.fds[3],h.fds[SEAL]),(-1,-1));assert!(h.fds[SEAL-3]>=0&&h.fds[SEAL-2]>=0);assert!(!h.valid());}
#[test]fn safari_unsigned_inventory_refuses_missing_payloads_signature_trees_and_extras(){
    let f=Fixture::unsigned();for name in f.files().into_iter().take(2+SAFARI_RESOURCE_COUNT){let path=f.0.join(name);let raw=fs::read(&path).unwrap();fs::remove_file(&path).unwrap();let(_,ok)=f.open_unsigned();assert!(!ok);OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path).unwrap();fs::write(path,raw).unwrap();}
    for directory in ["","Contents","Contents/MacOS","Contents/Resources"]{let path=f.0.join(directory).join("extra");fs::write(&path,b"foreign").unwrap();let(_,ok)=f.open_unsigned();assert!(!ok);fs::remove_file(path).unwrap();}
    fs::create_dir(f.0.join("Contents/_CodeSignature")).unwrap();fs::set_permissions(f.0.join("Contents/_CodeSignature"),fs::Permissions::from_mode(0o700)).unwrap();let(_,ok)=f.open_unsigned();assert!(!ok);
    let signed=Fixture::new();let(_,ok)=signed.open_unsigned();assert!(!ok);
}
#[test]fn safari_unsigned_inventory_detects_high_index_resource_replacement(){for index in [NODES-8,NODES-7]{let f=Fixture::unsigned();let(h,ok)=f.open_unsigned();assert!(ok&&h.valid_unsigned());let path=f.0.join(&f.files()[index]);fs::remove_file(&path).unwrap();OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path).unwrap();fs::write(path,b"fixture").unwrap();assert!(!h.valid_unsigned());}}
#[test]fn safari_unsigned_partial_open_consumes_only_owned_handles(){let f=Fixture::unsigned();fs::remove_file(f.0.join("Contents/Resources/Inter-OFL.txt")).unwrap();let(mut h,ok)=f.open_unsigned();assert!(!ok);let opened=h.fds;assert_eq!((opened[3],opened[SEAL]),(-1,-1));assert_eq!(unsafe{mlv_safari_tree_close(h.fds.as_mut_ptr())},1);assert!(h.fds.iter().all(|fd|*fd<0));for fd in opened.into_iter().filter(|fd|*fd>=0){assert_eq!(unsafe{fcntl(fd,1)},-1);}}
