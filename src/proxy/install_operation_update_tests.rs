use super::*;
use std::{fs,os::unix::fs::{PermissionsExt,symlink},path::PathBuf};
const NAME:&str="milvago-browser-agent";
struct Fixture{_temp:tempfile::TempDir,root:PathBuf}
impl Fixture{
    fn new()->Self{
        assert_eq!(unsafe{libc::getuid()},0);
        let scratch=std::env::var_os("MILVAGO_IDENTITY_TEST_SCRATCH").expect("bounded Root fixture scratch required");
        let temp=tempfile::Builder::new().prefix("update-supervisor-").tempdir_in(scratch).unwrap();
        let root=temp.path().join("public");fs::create_dir(&root).unwrap();fs::set_permissions(&root,fs::Permissions::from_mode(0o755)).unwrap();
        let value=Self{_temp:temp,root};value.new_bin(b"original signed-code stand-in");value
    }
    fn new_bin(&self,bytes:&[u8]){
        let bin=self.root.join("bin");fs::create_dir(&bin).unwrap();fs::set_permissions(&bin,fs::Permissions::from_mode(0o755)).unwrap();
        let path=bin.join(NAME);fs::write(&path,bytes).unwrap();fs::set_permissions(path,fs::Permissions::from_mode(0o755)).unwrap();
    }
    fn capture(&self)->Guard{Guard::capture_at(&self.root,&self.root.join("bin").join(NAME),NAME).unwrap()}
    fn archive(&self){fs::rename(self.root.join("bin"),self.root.join(ARCHIVE)).unwrap();}
}
fn closed(guard:Guard,success:bool){
    let fds=[guard.root.as_raw_fd(),guard.bin.as_raw_fd(),guard.file.as_raw_fd()];
    assert_eq!(guard.close().is_ok(),success);
    for fd in fds{assert_eq!(unsafe{libc::fcntl(fd,libc::F_GETFD)},-1);assert_eq!(std::io::Error::last_os_error().raw_os_error(),Some(libc::EBADF));}
}
#[test]fn macos_update_supervisor_root_preserves_full_file_stamp_across_directory_move_and_restore(){
    for restore in [false,true]{
        let f=Fixture::new();let guard=f.capture();let before=guard.expected;
        guard.check().unwrap();f.archive();assert_eq!(stamp(&guard.file.metadata().unwrap()),before);guard.check().unwrap();
        f.new_bin(b"new code, independently authenticated by the worker");guard.check().unwrap();
        if restore{fs::rename(f.root.join("bin"),f.root.join(".release-bin.next")).unwrap();fs::rename(f.root.join(ARCHIVE),f.root.join("bin")).unwrap();guard.check().unwrap();}
        closed(guard,true);
    }
}
#[test]fn macos_update_supervisor_root_refuses_file_substitution_modification_links_and_modes(){
    for mode in 0..5{
        let f=Fixture::new();let guard=f.capture();let path=f.root.join("bin").join(NAME);
        match mode{
            0=>{let old=fs::read(&path).unwrap();fs::remove_file(&path).unwrap();fs::write(&path,old).unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o755)).unwrap();},
            1=>fs::write(&path,b"changed code").unwrap(),
            2=>fs::hard_link(&path,f.root.join("foreign-link")).unwrap(),
            3=>fs::set_permissions(&path,fs::Permissions::from_mode(0o777)).unwrap(),
            _=>{fs::rename(&path,f.root.join("other")).unwrap();symlink(f.root.join("other"),&path).unwrap();},
        }
        assert!(guard.check().is_err());closed(guard,false);
    }
}
#[test]fn macos_update_supervisor_root_refuses_wrong_archive_and_unprotected_successor_directory(){
    for mode in 0..4{
        let f=Fixture::new();let guard=f.capture();
        match mode{
            0=>fs::rename(f.root.join("bin"),f.root.join("foreign-role")).unwrap(),
            1=>{fs::create_dir(f.root.join(ARCHIVE)).unwrap();fs::set_permissions(f.root.join(ARCHIVE),fs::Permissions::from_mode(0o755)).unwrap();},
            2=>{f.archive();symlink(ARCHIVE,f.root.join("bin")).unwrap();},
            _=>{f.archive();f.new_bin(b"new");fs::set_permissions(f.root.join("bin"),fs::Permissions::from_mode(0o777)).unwrap();},
        }
        assert!(guard.check().is_err());closed(guard,false);
    }
}
#[test]fn macos_update_supervisor_root_refuses_replaced_ancestry_and_never_reopens_after_failure(){
    let f=Fixture::new();let guard=f.capture();let moved=f._temp.path().join("old-public");
    fs::rename(&f.root,&moved).unwrap();fs::create_dir(&f.root).unwrap();fs::set_permissions(&f.root,fs::Permissions::from_mode(0o755)).unwrap();f.new_bin(b"same path different objects");
    assert!(guard.check().is_err());fs::remove_dir_all(&f.root).unwrap();fs::rename(&moved,&f.root).unwrap();
    assert!(guard.check().is_err());closed(guard,false);
}
#[test]fn macos_update_supervisor_root_rejects_preexisting_archives_and_noncanonical_entry(){
    for mode in 0..4{
        let f=Fixture::new();let archive=f.root.join(ARCHIVE);
        match mode{0=>fs::create_dir(&archive).unwrap(),1=>fs::write(&archive,b"foreign").unwrap(),2=>symlink("missing",&archive).unwrap(),_=>{let name=CString::new(archive.as_os_str().as_encoded_bytes()).unwrap();assert_eq!(unsafe{libc::mkfifo(name.as_ptr(),0o600)},0);}}
        assert!(Guard::capture_at(&f.root,&f.root.join("bin").join(NAME),NAME).is_err());
    }
    let f=Fixture::new();for path in [f.root.join(ARCHIVE).join(NAME),f.root.join("bin/other"),PathBuf::from("bin").join(NAME)]{assert!(Guard::capture_at(&f.root,&path,NAME).is_err());}
}

#[test]
fn macos_update_supervisor_root_routes_only_a_complete_pinned_pair_to_inspection() {
    let f = Fixture::new();
    let route = || Guard::route_at(&f.root, &f.root.join("bin").join(NAME), NAME, true);
    let normal = route().unwrap();
    assert!(!normal.inspecting());
    normal.check_launch().unwrap();
    f.archive();
    assert!(normal.check_launch().is_err());
    closed(normal, false);
    assert!(route().is_err());
    f.new_bin(b"successor");
    let inspection = route().unwrap();
    assert!(inspection.inspecting());
    inspection.check_launch().unwrap();
    let archive = f.root.join(ARCHIVE);
    let previous = f.root.join("previous");
    fs::rename(&archive, &previous).unwrap();
    assert!(inspection.check().is_err());
    fs::rename(previous, archive).unwrap();
    closed(inspection, false);
}
#[test]
fn macos_update_supervisor_root_inspection_preserves_both_roles() {
    for change in 0..5 {
        let f = Fixture::new();
        f.archive();
        f.new_bin(b"successor");
        let route = || Guard::route_at(&f.root, &f.root.join("bin").join(NAME), NAME, true);
        let guard = route().unwrap();
        let archived = f.root.join(ARCHIVE).join(NAME);
        match change {
            0 => fs::write(&archived, b"modified").unwrap(),
            1 => fs::write(f.root.join("bin").join(NAME), b"modified").unwrap(),
            2 => fs::hard_link(&archived, f.root.join("extra")).unwrap(),
            3 => {
                fs::remove_file(&archived).unwrap();
                symlink(f.root.join("bin").join(NAME), &archived).unwrap();
            }
            _ => {
                let archive = guard.archive.as_ref().unwrap();
                let fds = [archive.agent.as_raw_fd(), archive.directory.as_raw_fd()];
                closed(guard, true);
                for fd in fds { assert_eq!(unsafe { libc::fcntl(fd, libc::F_GETFD) }, -1); }
                continue;
            }
        }
        assert!(guard.check().is_err());
        closed(guard, false);
        if change >= 2 { assert!(route().is_err()); }
    }
}
