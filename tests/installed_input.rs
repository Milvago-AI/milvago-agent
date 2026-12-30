#![cfg(unix)]
    use milvago_browser_agent::installed_input::RootDocument;
    use std::path::{Path,PathBuf};
    const MAX_DOCUMENT:usize=65_536;use std::{fs,os::unix::fs::{MetadataExt,PermissionsExt,symlink}};
    // RootDocument checks the metadata of every ancestor around each ACL read.
    // Creating or dropping a sibling directory changes the shared TMPDIR.
    struct Fixture {
        root: tempfile::TempDir,
        // Fields drop in declaration order. Keep the guard through cleanup.
        _guard: std::sync::MutexGuard<'static, ()>,
    }
    impl Fixture {
        fn path(&self) -> &Path { self.root.path() }
    }
    fn fixture() -> (Fixture, PathBuf) {
        static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let guard = LOCK.lock().unwrap();
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("document");
        fs::write(&path, b"first").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        (Fixture { root, _guard: guard }, path)
    }
    fn administrator(path:&Path)->bool{fs::metadata(path).unwrap().uid()==0}
    #[test]fn installed_input_limits_paths_and_unprivileged_documents_are_refused(){
        let(_root,path)=fixture();
        for limit in[0,MAX_DOCUMENT+1,usize::MAX]{assert!(RootDocument::read(&path,limit).is_err());}
        for p in[Path::new("relative"),Path::new("/../invalid"),Path::new("/")]{assert!(RootDocument::read(p,10).is_err());}
        if !administrator(&path){assert!(RootDocument::read(&path,10).is_err());}
    }
    #[test]fn installed_input_retains_original_bytes_and_requires_same_object(){
        let(root,path)=fixture();let first=RootDocument::read(&path,10);
        if !administrator(&path){assert!(first.is_err());return;}
        let first=first.unwrap();assert_eq!(first.bytes(),b"first");assert!(first.check().is_ok());
        let replacement=root.path().join("replacement");fs::write(&replacement,b"first").unwrap();fs::set_permissions(&replacement,fs::Permissions::from_mode(0o600)).unwrap();fs::rename(replacement,&path).unwrap();
        let next=RootDocument::read(&path,10).unwrap();assert!(!first.same(&next));assert!(first.check().is_err());assert_eq!(first.bytes(),b"first");
    }
    #[test]fn installed_input_never_admits_redirected_linked_or_writable_input(){
        let(root,path)=fixture();let alias=root.path().join("alias");symlink(&path,&alias).unwrap();assert!(RootDocument::read(&alias,10).is_err());
        fs::hard_link(&path,root.path().join("hardlink")).unwrap();assert!(RootDocument::read(&path,10).is_err());fs::remove_file(root.path().join("hardlink")).unwrap();
        fs::set_permissions(&path,fs::Permissions::from_mode(0o666)).unwrap();assert!(RootDocument::read(&path,10).is_err());
        fs::set_permissions(&path,fs::Permissions::from_mode(0o600)).unwrap();fs::set_permissions(root.path(),fs::Permissions::from_mode(0o777)).unwrap();assert!(RootDocument::read(&path,10).is_err());
    }
    #[test]fn installed_input_bounds_actual_payload_and_checks_content_mutation(){
        let(_root,path)=fixture();assert!(RootDocument::read(&path,4).is_err());let original=RootDocument::read(&path,5);
        if !administrator(&path){assert!(original.is_err());return;}
        let original=original.unwrap();fs::write(&path,b"other").unwrap();assert!(original.check().is_err());assert_eq!(original.bytes(),b"first");
        fs::write(&path,vec![b'x';MAX_DOCUMENT+1]).unwrap();assert!(RootDocument::read(&path,MAX_DOCUMENT).is_err());
    }
    #[test]fn installed_input_failed_observation_never_replaces_the_held_snapshot(){
        let(root,path)=fixture();let original=RootDocument::read(&path,10);
        if !administrator(&path){assert!(original.is_err());return;}
        let original=original.unwrap();fs::rename(&path,root.path().join("retired")).unwrap();assert!(original.check().is_err());assert_eq!(original.bytes(),b"first");assert!(!path.exists());
        symlink(root.path().join("retired"),&path).unwrap();assert!(original.check().is_err());assert!(fs::symlink_metadata(&path).unwrap().file_type().is_symlink());
    }
    #[test]fn installed_input_sealed_observation_keeps_object_and_payload_binding(){
        let(_root,path)=fixture();let document=RootDocument::read(&path,10);
        if !administrator(&path){assert!(document.is_err());return;}
        let snapshot=document.unwrap().seal();assert!(snapshot.check().is_ok());assert!(snapshot.same(&RootDocument::read(&path,10).unwrap().seal()));
        fs::write(&path,b"other").unwrap();assert!(!snapshot.same(&RootDocument::read(&path,10).unwrap().seal()));assert!(snapshot.check().is_err());
    }
