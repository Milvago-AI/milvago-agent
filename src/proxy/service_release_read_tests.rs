use super::*;
use std::{fs,os::unix::fs::{PermissionsExt,symlink}};
fn put(root:&std::path::Path,name:&str,bytes:&[u8]){
    fs::write(root.join(name),bytes).unwrap();fs::set_permissions(root.join(name),fs::Permissions::from_mode(0o644)).unwrap();
}
fn fixture()->tempfile::TempDir{
    assert_eq!(unsafe{libc::getuid()},0);
    let root=tempfile::tempdir().unwrap();fs::set_permissions(root.path(),fs::Permissions::from_mode(0o755)).unwrap();
    put(root.path(),"runtime.json",&serde_json::to_vec(&serde_json::json!({"schema":2,"edition":crate::extension_update::EDITION,
        "release":env!("CARGO_PKG_VERSION"),"service_uid":1000,"team_id":"AAAAAAAAAA","agent":{"cdhashes":["44".repeat(20)]},
        "helpers":{"verifier":{"cdhashes":["11".repeat(20)]},"review":{"cdhashes":["22".repeat(20)]},"flow":{"cdhashes":["33".repeat(20)]}}})).unwrap());
    put(root.path(),MARKERS[3],&serde_json::to_vec(&Fence{schema:1,operation:uuid::Uuid::new_v4(),intent:[1;32],previous:[2;32],current:[3;32]}).unwrap());root
}
fn directory(root:&tempfile::TempDir)->Directory{Directory::open(root.path(),0,false).unwrap()}
fn put_fence(root:&std::path::Path,value:serde_json::Value){put(root,MARKERS[3],&serde_json::to_vec(&serde_json::from_value::<Fence>(value).unwrap()).unwrap());}
#[test]#[ignore="isolated Root-owned administrative read fixtures"]
fn release_read_snapshot_binds_all_current_objects_without_writing(){
    let root=fixture();for name in &MARKERS[..3]{put(root.path(),name,b"retirement data");}
    let before:Vec<_>=std::iter::once("runtime.json").chain(MARKERS).map(|name|{
        let path=root.path().join(name);(name,fs::metadata(&path).unwrap().ino(),fs::read(path).unwrap())
    }).collect();
    let base=directory(&root);let snapshot=Snapshot::capture(&base).unwrap();snapshot.check(&base).unwrap();assert_ne!(snapshot.commitment().unwrap(),[0;32]);
    for(name,inode,bytes)in before{let path=root.path().join(name);assert_eq!(fs::metadata(&path).unwrap().ino(),inode);assert_eq!(fs::read(path).unwrap(),bytes);}
    assert!(snapshot.inspect_prepared(&base,1000,1001).is_err());base.close().unwrap();
}
#[test]#[ignore="isolated Root-owned administrative read fixtures"]
fn release_read_snapshot_requires_exact_canonical_mutation_fence(){
    for case in 0..10{
        let root=fixture();let base=directory(&root);let path=root.path().join(MARKERS[3]);
        let mut value:serde_json::Value=serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        match case{
            0=>{fs::remove_file(path).unwrap();},1=>put(root.path(),MARKERS[3],b"\x89PNG\r\n"),
            2=>{value["schema"]=2.into();put_fence(root.path(),value);},
            3=>{value["operation"]=uuid::Uuid::nil().to_string().into();put_fence(root.path(),value);},
            4=>{value["operation"]=uuid::Uuid::max().to_string().into();put_fence(root.path(),value);},
            5=>{value["intent"]=serde_json::to_value([0u8;32]).unwrap();put_fence(root.path(),value);},
            6=>{value["current"]=value["previous"].clone();put_fence(root.path(),value);},
            7=>{value["extra"]=true.into();put(root.path(),MARKERS[3],&serde_json::to_vec(&value).unwrap());},
            8=>{let mut bytes=fs::read(&path).unwrap();bytes.push(b' ');put(root.path(),MARKERS[3],&bytes);},
            _=>put(root.path(),MARKERS[3],&vec![b'a';4097]),
        }
        assert!(Snapshot::capture(&base).is_err(),"case {case}");base.close().unwrap();
    }
}
#[test]#[ignore="isolated Root-owned administrative read fixtures"]
fn release_read_snapshot_rejects_equal_content_replacement_and_in_place_changes(){
    for name in ["runtime.json",MARKERS[0],MARKERS[3]]{for replace in [false,true]{
        let root=fixture();if name==MARKERS[0]{put(root.path(),name,b"retirement data");}
        let base=directory(&root);let snapshot=Snapshot::capture(&base).unwrap();let path=root.path().join(name);let bytes=fs::read(&path).unwrap();
        if replace{fs::rename(&path,root.path().join("original")).unwrap();put(root.path(),name,&bytes);}
        else{let mut changed=bytes;changed.push(b' ');put(root.path(),name,&changed);}
        assert!(snapshot.check(&base).is_err(),"{name}/{replace}");base.close().unwrap();
    }}
}
#[test]#[ignore="isolated Root-owned administrative read fixtures"]
fn release_read_snapshot_rejects_added_removed_or_redirected_markers(){
    for name in &MARKERS[..3]{for case in 0..3{
        let root=fixture();if case==1{put(root.path(),name,b"retirement data");}
        let base=directory(&root);let snapshot=Snapshot::capture(&base).unwrap();
        match case{0=>put(root.path(),name,b"new retirement"),1=>fs::remove_file(root.path().join(name)).unwrap(),_=>symlink("absent",root.path().join(name)).unwrap()}
        assert!(snapshot.check(&base).is_err());base.close().unwrap();
    }}
}
#[test]#[ignore="isolated Root-owned administrative read fixtures"]
fn release_read_snapshot_refuses_untrusted_file_nodes_and_permissions(){
    for name in ["runtime.json",MARKERS[0],MARKERS[3]]{for case in 0..7{
        let root=fixture();if name==MARKERS[0]{put(root.path(),name,b"retirement data");}
        let path=root.path().join(name);let bytes=fs::read(&path).unwrap();fs::remove_file(&path).unwrap();
        match case{
            0=>symlink("absent",&path).unwrap(),1=>fs::create_dir(&path).unwrap(),
            2=>{let value=std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();assert_eq!(unsafe{libc::mkfifo(value.as_ptr(),0o644)},0);},
            3=>{put(root.path(),name,&bytes);fs::hard_link(&path,root.path().join("other-link")).unwrap();},
            4=>{put(root.path(),name,&bytes);fs::set_permissions(&path,fs::Permissions::from_mode(0o666)).unwrap();},
            5=>{put(root.path(),name,&bytes);fs::set_permissions(&path,fs::Permissions::from_mode(0o600)).unwrap();},
            _=>{put(root.path(),name,&bytes);let value=std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();assert_eq!(unsafe{libc::chown(value.as_ptr(),0,1001)},0);},
        }
        let base=directory(&root);assert!(Snapshot::capture(&base).is_err(),"{name}/{case}");base.close().unwrap();
    }}
}
#[test]#[ignore="isolated Root-owned administrative read fixtures"]
fn release_read_snapshot_keeps_compiler_release_and_directory_identity_checks(){
    let root=fixture();let base=directory(&root);let snapshot=Snapshot::capture(&base).unwrap();
    let other=fixture();let other_base=directory(&other);assert!(snapshot.check(&other_base).is_err());other_base.close().unwrap();
    let path=root.path().join("runtime.json");let mut value:serde_json::Value=serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    value["release"]="0.0.0".into();put(root.path(),"runtime.json",&serde_json::to_vec(&value).unwrap());assert!(Snapshot::capture(&base).is_err());base.close().unwrap();
}
