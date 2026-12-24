use super::*;
use std::{fs,path::{Path,PathBuf},os::unix::fs::{PermissionsExt,MetadataExt,symlink}};
use rcgen::{CertificateParams,KeyPair,IsCa,BasicConstraints,KeyUsagePurpose};
use base64::{Engine as _,engine::general_purpose::STANDARD};
struct Fixture{base:tempfile::TempDir,prepared:issuer::Prepared,uid:u32}
impl Fixture{
    fn new()->Self{
        let uid=unsafe{libc::geteuid()};assert_ne!(uid,0);let base=tempfile::tempdir().unwrap();fs::set_permissions(base.path(),fs::Permissions::from_mode(0o700)).unwrap();
        let mut ca=CertificateParams::new(Vec::<String>::new()).unwrap();ca.is_ca=IsCa::Ca(BasicConstraints::Constrained(0));ca.key_usages=vec![KeyUsagePurpose::KeyCertSign];
        let root=ca.self_signed(&KeyPair::generate().unwrap()).unwrap();
        let request=serde_json::json!({"schema":1,"edition":crate::extension_update::EDITION,"release":env!("CARGO_PKG_VERSION"),"installation":"11".repeat(32),"roots":[STANDARD.encode(root.der())]});
        let roots=issuer::Upstreams::from_request(&serde_json::to_vec(&request).unwrap(),&"11".repeat(32)).unwrap();
        let prepared=issuer::prepare(&["a.example.com".into()],&roots,&"11".repeat(32),uid,milvago_browser_agent::Timestamp::now()).unwrap();
        let f=Self{base,prepared,uid};for(path,mode)in [(f.generation(),0o755),(f.certificates(),0o755),(f.keys(),0o700)]{fs::create_dir(&path).unwrap();fs::set_permissions(path,fs::Permissions::from_mode(mode)).unwrap();}
        for(name,bytes)in f.prepared.material().public_files(){Self::write(&f.certificates().join(name),bytes,0o644);}
        for(name,bytes)in f.prepared.material().private_files(){Self::write(&f.keys().join(name),bytes,0o600);}
        let node=|path:&Path|Node::of_file(&fs::File::open(path).unwrap()).unwrap();
        let receipt=Receipt{schema:3,intent_sha256:"22".repeat(32),configuration_sha256:digest_hex(&fs::read(f.certificates().join("tls.json")).unwrap()),
            material:f.prepared.material().commitment(),uid,gid:unsafe{libc::getegid()},generation:node(&f.generation()),public:node(&f.certificates()),keys:node(&f.keys())};
        Self::write(&f.receipt(),&serde_json::to_vec(&receipt).unwrap(),0o644);f
    }
    fn generation(&self)->PathBuf{self.base.path().join("proxy-tls")}
    fn certificates(&self)->PathBuf{self.generation().join("certificates")}
    fn keys(&self)->PathBuf{self.generation().join("keys")}
    fn receipt(&self)->PathBuf{self.generation().join("generation.json")}
    fn write(path:&Path,bytes:&[u8],mode:u32){fs::write(path,bytes).unwrap();fs::set_permissions(path,fs::Permissions::from_mode(mode)).unwrap();}
    fn directory(&self)->Directory{Directory::fixture(self.base.path()).unwrap()}
    // The fixture models Root path ownership with its sandbox UID. Production
    // always passes Root0; this does not qualify native cross-identity access.
    fn snapshot(&self)->Result<Snapshot,Error>{Snapshot::read(&self.directory(),self.uid,self.uid)}
    fn load(&self)->Result<Material,Error>{self.snapshot()?.load("a.example.com",&"11".repeat(32),self.uid)}
    fn change_receipt(&self,change:impl FnOnce(&mut serde_json::Value)){
        let mut value=serde_json::from_slice(&fs::read(self.receipt()).unwrap()).unwrap();change(&mut value);
        // Canonicalize through the real DTO when structurally supported, so a
        // semantic negative does not accidentally rely on JSON key ordering.
        let bytes=match serde_json::from_value::<Receipt>(value.clone()){Ok(v)=>serde_json::to_vec(&v).unwrap(),Err(_)=>serde_json::to_vec(&value).unwrap()};Self::write(&self.receipt(),&bytes,0o644);
    }
}
#[test]fn proxy_tls_generation_receipt_uses_persistent_volume_identity(){
    let f=Fixture::new();let value:serde_json::Value=serde_json::from_slice(&fs::read(f.receipt()).unwrap()).unwrap();
    assert_eq!(value["schema"],serde_json::json!(3));
    for key in ["generation","public","keys"]{
        assert_eq!(value[key]["volume"].as_array().unwrap().len(),16);
        assert!(value[key].get("device").is_none());
    }
    let parent=fs::File::open(f.generation()).unwrap();let metadata=fs::metadata(f.keys()).unwrap();
    assert_eq!(Node::on_same_volume(&parent,metadata.dev(),metadata.ino()).unwrap(),Node::of_file(&fs::File::open(f.keys()).unwrap()).unwrap());
    for(device,inode)in [(metadata.dev()^1,metadata.ino()),(metadata.dev(),0),(metadata.dev(),u64::MAX)]{
        assert!(Node::on_same_volume(&parent,device,inode).is_err());
    }
    assert!(Node::on_same_volume(&fs::File::open(f.receipt()).unwrap(),metadata.dev(),metadata.ino()).is_err());
    for schema in [1,2]{let f=Fixture::new();f.change_receipt(|v|v["schema"]=serde_json::json!(schema));assert!(f.load().is_err());}
    for key in ["generation","public","keys"]{for index in 0..16{
        let f=Fixture::new();f.change_receipt(|v|{let byte=v[key]["volume"][index].as_u64().unwrap();v[key]["volume"][index]=serde_json::json!(byte^1);});assert!(f.load().is_err());
    }}
}
#[test]fn proxy_tls_generation_loads_the_real_complete_material_from_one_parent(){
    let f=Fixture::new();let selected=f.load().unwrap();
    let direct=load(&Directory::fixture_public(&f.certificates()).unwrap(),&Directory::fixture(&f.keys()).unwrap(),"a.example.com",&"11".repeat(32),f.uid).unwrap();assert_eq!(selected.digest(),direct.digest());
}
#[test]fn proxy_tls_generation_production_does_not_accept_fixture_root_ownership(){let f=Fixture::new();assert!(installed(&f.directory(),"a.example.com",&"11".repeat(32),f.uid).is_err());}
#[test]fn proxy_tls_generation_preflight_checks_real_keys_and_never_accepts_a_missing_required_host(){
    let f=Fixture::new();let hosts=vec!["a.example.com".into()];let before=fs::read(f.keys().join("leaf-0.pk8")).unwrap();
    preflight_at(&f.directory(),&hosts,&"11".repeat(32),f.uid,f.uid,||Ok(())).unwrap();assert_eq!(fs::read(f.keys().join("leaf-0.pk8")).unwrap(),before);
    for hosts in [vec!["b.example.com".into()],vec!["a.example.com".into(),"b.example.com".into()],vec!["a.example.com".into();2],vec!["b.example.com".into(),"a.example.com".into()]]{
        assert!(preflight_at(&f.directory(),&hosts,&"11".repeat(32),f.uid,f.uid,||Ok(())).is_err());}
    fs::remove_file(f.keys().join("leaf-0.pk8")).unwrap();assert!(preflight_at(&f.directory(),&hosts,&"11".repeat(32),f.uid,f.uid,||Ok(())).is_err());
}
#[test]fn proxy_tls_generation_preflight_empty_native_scope_needs_no_tls_but_still_obeys_guard(){
    let root=tempfile::tempdir().unwrap();fs::set_permissions(root.path(),fs::Permissions::from_mode(0o700)).unwrap();let directory=Directory::fixture(root.path()).unwrap();
    preflight(&directory,&[],&"11".repeat(32),unsafe{libc::geteuid()},||Ok(())).unwrap();assert!(preflight(&directory,&[],&"11".repeat(32),unsafe{libc::geteuid()},||Err(Error::Binding)).is_err());
}
#[test]fn proxy_tls_generation_preflight_rejects_last_guard_receipt_mutation_and_current_name_swap(){
    for mutation in 0..4{let f=Fixture::new();let mut calls=0;
        let result=preflight_at(&f.directory(),&["a.example.com".into()],&"11".repeat(32),f.uid,f.uid,||{calls+=1;if calls==4{
            match mutation{
                0=>{fs::rename(f.generation(),f.base.path().join("previous")).unwrap();fs::create_dir(f.generation()).unwrap();fs::set_permissions(f.generation(),fs::Permissions::from_mode(0o755)).unwrap();},
                1=>{let mut bytes=fs::read(f.receipt()).unwrap();bytes.push(b' ');Fixture::write(&f.receipt(),&bytes,0o644);},
                2=>fs::remove_file(f.keys().join("leaf-0.pk8")).unwrap(),
                _=>Fixture::write(&f.keys().join("leaf-0.pk8"),b"invalid key",0o600),
            }}Ok(())});assert_eq!(calls,4);assert!(result.is_err());}
}
#[test]fn proxy_tls_generation_never_falls_back_to_a_valid_split_layout(){
    let f=Fixture::new();fs::rename(f.generation(),f.base.path().join("previous")).unwrap();fs::create_dir(f.generation()).unwrap();fs::set_permissions(f.generation(),fs::Permissions::from_mode(0o755)).unwrap();
    let keys=f.base.path().join("proxy-tls-keys");fs::create_dir(&keys).unwrap();fs::set_permissions(&keys,fs::Permissions::from_mode(0o700)).unwrap();
    for(name,bytes)in f.prepared.material().public_files(){Fixture::write(&f.generation().join(name),bytes,0o644);}for(name,bytes)in f.prepared.material().private_files(){Fixture::write(&keys.join(name),bytes,0o600);}
    assert!(load(&Directory::fixture_public(&f.generation()).unwrap(),&Directory::fixture(&keys).unwrap(),"a.example.com",&"11".repeat(32),f.uid).is_ok());assert!(f.load().is_err());
}
#[test]fn proxy_tls_generation_receipt_is_closed_canonical_and_bound_to_directories(){
    for(key,value)in [("schema",serde_json::json!(1)),("approved",serde_json::json!(true)),("uid",serde_json::json!(0)),("gid",serde_json::json!(0)),("intent_sha256",serde_json::json!("AA".repeat(32))),("configuration_sha256",serde_json::json!("ff".repeat(32))),("generation",serde_json::json!({"device":1,"inode":0})),("public",serde_json::json!({"device":1,"inode":99})),("keys",serde_json::json!({"device":1,"inode":99})),("material",serde_json::json!(vec![0;32]))]{
        let f=Fixture::new();f.change_receipt(|v|v[key]=value);assert!(f.load().is_err(),"{key}");
    }
    let f=Fixture::new();let raw=fs::read(f.receipt()).unwrap();let mut extra=raw;extra.push(b' ');Fixture::write(&f.receipt(),&extra,0o644);assert!(f.load().is_err());
    let f=Fixture::new();assert!(f.load().is_ok());let group=unsafe{libc::getegid()};f.change_receipt(|v|v["gid"]=serde_json::json!(group+1));assert!(f.load().is_err());
}
#[test]fn proxy_tls_generation_replacing_a_child_with_identical_files_is_refused(){
    for keys in [false,true]{let f=Fixture::new();let snapshot=f.snapshot().unwrap();let path=if keys{f.keys()}else{f.certificates()};fs::rename(&path,f.base.path().join("old-child")).unwrap();fs::create_dir(&path).unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(if keys{0o700}else{0o755})).unwrap();
        for(name,bytes)in if keys{f.prepared.material().private_files().collect::<Vec<_>>()}else{f.prepared.material().public_files().collect::<Vec<_>>()} {Fixture::write(&path.join(name),bytes,if keys{0o600}else{0o644});}
        assert!(snapshot.load("a.example.com",&"11".repeat(32),f.uid).is_err());assert!(f.load().is_err());
    }
}
#[test]fn proxy_tls_generation_a_retained_parent_survives_a_whole_generation_replacement(){
    let f=Fixture::new();let snapshot=f.snapshot().unwrap();let original=snapshot.load("a.example.com",&"11".repeat(32),f.uid).unwrap().digest();let next=Fixture::new();
    fs::rename(f.generation(),f.base.path().join("previous")).unwrap();fs::rename(next.generation(),f.generation()).unwrap();
    assert_eq!(snapshot.load("a.example.com",&"11".repeat(32),f.uid).unwrap().digest(),original);assert_ne!(f.load().unwrap().digest(),original);
}
#[test]fn proxy_tls_generation_replacement_after_first_open_never_selects_new_children(){
    let f=Fixture::new();let original=f.load().unwrap().digest();let next=Fixture::new();let snapshot=Snapshot::read_after_open(&f.directory(),f.uid,f.uid,||{
        fs::rename(f.generation(),f.base.path().join("previous")).unwrap();fs::rename(next.generation(),f.generation()).unwrap();
    }).unwrap();assert_eq!(snapshot.load("a.example.com",&"11".repeat(32),f.uid).unwrap().digest(),original);assert_ne!(f.load().unwrap().digest(),original);
}
#[test]fn proxy_tls_generation_modified_configuration_cannot_rebind_a_receipt(){
    let f=Fixture::new();let next=Fixture::new();Fixture::write(&f.certificates().join("tls.json"),&fs::read(next.certificates().join("tls.json")).unwrap(),0o644);assert!(f.load().is_err());
}
#[test]fn proxy_tls_generation_receipt_redirection_truncation_and_oversize_refuse(){
    for kind in 0..5{let f=Fixture::new();let original=fs::read(f.receipt()).unwrap();let outside=f.base.path().join("outside");Fixture::write(&outside,&original,0o644);fs::remove_file(f.receipt()).unwrap();match kind{
        0=>symlink(&outside,f.receipt()).unwrap(),1=>fs::hard_link(&outside,f.receipt()).unwrap(),2=>Fixture::write(&f.receipt(),b"{",0o644),3=>Fixture::write(&f.receipt(),&vec![b' ';RECEIPT_LIMIT+1],0o644),_=>{let c=std::ffi::CString::new(f.receipt().to_str().unwrap()).unwrap();assert_eq!(unsafe{libc::mkfifo(c.as_ptr(),0o644)},0);}
    }assert!(f.load().is_err());}
}
#[test]fn proxy_tls_generation_child_links_cannot_redirect_the_snapshot(){
    for keys in [false,true]{let f=Fixture::new();let path=if keys{f.keys()}else{f.certificates()};let target=f.base.path().join("redirected");fs::rename(&path,&target).unwrap();symlink(&target,&path).unwrap();assert!(f.load().is_err());}
}
#[test]fn proxy_tls_generation_wrong_keys_and_binary_payloads_do_not_form_tls_material(){
    for bytes in [b"\x89PNG\r\n".to_vec(),KeyPair::generate().unwrap().serialize_der()]{let f=Fixture::new();Fixture::write(&f.keys().join("leaf-0.pk8"),&bytes,0o600);assert!(f.load().is_err());}
}
#[test]fn proxy_tls_generation_writable_public_data_or_broad_private_permissions_refuse(){
    for(path,mode)in [("certificates",0o777),("keys",0o755),("generation.json",0o666),("keys/leaf-0.pk8",0o644)]{let f=Fixture::new();fs::set_permissions(f.generation().join(path),fs::Permissions::from_mode(mode)).unwrap();assert!(f.load().is_err(),"{path}");}
}
