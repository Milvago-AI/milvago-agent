struct TlsImportFixture{fixture:Fixture,document:serde_json::Value,public_files:std::collections::BTreeMap<String,Vec<u8>>}
impl TlsImportFixture{
    fn new()->Self{
        use rcgen::{CertificateParams,KeyPair,IsCa,BasicConstraints,KeyUsagePurpose,ExtendedKeyUsagePurpose,Issuer};
        let fixture=fixture();fixture.publish().unwrap();
        let source=fixture.source().unwrap();let binding=Binding::parse(&fs::read(fixture.private()).unwrap(),crate::extension_update::EDITION).unwrap();
        let digest=super::super::BindingRef::Mac(&binding).installation(&source.state.0).unwrap();source.finish().unwrap();
        let mut parameters=CertificateParams::new(Vec::<String>::new()).unwrap();parameters.is_ca=IsCa::Ca(BasicConstraints::Unconstrained);
        parameters.key_usages=vec![KeyUsagePurpose::KeyCertSign,KeyUsagePurpose::CrlSign];
        let ca_key=KeyPair::generate().unwrap();let ca=parameters.self_signed(&ca_key).unwrap().der().to_vec();
        let upstream=parameters.self_signed(&KeyPair::generate().unwrap()).unwrap().der().to_vec();let issuer=Issuer::new(parameters,ca_key);
        let key=KeyPair::generate().unwrap();let mut parameters=CertificateParams::new(vec!["example.com".into()]).unwrap();
        parameters.key_usages=vec![KeyUsagePurpose::DigitalSignature];parameters.extended_key_usages=vec![ExtendedKeyUsagePurpose::ServerAuth];
        let leaf=parameters.signed_by(&key,&issuer).unwrap().der().to_vec();let key=key.serialize_der();
        let document=serde_json::json!({"schema":1,"edition":crate::extension_update::EDITION,"release":env!("CARGO_PKG_VERSION"),"service_uid":ACCOUNT.uid,
            "installation":digest.iter().map(|byte|format!("{byte:02x}")).collect::<String>(),"local_ca_sha256":crate::sha256_hex(&ca),"upstream_roots":[crate::sha256_hex(&upstream)],
            "identities":[{"host":"example.com","chain_sha256":[crate::sha256_hex(&leaf)],"key_sha256":crate::sha256_hex(&key)}]});
        let public_files=std::collections::BTreeMap::from([("tls.json".into(),serde_json::to_vec(&document).unwrap()),("local-ca.der".into(),ca),("upstream-0.der".into(),upstream),("leaf-0-0.der".into(),leaf)]);
        let value=Self{fixture,document,public_files};fs::create_dir(value.source()).unwrap();fs::set_permissions(value.source(),fs::Permissions::from_mode(0o700)).unwrap();
        for(name,bytes)in &value.public_files{value.write(name,bytes);}value.write("leaf-0.pk8",&key);value
    }
    fn source(&self)->std::path::PathBuf{self.fixture.installation().join("tls-source")}
    fn write(&self,name:&str,bytes:&[u8]){let path=self.source().join(name);fs::write(&path,bytes).unwrap();fs::set_permissions(path,fs::Permissions::from_mode(0o600)).unwrap();}
    fn save(&self){self.write("tls.json",&serde_json::to_vec(&self.document).unwrap());}
    fn run(&self)->Result<()>{self.run_with(||Ok((ACCOUNT,MACHINE.into())))}
    fn run_with(&self,observe:impl FnMut()->Result<(Account,String)>)->Result<()>{import_tls_source(self.fixture.source()?,observe)}
    fn no_intent(&self){assert!(!self.fixture.installation().join("tls-import.intent.json").exists());assert!(!self.fixture.path().join("proxy-tls").exists());assert!(!self.fixture.path().join("proxy-tls/keys").exists());}
}
#[test]#[ignore="isolated CHOWN-only filesystem fixture"]
fn macos_tls_import_root_prepares_both_directories_and_inner_receipt_before_one_publication(){
    let f=TlsImportFixture::new();let stage=f.fixture.path().join(".proxy-tls.pending");let mut observed=false;
    f.run_with(||{
        if stage.join("generation.json").exists(){
            observed=true;assert!(!f.fixture.path().join("proxy-tls").exists());
            let bytes=fs::read(stage.join("generation.json")).unwrap();let value=crate::proxy::tls_material::generation::Receipt::parse(&bytes,ACCOUNT.uid).unwrap();
            for(path,node,uid,gid,mode)in [(&stage,&value.generation,0,0,0o755),(&stage.join("certificates"),&value.public,0,0,0o755),(&stage.join("keys"),&value.keys,ACCOUNT.uid,ACCOUNT.gid,0o700)]{
                let m=fs::metadata(path).unwrap();assert_eq!((m.ino(),m.uid(),m.gid(),m.mode()&0o7777),(node.inode,uid,gid,mode));
                let parent=File::open(path.parent().unwrap()).unwrap();assert_eq!(crate::macos_file_identity::PersistentIdentity::on_same_volume(&parent,m.dev(),m.ino()).unwrap(),*node);
            }
            assert_eq!(fs::read_dir(stage.join("keys")).unwrap_err().kind(),std::io::ErrorKind::PermissionDenied);
        }Ok((ACCOUNT,MACHINE.into()))
    }).unwrap();assert!(observed&&!stage.exists());
    assert_eq!(fs::read(f.fixture.path().join("proxy-tls/generation.json")).unwrap(),fs::read(f.fixture.installation().join("tls-import.complete.json")).unwrap());
    assert!(!f.fixture.path().join("proxy-tls-keys").exists());
}
#[test]#[ignore="isolated CHOWN-only filesystem fixture"]
fn macos_tls_import_root_late_public_bytes_change_cannot_publish_a_generation(){
    let f=TlsImportFixture::new();let stage=f.fixture.path().join(".proxy-tls.pending");let mut changed=false;
    assert!(f.run_with(||{
        if !changed&&stage.join("generation.json").exists(){changed=true;fs::write(stage.join("certificates/local-ca.der"),b"changed").unwrap();}
        Ok((ACCOUNT,MACHINE.into()))
    }).is_err());assert!(changed&&!f.fixture.path().join("proxy-tls").exists()&&!f.fixture.installation().join("tls-import.complete.json").exists());
    let intent=fs::read(f.fixture.installation().join("tls-import.intent.json")).unwrap();assert!(f.run().is_err());assert_eq!(fs::read(f.fixture.installation().join("tls-import.intent.json")).unwrap(),intent);
}
#[test]#[ignore="isolated CHOWN-only filesystem fixture"]
fn macos_tls_import_root_worker_limits_allow_maximum_public_and_private_writers(){
    use rcgen::{CertificateParams,KeyPair,IsCa,BasicConstraints,KeyUsagePurpose,ExtendedKeyUsagePurpose,Issuer,DnType};
    crate::proxy::install_operation::worker_limits().unwrap();
    let mut f=TlsImportFixture::new();f.public_files.clear();
    let mut params=CertificateParams::new(Vec::<String>::new()).unwrap();params.is_ca=IsCa::Ca(BasicConstraints::Unconstrained);params.key_usages=vec![KeyUsagePurpose::KeyCertSign];
    let key=KeyPair::generate().unwrap();let ca=params.self_signed(&key).unwrap().der().to_vec();let mut issuer=Issuer::new(params,key);
    f.document["local_ca_sha256"]=serde_json::json!(crate::sha256_hex(&ca));f.public_files.insert("local-ca.der".into(),ca.clone());
    let mut intermediates=Vec::new();
    for depth in 0..6{
        let mut params=CertificateParams::new(Vec::<String>::new()).unwrap();params.distinguished_name.push(DnType::CommonName,format!("Test intermediate {depth}"));
        params.is_ca=IsCa::Ca(BasicConstraints::Constrained(5-depth));params.key_usages=vec![KeyUsagePurpose::KeyCertSign];
        let key=KeyPair::generate().unwrap();intermediates.push(params.signed_by(&key,&issuer).unwrap().der().to_vec());issuer=Issuer::new(params,key);
    }
    let mut roots=Vec::new();
    for index in 0..256{
        let mut params=CertificateParams::new(Vec::<String>::new()).unwrap();params.is_ca=IsCa::Ca(BasicConstraints::Constrained(0));params.key_usages=vec![KeyUsagePurpose::KeyCertSign];
        let cert=params.self_signed(&KeyPair::generate().unwrap()).unwrap().der().to_vec();roots.push(crate::sha256_hex(&cert));f.public_files.insert(format!("upstream-{index}.der"),cert);
    }
    f.document["upstream_roots"]=serde_json::json!(roots);let mut identities=Vec::new();
    for index in 0..32{
        let host=format!("host-{index}.example.com");let key=KeyPair::generate().unwrap();let mut params=CertificateParams::new(vec![host.clone()]).unwrap();
        params.key_usages=vec![KeyUsagePurpose::DigitalSignature];params.extended_key_usages=vec![ExtendedKeyUsagePurpose::ServerAuth];
        let mut chain=vec![params.signed_by(&key,&issuer).unwrap().der().to_vec()];chain.extend(intermediates.iter().rev().cloned());chain.push(ca.clone());assert_eq!(chain.len(),8);
        let mut hashes=Vec::new();for(part,cert)in chain.into_iter().enumerate(){hashes.push(crate::sha256_hex(&cert));f.public_files.insert(format!("leaf-{index}-{part}.der"),cert);}
        let key=key.serialize_der();f.write(&format!("leaf-{index}.pk8"),&key);identities.push(serde_json::json!({"host":host,"key_sha256":crate::sha256_hex(&key),"chain_sha256":hashes}));
    }
    f.document["identities"]=serde_json::json!(identities);f.public_files.insert("tls.json".into(),serde_json::to_vec(&f.document).unwrap());
    assert_eq!(f.public_files.len(),514);for(name,bytes)in &f.public_files{f.write(name,bytes);}f.run().unwrap();
    let public=f.fixture.path().join("proxy-tls/certificates");assert_eq!(fs::read_dir(&public).unwrap().count(),514);
    for(name,bytes)in &f.public_files{assert_eq!(fs::read(public.join(name)).unwrap(),*bytes);}
    assert!(f.fixture.installation().join("tls-import.complete.json").exists());
    assert_eq!(fs::read_dir(f.fixture.path().join("proxy-tls/keys")).unwrap_err().kind(),std::io::ErrorKind::PermissionDenied);
}
#[test]#[ignore="isolated CHOWN-only filesystem fixture"]
fn macos_tls_import_root_publishes_validated_files_and_delegates_only_leaf_keys(){
    let f=TlsImportFixture::new();let state=fs::read(f.fixture.registration().join("state.bin")).unwrap();f.run().unwrap();
    let public=f.fixture.path().join("proxy-tls/certificates");let keys=f.fixture.path().join("proxy-tls/keys");
    for(name,bytes)in &f.public_files{assert_eq!(&fs::read(public.join(name)).unwrap(),bytes);let m=fs::metadata(public.join(name)).unwrap();assert_eq!((m.uid(),m.gid(),m.mode()&0o7777,m.nlink()),(0,0,0o644,1));}
    assert_eq!(fs::read_dir(&public).unwrap().count(),4);
    for(path,uid,gid,mode)in [(&public,0,0,0o755),(&keys,ACCOUNT.uid,ACCOUNT.gid,0o700)]{let m=fs::metadata(path).unwrap();assert_eq!((m.uid(),m.gid(),m.mode()&0o7777),(uid,gid,mode));}
    assert_eq!(fs::read(keys.join("leaf-0.pk8")).unwrap_err().kind(),std::io::ErrorKind::PermissionDenied);
    assert!(!public.join("leaf-0.pk8").exists());assert_eq!(state,fs::read(f.fixture.registration().join("state.bin")).unwrap());
    for name in ["tls-import.intent.json","tls-import.complete.json"]{let m=fs::metadata(f.fixture.installation().join(name)).unwrap();assert_eq!((m.uid(),m.gid(),m.mode()&0o7777,m.nlink()),(0,0,0o600,1));}
}
#[test]#[ignore="isolated CHOWN-only filesystem fixture"]
fn macos_tls_import_root_refuses_wrong_installation_release_uid_and_nontext_fields(){
    for(field,value)in [("installation",serde_json::json!("11".repeat(32))),("release",serde_json::json!("0.0.0")),("service_uid",serde_json::json!(0)),("edition",serde_json::json!("other")),("installation",serde_json::json!({"type":"image/png","bytes":[1,2,3]}))]{let mut f=TlsImportFixture::new();f.document[field]=value;f.save();assert!(f.run().is_err());f.no_intent();}
}
#[test]#[ignore="isolated CHOWN-only filesystem fixture"]
fn macos_tls_import_root_rejects_mismatched_key_even_with_matching_document_hash(){
    let mut f=TlsImportFixture::new();let key=rcgen::KeyPair::generate().unwrap().serialize_der();f.write("leaf-0.pk8",&key);f.document["identities"][0]["key_sha256"]=serde_json::json!(crate::sha256_hex(&key));f.save();assert!(f.run().is_err());f.no_intent();
}
#[test]#[ignore="isolated CHOWN-only filesystem fixture"]
fn macos_tls_import_root_rejects_missing_linked_and_nonprivate_source_leaves(){
    for which in 0..3{let f=TlsImportFixture::new();let path=f.source().join("leaf-0.pk8");match which{0=>fs::remove_file(&path).unwrap(),1=>{fs::rename(&path,f.source().join("original")).unwrap();symlink("original",&path).unwrap();},_=>fs::set_permissions(&path,fs::Permissions::from_mode(0o644)).unwrap()};assert!(f.run().is_err());f.no_intent();}
}
#[test]#[ignore="isolated CHOWN-only filesystem fixture"]
fn macos_tls_import_root_refuses_existing_names_without_adoption_or_repair(){
    for name in ["proxy-tls","proxy-tls-keys",".proxy-tls.pending",".proxy-tls-keys.pending","installation/tls-import.intent.json","installation/tls-import.complete.json"]{
        let f=TlsImportFixture::new();let path=f.fixture.path().join(name);fs::write(&path,b"foreign").unwrap();let before=fs::metadata(&path).unwrap().ino();assert!(f.run().is_err());assert_eq!(fs::read(&path).unwrap(),b"foreign");assert_eq!(fs::metadata(&path).unwrap().ino(),before);
        if !name.ends_with("intent.json"){assert!(!f.fixture.installation().join("tls-import.intent.json").exists());}
    }
}
#[test]#[ignore="isolated CHOWN-only filesystem fixture"]
fn macos_tls_import_root_interruptions_never_restart_or_erase_delegated_keys(){
    use files::{Fault,inject};
    for point in [Fault::TlsIntent,Fault::TlsStaged,Fault::TlsLeaves,Fault::TlsDelegated,Fault::TlsGenerationPrepared,Fault::TlsPublicPublished,Fault::TlsComplete]{
        let f=TlsImportFixture::new();inject(point);assert!(f.run().is_err()&&files::fault_consumed());
        let intent=f.fixture.installation().join("tls-import.intent.json");let before=fs::read(&intent).unwrap();let key_path=f.fixture.path().join("proxy-tls/keys");let public_path=f.fixture.path().join("proxy-tls");
        assert_eq!(key_path.exists(),matches!(point,Fault::TlsPublicPublished|Fault::TlsComplete));
        assert_eq!(public_path.exists(),matches!(point,Fault::TlsPublicPublished|Fault::TlsComplete));
        let key_id=fs::metadata(&key_path).ok().map(|m|(m.dev(),m.ino(),m.uid(),m.gid()));
        assert!(f.run().is_err());assert_eq!(fs::read(&intent).unwrap(),before);assert_eq!(key_id,fs::metadata(&key_path).ok().map(|m|(m.dev(),m.ino(),m.uid(),m.gid())));
    }
}
#[test]#[ignore="isolated CHOWN-only filesystem fixture"]
fn macos_tls_import_root_rechecks_persistent_account_records_before_effects(){
    for group in [false,true]{let f=TlsImportFixture::new();assert!(f.run_with(||Ok((changed_record(group),MACHINE.into()))).is_err());f.no_intent();}
}
#[test]#[ignore="isolated CHOWN-only filesystem fixture"]
fn macos_tls_import_root_rechecks_published_anchor_after_durable_intent(){
    let f=TlsImportFixture::new();let mut changed=false;
    assert!(f.run_with(||{if f.fixture.installation().join("tls-import.intent.json").exists(){fs::write(f.fixture.public(),b"foreign").unwrap();changed=true;}Ok((ACCOUNT,MACHINE.into()))}).is_err());
    assert!(changed&&!f.fixture.path().join("proxy-tls").exists()&&!f.fixture.path().join("proxy-tls/keys").exists());assert_eq!(fs::read(f.fixture.public()).unwrap(),b"foreign");
}
#[test]#[ignore="isolated CHOWN-only filesystem fixture"]
fn macos_tls_import_root_never_overwrites_a_destination_arriving_after_key_delegation(){
    let f=TlsImportFixture::new();let mut changed=false;
    assert!(f.run_with(||{if !changed&&fs::metadata(f.fixture.path().join(".proxy-tls.pending/keys")).is_ok_and(|m|m.uid()==ACCOUNT.uid){fs::create_dir(f.fixture.path().join("proxy-tls")).unwrap();fs::write(f.fixture.path().join("proxy-tls/foreign"),b"preserved").unwrap();changed=true;}Ok((ACCOUNT,MACHINE.into()))}).is_err());
    assert!(changed&&f.fixture.path().join(".proxy-tls.pending/keys").exists());assert_eq!(fs::read(f.fixture.path().join("proxy-tls/foreign")).unwrap(),b"preserved");assert!(!f.fixture.installation().join("tls-import.complete.json").exists());
}
#[test]#[ignore="isolated CHOWN-only filesystem fixture"]
fn macos_tls_import_root_success_is_not_an_implicit_update_or_second_delegation(){
    let f=TlsImportFixture::new();f.run().unwrap();let before=fs::metadata(f.fixture.path().join("proxy-tls/keys")).unwrap().ino();assert!(f.run().is_err());assert_eq!(fs::metadata(f.fixture.path().join("proxy-tls/keys")).unwrap().ino(),before);assert!(f.fixture.installation().join("tls-import.complete.json").exists());
}
