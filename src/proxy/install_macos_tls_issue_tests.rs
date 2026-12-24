struct TlsIssueFixture{fixture:Fixture,installation:String,upstream:serde_json::Value}
impl TlsIssueFixture{
    fn new()->Self{
        use rcgen::{CertificateParams,KeyPair,IsCa,BasicConstraints,KeyUsagePurpose};
        let fixture=fixture();fixture.publish().unwrap();let source=fixture.source().unwrap();
        let binding=Binding::parse(&fs::read(fixture.private()).unwrap(),crate::extension_update::EDITION).unwrap();
        let digest=super::super::BindingRef::Mac(&binding).installation(&source.state.0).unwrap();source.finish().unwrap();
        let installation=digest.iter().map(|byte|format!("{byte:02x}")).collect::<String>();
        let mut parameters=CertificateParams::new(Vec::<String>::new()).unwrap();parameters.is_ca=IsCa::Ca(BasicConstraints::Constrained(0));parameters.key_usages=vec![KeyUsagePurpose::KeyCertSign];
        let root=parameters.self_signed(&KeyPair::generate().unwrap()).unwrap().der().to_vec();
        let upstream=serde_json::json!({"schema":1,"edition":crate::extension_update::EDITION,"release":env!("CARGO_PKG_VERSION"),"installation":installation,"roots":[crate::sha256_hex(&root)]});
        let value=Self{fixture,installation,upstream};fs::create_dir(value.upstream_dir()).unwrap();fs::set_permissions(value.upstream_dir(),fs::Permissions::from_mode(0o700)).unwrap();
        value.write("upstream-0.der",&root);value.save();value
    }
    fn upstream_dir(&self)->std::path::PathBuf{self.fixture.installation().join("tls-upstream")}
    fn issuer(&self)->std::path::PathBuf{self.fixture.installation().join("tls-issuer")}
    fn input(&self)->std::path::PathBuf{self.fixture.installation().join("tls-source")}
    fn write(&self,name:&str,bytes:&[u8]){let path=self.upstream_dir().join(name);fs::write(&path,bytes).unwrap();fs::set_permissions(path,fs::Permissions::from_mode(0o600)).unwrap();}
    fn save(&self){self.write("upstream.json",&serde_json::to_vec(&self.upstream).unwrap());}
    fn run(&self)->Result<()>{self.run_with(||Ok((ACCOUNT,MACHINE.into())))}
    fn run_with(&self,observe:impl FnMut()->Result<(Account,String)>)->Result<()>{
        // Synthetic target selection exercises the real Root/storage chain;
        // native classification remains a separate installed-only adapter.
        tls_issue::perform(self.fixture.source()?,|_|Ok(vec!["a.example.com".into(),"b.example.com".into()]),observe)
    }
    fn no_intent(&self){assert!(!self.fixture.installation().join("tls-issuance.intent.json").exists()&&!self.issuer().exists()&&!self.input().exists());}
}
#[test]#[ignore="isolated CHOWN-only filesystem fixture"]
fn macos_tls_issue_root_fresh_policy_keeps_original_issuer_import_and_profile_continuity(){
    let f=TlsIssueFixture::new();let expiry=milvago_browser_agent::Timestamp::now()+time::Duration::seconds(2);
    f.fixture.update_state(|state|{let mut policy=super::super::tests::decoded(state.shadow_policy.as_ref().unwrap());policy["issued_at"]=serde_json::json!(milvago_browser_agent::Timestamp::now()-time::Duration::minutes(1));policy["expires_at"]=serde_json::json!(expiry);state.shadow_policy=Some(super::super::tests::signed(&policy));});
    let request=f.fixture.policy_request(8,4);f.run().unwrap();let state=fs::read(f.fixture.registration().join("state.bin")).unwrap();let key=fs::read(f.issuer().join("issuer-ca.pk8")).unwrap();let ca=fs::read(f.issuer().join("local-ca.der")).unwrap();
    let before={let source=f.fixture.source().unwrap();let anchor=fs::read(f.fixture.private()).unwrap();let value=tls_issue::source_stamp(&source,&anchor);source.finish().unwrap();value};
    let deadline=Instant::now()+std::time::Duration::from_secs(4);while milvago_browser_agent::Timestamp::now()<expiry{assert!(Instant::now()<deadline);std::thread::sleep(std::time::Duration::from_millis(10));}assert!(f.fixture.source().is_err());
    f.fixture.refresh_policy(&request).unwrap();let source=f.fixture.source().unwrap();assert_eq!(source.current_state().shadow_revision,8);assert_eq!(tls_issue::source_stamp(&source,&fs::read(f.fixture.private()).unwrap()),before);source.finish().unwrap();
    import_tls_source(f.fixture.source().unwrap(),||Ok((ACCOUNT,MACHINE.into()))).unwrap();
    tls_profile::perform(f.fixture.source().unwrap(),|_|Ok(vec!["a.example.com".into(),"b.example.com".into()]),||Ok((ACCOUNT,MACHINE.into()))).unwrap();
    assert_eq!(fs::read(f.fixture.registration().join("state.bin")).unwrap(),state);assert_eq!(fs::read(f.issuer().join("issuer-ca.pk8")).unwrap(),key);assert_eq!(fs::read(f.fixture.path().join("proxy-trust/local-ca.der")).unwrap(),ca);
}
#[test]#[ignore="isolated CHOWN-only filesystem fixture"]
fn macos_tls_issue_root_real_generated_source_imports_without_delegating_ca_key(){
    let f=TlsIssueFixture::new();let state=fs::read(f.fixture.registration().join("state.bin")).unwrap();f.run().unwrap();
    let key=fs::read(f.issuer().join("issuer-ca.pk8")).unwrap();let ca=fs::read(f.issuer().join("local-ca.der")).unwrap();
    for directory in [f.issuer(),f.input()]{let m=fs::metadata(&directory).unwrap();assert_eq!((m.uid(),m.gid(),m.mode()&0o7777),(0,0,0o700));
        for entry in fs::read_dir(directory).unwrap(){let m=entry.unwrap().metadata().unwrap();assert!(m.is_file());assert_eq!((m.uid(),m.gid(),m.mode()&0o7777,m.nlink()),(0,0,0o600,1));}}
    assert_eq!(fs::read_dir(f.input()).unwrap().count(),7);assert!(!f.input().join("issuer-ca.pk8").exists());
    let captured=crate::proxy::tls_material::VerifiedImport::read(&crate::protected_unix::Directory::fixture(&f.input()).unwrap(),&f.installation,ACCOUNT.uid).unwrap();
    for(_,leaf_key)in captured.private_files(){assert!(leaf_key!=key.as_slice());}
    import_tls_source(f.fixture.source().unwrap(),||Ok((ACCOUNT,MACHINE.into()))).unwrap();
    assert_eq!(fs::read(f.fixture.path().join("proxy-tls/certificates/local-ca.der")).unwrap(),ca);assert_eq!(fs::read(f.issuer().join("issuer-ca.pk8")).unwrap(),key);
    let delegated=f.fixture.path().join("proxy-tls/keys");let m=fs::metadata(&delegated).unwrap();assert_eq!((m.uid(),m.gid(),m.mode()&0o7777),(ACCOUNT.uid,ACCOUNT.gid,0o700));
    assert_eq!(fs::read(delegated.join("leaf-0.pk8")).unwrap_err().kind(),std::io::ErrorKind::PermissionDenied);
    assert!(!f.fixture.path().join("proxy-tls/certificates/issuer-ca.pk8").exists());assert_eq!(state,fs::read(f.fixture.registration().join("state.bin")).unwrap());
}
#[test]#[ignore="isolated CHOWN-only filesystem fixture"]
fn macos_tls_issue_root_incomplete_producer_cannot_advance_to_key_delegation(){
    files::inject(files::Fault::TlsIssueSourcePublished);let f=TlsIssueFixture::new();assert!(f.run().is_err()&&files::fault_consumed());
    assert!(f.issuer().exists()&&f.input().exists()&&!f.fixture.installation().join("tls-issuance.complete.json").exists());
    assert!(import_tls_source(f.fixture.source().unwrap(),||Ok((ACCOUNT,MACHINE.into()))).is_err(),"an incomplete producer advanced to actual service-key delegation");
    assert!(!f.fixture.path().join("proxy-tls/keys").exists()&&!f.fixture.installation().join("tls-import.intent.json").exists());
}
#[test]#[ignore="isolated CHOWN-only filesystem fixture"]
fn macos_tls_issue_root_corrupt_missing_or_replaced_producer_records_refuse_before_import(){
    for kind in 0..6{let f=TlsIssueFixture::new();f.run().unwrap();let complete=f.fixture.installation().join("tls-issuance.complete.json");
        let original=fs::read(&complete).unwrap();
        match kind{
            0=>fs::remove_file(&complete).unwrap(),1=>fs::write(&complete,b"{}").unwrap(),
            2=>{let mut raw=String::from_utf8(original.clone()).unwrap();let from=raw.rfind("\"source\":{").unwrap();let from=from+raw[from..].find("\"inode\":").unwrap()+"\"inode\":".len();
                let digits=raw[from..].bytes().take_while(|byte|byte.is_ascii_digit()).count();assert!(digits>0);raw.replace_range(from..from+digits,"0");fs::write(&complete,raw).unwrap();},
            3=>fs::write(f.issuer().join("issuer-ca.pk8"),b"changed").unwrap(),
            4=>{let previous=f.fixture.installation().join("previous-issuer");fs::rename(f.issuer(),&previous).unwrap();fs::create_dir(f.issuer()).unwrap();fs::set_permissions(f.issuer(),fs::Permissions::from_mode(0o700)).unwrap();
                for name in ["local-ca.der","issuer-ca.pk8"]{fs::copy(previous.join(name),f.issuer().join(name)).unwrap();fs::set_permissions(f.issuer().join(name),fs::Permissions::from_mode(0o600)).unwrap();}},
            _=>{let mut v:serde_json::Value=serde_json::from_slice(&fs::read(&complete).unwrap()).unwrap();v["permission"]=serde_json::json!(true);fs::write(&complete,serde_json::to_vec(&v).unwrap()).unwrap();},
        }
        assert!(import_tls_source(f.fixture.source().unwrap(),||Ok((ACCOUNT,MACHINE.into()))).is_err());
        assert!(!f.fixture.installation().join("tls-import.intent.json").exists()&&!f.fixture.path().join("proxy-tls/keys").exists());
        if kind==2||kind==4{
            // Keep all other bytes valid, then restore only the identity mutant
            // and prove the same source can actually complete the next phase.
            if kind==2{fs::write(&complete,&original).unwrap();}else{fs::rename(f.issuer(),f.fixture.installation().join("replacement-issuer")).unwrap();fs::rename(f.fixture.installation().join("previous-issuer"),f.issuer()).unwrap();}
            import_tls_source(f.fixture.source().unwrap(),||Ok((ACCOUNT,MACHINE.into()))).unwrap();assert!(f.fixture.path().join("proxy-tls/keys").exists());
        }
    }
}
#[test]#[ignore="isolated CHOWN-only filesystem fixture"]
fn macos_tls_issue_root_producer_records_are_retained_and_rechecked_during_import(){
    let f=TlsIssueFixture::new();f.run().unwrap();let mut changed=false;
    assert!(import_tls_source(f.fixture.source().unwrap(),||{
        if f.fixture.installation().join("tls-import.intent.json").exists(){fs::write(f.fixture.installation().join("tls-issuance.complete.json"),b"changed").unwrap();changed=true;}
        Ok((ACCOUNT,MACHINE.into()))
    }).is_err());
    assert!(changed&&!f.fixture.path().join("proxy-tls/keys").exists()&&!f.fixture.path().join("proxy-tls").exists());
}
#[test]#[ignore="isolated CHOWN-only filesystem fixture"]
fn macos_tls_issue_root_completed_unacknowledged_source_is_rechecked_without_reissuing_keys(){
    let f=TlsIssueFixture::new();files::inject(files::Fault::TlsIssueComplete);assert!(f.run().is_err()&&files::fault_consumed());
    let key=fs::read(f.issuer().join("issuer-ca.pk8")).unwrap();let complete=fs::read(f.fixture.installation().join("tls-issuance.complete.json")).unwrap();
    assert!(f.run().is_err());import_tls_source(f.fixture.source().unwrap(),||Ok((ACCOUNT,MACHINE.into()))).unwrap();
    assert_eq!(fs::read(f.issuer().join("issuer-ca.pk8")).unwrap(),key);assert_eq!(fs::read(f.fixture.installation().join("tls-issuance.complete.json")).unwrap(),complete);
    assert!(f.fixture.path().join("proxy-tls/keys").exists());
}
#[test]#[ignore="isolated CHOWN-only filesystem fixture"]
fn macos_tls_issue_root_empty_unordered_duplicate_or_wildcard_targets_never_create_an_intent(){
    for hosts in [vec![],vec!["b.example.com".into(),"a.example.com".into()],vec!["a.example.com".into(),"a.example.com".into()],vec!["*.example.com".into()],(0..33).map(|i|format!("h{i:02}.example.com")).collect()]{
        let f=TlsIssueFixture::new();assert!(tls_issue::perform(f.fixture.source().unwrap(),|_|Ok(hosts),||Ok((ACCOUNT,MACHINE.into()))).is_err());f.no_intent();
    }
}
#[test]#[ignore="isolated CHOWN-only filesystem fixture"]
fn macos_tls_issue_root_wrong_upstream_binding_unknown_and_nontext_fields_refuse_before_keys(){
    for(key,value)in [("edition",serde_json::json!("other")),("release",serde_json::json!("0.0.0")),("installation",serde_json::json!("11".repeat(32))),("installation",serde_json::json!({"mime":"image/png"})),("path",serde_json::json!("/outside"))]{
        let mut f=TlsIssueFixture::new();f.upstream[key]=value;f.save();assert!(f.run().is_err());f.no_intent();
    }
}
#[test]#[ignore="isolated CHOWN-only filesystem fixture"]
fn macos_tls_issue_root_foreign_paths_are_not_adopted_and_do_not_invoke_the_generator(){
    for name in ["installation/tls-issuer","installation/tls-source","installation/.tls-issuer.pending","installation/.tls-source.pending","installation/tls-issuance.intent.json","installation/tls-issuance.complete.json","installation/tls-import.intent.json","installation/tls-import.complete.json","proxy-tls","proxy-tls-keys",".proxy-tls.pending",".proxy-tls-keys.pending"]{
        let f=TlsIssueFixture::new();let path=f.fixture.path().join(name);fs::write(&path,b"foreign").unwrap();let inode=fs::metadata(&path).unwrap().ino();let source=f.fixture.source().unwrap();let mut generated=false;
        let result=files::issue_tls(&source.public,&source.installation,[1;32],[2;32],[3;32],[4;32],ACCOUNT.uid,ACCOUNT.gid,||{generated=true;Err("generator must not run".into())},||Ok(()));
        assert!(result.is_err()&&!generated);source.finish().unwrap();assert_eq!(fs::read(&path).unwrap(),b"foreign");assert_eq!(fs::metadata(&path).unwrap().ino(),inode);
    }
}
#[test]#[ignore="isolated CHOWN-only filesystem fixture"]
fn macos_tls_issue_root_success_or_partial_retry_never_regenerates_or_repairs_issuer(){
    use files::{Fault,inject};
    for point in [None,Some(Fault::TlsIssueIntent),Some(Fault::TlsIssueIssuer),Some(Fault::TlsIssueSource),Some(Fault::TlsIssueIssuerPublished),Some(Fault::TlsIssueSourcePublished),Some(Fault::TlsIssueComplete)]{
        let f=TlsIssueFixture::new();if let Some(point)=point{inject(point);assert!(f.run().is_err()&&files::fault_consumed());}else{f.run().unwrap();}
        let intent=f.fixture.installation().join("tls-issuance.intent.json");let before=fs::read(&intent).unwrap();
        let final_issuer=matches!(point,None|Some(Fault::TlsIssueIssuerPublished|Fault::TlsIssueSourcePublished|Fault::TlsIssueComplete));
        assert_eq!(f.issuer().exists(),final_issuer);assert_eq!(f.input().exists(),matches!(point,None|Some(Fault::TlsIssueSourcePublished|Fault::TlsIssueComplete)));
        let key_path=if final_issuer{f.issuer()}else{f.fixture.installation().join(".tls-issuer.pending")}.join("issuer-ca.pk8");let key=fs::read(&key_path).ok();
        assert!(f.run().is_err());assert_eq!(fs::read(&intent).unwrap(),before);assert_eq!(fs::read(&key_path).ok(),key);
    }
}
#[test]#[ignore="isolated CHOWN-only filesystem fixture"]
fn macos_tls_issue_root_account_record_change_after_intent_prevents_private_key_publication(){
    for group in [false,true]{let f=TlsIssueFixture::new();let mut changed=false;
        assert!(f.run_with(||{if f.fixture.installation().join("tls-issuance.intent.json").exists(){changed=true;Ok((changed_record(group),MACHINE.into()))}else{Ok((ACCOUNT,MACHINE.into()))}}).is_err());
        assert!(changed&&!f.issuer().exists()&&!f.input().exists()&&!f.fixture.installation().join(".tls-issuer.pending").exists());
    }
}
#[test]#[ignore="isolated CHOWN-only filesystem fixture"]
fn macos_tls_issue_root_changed_machine_is_refused_before_persisting_an_intent(){
    let f=TlsIssueFixture::new();assert!(f.run_with(||Ok((ACCOUNT,"macos|bb123456-1234-4321-abcd-0123456789ab".into()))).is_err());f.no_intent();
}
#[test]#[ignore="isolated CHOWN-only filesystem fixture"]
fn macos_tls_issue_root_changed_anchor_while_staging_preserves_private_partial_state(){
    let f=TlsIssueFixture::new();let mut changed=false;
    assert!(f.run_with(||{if !changed&&f.fixture.installation().join(".tls-issuer.pending").exists(){fs::write(f.fixture.public(),b"foreign").unwrap();changed=true;}Ok((ACCOUNT,MACHINE.into()))}).is_err());
    assert!(changed&&!f.issuer().exists()&&!f.input().exists());assert_eq!(fs::read(f.fixture.public()).unwrap(),b"foreign");assert!(f.fixture.installation().join("tls-issuance.intent.json").exists());
}
#[test]#[ignore="isolated CHOWN-only filesystem fixture"]
fn macos_tls_issue_root_late_foreign_source_destination_is_never_replaced(){
    let f=TlsIssueFixture::new();let mut changed=false;
    assert!(f.run_with(||{if !changed&&f.issuer().exists(){fs::create_dir(f.input()).unwrap();fs::write(f.input().join("foreign"),b"preserved").unwrap();changed=true;}Ok((ACCOUNT,MACHINE.into()))}).is_err());
    assert!(changed&&f.issuer().join("issuer-ca.pk8").exists());assert_eq!(fs::read(f.input().join("foreign")).unwrap(),b"preserved");assert!(!f.fixture.installation().join("tls-issuance.complete.json").exists());
}
#[test]#[ignore="isolated CHOWN-only filesystem fixture"]
fn macos_tls_issue_root_expired_operation_or_public_input_directory_never_creates_keys(){
    let f=TlsIssueFixture::new();let mut source=f.fixture.source().unwrap();source.identity.started-=std::time::Duration::from_secs(31);
    assert!(tls_issue::perform(source,|_|Ok(vec!["example.com".into()]),||Ok((ACCOUNT,MACHINE.into()))).is_err());f.no_intent();
    let f=TlsIssueFixture::new();fs::set_permissions(f.upstream_dir(),fs::Permissions::from_mode(0o755)).unwrap();assert!(f.run().is_err());f.no_intent();
}
