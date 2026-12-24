struct ProfileFixture{base:TlsIssueFixture}
impl ProfileFixture{
    fn issued()->Self{let base=TlsIssueFixture::new();base.run().unwrap();Self{base}}
    fn ready()->Self{let f=Self::issued();f.import().unwrap();f}
    fn import(&self)->Result<()>{import_tls_source(self.base.fixture.source()?,||Ok((ACCOUNT,MACHINE.into())))}
    fn intent(&self)->std::path::PathBuf{self.base.fixture.installation().join("tls-profile.intent.json")}
    fn output(&self)->std::path::PathBuf{self.base.fixture.path().join("proxy-trust")}
    fn stage(&self)->std::path::PathBuf{self.base.fixture.path().join(".proxy-trust.pending")}
    fn run(&self)->Result<()>{self.run_with(||Ok((ACCOUNT,MACHINE.into())))}
    fn run_with(&self,observe:impl FnMut()->Result<(Account,String)>)->Result<()>{tls_profile::perform(self.base.fixture.source()?,|_|Ok(vec!["a.example.com".into(),"b.example.com".into()]),observe)}
    fn no_export(&self){assert!(!self.intent().exists()&&!self.output().exists()&&!self.stage().exists());}
}
#[test]#[ignore="isolated CHOWN-only filesystem fixture"]
fn macos_tls_profile_root_actual_issuer_import_and_public_export_keep_all_keys_private(){
    let f=ProfileFixture::ready();let state=fs::read(f.base.fixture.registration().join("state.bin")).unwrap();f.run().unwrap();
    let names=fs::read_dir(f.output()).unwrap().map(|entry|entry.unwrap().file_name().into_string().unwrap()).collect::<std::collections::BTreeSet<_>>();
    assert_eq!(names,std::collections::BTreeSet::from(["local-ca.der".into(),"ca.mobileconfig".into(),"mdm-install.plist".into(),"mdm-remove.plist".into(),"trust.json".into(),"publication.json".into()]));
    assert_eq!(fs::metadata(f.output()).unwrap().mode()&0o7777,0o755);
    let mut forbidden=vec![fs::read(f.base.issuer().join("issuer-ca.pk8")).unwrap()];for i in 0..2{forbidden.push(fs::read(f.base.input().join(format!("leaf-{i}.pk8"))).unwrap());}
    for name in names{let p=f.output().join(name);let bytes=fs::read(&p).unwrap();let m=fs::metadata(p).unwrap();assert_eq!((m.uid(),m.gid(),m.mode()&0o7777,m.nlink()),(0,0,0o644,1));
        for key in &forbidden{let encoded=STANDARD.encode(key);assert!(!bytes.windows(key.len()).any(|part|part==key)&&!bytes.windows(encoded.len()).any(|part|part==encoded.as_bytes()));}
        assert!(!bytes.windows(15).any(|part|part==b"bootstrap_token")&&!bytes.windows(10).any(|part|part==b"credential"));
    }
    assert_eq!(fs::read(f.output().join("local-ca.der")).unwrap(),fs::read(f.base.issuer().join("local-ca.der")).unwrap());
    let manifest:serde_json::Value=serde_json::from_slice(&fs::read(f.output().join("trust.json")).unwrap()).unwrap();assert_eq!(manifest["trust_state"],"not_observed");assert_eq!(manifest["installation"],f.base.installation);
    assert_eq!(state,fs::read(f.base.fixture.registration().join("state.bin")).unwrap());
    assert_eq!(fs::read_dir(f.base.fixture.path().join("proxy-tls/keys")).unwrap_err().kind(),std::io::ErrorKind::PermissionDenied);
    assert_eq!(fs::metadata(f.base.issuer().join("issuer-ca.pk8")).unwrap().uid(),0);assert!(!f.stage().exists());
}
#[test]#[ignore="isolated CHOWN-only filesystem fixture"]
fn macos_tls_profile_root_faults_hide_partial_output_and_never_replay_after_lost_ack(){
    for point in [files::Fault::ProfileIntent,files::Fault::ProfileStaged,files::Fault::ProfilePrepared,files::Fault::ProfilePublished,files::Fault::ProfileComplete]{
        let f=ProfileFixture::ready();files::inject(point);assert!(f.run().is_err()&&files::fault_consumed());let published=matches!(point,files::Fault::ProfilePublished|files::Fault::ProfileComplete);assert_eq!(f.output().exists(),published);
        let intent=fs::read(f.intent()).unwrap();let removal=fs::read(f.output().join("mdm-remove.plist")).ok();assert!(f.run().is_err());assert_eq!(intent,fs::read(f.intent()).unwrap());assert_eq!(removal,fs::read(f.output().join("mdm-remove.plist")).ok());
        if published{assert!(f.output().join("publication.json").exists());}
    }
}
#[test]#[ignore="isolated CHOWN-only filesystem fixture"]
fn macos_tls_profile_root_foreign_paths_refuse_before_profile_uuid_generation(){
    for name in ["installation/tls-profile.intent.json","proxy-trust",".proxy-trust.pending"]{
        let f=ProfileFixture::ready();let p=f.base.fixture.path().join(name);fs::write(&p,b"foreign").unwrap();let inode=fs::metadata(&p).unwrap().ino();let source=f.base.fixture.source().unwrap();let mut prepared=false;
        let result=files::export_tls_profile(&source.public,&source.installation,[1;32],[2;32],||{prepared=true;Err("must not generate".into())},||Ok(()));assert!(result.is_err()&&!prepared);source.finish().unwrap();assert_eq!(fs::read(&p).unwrap(),b"foreign");assert_eq!(fs::metadata(&p).unwrap().ino(),inode);
    }
}
#[test]#[ignore="isolated CHOWN-only filesystem fixture"]
fn macos_tls_profile_root_requires_actual_import_completion_before_any_export(){
    let f=ProfileFixture::issued();assert!(f.run().is_err());f.no_export();
    let f=ProfileFixture::issued();files::inject(files::Fault::TlsPublicPublished);assert!(f.import().is_err()&&files::fault_consumed());assert!(f.base.fixture.path().join("proxy-tls").exists());assert!(!f.base.fixture.installation().join("tls-import.complete.json").exists());assert!(f.run().is_err());f.no_export();
}
#[test]#[ignore="isolated CHOWN-only filesystem fixture"]
fn macos_tls_profile_root_completed_import_with_lost_ack_is_observed_without_delegating_again(){
    let f=ProfileFixture::issued();files::inject(files::Fault::TlsComplete);assert!(f.import().is_err()&&files::fault_consumed());let complete=fs::read(f.base.fixture.installation().join("tls-import.complete.json")).unwrap();assert!(f.import().is_err());f.run().unwrap();assert_eq!(complete,fs::read(f.base.fixture.installation().join("tls-import.complete.json")).unwrap());
}
#[test]#[ignore="isolated CHOWN-only filesystem fixture"]
fn macos_tls_profile_root_corrupt_or_unknown_import_records_never_authorize_export(){
    for kind in 0..5{let f=ProfileFixture::ready();let complete=f.base.fixture.installation().join("tls-import.complete.json");match kind{
        0=>fs::remove_file(&complete).unwrap(),1=>fs::write(&complete,b"{}").unwrap(),
        2=>{let mut v:serde_json::Value=serde_json::from_slice(&fs::read(&complete).unwrap()).unwrap();v["approved"]=serde_json::json!(true);fs::write(&complete,serde_json::to_vec(&v).unwrap()).unwrap();},
        3=>fs::write(f.base.fixture.installation().join("tls-import.intent.json"),b"{}").unwrap(),
        _=>{let mut raw=String::from_utf8(fs::read(&complete).unwrap()).unwrap();let a=raw.find("\"inode\":").unwrap()+"\"inode\":".len();let size=raw[a..].bytes().take_while(|b|b.is_ascii_digit()).count();raw.replace_range(a..a+size,"0");fs::write(&complete,raw).unwrap();},
    }assert!(f.run().is_err());f.no_export();}
}
#[test]#[ignore="isolated CHOWN-only filesystem fixture"]
fn macos_tls_profile_root_replaced_public_directory_with_identical_files_is_refused(){
    let f=ProfileFixture::ready();let dir=f.base.fixture.path().join("proxy-tls/certificates");let before=fs::read_dir(&dir).unwrap().map(|entry|{let entry=entry.unwrap();(entry.file_name(),fs::read(entry.path()).unwrap())}).collect::<Vec<_>>();let mut changed=false;
    assert!(f.run_with(||{if f.intent().exists()&&!changed{changed=true;fs::rename(&dir,f.base.fixture.path().join("previous-public-tls")).unwrap();fs::create_dir(&dir).unwrap();fs::set_permissions(&dir,fs::Permissions::from_mode(0o755)).unwrap();for(name,bytes)in &before{let p=dir.join(name);fs::write(&p,bytes).unwrap();fs::set_permissions(&p,fs::Permissions::from_mode(0o644)).unwrap();assert_eq!(fs::read(p).unwrap(),*bytes);}}Ok((ACCOUNT,MACHINE.into()))}).is_err());assert!(changed&&!f.output().exists());
}
#[test]#[ignore="isolated CHOWN-only filesystem fixture"]
fn macos_tls_profile_root_replaced_generation_with_original_children_is_refused(){
    let f=ProfileFixture::ready();let dir=f.base.fixture.path().join("proxy-tls");let original=fs::metadata(&dir).unwrap().ino();let cert=fs::metadata(dir.join("certificates")).unwrap().ino();let keys=fs::metadata(dir.join("keys")).unwrap().ino();let mut changed=false;
    assert!(f.run_with(||{if !changed&&f.intent().exists(){
        changed=true;let old=f.base.fixture.path().join("previous-generation");fs::rename(&dir,&old).unwrap();fs::create_dir(&dir).unwrap();fs::set_permissions(&dir,fs::Permissions::from_mode(0o755)).unwrap();
        fs::rename(old.join("certificates"),dir.join("certificates")).unwrap();
        // CHOWN alone cannot reparent another UID's 0700 directory: Linux must
        // update its .. entry. Preserve the inode without adding DAC/FOWNER.
        let original_keys=old.join("keys");let original_c=std::ffi::CString::new(original_keys.to_str().unwrap()).unwrap();
        assert_eq!(unsafe{libc::fchownat(libc::AT_FDCWD,original_c.as_ptr(),0,0,libc::AT_SYMLINK_NOFOLLOW)},0);
        fs::rename(&original_keys,dir.join("keys")).unwrap();let moved=std::ffi::CString::new(dir.join("keys").to_str().unwrap()).unwrap();
        assert_eq!(unsafe{libc::fchownat(libc::AT_FDCWD,moved.as_ptr(),ACCOUNT.uid,ACCOUNT.gid,libc::AT_SYMLINK_NOFOLLOW)},0);
        assert_eq!(fs::read_dir(dir.join("keys")).unwrap_err().kind(),std::io::ErrorKind::PermissionDenied);
        fs::rename(old.join("generation.json"),dir.join("generation.json")).unwrap();
        assert_ne!(fs::metadata(&dir).unwrap().ino(),original);assert_eq!(fs::metadata(dir.join("certificates")).unwrap().ino(),cert);assert_eq!(fs::metadata(dir.join("keys")).unwrap().ino(),keys);
    }Ok((ACCOUNT,MACHINE.into()))}).is_err());assert!(changed&&!f.output().exists());
}
#[test]#[ignore="isolated CHOWN-only filesystem fixture"]
fn macos_tls_profile_root_delegated_directory_identity_is_checked_without_reading_private_keys(){
    let f=ProfileFixture::ready();let dir=f.base.fixture.path().join("proxy-tls/keys");let old=fs::metadata(&dir).unwrap().ino();let mut changed=false;
    assert!(f.run_with(||{if f.intent().exists()&&!changed{changed=true;fs::rename(&dir,dir.parent().unwrap().join("previous-service-keys")).unwrap();fs::create_dir(&dir).unwrap();fs::set_permissions(&dir,fs::Permissions::from_mode(0o700)).unwrap();
        for i in 0..2{let name=format!("leaf-{i}.pk8");let p=dir.join(&name);let bytes=fs::read(f.base.input().join(&name)).unwrap();fs::write(&p,&bytes).unwrap();fs::set_permissions(&p,fs::Permissions::from_mode(0o600)).unwrap();let c=std::ffi::CString::new(p.to_str().unwrap()).unwrap();assert_eq!(unsafe{libc::chown(c.as_ptr(),ACCOUNT.uid,ACCOUNT.gid)},0);}
        let c=std::ffi::CString::new(dir.to_str().unwrap()).unwrap();assert_eq!(unsafe{libc::chown(c.as_ptr(),ACCOUNT.uid,ACCOUNT.gid)},0);let m=fs::metadata(&dir).unwrap();assert_eq!((m.uid(),m.gid(),m.mode()&0o7777),(ACCOUNT.uid,ACCOUNT.gid,0o700));assert_ne!(m.ino(),old);
    }Ok((ACCOUNT,MACHINE.into()))}).is_err());assert!(changed&&!f.output().exists());
}
#[test]#[ignore="isolated CHOWN-only filesystem fixture"]
fn macos_tls_profile_root_account_machine_anchor_and_state_drift_prevent_publication(){
    for kind in 0..5{let f=ProfileFixture::ready();let mut changed=false;assert!(f.run_with(||{if f.intent().exists(){changed=true;match kind{
        0=>return Ok((changed_record(false),MACHINE.into())),1=>return Ok((changed_record(true),MACHINE.into())),2=>return Ok((ACCOUNT,"macos|cd123456-1234-4321-abcd-0123456789ab".into())),
        3=>fs::write(f.base.fixture.public(),b"{}").unwrap(),_=>fs::write(f.base.fixture.registration().join("state.bin"),b"changed").unwrap(),
    }}Ok((ACCOUNT,MACHINE.into()))}).is_err());assert!(changed&&!f.output().exists());}
}
#[test]#[ignore="isolated CHOWN-only filesystem fixture"]
fn macos_tls_profile_root_late_remove_request_change_never_reaches_the_final_bundle(){
    let f=ProfileFixture::ready();let mut changed=false;assert!(f.run_with(||{if !changed&&f.stage().join("publication.json").exists(){let p=f.stage().join("mdm-remove.plist");let mut text=String::from_utf8(fs::read(&p).unwrap()).unwrap();let a=text.find("<key>Identifier</key><string>").unwrap()+"<key>Identifier</key><string>".len();let end=a+text[a..].find("</string>").unwrap();let at=end-1;let value=if &text[at..end]=="0"{"1"}else{"0"};text.replace_range(at..end,value);fs::write(p,text).unwrap();changed=true;}Ok((ACCOUNT,MACHINE.into()))}).is_err());assert!(changed&&!f.output().exists());
}
#[test]#[ignore="isolated CHOWN-only filesystem fixture"]
fn macos_tls_profile_root_empty_unordered_or_different_native_selection_never_exports(){
    for hosts in [vec![],vec!["b.example.com".into(),"a.example.com".into()],vec!["example.com".into()],vec!["a.example.com".into(),"a.example.com".into()],vec!["data:image/png;base64,AAAA".into()]]{
        let f=ProfileFixture::ready();assert!(tls_profile::perform(f.base.fixture.source().unwrap(),|_|Ok(hosts),||Ok((ACCOUNT,MACHINE.into()))).is_err());f.no_export();
    }
}
#[test]#[ignore="isolated CHOWN-only filesystem fixture"]
fn macos_tls_profile_root_external_manual_tls_source_does_not_become_an_owned_ca_profile(){
    let f=ProfileFixture::ready();for name in ["tls-issuance.intent.json","tls-issuance.complete.json"]{fs::remove_file(f.base.fixture.installation().join(name)).unwrap();}fs::remove_dir_all(f.base.issuer()).unwrap();assert!(f.run().is_err());f.no_export();
}
#[test]#[ignore="isolated CHOWN-only filesystem fixture"]
fn macos_tls_profile_root_import_receipts_are_retained_through_profile_publication(){
    let f=ProfileFixture::ready();let mut changed=false;assert!(f.run_with(||{if f.intent().exists()&&!changed{changed=true;let p=f.base.fixture.installation().join("tls-import.complete.json");let mut raw=String::from_utf8(fs::read(&p).unwrap()).unwrap();let a=raw.find("\"inode\":").unwrap()+"\"inode\":".len();let v=if &raw[a..a+1]=="1"{"2"}else{"1"};raw.replace_range(a..a+1,v);fs::write(p,raw).unwrap();}Ok((ACCOUNT,MACHINE.into()))}).is_err());assert!(changed&&!f.output().exists());
}
#[test]#[ignore="isolated CHOWN-only filesystem fixture"]
fn macos_tls_profile_root_removal_request_remains_readable_after_actual_signed_policy_expiry(){
    use ed25519_dalek::Signer;
    let f=ProfileFixture::ready();f.run().unwrap();let path=f.output().join("mdm-remove.plist");let before=fs::read(&path).unwrap();
    f.base.fixture.update_state(|state|{let envelope=state.shadow_policy.as_mut().unwrap();let bytes=STANDARD.decode(&envelope.payload).unwrap();let mut value:serde_json::Value=serde_json::from_slice(&bytes).unwrap();
        value["issued_at"]=serde_json::json!(milvago_browser_agent::Timestamp::now()-time::Duration::minutes(20));value["expires_at"]=serde_json::json!(milvago_browser_agent::Timestamp::now()-time::Duration::minutes(10));let bytes=serde_json::to_vec(&value).unwrap();envelope.payload=STANDARD.encode(&bytes);envelope.signature=STANDARD.encode(ed25519_dalek::SigningKey::from_bytes(&[81;32]).sign(&bytes).to_bytes());
        assert!(crate::shadow::verify(envelope,&state.public_key,state.shadow_revision,milvago_browser_agent::Timestamp::now()-time::Duration::minutes(15)).is_ok());
    });
    assert!(f.base.fixture.source().is_err());assert_eq!(fs::read(path).unwrap(),before);assert!(String::from_utf8(before).unwrap().contains("RemoveProfile"));
}
