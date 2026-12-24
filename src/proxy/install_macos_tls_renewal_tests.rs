// Included in the bounded Root installation fixture module.
fn installed_renewal_fixture(expired:bool)->TlsIssueFixture{
    install_renewal_fixture(archive_fixture(),expired)
}
fn install_renewal_fixture(f:TlsIssueFixture,expired:bool)->TlsIssueFixture{
    import_tls_source(f.fixture.source().unwrap(),||Ok((ACCOUNT,MACHINE.into()))).unwrap();
    if expired{
        historical_issued_input(&f);
        let source=f.fixture.source().unwrap();let managed=managed_archive(&f,&source).unwrap();
        let certificates=f.fixture.path().join("proxy-tls/certificates");
        for(name,bytes)in managed.archive().public_files(){fs::write(certificates.join(name),bytes).unwrap();}
        let path=f.fixture.installation().join("tls-import.intent.json");let mut value:serde_json::Value=serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();value["material"]=serde_json::json!(managed.archive().commitment());
        let intent=files::canonical_import_intent_for_test(value).unwrap();fs::write(path,&intent).unwrap();
        let path=f.fixture.path().join("proxy-tls/generation.json");let mut receipt:crate::proxy::tls_material::generation::Receipt=serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        receipt.material=managed.archive().commitment();receipt.configuration_sha256=managed.archive().configuration_hash().into();receipt.intent_sha256=crate::sha256_hex(&intent);
        let receipt=serde_json::to_vec(&receipt).unwrap();fs::write(path,&receipt).unwrap();fs::write(f.fixture.installation().join("tls-import.complete.json"),receipt).unwrap();
        managed.close().unwrap();source.finish().unwrap();
    }
    f
}
fn renew_installed(f:&TlsIssueFixture)->Result<()>{
    let result=tls_renewal::perform(f.fixture.source()?,|_|Ok(vec!["a.example.com".into(),"b.example.com".into()]),||Ok((ACCOUNT,MACHINE.into())));
    if result.is_err(){
        for(name,path)in [("private-current",f.fixture.installation().join("tls-renewal-data.json")),("private-pending",f.fixture.installation().join(".tls-renewal-data.pending.json")),("private-writing",f.fixture.installation().join(".tls-renewal-data.writing.json")),("stage",f.fixture.path().join(".proxy-tls-renewal.pending")),("stage-certificates",f.fixture.path().join(".proxy-tls-renewal.pending/certificates")),("stage-keys",f.fixture.path().join(".proxy-tls-renewal.pending/keys")),("stage-receipt",f.fixture.path().join(".proxy-tls-renewal.pending/generation.json"))]{
            if let Ok(value)=fs::symlink_metadata(path){eprintln!("RENEW_FIXTURE_STATE {name} uid={} gid={} mode={:o} bytes={}",value.uid(),value.gid(),value.mode()&0o7777,value.len());}else{eprintln!("RENEW_FIXTURE_STATE {name} absent");}
        }
    }result
}
#[test]#[ignore="isolated CHOWN-only installed renewal fixture"]
fn macos_tls_renew_root_not_due_is_a_durable_noop(){
    let f=installed_renewal_fixture(false);let root=f.fixture.path().join("proxy-tls");let inode=fs::metadata(&root).unwrap().ino();let receipt=fs::read(root.join("generation.json")).unwrap();let key=fs::read(f.issuer().join("issuer-ca.pk8")).unwrap();
    renew_installed(&f).unwrap();assert_eq!(fs::metadata(root).unwrap().ino(),inode);assert_eq!(fs::read(f.fixture.path().join("proxy-tls/generation.json")).unwrap(),receipt);assert_eq!(fs::read(f.issuer().join("issuer-ca.pk8")).unwrap(),key);
    for name in ["tls-renewal-data.json",".tls-renewal-data.pending.json",".tls-renewal-data.writing.json"]{assert!(!f.fixture.installation().join(name).exists());}
}
#[test]#[ignore="isolated CHOWN-only installed renewal fixture"]
fn macos_tls_renew_root_expired_generation_is_replaced_and_current_profile_uses_live_leafs(){
    let f=installed_renewal_fixture(true);let inode=fs::metadata(f.fixture.path().join("proxy-tls")).unwrap().ino();let old_source=fs::read(f.input().join("tls.json")).unwrap();let key=fs::read(f.issuer().join("issuer-ca.pk8")).unwrap();let ca=fs::read(f.issuer().join("local-ca.der")).unwrap();
    renew_installed(&f).unwrap();assert_ne!(fs::metadata(f.fixture.path().join("proxy-tls")).unwrap().ino(),inode);assert!(!f.fixture.path().join(".proxy-tls-renewal.pending").exists());assert!(f.fixture.installation().join("tls-renewal-data.json").is_file());
    assert_eq!(fs::read(f.input().join("tls.json")).unwrap(),old_source);assert_eq!(fs::read(f.issuer().join("issuer-ca.pk8")).unwrap(),key);assert_eq!(fs::read(f.fixture.path().join("proxy-tls/certificates/local-ca.der")).unwrap(),ca);
    tls_profile::perform(f.fixture.source().unwrap(),|_|Ok(vec!["a.example.com".into(),"b.example.com".into()]),||Ok((ACCOUNT,MACHINE.into()))).unwrap();
    assert_eq!(fs::read(f.fixture.path().join("proxy-trust/local-ca.der")).unwrap(),ca);
}
#[test]#[ignore="isolated CHOWN-only installed renewal fixture"]
fn macos_tls_renew_root_immediate_repeat_keeps_current_keys_and_receipt(){
    let f=installed_renewal_fixture(true);renew_installed(&f).unwrap();let receipt=fs::read(f.fixture.path().join("proxy-tls/generation.json")).unwrap();let private=fs::read(f.fixture.installation().join("tls-renewal-data.json")).unwrap();renew_installed(&f).unwrap();assert_eq!(fs::read(f.fixture.path().join("proxy-tls/generation.json")).unwrap(),receipt);assert_eq!(fs::read(f.fixture.installation().join("tls-renewal-data.json")).unwrap(),private);
}
#[test]#[ignore="isolated CHOWN-only installed renewal fixture"]
fn macos_tls_renew_root_foreign_public_stage_is_preserved(){
    let f=installed_renewal_fixture(true);let stage=f.fixture.path().join(".proxy-tls-renewal.pending");fs::create_dir(&stage).unwrap();fs::set_permissions(&stage,fs::Permissions::from_mode(0o755)).unwrap();fs::write(stage.join("foreign"),b"preserve").unwrap();let receipt=fs::read(f.fixture.path().join("proxy-tls/generation.json")).unwrap();assert!(renew_installed(&f).is_err());assert_eq!(fs::read(stage.join("foreign")).unwrap(),b"preserve");assert_eq!(fs::read(f.fixture.path().join("proxy-tls/generation.json")).unwrap(),receipt);
}
#[test]#[ignore="isolated CHOWN-only installed renewal fixture"]
fn macos_tls_renew_root_foreign_private_pending_is_preserved(){
    let f=installed_renewal_fixture(true);let path=f.fixture.installation().join(".tls-renewal-data.pending.json");fs::write(&path,b"\x89PNG\r\n").unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o600)).unwrap();let receipt=fs::read(f.fixture.path().join("proxy-tls/generation.json")).unwrap();assert!(renew_installed(&f).is_err());assert_eq!(fs::read(path).unwrap(),b"\x89PNG\r\n");assert_eq!(fs::read(f.fixture.path().join("proxy-tls/generation.json")).unwrap(),receipt);
}
#[test]#[ignore="isolated CHOWN-only installed renewal fixture"]
fn macos_tls_renew_root_faults_resume_exact_data_without_reissuing_committed_keys(){
    for point in [files::Fault::RenewWritingCreate,files::Fault::RenewIntent,files::Fault::RenewStage,files::Fault::RenewPublicPrefix,files::Fault::RenewLeaves,files::Fault::RenewFirstDelegate,files::Fault::RenewDelegated,files::Fault::RenewReceiptCreate,files::Fault::RenewReceiptReady,files::Fault::RenewBeforeSwap,files::Fault::RenewAfterSwap,files::Fault::RenewPromoted,files::Fault::RenewGcFile,files::Fault::RenewGcKeysClaimed,files::Fault::RenewGcReceipt,files::Fault::RenewAck]{
        let f=installed_renewal_fixture(true);let ca_key=fs::read(f.issuer().join("issuer-ca.pk8")).unwrap();let original=fs::read(f.input().join("tls.json")).unwrap();
        files::inject(point);assert!(renew_installed(&f).is_err()&&files::fault_consumed());
        let committed=[".tls-renewal-data.pending.json","tls-renewal-data.json"].into_iter().find_map(|name|{
            let path=f.fixture.installation().join(name);fs::read(path).ok().map(|bytes|serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()["material"].clone())
        });
        renew_installed(&f).unwrap();assert!(!f.fixture.path().join(".proxy-tls-renewal.pending").exists());assert!(!f.fixture.installation().join(".tls-renewal-data.pending.json").exists());assert!(!f.fixture.installation().join(".tls-renewal-data.writing.json").exists());
        let current:serde_json::Value=serde_json::from_slice(&fs::read(f.fixture.installation().join("tls-renewal-data.json")).unwrap()).unwrap();if let Some(before)=committed{assert_eq!(current["material"],before);}
        assert_eq!(fs::read(f.issuer().join("issuer-ca.pk8")).unwrap(),ca_key);assert_eq!(fs::read(f.input().join("tls.json")).unwrap(),original);
        let receipt=fs::read(f.fixture.path().join("proxy-tls/generation.json")).unwrap();renew_installed(&f).unwrap();assert_eq!(fs::read(f.fixture.path().join("proxy-tls/generation.json")).unwrap(),receipt);
    }
}
fn short_pending(f:&TlsIssueFixture)->milvago_browser_agent::Timestamp{
    files::inject(files::Fault::RenewIntent);assert!(renew_installed(f).is_err()&&files::fault_consumed());
    let source=f.fixture.source().unwrap();let managed=managed_archive(f,&source).unwrap();let anchor=source.installation.private_binding().unwrap().unwrap();let stamp=tls_issue::source_stamp(&source,anchor.bytes());
    let path=f.fixture.installation().join(".tls-renewal-data.pending.json");let bytes=Zeroizing::new(fs::read(&path).unwrap());
    let data=crate::proxy::tls_material::renewal_data::Data::parse(&bytes,stamp,&f.installation,ACCOUNT.uid,ACCOUNT.gid,managed.archive().ca()).unwrap();
    let expiry=milvago_browser_agent::Timestamp::from_unix(milvago_browser_agent::Timestamp::now().timestamp()+3,0).unwrap();let key=Zeroizing::new(fs::read(f.issuer().join("issuer-ca.pk8")).unwrap());
    let data=data.with_leaf_expiry_for_test(&key,expiry).unwrap();fs::write(path,&*data.encode().unwrap()).unwrap();anchor.close().unwrap();managed.close().unwrap();source.finish().unwrap();expiry
}
fn wait_fixture_expiry(expiry:milvago_browser_agent::Timestamp){let deadline=Instant::now()+std::time::Duration::from_secs(5);while milvago_browser_agent::Timestamp::now()<expiry{assert!(Instant::now()<deadline);std::thread::sleep(std::time::Duration::from_millis(10));}}
#[test]#[ignore="isolated CHOWN-only installed renewal fixture"]
fn macos_tls_renew_root_pending_expiry_during_stage_cannot_swap(){
    let f=installed_renewal_fixture(true);let expiry=short_pending(&f);let original=fs::read(f.fixture.path().join("proxy-tls/generation.json")).unwrap();let mut waited=false;
    assert!(tls_renewal::perform(f.fixture.source().unwrap(),|_|Ok(vec!["a.example.com".into(),"b.example.com".into()]),||{
        if !waited&&f.fixture.path().join(".proxy-tls-renewal.pending/generation.json").exists(){waited=true;wait_fixture_expiry(expiry);}Ok((ACCOUNT,MACHINE.into()))
    }).is_err());assert!(waited);assert_eq!(fs::read(f.fixture.path().join("proxy-tls/generation.json")).unwrap(),original);
    renew_installed(&f).unwrap();assert!(!f.fixture.path().join(".proxy-tls-renewal.pending").exists());
}
#[test]#[ignore="isolated CHOWN-only installed renewal fixture"]
fn macos_tls_renew_root_expiry_during_gc_requires_fresh_generation_before_success(){
    let f=installed_renewal_fixture(true);let expiry=short_pending(&f);let pending:serde_json::Value=serde_json::from_slice(&fs::read(f.fixture.installation().join(".tls-renewal-data.pending.json")).unwrap()).unwrap();let mut waited=false;
    tls_renewal::perform(f.fixture.source().unwrap(),|_|Ok(vec!["a.example.com".into(),"b.example.com".into()]),||{
        if !waited&&f.fixture.installation().join("tls-renewal-data.json").exists(){waited=true;wait_fixture_expiry(expiry);}Ok((ACCOUNT,MACHINE.into()))
    }).unwrap();assert!(waited);let current:serde_json::Value=serde_json::from_slice(&fs::read(f.fixture.installation().join("tls-renewal-data.json")).unwrap()).unwrap();assert_ne!(current["material"],pending["material"]);
    let source=f.fixture.source().unwrap();let anchor=source.installation.private_binding().unwrap().unwrap();let current=tls_renewal::current(&source,anchor.bytes(),&f.installation).unwrap();assert!(current.material().expires_at().unwrap()>milvago_browser_agent::Timestamp::now()+time::Duration::days(1));current.close().unwrap();anchor.close().unwrap();source.finish().unwrap();
}
#[test]#[ignore="isolated CHOWN-only installed renewal fixture"]
fn macos_tls_renew_root_expiry_after_all_closes_cannot_be_acknowledged(){
    let f=installed_renewal_fixture(true);short_pending(&f);files::inject(files::Fault::RenewAckExpiryDelay);assert!(renew_installed(&f).is_err()&&files::fault_consumed());
    assert!(f.fixture.installation().join("tls-renewal-data.json").exists());assert!(!f.fixture.path().join(".proxy-tls-renewal.pending").exists());renew_installed(&f).unwrap();
}
#[test]#[ignore="isolated CHOWN-only installed renewal fixture"]
fn macos_tls_renew_root_expiry_after_last_der_check_cannot_enter_swap_syscall(){
    let f=installed_renewal_fixture(true);short_pending(&f);let original=fs::read(f.fixture.path().join("proxy-tls/generation.json")).unwrap();files::inject(files::Fault::RenewBeforeSwapExpiryDelay);
    assert!(renew_installed(&f).is_err()&&files::fault_consumed());assert_eq!(fs::read(f.fixture.path().join("proxy-tls/generation.json")).unwrap(),original);renew_installed(&f).unwrap();
}
fn make_current_due(f:&TlsIssueFixture){
    let source=f.fixture.source().unwrap();let managed=managed_archive(f,&source).unwrap();let anchor=source.installation.private_binding().unwrap().unwrap();let stamp=tls_issue::source_stamp(&source,anchor.bytes());
    let path=f.fixture.installation().join("tls-renewal-data.json");let raw=Zeroizing::new(fs::read(&path).unwrap());let data=crate::proxy::tls_material::renewal_data::Data::parse(&raw,stamp,&f.installation,ACCOUNT.uid,ACCOUNT.gid,managed.archive().ca()).unwrap();
    let key=Zeroizing::new(fs::read(f.issuer().join("issuer-ca.pk8")).unwrap());let data=data.with_leaf_expiry_for_test(&key,milvago_browser_agent::Timestamp::now()+time::Duration::days(2)).unwrap();let material=data.live().unwrap();
    for(name,bytes)in material.public_files(){fs::write(f.fixture.path().join("proxy-tls/certificates").join(name),bytes).unwrap();}
    let path_receipt=f.fixture.path().join("proxy-tls/generation.json");let mut receipt:crate::proxy::tls_material::generation::Receipt=serde_json::from_slice(&fs::read(&path_receipt).unwrap()).unwrap();receipt.intent_sha256=data.digest().unwrap();receipt.material=material.commitment();receipt.configuration_sha256=data.archive().unwrap().configuration_hash().into();
    fs::write(path_receipt,serde_json::to_vec(&receipt).unwrap()).unwrap();fs::write(path,&*data.encode().unwrap()).unwrap();anchor.close().unwrap();managed.close().unwrap();source.finish().unwrap();
}
#[test]#[ignore="isolated CHOWN-only installed renewal fixture"]
fn macos_tls_renew_root_repeated_due_cycles_keep_bounded_retention_and_original_custody(){
    let f=installed_renewal_fixture(true);let original=fs::read(f.input().join("tls.json")).unwrap();let key=fs::read(f.issuer().join("issuer-ca.pk8")).unwrap();renew_installed(&f).unwrap();let mut previous=fs::read(f.fixture.path().join("proxy-tls/generation.json")).unwrap();
    for _ in 0..3{make_current_due(&f);renew_installed(&f).unwrap();let receipt=fs::read(f.fixture.path().join("proxy-tls/generation.json")).unwrap();assert_ne!(receipt,previous);previous=receipt;
        for name in [".tls-renewal-data.pending.json",".tls-renewal-data.writing.json"]{assert!(!f.fixture.installation().join(name).exists());}assert!(!f.fixture.path().join(".proxy-tls-renewal.pending").exists());
        let raw=fs::read(f.fixture.installation().join("tls-renewal-data.json")).unwrap();assert!(raw.len()<32*1024);let value:serde_json::Value=serde_json::from_slice(&raw).unwrap();assert_eq!(value["private"].as_object().unwrap().len(),2);assert!(value["previous"].get("private").is_none());assert!(value["previous"].get("previous").is_none());assert!(value["previous"]["public"].as_object().unwrap().keys().all(|name|!name.ends_with(".pk8")));
    }assert_eq!(fs::read(f.input().join("tls.json")).unwrap(),original);assert_eq!(fs::read(f.issuer().join("issuer-ca.pk8")).unwrap(),key);
}
#[test]#[ignore="isolated CHOWN-only installed renewal fixture"]
fn macos_tls_renew_root_late_account_guid_and_machine_drift_prevent_publication(){
    for kind in 0..3{let f=installed_renewal_fixture(true);let original=fs::read(f.fixture.path().join("proxy-tls/generation.json")).unwrap();let mut changed=false;
        assert!(tls_renewal::perform(f.fixture.source().unwrap(),|_|Ok(vec!["a.example.com".into(),"b.example.com".into()]),||{
            if f.fixture.path().join(".proxy-tls-renewal.pending/generation.json").exists(){changed=true;if kind==2{return Ok((ACCOUNT,"macos|cd123456-1234-4321-abcd-0123456789ab".into()));}return Ok((changed_record(kind==1),MACHINE.into()));}Ok((ACCOUNT,MACHINE.into()))
        }).is_err());assert!(changed);assert_eq!(fs::read(f.fixture.path().join("proxy-tls/generation.json")).unwrap(),original);
    }
}
#[test]#[ignore="isolated CHOWN-only installed renewal fixture"]
fn macos_tls_renew_root_late_public_bytes_are_rechecked_before_swap(){
    let f=installed_renewal_fixture(true);let original=fs::read(f.fixture.path().join("proxy-tls/generation.json")).unwrap();let mut changed=false;
    assert!(tls_renewal::perform(f.fixture.source().unwrap(),|_|Ok(vec!["a.example.com".into(),"b.example.com".into()]),||{
        let stage=f.fixture.path().join(".proxy-tls-renewal.pending");if !changed&&stage.join("generation.json").exists(){changed=true;fs::write(stage.join("certificates/local-ca.der"),b"changed").unwrap();}Ok((ACCOUNT,MACHINE.into()))
    }).is_err());assert!(changed);assert_eq!(fs::read(f.fixture.path().join("proxy-tls/generation.json")).unwrap(),original);assert_eq!(fs::read(f.fixture.path().join(".proxy-tls-renewal.pending/certificates/local-ca.der")).unwrap(),b"changed");
}
#[test]#[ignore="isolated CHOWN-only installed renewal fixture"]
fn macos_tls_renew_root_foreign_retired_key_is_preserved_until_explicit_reconciliation(){
    let f=installed_renewal_fixture(true);let mut added=false;
    assert!(tls_renewal::perform(f.fixture.source().unwrap(),|_|Ok(vec!["a.example.com".into(),"b.example.com".into()]),||{
        if !added&&f.fixture.installation().join("tls-renewal-data.json").exists(){
            added=true;let keys=f.fixture.path().join(".proxy-tls-renewal.pending/keys");let dir=std::ffi::CString::new(keys.as_os_str().as_encoded_bytes()).unwrap();assert_eq!(unsafe{libc::chown(dir.as_ptr(),0,0)},0);let path=keys.join("foreign.pk8");fs::write(&path,b"preserve").unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o600)).unwrap();let path=std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();assert_eq!(unsafe{libc::chown(path.as_ptr(),ACCOUNT.uid,ACCOUNT.gid)},0);assert_eq!(unsafe{libc::chown(dir.as_ptr(),ACCOUNT.uid,ACCOUNT.gid)},0);
        }Ok((ACCOUNT,MACHINE.into()))
    }).is_err());assert!(added);let path=f.fixture.path().join(".proxy-tls-renewal.pending/keys/foreign.pk8");assert_eq!(fs::symlink_metadata(&path).unwrap().uid(),ACCOUNT.uid);fs::remove_file(path).unwrap();let receipt=fs::read(f.fixture.path().join("proxy-tls/generation.json")).unwrap();renew_installed(&f).unwrap();assert_eq!(fs::read(f.fixture.path().join("proxy-tls/generation.json")).unwrap(),receipt);assert!(!f.fixture.path().join(".proxy-tls-renewal.pending").exists());
}

fn pending_codec_fixture()->(TlsIssueFixture,Zeroizing<Vec<u8>>){
    let f=installed_renewal_fixture(true);files::inject(files::Fault::RenewIntent);assert!(renew_installed(&f).is_err()&&files::fault_consumed());
    let raw=Zeroizing::new(fs::read(f.fixture.installation().join(".tls-renewal-data.pending.json")).unwrap());(f,raw)
}
fn reject_pending_bytes(f:&TlsIssueFixture,bytes:&[u8]){
    let pending=f.fixture.installation().join(".tls-renewal-data.pending.json");let receipt=fs::read(f.fixture.path().join("proxy-tls/generation.json")).unwrap();
    fs::write(&pending,bytes).unwrap();assert!(renew_installed(f).is_err());assert_eq!(fs::read(&pending).unwrap(),bytes);assert_eq!(fs::read(f.fixture.path().join("proxy-tls/generation.json")).unwrap(),receipt);assert!(!f.fixture.path().join(".proxy-tls-renewal.pending").exists());
}
fn canonical_pending(value:serde_json::Value)->Zeroizing<Vec<u8>>{crate::proxy::tls_material::renewal_data::Data::canonical_for_test(value).unwrap()}
#[test]#[ignore="isolated CHOWN-only installed renewal fixture"]
fn macos_tls_renew_root_codec_rejects_canonical_identity_and_commitment_rebinding(){
    let(f,raw)=pending_codec_fixture();let original:serde_json::Value=serde_json::from_slice(&raw).unwrap();
    for(field,replacement)in [("schema",serde_json::json!(2)),("edition",serde_json::json!("other")),("release",serde_json::json!("9.99.99")),("installation",serde_json::json!("22".repeat(32))),("uid",serde_json::json!(ACCOUNT.uid+1)),("gid",serde_json::json!(ACCOUNT.gid+1)),("source",serde_json::json!(vec![7u8;32])),("ca_sha256",serde_json::json!("ff".repeat(32))),("material",serde_json::json!(vec![9u8;32]))]{
        let mut value=original.clone();value[field]=replacement;reject_pending_bytes(&f,&canonical_pending(value));
    }
    fs::write(f.fixture.installation().join(".tls-renewal-data.pending.json"),&*raw).unwrap();renew_installed(&f).unwrap();
}
#[test]#[ignore="isolated CHOWN-only installed renewal fixture"]
fn macos_tls_renew_root_codec_rejects_unknown_duplicate_noncanonical_and_binary_documents(){
    let(f,raw)=pending_codec_fixture();let mut unknown:serde_json::Value=serde_json::from_slice(&raw).unwrap();unknown["unknown"]=serde_json::json!(true);
    let mut whitespace=raw.to_vec();whitespace.push(b'\n');let mut trailing=raw.to_vec();trailing.extend_from_slice(b"{}");
    let duplicate=raw.strip_prefix(b"{\"schema\":1,").unwrap();let mut duplicate_bytes=b"{\"schema\":1,\"schema\":1,".to_vec();duplicate_bytes.extend_from_slice(duplicate);
    let reordered=serde_json::to_vec(&serde_json::from_slice::<serde_json::Value>(&raw).unwrap()).unwrap();assert_ne!(reordered.as_slice(),raw.as_slice());
    for bytes in [b"\x89PNG\r\n".to_vec(),b"{}".to_vec(),serde_json::to_vec(&unknown).unwrap(),whitespace,trailing,duplicate_bytes,reordered]{reject_pending_bytes(&f,&bytes);}
}
#[test]#[ignore="isolated CHOWN-only installed renewal fixture"]
fn macos_tls_renew_root_codec_rejects_missing_foreign_and_replaced_keys_or_certificates(){
    use base64::Engine as _;let(f,raw)=pending_codec_fixture();let original:serde_json::Value=serde_json::from_slice(&raw).unwrap();
    for kind in 0..7{let mut value=original.clone();match kind{
        0=>{value["private"]["issuer-ca.pk8"]=value["private"]["leaf-0.pk8"].clone();},
        1=>{value["private"].as_object_mut().unwrap().remove("leaf-0.pk8");},
        2=>{let old=value["private"].as_object_mut().unwrap().remove("leaf-0.pk8").unwrap();value["private"]["../leaf-0.pk8"]=old;},
        3=>{value["private"]["leaf-0.pk8"]=serde_json::json!(base64::engine::general_purpose::STANDARD.encode(b"\x89PNG\r\n"));},
        4=>{value["public"]["local-ca.der"]=value["public"]["leaf-0-0.der"].clone();},
        5=>{value["public"]["unexpected.der"]=value["public"]["local-ca.der"].clone();},
        _=>{value["previous"]["public"]["issuer-ca.pk8"]=value["private"]["leaf-0.pk8"].clone();},
    }reject_pending_bytes(&f,&canonical_pending(value));}
}
#[test]#[ignore="isolated CHOWN-only installed renewal fixture"]
fn macos_tls_renew_root_codec_rejects_invalid_noncanonical_and_oversized_base64(){
    use base64::Engine as _;let(f,raw)=pending_codec_fixture();let original:serde_json::Value=serde_json::from_slice(&raw).unwrap();
    for(map,name)in [("public","local-ca.der"),("private","leaf-0.pk8")]{for encoded in ["", "%%%", "AA", "AB==", "Zg==\n"]{let mut value=original.clone();value[map][name]=serde_json::json!(encoded);reject_pending_bytes(&f,&canonical_pending(value));}}
    for previous in [false,true]{let mut value=original.clone();let encoded=base64::engine::general_purpose::STANDARD.encode(vec![0u8;16*1024+1]);if previous{value["previous"]["public"]["local-ca.der"]=serde_json::json!(encoded);}else{value["public"]["local-ca.der"]=serde_json::json!(encoded);}reject_pending_bytes(&f,&canonical_pending(value));}
    let mut value=original.clone();value["private"]["leaf-0.pk8"]=serde_json::json!(base64::engine::general_purpose::STANDARD.encode(vec![0u8;16*1024+1]));reject_pending_bytes(&f,&canonical_pending(value));
    let mut value=original;value["previous"]["public"]["local-ca.der"]=serde_json::json!("AB==");reject_pending_bytes(&f,&canonical_pending(value));
}
#[test]#[ignore="isolated CHOWN-only installed renewal fixture"]
fn macos_tls_renew_root_previous_receipt_cannot_replace_actual_current_nodes_or_material(){
    let(f,raw)=pending_codec_fixture();let original:serde_json::Value=serde_json::from_slice(&raw).unwrap();
    for kind in 0..6{let mut value=original.clone();let receipt=&mut value["previous"]["receipt"];match kind{
        0=>receipt["generation"]["inode"]=serde_json::json!(receipt["generation"]["inode"].as_u64().unwrap()+1),
        1=>receipt["public"]["inode"]=serde_json::json!(receipt["public"]["inode"].as_u64().unwrap()+1),
        2=>receipt["keys"]["inode"]=serde_json::json!(receipt["keys"]["inode"].as_u64().unwrap()+1),
        3=>receipt["intent_sha256"]=serde_json::json!("ff".repeat(32)),
        4=>receipt["material"]=serde_json::json!(vec![8u8;32]),
        _=>receipt["configuration_sha256"]=serde_json::json!("ff".repeat(32)),
    }reject_pending_bytes(&f,&canonical_pending(value));}
}
#[test]#[ignore="isolated CHOWN-only installed renewal fixture"]
fn macos_tls_renew_root_private_record_oversize_symlink_and_hardlink_are_preserved(){
    for kind in 0..3{let(f,raw)=pending_codec_fixture();let pending=f.fixture.installation().join(".tls-renewal-data.pending.json");let held=f.fixture.installation().join("held-renewal-data.json");let receipt=fs::read(f.fixture.path().join("proxy-tls/generation.json")).unwrap();
        if kind==0{let file=fs::OpenOptions::new().write(true).open(&pending).unwrap();file.set_len((crate::proxy::tls_material::renewal_data::LIMIT+1)as u64).unwrap();}
        else{fs::rename(&pending,&held).unwrap();if kind==1{std::os::unix::fs::symlink(&held,&pending).unwrap();}else{fs::hard_link(&held,&pending).unwrap();}}
        assert!(renew_installed(&f).is_err());assert_eq!(fs::read(f.fixture.path().join("proxy-tls/generation.json")).unwrap(),receipt);assert!(!f.fixture.path().join(".proxy-tls-renewal.pending").exists());
        match kind{0=>assert_eq!(fs::metadata(&pending).unwrap().len(),(crate::proxy::tls_material::renewal_data::LIMIT+1)as u64),1=>{assert_eq!(fs::read_link(&pending).unwrap(),held);assert_eq!(fs::read(held).unwrap().as_slice(),raw.as_slice());},_=>{assert_eq!(fs::metadata(&pending).unwrap().nlink(),2);assert_eq!(fs::read(held).unwrap().as_slice(),raw.as_slice());}}
    }
}
#[test]#[ignore="isolated CHOWN-only installed renewal fixture"]
fn macos_tls_renew_root_retired_public_links_are_refused_without_touching_external_files(){
    for hard in [false,true]{let f=installed_renewal_fixture(true);files::inject(files::Fault::RenewPromoted);assert!(renew_installed(&f).is_err()&&files::fault_consumed());
        let old=f.fixture.path().join(".proxy-tls-renewal.pending/certificates/local-ca.der");let held=f.fixture.path().join("retired-ca-held.der");fs::rename(&old,&held).unwrap();let original=fs::read(&held).unwrap();
        if hard{fs::hard_link(&held,&old).unwrap();}else{std::os::unix::fs::symlink(&held,&old).unwrap();}
        let receipt=fs::read(f.fixture.path().join("proxy-tls/generation.json")).unwrap();assert!(renew_installed(&f).is_err());assert_eq!(fs::read(&held).unwrap(),original);assert_eq!(fs::read(f.fixture.path().join("proxy-tls/generation.json")).unwrap(),receipt);
        if hard{assert_eq!(fs::metadata(&held).unwrap().nlink(),2);}else{assert_eq!(fs::read_link(&old).unwrap(),held);}
    }
}
