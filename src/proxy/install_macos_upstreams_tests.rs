struct UpstreamFixture{base:TlsIssueFixture,request:serde_json::Value}
impl UpstreamFixture{
    fn new()->Self{
        let base=TlsIssueFixture::new();let root=fs::read(base.upstream_dir().join("upstream-0.der")).unwrap();
        let mut request=base.upstream.clone();request["roots"]=serde_json::json!([STANDARD.encode(root)]);
        fs::remove_dir_all(base.upstream_dir()).unwrap();Self{base,request}
    }
    fn bytes(&self)->Vec<u8>{serde_json::to_vec(&self.request).unwrap()}
    fn run(&self)->Result<()>{self.run_with(||Ok((ACCOUNT,MACHINE.into())))}
    fn run_with(&self,observe:impl FnMut()->Result<(Account,String)>)->Result<()>{upstreams::perform(self.base.fixture.source()?,&self.bytes(),observe)}
    fn intent(&self)->std::path::PathBuf{self.base.fixture.installation().join("tls-upstream.intent.json")}
    fn stage(&self)->std::path::PathBuf{self.base.fixture.installation().join(".tls-upstream.pending")}
    fn read(&self)->crate::proxy::tls_material::issuer::Upstreams{
        let d=crate::protected_unix::Directory::fixture(&self.base.upstream_dir()).unwrap();crate::proxy::tls_material::issuer::Upstreams::read(&d,&self.base.installation).unwrap()
    }
}
#[test]#[ignore="isolated root-only filesystem fixture"]
fn macos_upstreams_root_worker_limits_allow_all_256_retained_certificate_writers(){
    use rcgen::{CertificateParams,KeyPair,IsCa,BasicConstraints,KeyUsagePurpose};
    crate::proxy::install_operation::worker_limits().unwrap();
    let mut f=UpstreamFixture::new();let mut roots=Vec::new();
    for _ in 0..256{
        let mut params=CertificateParams::new(Vec::<String>::new()).unwrap();params.is_ca=IsCa::Ca(BasicConstraints::Constrained(0));params.key_usages=vec![KeyUsagePurpose::KeyCertSign];
        let root=params.self_signed(&KeyPair::generate().unwrap()).unwrap();roots.push(STANDARD.encode(root.der()));
    }
    f.request["roots"]=serde_json::json!(roots);f.run().unwrap();let captured=f.read();
    assert_eq!(captured.files().count(),257);assert_eq!(fs::read_dir(f.base.upstream_dir()).unwrap().count(),258);assert!(!f.stage().exists());
    for(index,root)in roots.iter().enumerate(){assert_eq!(fs::read(f.base.upstream_dir().join(format!("upstream-{index}.der"))).unwrap(),STANDARD.decode(root).unwrap());}
}
#[test]#[ignore="isolated root-only filesystem fixture"]
fn macos_upstreams_root_publishes_complete_private_material_then_the_actual_issuer_reads_it(){
    let f=UpstreamFixture::new();let state=fs::read(f.base.fixture.registration().join("state.bin")).unwrap();f.run().unwrap();
    let material=f.read();assert_eq!(material.files().count(),2);assert!(f.base.upstream_dir().join("upstream-publication.json").exists());assert!(!f.stage().exists());
    let dir=fs::metadata(f.base.upstream_dir()).unwrap();assert_eq!(dir.mode()&0o7777,0o700);assert_eq!((dir.uid(),dir.gid()),(0,0));
    for name in ["upstream.json","upstream-0.der","upstream-publication.json"]{let m=fs::metadata(f.base.upstream_dir().join(name)).unwrap();assert_eq!((m.uid(),m.gid(),m.mode()&0o7777,m.nlink()),(0,0,0o600,1));}
    let complete:serde_json::Value=serde_json::from_slice(&fs::read(f.base.upstream_dir().join("upstream-publication.json")).unwrap()).unwrap();
    assert_eq!(complete["schema"],2);assert!(complete.get("device").is_none());assert_eq!(complete["node"]["inode"].as_u64(),Some(dir.ino()));
    let node:crate::macos_file_identity::PersistentIdentity=serde_json::from_value(complete["node"].clone()).unwrap();assert_eq!(node,crate::macos_file_identity::PersistentIdentity::of_file(&File::open(f.base.upstream_dir()).unwrap()).unwrap());assert_eq!(complete["intent_sha256"],crate::sha256_hex(&fs::read(f.intent()).unwrap()));
    assert_eq!(state,fs::read(f.base.fixture.registration().join("state.bin")).unwrap());assert!(!f.base.fixture.path().join("proxy-tls").exists());
    f.base.run().unwrap();assert!(f.base.issuer().join("issuer-ca.pk8").exists()&&f.base.input().join("tls.json").exists());assert!(!f.base.input().join("issuer-ca.pk8").exists());
}
#[test]#[ignore="isolated root-only filesystem fixture"]
fn macos_upstreams_root_every_prepublication_fault_hides_the_final_directory_and_refuses_retry(){
    for point in [files::Fault::UpstreamsIntent,files::Fault::UpstreamsStaged,files::Fault::UpstreamsPrepared]{
        let f=UpstreamFixture::new();files::inject(point);assert!(f.run().is_err()&&files::fault_consumed());assert!(!f.base.upstream_dir().exists());
        let intent=fs::read(f.intent()).unwrap();assert!(f.run().is_err());assert_eq!(intent,fs::read(f.intent()).unwrap());
        assert!(f.base.run().is_err());assert!(!f.base.issuer().exists()&&!f.base.input().exists());
    }
}
#[test]#[ignore="isolated root-only filesystem fixture"]
fn macos_upstreams_root_lost_ack_keeps_a_complete_consumable_directory_without_reimport(){
    for point in [files::Fault::UpstreamsPublished,files::Fault::UpstreamsComplete]{
        let f=UpstreamFixture::new();files::inject(point);assert!(f.run().is_err()&&files::fault_consumed());let before=f.read().commitment();let complete=fs::read(f.base.upstream_dir().join("upstream-publication.json")).unwrap();
        assert!(f.run().is_err());assert_eq!(before,f.read().commitment());assert_eq!(complete,fs::read(f.base.upstream_dir().join("upstream-publication.json")).unwrap());f.base.run().unwrap();
    }
}
#[test]#[ignore="isolated root-only filesystem fixture"]
fn macos_upstreams_root_foreign_paths_are_never_overwritten_or_adopted(){
    for name in ["installation/tls-upstream","installation/.tls-upstream.pending","installation/tls-upstream.intent.json","installation/tls-issuer","installation/tls-source","installation/.tls-issuer.pending","installation/.tls-source.pending","installation/tls-issuance.intent.json","installation/tls-issuance.complete.json","installation/tls-import.intent.json","installation/tls-import.complete.json","proxy-tls","proxy-tls-keys",".proxy-tls.pending",".proxy-tls-keys.pending"]{
        let f=UpstreamFixture::new();let p=f.base.fixture.path().join(name);fs::write(&p,b"foreign").unwrap();let ino=fs::metadata(&p).unwrap().ino();assert!(f.run().is_err());assert_eq!(fs::read(&p).unwrap(),b"foreign");assert_eq!(fs::metadata(&p).unwrap().ino(),ino);
        if !name.ends_with("tls-upstream.intent.json"){assert!(!f.intent().exists());}
    }
}
#[test]#[ignore="isolated root-only filesystem fixture"]
fn macos_upstreams_root_input_binding_and_type_errors_leave_no_intent(){
    for(key,value)in [("installation",serde_json::json!("ff".repeat(32))),("release",serde_json::json!("0.0.0")),("edition",serde_json::json!("other")),("roots",serde_json::json!([{"mime":"image/png"}])),("roots",serde_json::json!(["data:image/png;base64,AAAA"])),("path",serde_json::json!("/outside"))]{
        let mut f=UpstreamFixture::new();f.request[key]=value;assert!(f.run().is_err());assert!(!f.intent().exists()&&!f.stage().exists()&&!f.base.upstream_dir().exists());
    }
}
#[test]#[ignore="isolated root-only filesystem fixture"]
fn macos_upstreams_root_account_guid_or_machine_change_prevents_publication(){
    for late in [false,true]{for group in [false,true]{let f=UpstreamFixture::new();let mut changed=false;
        assert!(f.run_with(||{if !late||f.intent().exists(){changed=true;Ok((changed_record(group),MACHINE.into()))}else{Ok((ACCOUNT,MACHINE.into()))}}).is_err());assert!(changed&&!f.base.upstream_dir().exists());
    }}
    let f=UpstreamFixture::new();assert!(f.run_with(||Ok((ACCOUNT,"macos|cd123456-1234-4321-abcd-0123456789ab".into()))).is_err());assert!(!f.intent().exists());
}
#[test]#[ignore="isolated root-only filesystem fixture"]
fn macos_upstreams_root_anchor_or_state_change_cannot_publish_stale_material(){
    for anchor in [false,true]{let f=UpstreamFixture::new();let mut changed=false;
        assert!(f.run_with(||{if f.intent().exists()&&!changed{changed=true;if anchor{fs::write(f.base.fixture.public(),b"{}").unwrap();}else{fs::write(f.base.fixture.registration().join("state.bin"),b"changed").unwrap();}}Ok((ACCOUNT,MACHINE.into()))}).is_err());assert!(changed&&!f.base.upstream_dir().exists());
    }
}
#[test]#[ignore="isolated root-only filesystem fixture"]
fn macos_upstreams_root_late_der_substitution_is_revalidated_before_the_atomic_rename(){
    let f=UpstreamFixture::new();let mut changed=false;
    let result=f.run_with(||{
        if !changed&&f.stage().join("upstream-publication.json").exists(){let p=f.stage().join("upstream-0.der");let mut bytes=fs::read(&p).unwrap();bytes[0]^=0xff;fs::write(p,bytes).unwrap();changed=true;}Ok((ACCOUNT,MACHINE.into()))
    });
    assert!(changed&&result.is_err()&&!f.base.upstream_dir().exists(),"late DER substitution reached the published directory");
}
#[test]#[ignore="isolated root-only filesystem fixture"]
fn macos_upstreams_root_replaced_stage_is_not_published(){
    let f=UpstreamFixture::new();let mut changed=false;
    assert!(f.run_with(||{if !changed&&f.stage().join("upstream-publication.json").exists(){changed=true;let previous=f.base.fixture.installation().join("previous-upstream-stage");fs::rename(f.stage(),&previous).unwrap();fs::create_dir(f.stage()).unwrap();fs::set_permissions(f.stage(),fs::Permissions::from_mode(0o700)).unwrap();
            for name in ["upstream.json","upstream-0.der","upstream-publication.json"]{let p=f.stage().join(name);fs::write(&p,fs::read(previous.join(name)).unwrap()).unwrap();fs::set_permissions(p,fs::Permissions::from_mode(0o600)).unwrap();}
            let d=crate::protected_unix::Directory::fixture(&f.stage()).unwrap();let value=crate::proxy::tls_material::issuer::Upstreams::read(&d,&f.base.installation).unwrap();
            let expected=crate::proxy::tls_material::issuer::Upstreams::from_request(&f.bytes(),&f.base.installation).unwrap();assert_eq!(value.commitment(),expected.commitment());}Ok((ACCOUNT,MACHINE.into()))}).is_err());assert!(changed&&!f.base.upstream_dir().exists());
}
#[test]#[ignore="isolated root-only filesystem fixture"]
fn macos_upstreams_root_bounded_stdin_preserves_old_limits_and_original_deadline(){
    use std::{io::{Write,Seek,SeekFrom},os::fd::AsRawFd,time::Duration};
    let mut file=tempfile::tempfile().unwrap();file.write_all(b"abcd").unwrap();file.seek(SeekFrom::Start(0)).unwrap();
    assert_eq!(&*provision::read_input_bounded(file.as_raw_fd(),Instant::now()+Duration::from_secs(2),4).unwrap(),b"abcd");file.seek(SeekFrom::Start(0)).unwrap();
    assert!(provision::read_input_bounded(file.as_raw_fd(),Instant::now()+Duration::from_secs(2),3).is_err());
    for limit in [0,2*1024*1024+1]{assert!(provision::read_input_bounded(file.as_raw_fd(),Instant::now()+Duration::from_secs(2),limit).is_err());}
    assert!(provision::read_input_bounded(file.as_raw_fd(),Instant::now()-Duration::from_secs(1),4).is_err());
    assert!(provision::read_input_bounded(-1,Instant::now()+Duration::from_secs(2),4).is_err());
    file.set_len(0).unwrap();file.seek(SeekFrom::Start(0)).unwrap();file.write_all(&vec![b'x';16385]).unwrap();file.seek(SeekFrom::Start(0)).unwrap();assert!(provision::read_input(file.as_raw_fd(),Instant::now()+Duration::from_secs(2)).is_err());
}
