// Synthetic PKI, real rustls/reqwest HTTPS, isolated loopback only.
struct EnrollTlsMaterials{ca_pem:String,valid:Arc<rustls::ServerConfig>,wrong_name:Arc<rustls::ServerConfig>,expired:Arc<rustls::ServerConfig>,future:Arc<rustls::ServerConfig>}
fn enroll_tls_pem(der:&[u8])->String{
    let text=STANDARD.encode(der);let mut pem=String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in text.as_bytes().chunks(64){pem.push_str(std::str::from_utf8(chunk).unwrap());pem.push('\n');}
    pem.push_str("-----END CERTIFICATE-----\n");pem
}
fn enroll_tls_materials()->EnrollTlsMaterials{
    use rcgen::{CertificateParams,DnType,IsCa,BasicConstraints,KeyPair,Issuer,KeyUsagePurpose,ExtendedKeyUsagePurpose};
    let now=time::OffsetDateTime::now_utc();let mut root=CertificateParams::default();
    root.distinguished_name.push(DnType::CommonName,"Milvago isolated enrollment test CA");root.is_ca=IsCa::Ca(BasicConstraints::Constrained(0));
    root.not_before=now-time::Duration::days(10);root.not_after=now+time::Duration::days(10);
    root.key_usages=vec![KeyUsagePurpose::KeyCertSign,KeyUsagePurpose::CrlSign];
    let root_key=KeyPair::generate().unwrap();let root_certificate=root.self_signed(&root_key).unwrap();let ca_pem=enroll_tls_pem(root_certificate.der());
    let issuer=Issuer::new(root,root_key);let mut configs=Vec::new();
    for kind in 0..4{
        let mut leaf=CertificateParams::new(vec![if kind==1{"other.example.invalid".into()}else{"127.0.0.1".into()}]).unwrap();
        leaf.distinguished_name.push(DnType::CommonName,"Milvago isolated enrollment test server");
        leaf.not_before=now-time::Duration::hours(1);leaf.not_after=now+time::Duration::days(1);
        if kind==2{leaf.not_before=now-time::Duration::days(2);leaf.not_after=now-time::Duration::days(1);}
        if kind==3{leaf.not_before=now+time::Duration::days(1);leaf.not_after=now+time::Duration::days(2);}
        leaf.key_usages=vec![KeyUsagePurpose::DigitalSignature];leaf.extended_key_usages=vec![ExtendedKeyUsagePurpose::ServerAuth];
        let key=KeyPair::generate().unwrap();let certificate=leaf.signed_by(&key,&issuer).unwrap();
        let mut config=rustls::ServerConfig::builder_with_provider(rustls::crypto::ring::default_provider().into()).with_safe_default_protocol_versions().unwrap()
            .with_no_client_auth().with_single_cert(vec![certificate.der().clone(),root_certificate.der().clone()],rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()).into()).unwrap();
        config.alpn_protocols=vec![b"http/1.1".to_vec()];config.max_early_data_size=0;config.send_tls13_tickets=0;
        config.session_storage=Arc::new(rustls::server::NoServerSessionStorage{});configs.push(Arc::new(config));
    }
    let mut configs=configs.into_iter();EnrollTlsMaterials{ca_pem,valid:configs.next().unwrap(),wrong_name:configs.next().unwrap(),expired:configs.next().unwrap(),future:configs.next().unwrap()}
}
impl EnrollFixture{
    fn trust_tls(&self,pem:&str,approved:bool){
        let config=self.fixture.path().join("config");let certs=config.join("certs");fs::create_dir_all(&certs).unwrap();
        for path in [&config,&certs]{fs::set_permissions(path,fs::Permissions::from_mode(0o755)).unwrap();}
        fs::write(certs.join("ca.pem"),pem).unwrap();fs::set_permissions(certs.join("ca.pem"),fs::Permissions::from_mode(0o644)).unwrap();
        fs::write(config.join("milvago.toml"),format!("[tls]\nallow_private_ca={}\nca_file=\"certs/ca.pem\"\n",approved)).unwrap();
        fs::set_permissions(config.join("milvago.toml"),fs::Permissions::from_mode(0o644)).unwrap();
    }
}
fn enroll_tls_refusal(config:Arc<rustls::ServerConfig>,pem:Option<&str>){
    let mut fixture=EnrollFixture::with_server(Some(config));if let Some(pem)=pem{fixture.trust_tls(pem,true);}
    assert!(fixture.context("synthetic").is_ok());assert!(fixture.run().is_err());fixture.server.finish();
    let control=fixture.server.control.lock().unwrap();assert!(control.connections>=1&&control.tls_started>=1);assert_eq!(control.handshakes,0);
    assert!(control.tls_failures>=1&&control.seen.is_empty());drop(control);
    assert!(fixture.state().credential.is_empty()&&fixture.state().pending_installation.is_some());fixture.assert_no_grant();
}
#[test]#[ignore="isolated root cap0 HTTPS fixture"]
fn macos_enrollment_tls_approved_private_ca_completes_all_three_real_handshakes(){
    let materials=enroll_tls_materials();let mut fixture=EnrollFixture::with_server(Some(materials.valid));fixture.trust_tls(&materials.ca_pem,true);
    assert!(fixture.strict);fixture.run().unwrap();fixture.server.finish();
    let control=fixture.server.control.lock().unwrap();assert_eq!((control.connections,control.tls_started,control.handshakes,control.tls_failures),(3,3,3,0));
    assert_eq!(control.seen.iter().map(|r|r.path.as_str()).collect::<Vec<_>>(),["/v2/install","/v4/policy","/v3/detection-catalog"]);assert_eq!(control.lock_checks,3);drop(control);
    assert_eq!(fixture.state().device_id,fixture.device);fixture.fixture.publish().unwrap();assert!(fixture.fixture.public().exists());
}
#[test]#[ignore="isolated root cap0 HTTPS fixture"]
fn macos_enrollment_tls_missing_private_ca_sends_no_http_secret(){
    let materials=enroll_tls_materials();enroll_tls_refusal(materials.valid,None);
}
#[test]#[ignore="isolated root cap0 HTTPS fixture"]
fn macos_enrollment_tls_foreign_ca_cannot_authenticate_the_server(){
    let materials=enroll_tls_materials();let foreign=enroll_tls_materials();enroll_tls_refusal(materials.valid,Some(&foreign.ca_pem));
}
#[test]#[ignore="isolated root cap0 HTTPS fixture"]
fn macos_enrollment_tls_name_and_certificate_dates_are_checked(){
    let materials=enroll_tls_materials();
    let mut valid=EnrollFixture::with_server(Some(materials.valid.clone()));valid.trust_tls(&materials.ca_pem,true);valid.run().unwrap();valid.server.finish();
    assert_eq!(valid.server.control.lock().unwrap().handshakes,3);
    for config in [materials.wrong_name,materials.expired,materials.future]{enroll_tls_refusal(config,Some(&materials.ca_pem));}
}
#[test]#[ignore="isolated root cap0 HTTPS fixture"]
fn macos_enrollment_tls_unapproved_ca_sends_no_http_secret(){
    let materials=enroll_tls_materials();let mut fixture=EnrollFixture::with_server(Some(materials.valid));fixture.trust_tls(&materials.ca_pem,false);
    assert!(fixture.run().is_err());fixture.server.finish();let control=fixture.server.control.lock().unwrap();
    assert!(control.connections>=1&&control.tls_started>=1);assert_eq!(control.handshakes,0);
    assert!(control.tls_failures>=1&&control.seen.is_empty());drop(control);
    assert!(fixture.state().credential.is_empty()&&fixture.state().pending_installation.is_some());fixture.assert_no_grant();
}
#[test]#[ignore="isolated root cap0 HTTPS fixture"]
fn macos_enrollment_tls_approval_after_failed_handshake_preserves_pending_identity(){
    let materials=enroll_tls_materials();let mut fixture=EnrollFixture::with_server(Some(materials.valid));
    assert!(fixture.run().is_err());let pending=fixture.state().pending_installation.unwrap();fixture.trust_tls(&materials.ca_pem,true);fixture.run().unwrap();fixture.server.finish();
    let requests=fixture.requests();assert_eq!(requests.len(),3);assert_eq!(requests[0].body["installation_id"],pending.installation_id.to_string());
    assert_eq!(requests[0].body["installation_secret"],pending.installation_secret);assert_eq!(fixture.state().device_id,fixture.device);
}
#[test]#[ignore="isolated root cap0 HTTPS fixture"]
fn macos_enrollment_tls_lost_response_reuses_frozen_authenticated_post(){
    let materials=enroll_tls_materials();let mut fixture=EnrollFixture::with_server(Some(materials.valid));fixture.trust_tls(&materials.ca_pem,true);fixture.server.control.lock().unwrap().drop_first=true;
    assert!(fixture.run().is_err());assert!(fixture.state().credential.is_empty());let pending=fixture.state().pending_installation.unwrap();
    fixture.run().unwrap();fixture.server.finish();let requests=fixture.requests();assert_eq!(requests.len(),4);
    assert_eq!(enroll_core_request(&requests[0].body),enroll_core_request(&requests[1].body));assert_eq!(requests[1].body["installation_secret"],pending.installation_secret);
    assert_eq!(fixture.server.control.lock().unwrap().handshakes,4);
}
#[test]#[ignore="isolated root cap0 HTTPS fixture"]
fn macos_enrollment_tls_authenticated_channel_does_not_authorize_modified_policy(){
    use ed25519_dalek::Signer;
    let materials=enroll_tls_materials();let mut fixture=EnrollFixture::with_server(Some(materials.valid));fixture.trust_tls(&materials.ca_pem,true);
    let mut envelope=fixture.policy.clone();let mut payload:serde_json::Value=serde_json::from_slice(&STANDARD.decode(&envelope.payload).unwrap()).unwrap();
    payload["revision"]=serde_json::json!(payload["revision"].as_u64().unwrap()+1);
    let bytes=serde_json::to_vec(&payload).unwrap();envelope.payload=STANDARD.encode(&bytes);
    // The changed payload is valid when signed correctly; preserve the old
    // signature for the actual negative channel test.
    let mut control=envelope.clone();control.signature=STANDARD.encode(ed25519_dalek::SigningKey::from_bytes(&[81;32]).sign(&bytes).to_bytes());
    let key=STANDARD.encode(ed25519_dalek::SigningKey::from_bytes(&[81;32]).verifying_key().as_bytes());
    assert!(crate::shadow::verify(&control,&key,0,milvago_browser_agent::Timestamp::now()).is_ok());
    fixture.server.control.lock().unwrap().replacement=Some(("/v4/policy".into(),serde_json::to_vec(&envelope).unwrap()));
    assert!(fixture.run().is_err());fixture.server.finish();let state=fixture.state();assert!(!state.credential.is_empty());assert!(state.shadow_policy.is_none());
    assert_eq!(state.shadow_revision,0);assert_eq!(fixture.requests().len(),2);assert_eq!(fixture.server.control.lock().unwrap().handshakes,2);fixture.assert_no_grant();
}
struct EnrollTlsTrap{origin:String,counts:Arc<Mutex<(usize,usize)>>,stop:Arc<AtomicBool>,worker:Option<thread::JoinHandle<()>>}
impl EnrollTlsTrap{
    fn start(config:Arc<rustls::ServerConfig>,device:&str)->Self{
        let listener=TcpListener::bind("127.0.0.1:0").unwrap();listener.set_nonblocking(true).unwrap();let origin=format!("https://{}",listener.local_addr().unwrap());
        let counts=Arc::new(Mutex::new((0,0)));let state=counts.clone();let stop=Arc::new(AtomicBool::new(false));let end=stop.clone();
        let body=serde_json::to_vec(&serde_json::json!({"device_id":device,"credential":URL_SAFE_NO_PAD.encode([83;32])})).unwrap();
        let worker=thread::spawn(move||{
            let deadline=Instant::now()+Duration::from_secs(30);
            while !end.load(Ordering::Acquire){
                assert!(Instant::now()<deadline);let(socket,_)=match listener.accept(){Ok(value)=>value,Err(e)if e.kind()==std::io::ErrorKind::WouldBlock=>{thread::sleep(Duration::from_millis(2));continue;},Err(e)=>panic!("{e}")};
                state.lock().unwrap().0+=1;
                let mut socket=EnrollDeadlineSocket{socket,end:Instant::now()+Duration::from_secs(5)};
                let mut connection=rustls::ServerConnection::new(config.clone()).unwrap();let mut failed=false;
                while connection.is_handshaking(){match connection.complete_io(&mut socket){Err(_)=>{failed=true;break;},Ok((0,0))if connection.is_handshaking()=>{failed=true;break;},_=>{}}}
                if failed{continue;}
                let mut stream=rustls::StreamOwned::new(connection,socket);let request=enroll_wire(&mut stream);
                assert!(matches!(request.path.as_str(),"/control"|"/redirect-trap"));state.lock().unwrap().1+=1;
                if write!(stream,"HTTP/1.1 200 Fixture\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",body.len()).is_ok(){let _=stream.write_all(&body);let _=stream.flush();}
            }
        });
        Self{origin,counts,stop,worker:Some(worker)}
    }
    fn finish(&mut self){self.stop.store(true,Ordering::Release);if let Some(worker)=self.worker.take(){let result=worker.join();if !thread::panicking(){assert!(result.is_ok());}}}
}
impl Drop for EnrollTlsTrap{fn drop(&mut self){self.finish()}}
#[test]#[ignore="isolated root cap0 HTTPS fixture"]
fn macos_enrollment_tls_redirect_never_reaches_an_authenticated_trap(){
    let materials=enroll_tls_materials();let mut fixture=EnrollFixture::with_server(Some(materials.valid.clone()));fixture.trust_tls(&materials.ca_pem,true);
    let mut trap=EnrollTlsTrap::start(materials.valid,&fixture.device);
    // Prove the exact trap is reachable with the normal configured verifier.
    // This request deliberately carries no deployment or device credential.
    crate::config::open(&fixture.fixture.path().join("state"));
    let response=crate::client().unwrap().get(format!("{}/control",trap.origin)).send().unwrap();assert_eq!(response.status().as_u16(),200);response.bytes().unwrap();
    assert_eq!(*trap.counts.lock().unwrap(),(1,1));
    {let mut control=fixture.server.control.lock().unwrap();control.status=Some(("/v2/install".into(),307));
        control.redirect=Some(("/v2/install".into(),format!("{}/redirect-trap",trap.origin)));}
    // A valid JSON 307 body is not rejected by error_for_status. The property
    // under test is no-follow: success remains on the original three routes.
    fixture.run().unwrap();fixture.server.finish();trap.finish();
    assert_eq!(*trap.counts.lock().unwrap(),(1,1));assert_eq!(fixture.requests().len(),3);assert_eq!(fixture.state().device_id,fixture.device);
}
