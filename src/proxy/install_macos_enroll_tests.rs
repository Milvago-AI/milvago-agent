// Included in the isolated root installation fixture module.
#[test]#[ignore="isolated root cap0 filesystem fixture"]
fn macos_enrollment_root_runtime_binding_refuses_recreated_records_between_commands(){for group in [false,true]{let f=fixture();let context=|account|enrollment::Enrollment::load(RootDirectory::fixture(f.path(),false).unwrap(),RootDirectory::fixture(&f.installation(),true).unwrap(),RootDirectory::fixture(&f.registration(),true).unwrap(),account,MACHINE.into(),"synthetic".into());assert!(context(ACCOUNT).is_ok());let before=fs::read(f.registration().join("state.bin")).unwrap();assert!(context(changed_record(group)).is_err());assert_eq!(fs::read(f.registration().join("state.bin")).unwrap(),before);assert!(!f.installation().join("root-enrollment.intent.json").exists());}}
use std::{io::{Read,Write},net::{TcpListener,TcpStream},sync::{Arc,Mutex,atomic::{AtomicBool,Ordering}},thread,time::{Duration,Instant}};
#[derive(Clone)]
struct EnrollWire{method:String,path:String,body:serde_json::Value,bearer:String,native_services:Option<String>}
struct EnrollControl{seen:Vec<EnrollWire>,first:Option<serde_json::Value>,drop_first:bool,status:Option<(String,u16)>,
    replacement:Option<(String,Vec<u8>)>,action:Option<(String,Box<dyn FnOnce()+Send>)>,lock_checks:usize,
    connections:usize,tls_started:usize,handshakes:usize,tls_failures:usize,redirect:Option<(String,String)>}
struct EnrollServer{origin:String,control:Arc<Mutex<EnrollControl>>,stop:Arc<AtomicBool>,worker:Option<thread::JoinHandle<()>>}
impl Drop for EnrollServer{
    fn drop(&mut self){self.finish()}
}
impl EnrollServer{
    fn finish(&mut self){self.stop.store(true,Ordering::Release);if let Some(worker)=self.worker.take(){let result=worker.join();if !thread::panicking(){assert!(result.is_ok());}}}
}
trait EnrollIo:Read+Write{}
impl<T:Read+Write> EnrollIo for T{}
struct EnrollDeadlineSocket{socket:TcpStream,end:Instant}
impl EnrollDeadlineSocket{
    fn remaining(&self)->std::io::Result<Duration>{
        self.end.checked_duration_since(Instant::now()).filter(|d|!d.is_zero()).map(|d|d.min(Duration::from_secs(2)))
            .ok_or_else(||std::io::Error::new(std::io::ErrorKind::TimedOut,"fixture socket deadline"))
    }
}
impl Read for EnrollDeadlineSocket{
    fn read(&mut self,buffer:&mut[u8])->std::io::Result<usize>{self.socket.set_read_timeout(Some(self.remaining()?))?;self.socket.read(buffer)}
}
impl Write for EnrollDeadlineSocket{
    fn write(&mut self,buffer:&[u8])->std::io::Result<usize>{self.socket.set_write_timeout(Some(self.remaining()?))?;self.socket.write(buffer)}
    fn flush(&mut self)->std::io::Result<()>{self.socket.set_write_timeout(Some(self.remaining()?))?;self.socket.flush()}
}
fn enroll_wire(stream:&mut impl Read)->EnrollWire{
    let mut bytes=Vec::new();while !bytes.ends_with(b"\r\n\r\n"){
        assert!(bytes.len()<16384);let mut byte=[0u8;1];stream.read_exact(&mut byte).unwrap();bytes.push(byte[0]);
    }
    let text=std::str::from_utf8(&bytes).unwrap();let mut lines=text.split("\r\n");let first=lines.next().unwrap().split(' ').collect::<Vec<_>>();
    assert_eq!(first.len(),3);assert!(matches!(first[0],"GET"|"POST"));assert_eq!(first[2],"HTTP/1.1");
    let mut length=None;let mut bearer=None;let mut native_services=None;
    for line in lines.filter(|s|!s.is_empty()){
        let(name,value)=line.split_once(':').unwrap();match name.to_ascii_lowercase().as_str(){
            "content-length"=>{assert!(length.is_none());length=Some(value.trim().parse::<usize>().unwrap());},
            "authorization"=>{assert!(bearer.is_none());bearer=Some(value.trim().to_owned());},
            "x-milvago-native-services"=>{assert!(native_services.is_none());native_services=Some(value.trim().to_owned());},_=>{},
        }
    }
    let size=length.unwrap_or(0);assert!(size<=16384);let mut body=vec![0;size];stream.read_exact(&mut body).unwrap();
    EnrollWire{method:first[0].to_owned(),path:first[1].to_owned(),body:if body.is_empty(){serde_json::Value::Null}else{serde_json::from_slice(&body).unwrap()},bearer:bearer.unwrap_or_default(),native_services}
}
fn enroll_core_request(body:&serde_json::Value)->serde_json::Value{
    serde_json::json!({"installation_id":body["installation_id"],"installation_secret":body["installation_secret"],"hostname":body["hostname"],
        "platform":body["platform"],"version":body["version"],"capabilities":body["capabilities"]})
}
struct EnrollFixture{server:EnrollServer,fixture:Fixture,device:String,policy:crate::Envelope,strict:bool}
impl EnrollFixture{
    fn context_at(&self,budget:BootstrapBudget)->Result<enrollment::Enrollment>{
        let public=if self.strict{RootDirectory::strict_fixture(self.fixture.path(),false)?}else{RootDirectory::fixture(self.fixture.path(),false)?};
        enrollment::Enrollment::load_at(public,RootDirectory::fixture(&self.fixture.installation(),true)?,
            RootDirectory::fixture(&self.fixture.registration(),true)?,ACCOUNT,MACHINE.into(),"synthetic".into(),budget)
    }
    fn new()->Self{Self::with_server(None)}
    fn with_server(tls:Option<Arc<rustls::ServerConfig>>)->Self{Self::with_fixture(tls,fixture())}
    fn with_fixture(tls:Option<Arc<rustls::ServerConfig>>,fixture:Fixture)->Self{let state=crate::Store::open(&fixture.registration()).unwrap().load().unwrap();
        let policy_envelope=state.shadow_policy.as_ref().unwrap().clone();
        let policy=serde_json::to_vec(&policy_envelope).unwrap();let catalogue=serde_json::to_vec(state.detection.envelope.as_ref().unwrap()).unwrap();
        let device=state.device_id.clone();let reply=serde_json::to_vec(&serde_json::json!({"device_id":&device,"credential":URL_SAFE_NO_PAD.encode([83;32])})).unwrap();
        for name in ["state.bin","state.key","state.lock"]{fs::remove_file(fixture.registration().join(name)).unwrap();}
        let listener=TcpListener::bind("127.0.0.1:0").unwrap();listener.set_nonblocking(true).unwrap();let strict=tls.is_some();
        let origin=format!("{}://{}",if strict{"https"}else{"http"},listener.local_addr().unwrap());
        let mut provision:InstallerProvision=serde_json::from_slice(&fs::read(fixture.installation().join("provision.json")).unwrap()).unwrap();
        provision.server_url=origin.clone();fs::write(fixture.installation().join("provision.json"),serde_json::to_vec(&provision).unwrap()).unwrap();
        let control=Arc::new(Mutex::new(EnrollControl{seen:Vec::new(),first:None,drop_first:false,status:None,replacement:None,action:None,lock_checks:0,
            connections:0,tls_started:0,handshakes:0,tls_failures:0,redirect:None}));
        let stop=Arc::new(AtomicBool::new(false));let worker_control=control.clone();let worker_stop=stop.clone();let registration=fixture.registration();
        let worker=thread::spawn(move||{
            let deadline=Instant::now()+Duration::from_secs(30);
            while !worker_stop.load(Ordering::Acquire){
                assert!(Instant::now()<deadline,"bounded loopback fixture timed out");
                let(socket,_)=match listener.accept(){Ok(value)=>value,Err(e)if e.kind()==std::io::ErrorKind::WouldBlock=>{thread::sleep(Duration::from_millis(2));continue;},Err(e)=>panic!("{e}")};
                worker_control.lock().unwrap().connections+=1;
                let mut socket=EnrollDeadlineSocket{socket,end:Instant::now()+Duration::from_secs(5)};
                let mut stream:Box<dyn EnrollIo>=if let Some(config)=&tls{
                    worker_control.lock().unwrap().tls_started+=1;
                    let mut connection=rustls::ServerConnection::new(config.clone()).unwrap();let mut failed=false;
                    while connection.is_handshaking(){match connection.complete_io(&mut socket){Err(_)=>{failed=true;break;},Ok((0,0))if connection.is_handshaking()=>{failed=true;break;},_=>{}}}
                    if failed{worker_control.lock().unwrap().tls_failures+=1;continue;}
                    worker_control.lock().unwrap().handshakes+=1;
                    Box::new(rustls::StreamOwned::new(connection,socket))
                }else{Box::new(socket)};
                let request=enroll_wire(&mut stream);
                assert_eq!(request.method,if request.path=="/v2/install"{"POST"}else{"GET"});
                // Every real HTTP call must release the installation Store lock.
                let independent=fs::OpenOptions::new().read(true).write(true).open(registration.join("state.lock")).unwrap();
                fs2::FileExt::try_lock_exclusive(&independent).expect("Store lock held during HTTP");drop(independent);
                let mut control=worker_control.lock().unwrap();control.lock_checks+=1;
                let body=match request.path.as_str(){
                    "/v2/install"=>{
                        assert_eq!(request.bearer,format!("Bearer {}",URL_SAFE_NO_PAD.encode([84;32])));assert_eq!(request.body["platform"],"macos");
                        let intent:serde_json::Value=serde_json::from_slice(&fs::read(registration.parent().unwrap().join("root-enrollment.intent.json")).unwrap()).unwrap();
                        for field in ["installation_id","hostname","platform","version","capabilities"]{assert_eq!(request.body[field],intent[field],"wire field {field} differs from durable intent");}
                        let pending=crate::Store::read_existing(&registration).unwrap().load().unwrap().pending_installation.unwrap();
                        assert_eq!(request.body["installation_secret"],pending.installation_secret);
                        let current=enroll_core_request(&request.body);if let Some(first)=&control.first{assert_eq!(first,&current);}else{control.first=Some(current);}
                        reply.clone()
                    },
                    "/v4/policy"=>{assert_eq!(request.bearer,format!("Bearer {}",URL_SAFE_NO_PAD.encode([83;32])));assert_eq!(request.native_services.as_deref(),Some("1"));policy.clone()},
                    "/v3/detection-catalog"=>{assert_eq!(request.bearer,format!("Bearer {}",URL_SAFE_NO_PAD.encode([83;32])));catalogue.clone()},
                    other=>panic!("unexpected route {other}"),
                };
                let drop_response=request.path=="/v2/install"&&control.drop_first&&control.seen.iter().all(|r|r.path!="/v2/install");
                let status=control.status.as_ref().filter(|(path,_)|path==&request.path).map_or(200,|(_,code)|*code);
                let body=control.replacement.as_ref().filter(|(path,_)|path==&request.path).map_or(body,|(_,body)|body.clone());
                let redirect=control.redirect.as_ref().filter(|(path,_)|path==&request.path).map(|(_,location)|location.clone());
                let action=if control.action.as_ref().is_some_and(|(path,_)|path==&request.path){control.action.take().map(|(_,action)|action)}else{None};
                control.seen.push(request);drop(control);
                if let Some(action)=action{action();}
                if drop_response{continue;}
                if write!(stream,"HTTP/1.1 {status} Fixture\r\nContent-Length: {}\r\nConnection: close\r\n",body.len()).is_ok(){
                    if let Some(location)=redirect{write!(stream,"Location: {location}\r\n").unwrap();}
                    if stream.write_all(b"\r\n").is_ok(){let _=stream.write_all(&body);let _=stream.flush();}
                }
            }
        });
        Self{server:EnrollServer{origin,control,stop,worker:Some(worker)},fixture,device,policy:policy_envelope,strict}
    }
    fn context(&self,name:&str)->Result<enrollment::Enrollment>{
        let public=if self.strict{RootDirectory::strict_fixture(self.fixture.path(),false)?}else{RootDirectory::fixture(self.fixture.path(),false)?};
        enrollment::Enrollment::load(public,RootDirectory::fixture(&self.fixture.installation(),true)?,
            RootDirectory::fixture(&self.fixture.registration(),true)?,ACCOUNT,MACHINE.into(),name.into())
    }
    fn run(&self)->Result<()>{enrollment::perform(self.context("synthetic")?,||Ok((ACCOUNT,MACHINE.into(),"synthetic".into())))}
    fn state(&self)->State{crate::Store::read_existing(&self.fixture.registration()).unwrap().load().unwrap()}
    fn requests(&self)->Vec<EnrollWire>{self.server.control.lock().unwrap().seen.clone()}
    fn intent(&self)->std::path::PathBuf{self.fixture.installation().join("root-enrollment.intent.json")}
    fn assert_no_grant(&self){assert!(!self.fixture.public().exists()&&!self.fixture.private().exists()&&!self.fixture.path().join("state").exists());}
}
#[test]#[ignore="isolated original enrollment admission deadline"]
fn macos_enrollment_root_inherits_expired_budget_before_registration_or_network(){
    let mut f=EnrollFixture::new();let budget=BootstrapBudget::capture(Duration::from_millis(20)).unwrap();bootstrap_expire(budget);
    assert!(f.context_at(budget).is_err());assert!(!f.intent().exists());assert_eq!(fs::read_dir(f.fixture.registration()).unwrap().count(),0);
    f.server.finish();assert!(f.requests().is_empty()&&f.server.control.lock().unwrap().connections==0);
}
#[test]#[ignore="isolated enrollment post-observer deadline before effects"]
fn macos_enrollment_root_checks_inherited_budget_after_os_observation(){
    let mut f=EnrollFixture::new();let budget=BootstrapBudget::capture(Duration::from_millis(100)).unwrap();let context=f.context_at(budget).unwrap();let observed=std::cell::Cell::new(false);
    assert!(enrollment::perform(context,||{observed.set(true);bootstrap_expire(budget);Ok((ACCOUNT,MACHINE.into(),"synthetic".into()))}).is_err());
    assert!(observed.get()&&!f.intent().exists());assert_eq!(fs::read_dir(f.fixture.registration()).unwrap().count(),0);
    f.server.finish();assert!(f.requests().is_empty()&&f.server.control.lock().unwrap().connections==0);
}
#[test]#[ignore="isolated registration creation leases before each effect"]
fn macos_enrollment_root_registration_lock_and_key_require_original_lease(){
    for stop in [2,3]{
        let f=ProvisionFixture::new();let root=RootDirectory::fixture(&f.fixture.registration(),true).unwrap();let budget=BootstrapBudget::capture(Duration::from_millis(100)).unwrap();let calls=std::cell::Cell::new(0);
        assert!(root.registration(true,&||{calls.set(calls.get()+1);if calls.get()==stop{bootstrap_expire(budget);}budget.check()}).is_err());
        assert_eq!(calls.get(),stop);assert_eq!(f.fixture.registration().join("state.lock").exists(),stop==3);
        assert!(!f.fixture.registration().join("state.key").exists()&&!f.fixture.registration().join("state.bin").exists());root.close().unwrap();
    }
}
#[test]#[ignore="isolated encrypted state first-write and atomic replacement leases"]
fn macos_enrollment_root_state_save_refuses_effects_after_original_deadline(){
    for stop in [2,3,5]{
        let f=ProvisionFixture::new();let root=RootDirectory::fixture(&f.fixture.registration(),true).unwrap();let mut store=root.registration(true,&||Ok(())).unwrap();
        if stop!=2{store=store.save(||Ok(()),&||Ok(())).unwrap();}
        let path=f.fixture.registration().join("state.bin");let before=if stop==2{None}else{Some((fs::metadata(&path).unwrap().ino(),fs::read(&path).unwrap()))};
        let key=f.fixture.registration().join("state.key");let key_before=(fs::metadata(&key).unwrap().ino(),fs::read(&key).unwrap());
        let budget=BootstrapBudget::capture(Duration::from_millis(100)).unwrap();let calls=std::cell::Cell::new(0);
        assert!(store.save(||Ok(()),&||{calls.set(calls.get()+1);if calls.get()==stop{bootstrap_expire(budget);}budget.check()}).is_err());
        assert_eq!(calls.get(),stop);match before{None=>assert!(!path.exists()),Some((inode,bytes))=>{assert_eq!(fs::metadata(&path).unwrap().ino(),inode);assert_eq!(fs::read(&path).unwrap(),bytes);}}
        assert_eq!((fs::metadata(&key).unwrap().ino(),fs::read(&key).unwrap()),key_before);
        assert_eq!(fs::read_dir(f.fixture.registration()).unwrap().count(),if stop==2{2}else{3});root.close().unwrap();
    }
}
#[test]#[ignore="isolated expired lease immediately before token POST"]
fn macos_enrollment_root_exchange_checks_budget_at_send_without_network_effect(){
    let mut f=EnrollFixture::new();crate::config::open(&f.fixture.path().join("state"));
    let provision:InstallerProvision=serde_json::from_slice(&fs::read(f.fixture.installation().join("provision.json")).unwrap()).unwrap();
    let pending=crate::bootstrap::PendingInstallation{provision,installation_id:uuid::Uuid::new_v4(),installation_secret:URL_SAFE_NO_PAD.encode([91;32]),hostname:"synthetic".into()};
    let budget=BootstrapBudget::capture(Duration::from_millis(100)).unwrap();let reached=std::cell::Cell::new(false);
    assert!(crate::bootstrap::installation_exchange_with_budget(&pending,"macos",env!("CARGO_PKG_VERSION"),&["local.inspection"],&||{
        reached.set(true);bootstrap_expire(budget);budget.remaining()
    }).is_err());
    assert!(reached.get());f.server.finish();assert!(f.requests().is_empty()&&f.server.control.lock().unwrap().connections==0);assert!(!f.intent().exists());
    assert_eq!(fs::read_dir(f.fixture.registration()).unwrap().count(),0);
}
#[test]#[ignore="isolated root cap0 loopback fixture"]
fn macos_enrollment_root_real_exchange_uses_device_bearer_and_signed_documents(){
    let fixture=EnrollFixture::new();fixture.run().unwrap();let state=fixture.state();assert_eq!(state.device_id,fixture.device);assert_eq!(state.server_url,fixture.server.origin);
    assert!(state.pending_installation.is_none()&&state.pending_reinstallation.is_none());assert!(!state.shadow_online&&state.shadow_synced_at.is_none());
    assert_eq!(fixture.requests().iter().map(|r|r.path.as_str()).collect::<Vec<_>>(),["/v2/install","/v4/policy","/v3/detection-catalog"]);
    assert_eq!(fixture.server.control.lock().unwrap().lock_checks,3);fixture.assert_no_grant();
    fixture.fixture.publish().unwrap();assert!(fixture.fixture.public().exists());
}
#[test]#[ignore="isolated root cap0 loopback fixture"]
fn macos_enrollment_root_lost_post_response_replays_every_frozen_request_field(){
    let fixture=EnrollFixture::new();fixture.server.control.lock().unwrap().drop_first=true;assert!(fixture.run().is_err());
    let old=fixture.state();let pending=old.pending_installation.as_ref().unwrap();let id=pending.installation_id;let secret=pending.installation_secret.clone();
    let mut provision:InstallerProvision=serde_json::from_slice(&fs::read(fixture.fixture.installation().join("provision.json")).unwrap()).unwrap();
    provision.version="9.8.7".into();provision.expires_at+=time::Duration::hours(1);fs::write(fixture.fixture.installation().join("provision.json"),serde_json::to_vec(&provision).unwrap()).unwrap();
    enrollment::perform(fixture.context("renamed").unwrap(),||Ok((ACCOUNT,MACHINE.into(),"renamed".into()))).unwrap();
    let requests=fixture.requests();assert_eq!(enroll_core_request(&requests[0].body),enroll_core_request(&requests[1].body));
    assert_eq!(requests[1].body["installation_id"],id.to_string());assert_eq!(requests[1].body["installation_secret"],secret);
    assert_eq!(requests[1].body["version"],env!("CARGO_PKG_VERSION"));assert_eq!(fixture.state().device_id,fixture.device);
}
#[test]#[ignore="isolated root cap0 loopback fixture"]
fn macos_enrollment_root_reply_is_durable_before_documents_and_no_reinstallation_is_created(){
    let fixture=EnrollFixture::new();files::inject(files::Fault::EnrollReply);assert!(fixture.run().is_err());assert!(files::fault_consumed());
    assert_eq!(fixture.requests().len(),1);assert!(!fixture.state().credential.is_empty());fixture.run().unwrap();
    assert_eq!(fixture.requests().iter().filter(|r|r.path=="/v2/install").count(),1);assert!(fixture.state().pending_reinstallation.is_none());
}
#[test]#[ignore="isolated root cap0 loopback fixture"]
fn macos_enrollment_root_pending_and_document_phase_retries_keep_the_same_identity(){
    for point in [files::Fault::EnrollPending,files::Fault::EnrollPolicy,files::Fault::EnrollCatalogue]{
        let fixture=EnrollFixture::new();files::inject(point);assert!(fixture.run().is_err());assert!(files::fault_consumed());
        let intent=fs::read(fixture.intent()).unwrap();fixture.run().unwrap();assert_eq!(intent,fs::read(fixture.intent()).unwrap());
        assert_eq!(fixture.requests().iter().filter(|r|r.path=="/v2/install").count(),1);
    }
}
#[test]#[ignore="isolated root cap0 loopback fixture"]
fn macos_enrollment_root_partial_intent_never_generates_another_secret(){
    let fixture=EnrollFixture::new();files::inject(files::Fault::EnrollIntent);assert!(fixture.run().is_err());assert!(files::fault_consumed());
    let intent=fs::read(fixture.intent()).unwrap();assert!(fixture.run().is_err());assert_eq!(intent,fs::read(fixture.intent()).unwrap());
    assert!(fixture.requests().is_empty());assert!(!fixture.fixture.registration().join("state.bin").exists());
}
#[test]#[ignore="isolated root cap0 loopback fixture"]
fn macos_enrollment_root_hostname_boundaries_match_server_before_persisting_intent(){
    let fixture=EnrollFixture::new();let name="a".repeat(120);
    enrollment::perform(fixture.context(&name).unwrap(),||Ok((ACCOUNT,MACHINE.into(),name.clone()))).unwrap();
    assert_eq!(fixture.requests()[0].body["hostname"],name);
    for name in ["a".repeat(121)," leading".into(),"trailing ".into(),"a\u{061c}b".into(),"a\u{202e}b".into(),"a\u{2069}b".into(),"a\u{2028}b".into(),"a\u{2029}b".into(),"a\u{0085}b".into()]{
        let fixture=EnrollFixture::new();assert!(fixture.context(&name).is_err());assert!(!fixture.intent().exists());assert!(fixture.requests().is_empty());
    }
}
#[test]#[ignore="isolated root cap0 loopback fixture"]
fn macos_enrollment_root_invalid_provision_types_and_tokens_never_create_identity(){
    for (field,value) in [("bootstrap_token",serde_json::json!(true)),("platform",serde_json::json!("darwin")),("profile_id",serde_json::json!(uuid::Uuid::nil())),
        ("policy_public_key",serde_json::json!("image/png")),("version",serde_json::json!([1,2,3]))]{
        let fixture=EnrollFixture::new();let path=fixture.fixture.installation().join("provision.json");let mut document:serde_json::Value=serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        document[field]=value;fs::write(path,serde_json::to_vec(&document).unwrap()).unwrap();assert!(fixture.run().is_err());
        assert!(!fixture.intent().exists()&&!fixture.fixture.registration().join("state.key").exists());assert!(fixture.requests().is_empty());
    }
}
#[test]#[ignore="isolated root cap0 loopback fixture"]
fn macos_enrollment_root_post_failures_keep_pending_and_never_mint_another_identity(){
    for status in [401,403,409,429,500]{let fixture=EnrollFixture::new();fixture.server.control.lock().unwrap().status=Some(("/v2/install".into(),status));
        assert!(fixture.run().is_err());let before=fixture.state().pending_installation.unwrap();assert!(fixture.run().is_err());
        let after=fixture.state().pending_installation.unwrap();assert_eq!(before.installation_id,after.installation_id);assert_eq!(before.installation_secret,after.installation_secret);fixture.assert_no_grant();
    }
}
#[test]#[ignore="isolated root cap0 loopback fixture"]
fn macos_enrollment_root_malformed_or_oversized_installation_reply_is_not_saved(){
    for body in [b"[]".to_vec(),b"{".to_vec(),vec![b'a';16385],serde_json::to_vec(&serde_json::json!({"device_id":uuid::Uuid::nil(),"credential":URL_SAFE_NO_PAD.encode([83;32])})).unwrap(),
        serde_json::to_vec(&serde_json::json!({"device_id":uuid::Uuid::new_v4(),"credential":false})).unwrap()]{
        let fixture=EnrollFixture::new();fixture.server.control.lock().unwrap().replacement=Some(("/v2/install".into(),body));assert!(fixture.run().is_err());
        assert!(fixture.state().credential.is_empty()&&fixture.state().pending_installation.is_some());fixture.assert_no_grant();
    }
}
#[test]#[ignore="isolated root cap0 loopback fixture"]
fn macos_enrollment_root_authenticated_document_refusal_is_persisted(){
    for path in ["/v4/policy","/v3/detection-catalog"]{for status in [401,403]{
        let fixture=EnrollFixture::new();fixture.server.control.lock().unwrap().status=Some((path.into(),status));assert!(fixture.run().is_err());
        let state=fixture.state();assert_eq!(state.authorization_generation,1);assert!(state.shadow_policy.is_none()&&state.detection.envelope.is_none());
        fixture.assert_no_grant();assert!(fixture.fixture.publish().is_err());
    }}
}
#[test]#[ignore="isolated root cap0 loopback fixture"]
fn macos_enrollment_root_invalid_signed_document_or_protocol_never_publishes(){
    for (path,body,status) in [("/v4/policy",b"{}".to_vec(),200),("/v4/policy",b"{}".to_vec(),404),
        ("/v3/detection-catalog",b"{}".to_vec(),200),("/v4/policy",vec![b'a';768*1024+1],200)]{
        let fixture=EnrollFixture::new();{let mut control=fixture.server.control.lock().unwrap();control.replacement=Some((path.into(),body));control.status=Some((path.into(),status));}
        assert!(fixture.run().is_err());fixture.assert_no_grant();assert!(fixture.fixture.publish().is_err());
        assert!(fixture.requests().iter().all(|r|r.path!="/v3/policy"));
    }
}
#[test]#[ignore="isolated root cap0 loopback fixture"]
fn macos_enrollment_root_pending_changed_during_http_cannot_be_overwritten(){
    let fixture=EnrollFixture::new();let registration=fixture.fixture.registration();let replacement=uuid::Uuid::new_v4();
    fixture.server.control.lock().unwrap().action=Some(("/v2/install".into(),Box::new(move||{
        let store=crate::Store::open(&registration).unwrap();let mut state=store.load().unwrap();state.pending_installation.as_mut().unwrap().installation_id=replacement;store.save(&state).unwrap();
    })));
    assert!(fixture.run().is_err());let state=fixture.state();assert_eq!(state.pending_installation.unwrap().installation_id,replacement);assert!(state.credential.is_empty());
    assert!(fixture.run().is_err());assert_eq!(fixture.requests().len(),1);
}
#[test]#[ignore="isolated root cap0 loopback fixture"]
fn macos_enrollment_root_source_changed_during_http_keeps_original_pending(){
    let fixture=EnrollFixture::new();let path=fixture.fixture.installation().join("provision.json");
    fixture.server.control.lock().unwrap().action=Some(("/v2/install".into(),Box::new(move||{fs::OpenOptions::new().append(true).open(path).unwrap().write_all(b" ").unwrap();})));
    assert!(fixture.run().is_err());assert!(fixture.state().credential.is_empty());assert_eq!(fixture.requests().len(),1);
    fixture.run().unwrap();assert_eq!(fixture.requests().iter().filter(|r|r.path=="/v2/install").count(),2);
}
#[test]#[ignore="isolated root cap0 loopback fixture"]
fn macos_enrollment_root_recreated_account_discards_each_network_reply(){
    let paths=["/v2/install","/v4/policy","/v3/detection-catalog"];
    for group in [false,true]{for(index,path)in paths.iter().enumerate(){
        let mut fixture=EnrollFixture::new();let changed=Arc::new(AtomicBool::new(false));let marker=changed.clone();
        fixture.server.control.lock().unwrap().action=Some(((*path).into(),Box::new(move||marker.store(true,Ordering::Release))));
        let result=enrollment::perform(fixture.context("synthetic").unwrap(),||Ok((
            if changed.load(Ordering::Acquire){changed_record(group)}else{ACCOUNT},MACHINE.into(),"synthetic".into())));
        fixture.server.finish();assert!(changed.load(Ordering::Acquire)&&result.is_err());
        let seen=fixture.requests();assert_eq!(seen.iter().map(|request|request.path.as_str()).collect::<Vec<_>>(),paths[..=index]);
        let state=fixture.state();assert_eq!(state.credential.is_empty(),index==0);assert_eq!(state.pending_installation.is_some(),index==0);
        assert_eq!(state.shadow_policy.is_some(),index==2);assert!(state.detection.envelope.is_none());fixture.assert_no_grant();
        assert!(!fixture.fixture.private().exists()&&!fixture.fixture.public().exists());
    }}
}
#[test]#[ignore="isolated root cap0 loopback fixture"]
fn macos_enrollment_root_observed_machine_change_discards_late_reply(){
    let fixture=EnrollFixture::new();let changed=Arc::new(AtomicBool::new(false));let marker=changed.clone();
    fixture.server.control.lock().unwrap().action=Some(("/v2/install".into(),Box::new(move||marker.store(true,Ordering::Release))));
    assert!(enrollment::perform(fixture.context("synthetic").unwrap(),||Ok((ACCOUNT,
        if changed.load(Ordering::Acquire){"macos|bb123456-1234-4321-abcd-0123456789ab".into()}else{MACHINE.into()},"synthetic".into()))).is_err());
    assert!(fixture.state().credential.is_empty()&&fixture.state().pending_installation.is_some());fixture.assert_no_grant();
}
#[test]#[ignore="isolated root cap0 loopback fixture"]
fn macos_enrollment_root_state_lock_contention_after_http_preserves_pending(){
    let fixture=EnrollFixture::new();let registration=fixture.fixture.registration();let held=Arc::new(Mutex::new(None));let lock=held.clone();
    fixture.server.control.lock().unwrap().action=Some(("/v2/install".into(),Box::new(move||{
        let file=fs::OpenOptions::new().read(true).write(true).open(registration.join("state.lock")).unwrap();fs2::FileExt::try_lock_exclusive(&file).unwrap();*lock.lock().unwrap()=Some(file);
    })));
    assert!(fixture.run().is_err());held.lock().unwrap().take();assert!(fixture.state().credential.is_empty());fixture.run().unwrap();
}
#[test]#[ignore="isolated root cap0 loopback fixture"]
fn macos_enrollment_root_published_or_handoff_markers_refuse_before_http_or_state_creation(){
    for (private,name) in [(false,"anchor.json"),(false,".anchor.pending"),(false,"state"),(true,"proxy-installation.json"),
        (true,"service-state.intent.json"),(true,"service-state.delegating.json")]{
        let fixture=EnrollFixture::new();let path=if private{fixture.fixture.installation().join(name)}else{fixture.fixture.path().join(name)};
        fs::write(&path,b"existing").unwrap();assert!(fixture.run().is_err());assert!(fixture.requests().is_empty());
        assert_eq!(fs::read(path).unwrap(),b"existing");assert!(!fixture.fixture.registration().join("state.key").exists());
    }
}
#[test]#[ignore="isolated root cap0 loopback fixture"]
fn macos_enrollment_root_linked_registration_or_lock_is_refused(){
    for name in ["state.lock","state.key","state.bin"]{let fixture=EnrollFixture::new();let target=fixture.fixture.installation().join("foreign");fs::write(&target,[0u8;32]).unwrap();
        symlink(&target,fixture.fixture.registration().join(name)).unwrap();assert!(fixture.run().is_err());assert!(fixture.requests().is_empty());assert_eq!(fs::read(target).unwrap(),[0u8;32]);
    }
}
#[test]#[ignore="isolated root cap0 loopback fixture"]
fn macos_enrollment_root_invalid_config_blocks_network_instead_of_using_defaults(){
    let fixture=EnrollFixture::new();let config=fixture.fixture.path().join("config");fs::create_dir(&config).unwrap();fs::set_permissions(&config,fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(config.join("milvago.toml"),b"[tls]\nallow_private_ca=true\nca_file=\"missing.pem\"\n").unwrap();
    assert!(fixture.run().is_err());assert!(fixture.requests().is_empty());assert!(fixture.state().credential.is_empty());fixture.assert_no_grant();
}
#[test]#[ignore="isolated root cap0 loopback fixture"]
fn macos_enrollment_root_valid_signature_cannot_hide_wrong_recipient_or_expiry(){
    use ed25519_dalek::Signer;
    for expired in [false,true]{
        let fixture=EnrollFixture::new();let mut envelope=fixture.policy.clone();let mut payload:serde_json::Value=serde_json::from_slice(&STANDARD.decode(&envelope.payload).unwrap()).unwrap();
        if expired{
            payload["issued_at"]=serde_json::json!(milvago_browser_agent::Timestamp::now()-time::Duration::minutes(20));payload["expires_at"]=serde_json::json!(milvago_browser_agent::Timestamp::now()-time::Duration::minutes(10));
        }else{payload["config"]["dlp_context"]["device_id"]=serde_json::json!(uuid::Uuid::new_v4());}
        let raw=serde_json::to_vec(&payload).unwrap();envelope.payload=STANDARD.encode(&raw);envelope.signature=STANDARD.encode(ed25519_dalek::SigningKey::from_bytes(&[81;32]).sign(&raw).to_bytes());
        if expired{assert!(crate::shadow::verify(&envelope,&STANDARD.encode(ed25519_dalek::SigningKey::from_bytes(&[81;32]).verifying_key().as_bytes()),0,
            milvago_browser_agent::Timestamp::now()-time::Duration::minutes(15)).is_ok());}
        fixture.server.control.lock().unwrap().replacement=Some(("/v4/policy".into(),serde_json::to_vec(&envelope).unwrap()));
        assert!(fixture.run().is_err());fixture.assert_no_grant();assert!(fixture.state().shadow_policy.is_none());
    }
}
#[test]#[ignore="isolated root cap0 loopback fixture"]
fn macos_enrollment_root_historical_intent_overrides_current_binary_request_metadata(){
    let fixture=EnrollFixture::new();files::inject(files::Fault::EnrollPending);assert!(fixture.run().is_err());assert!(files::fault_consumed());
    fs::write(fixture.intent(),enrollment::historical_test_intent(&fs::read(fixture.intent()).unwrap()).unwrap()).unwrap();
    assert_ne!(fixture.state().pending_installation.unwrap().provision.version,"0.1.2");
    fixture.run().unwrap();let request=&fixture.requests()[0];assert_eq!(request.body["version"],"0.1.2");
    assert_eq!(request.body["capabilities"],serde_json::json!(["browser.navigation"]));
}
#[test]#[ignore="isolated root cap0 loopback fixture"]
fn macos_enrollment_root_http_loopback_requires_explicit_fixture_before_any_mutation(){
    let fixture=EnrollFixture::new();
    let result=enrollment::Enrollment::load(RootDirectory::strict_fixture(fixture.fixture.path(),false).unwrap(),
        RootDirectory::fixture(&fixture.fixture.installation(),true).unwrap(),RootDirectory::fixture(&fixture.fixture.registration(),true).unwrap(),
        ACCOUNT,MACHINE.into(),"synthetic".into());
    assert!(result.is_err());assert!(fixture.requests().is_empty());assert!(!fixture.intent().exists());
    assert!(!fixture.fixture.registration().join("state.key").exists());assert!(!fixture.fixture.installation().join("enrollment.lock").exists());
}
#[test]#[ignore="isolated root cap0 loopback fixture"]
fn macos_enrollment_root_signed_document_floors_are_never_reset_on_retry(){
    for policy in [false,true]{let fixture=EnrollFixture::new();fixture.run().unwrap();
        fixture.fixture.update_state(|s|if policy{s.shadow_revision+=5}else{s.detection.revision+=5});
        let before=fixture.state();assert!(fixture.run().is_err());let after=fixture.state();
        assert_eq!(before.shadow_revision,after.shadow_revision);assert_eq!(before.detection.revision,after.detection.revision);assert_eq!(before.credential,after.credential);
        assert_eq!(fixture.requests().iter().filter(|r|r.path=="/v2/install").count(),1);fixture.assert_no_grant();
    }
}
#[test]#[ignore="isolated root cap0 loopback fixture"]
fn macos_enrollment_root_expired_provision_cannot_restart_pending_or_disable_enrolled_identity(){
    for enrolled in [false,true]{let fixture=EnrollFixture::new();if enrolled{fixture.run().unwrap();}else{files::inject(files::Fault::EnrollPending);assert!(fixture.run().is_err());assert!(files::fault_consumed());}
        let before=fixture.state();let path=fixture.fixture.installation().join("provision.json");let mut p:InstallerProvision=serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        p.expires_at=milvago_browser_agent::Timestamp::now()-time::Duration::hours(1);fs::write(path,serde_json::to_vec(&p).unwrap()).unwrap();
        assert_eq!(fixture.run().is_ok(),enrolled);assert_eq!(fixture.state().credential,before.credential);
        assert_eq!(fixture.requests().iter().filter(|r|r.path=="/v2/install").count(),usize::from(enrolled));
    }
}
