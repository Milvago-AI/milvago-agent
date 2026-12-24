use crate::proxy::discovery_service as metadata_wire;
struct MetadataScan(Cell<usize>);
impl discovery::Scanner for MetadataScan{
    fn scan(&self,request:&metadata_wire::Request,policy:&crate::discovery::Policy,check:&dyn Fn()->Result<()>)->Result<metadata_wire::Response>{
        check()?;assert!(policy.configuration.host);self.0.set(self.0.get()+1);
        let mut snapshot=milvago_discovery_collector::empty("endpoint",request.sequence,milvago_browser_agent::Timestamp::now().timestamp());
        snapshot.complete=false;milvago_discovery_collector::coverage(&mut snapshot,"host",milvago_discovery_engine::CoverageStatus::Partial,false);
        metadata_wire::Response::new(request,metadata_wire::Status::Collected,Some(snapshot),vec![],request.host_cursor)
    }
}
fn metadata_fixture()->Fixture{
    let f=start_fixture(true);let manager=StartManager::new(&f);start_fixture_run(&manager,||Ok((ACCOUNT,MACHINE.into()))).unwrap();f
}
fn metadata_request(f:&Fixture,clock:&QuotaClock<'_>,host:bool)->metadata_wire::Request{
    let identity=f.identity().unwrap();let pins=crate::proxy::runtime::read_client(identity.public.directory()).unwrap();
    let authorization=quota_signed(&identity,clock,100,host,None);identity.finish().unwrap();
    metadata_wire::Request::new(pins.digest(),authorization,true,1,0).unwrap()
}
fn metadata_run(f:&Fixture,request:&metadata_wire::Request,clock:&QuotaClock<'_>,inspector:&ServiceInspector<'_>,scanner:&MetadataScan)->Result<metadata_wire::Response>{
    let manager=RetireManager::new();let peer=coordinator_request(lifecycle_wire::Kind::ServiceAuthenticate,None);
    let pending=discovery::perform(f.identity()?,launchd_directory(f),request,&peer,clock,Instant::now()+std::time::Duration::from_secs(30),&||Ok(()),inspector,&manager,scanner)?;
    let bytes=pending.with(|outcome,check|{check()?;match outcome{
        dq::Outcome::Collected(reply)=>reply.bytes(request),
        _=>metadata_wire::Response::new(request,match outcome{dq::Outcome::Disabled=>metadata_wire::Status::Disabled,dq::Outcome::Recovered=>metadata_wire::Status::Recovered,_=>metadata_wire::Status::Waiting},None,vec![],request.host_cursor)?.bytes(request),
    }})?;
    pending.finish()?;metadata_wire::Response::parse(&bytes,request)
}
#[test]#[ignore="isolated real installed Root metadata backend reserves before callback"]
fn macos_network_job_root_metadata_backend_consumes_installed_quota(){
    let f=metadata_fixture();let clock=QuotaClock::new();let request=metadata_request(&f,&clock,true);let scanner=MetadataScan(Cell::new(0));let inspector=ServiceInspector::new();
    assert!(matches!(metadata_run(&f,&request,&clock,&inspector,&scanner).unwrap().status,metadata_wire::Status::Collected));assert_eq!(scanner.0.get(),1);
    assert!(matches!(metadata_run(&f,&request,&clock,&inspector,&scanner).unwrap().status,metadata_wire::Status::Waiting));assert_eq!(scanner.0.get(),1);assert!(inspector.calls.get()>2);
    f.identity().unwrap().finish().unwrap();
}
#[test]#[ignore="isolated Root host revocation never collects other enabled sources"]
fn macos_network_job_root_metadata_backend_persists_disabled_policy(){
    let f=metadata_fixture();let clock=QuotaClock::new();let request=metadata_request(&f,&clock,false);let scanner=MetadataScan(Cell::new(0));
    assert!(matches!(metadata_run(&f,&request,&clock,&ServiceInspector::new(),&scanner).unwrap().status,metadata_wire::Status::Disabled));assert_eq!(scanner.0.get(),0);
    assert!(!f.installation().join(dq::REQUEST).exists());
}
#[test]#[ignore="isolated backend authenticates original service peer and runtime before reservation"]
fn macos_network_job_root_metadata_backend_refuses_foreign_peer_and_runtime(){
    for bad in ["uid","drift","process","runtime"]{
        let f=metadata_fixture();let clock=QuotaClock::new();let mut request=metadata_request(&f,&clock,true);let mut inspector=ServiceInspector::new();let scanner=MetadataScan(Cell::new(0));
        if bad=="uid"{inspector.uid.set(0);}else if bad=="drift"{inspector.drift=1;}else if bad=="process"{inspector.drift=3;}else{request.runtime=[1;32];}
        let before=fs::read(f.installation().join(dq::CURRENT)).unwrap();
        assert!(metadata_run(&f,&request,&clock,&inspector,&scanner).is_err(),"METADATA_FOREIGN_RUNTIME_OR_PEER_REQUIRED:{bad}");assert_eq!(scanner.0.get(),0);assert_eq!(fs::read(f.installation().join(dq::CURRENT)).unwrap(),before);assert!(!f.installation().join(dq::REQUEST).exists());
    }
}
#[test]#[ignore="isolated closed metadata wire rejects hostile shape, authority fields and replay"]
fn macos_network_job_root_metadata_wire_is_closed_and_request_bound(){
    let request=metadata_wire::Request::new([7;32],crate::Envelope{payload:"AA==".into(),signature:"AA==".into()},true,1,0).unwrap();
    let bytes=request.bytes().unwrap();assert_eq!(metadata_wire::Request::parse(&bytes).unwrap().bytes().unwrap(),bytes);
    for(key,value)in [("uid",serde_json::json!(0)),("host_cursor",serde_json::json!(u64::MAX)),("authorization",serde_json::json!("data:image/png")),("collect",serde_json::json!(false))]{
        let mut value_all:serde_json::Value=serde_json::from_slice(&bytes).unwrap();value_all[key]=value;assert!(metadata_wire::Request::parse(&serde_json::to_vec(&value_all).unwrap()).is_err());
    }
    let mut words=[0u32;crate::proxy::mach::RECEIVE_WORDS];words[0]=17|(17<<8);words[1]=24;words[2]=37;words[3]=41;words[5]=7;words[7]=52;words[11..19].fill(7);
    assert_eq!(crate::proxy::service_health::discovery_callback(&words,41,7,[7;8]).unwrap(),37);
    for(index,value)in [(0,18|(17<<8)),(1,28),(2,0),(3,42),(4,1),(6,1),(7,56),(11,8)]{
        let mut bad=words;bad[index]=value;assert!(crate::proxy::service_health::discovery_callback(&bad,41,7,[7;8]).is_err(),"METADATA_CALLBACK_ENVELOPE_REQUIRED:{index}");
    }
    assert!(metadata_wire::Request::parse(b"\x89PNG\r\n").is_err());assert!(metadata_wire::Request::parse(&vec![b'x';metadata_wire::REQUEST_LIMIT+1]).is_err());
    let reply=metadata_wire::Response::new(&request,metadata_wire::Status::Waiting,None,vec![],0).unwrap();let bytes=reply.bytes(&request).unwrap();
    let other=metadata_wire::Request::new([7;32],crate::Envelope{payload:"AA==".into(),signature:"AA==".into()},true,1,0).unwrap();assert!(metadata_wire::Response::parse(&bytes,&other).is_err());
}
#[test]#[ignore="isolated dedicated metadata channel accepts bounded large frame and requires EOF"]
fn macos_network_job_root_metadata_channel_large_frames_and_eof(){
    use std::io::Write;
    let(mut channel,mut peer)=crate::proxy::discovery_channel::Channel::pair().unwrap();let payload=vec![7u8;128*1024];let sent=payload.clone();
    let writer=std::thread::spawn(move||{peer.write_all(&(sent.len()as u32).to_be_bytes()).unwrap();peer.write_all(&sent).unwrap();peer.shutdown(std::net::Shutdown::Write).unwrap();});
    let end=Instant::now()+std::time::Duration::from_secs(3);let received=channel.receive(||if Instant::now()<end{Ok(())}else{Err(refused())}).unwrap();assert_eq!(&*received,&payload);channel.close().unwrap();writer.join().unwrap();
    for data in [vec![0,8,0,1],vec![0,0,0,2,7],vec![0,0,0,1,7,8]]{
        let(mut channel,mut peer)=crate::proxy::discovery_channel::Channel::pair().unwrap();peer.write_all(&data).unwrap();peer.shutdown(std::net::Shutdown::Write).unwrap();
        assert!(channel.receive(||Ok(())).is_err());channel.close().unwrap();
    }
}
#[test]#[ignore="isolated scheduling gate drains owned transaction before priority work"]
fn macos_network_job_root_metadata_priority_waits_for_owned_child(){
    let gate=metadata_wire::Gate::new();let work=gate.begin().unwrap();let priority=gate.priority();
    assert!(gate.begin().is_err());assert!(priority.wait(Instant::now()+std::time::Duration::from_millis(2)).is_err());
    work.complete();priority.wait(Instant::now()+std::time::Duration::from_secs(1)).unwrap();assert!(gate.begin().is_err(),"METADATA_PRIORITY_MUST_BLOCK_NEW_WORK");drop(priority);
    gate.begin().unwrap().complete();let uncertain=gate.begin().unwrap();drop(uncertain);
    assert!(gate.failed());assert!(gate.begin().is_err());assert!(gate.priority().wait(Instant::now()+std::time::Duration::from_secs(1)).is_err());
}
#[test]#[ignore="isolated delivered metadata keeps signed UTC expiry as well as raw cap"]
fn macos_network_job_root_metadata_delivery_checks_both_original_clocks(){
    let request=metadata_wire::Request::new([7;32],crate::Envelope{payload:"AA==".into(),signature:"AA==".into()},true,1,0).unwrap();
    let response=metadata_wire::Response::new(&request,metadata_wire::Status::Waiting,None,vec![],0).unwrap();let boot=uuid::Uuid::new_v4();let now=milvago_browser_agent::Timestamp::now();
    let bytes=metadata_wire::delivery_bytes(&response,&request,boot,4_000_000_000,now+time::Duration::seconds(2)).unwrap();
    let delivery=metadata_wire::Delivery::parse(&bytes,&request).unwrap();let origin=metadata_wire::Origin{boot,raw:1_000_000_000,utc:now};delivery.check_at(&origin).unwrap();
    assert!(delivery.check_at(&metadata_wire::Origin{utc:now+time::Duration::seconds(2),..origin.clone()}).is_err(),"METADATA_SIGNED_UTC_EXPIRY_REQUIRED");
    assert!(delivery.check_at(&metadata_wire::Origin{raw:4_000_000_000,..origin.clone()}).is_err());
    assert!(delivery.check_at(&metadata_wire::Origin{boot:uuid::Uuid::new_v4(),..origin}).is_err());
    let mut value:serde_json::Value=serde_json::from_slice(&bytes).unwrap();value.as_object_mut().unwrap().remove("expires");assert!(metadata_wire::Delivery::parse(&serde_json::to_vec(&value).unwrap(),&request).is_err());
}

#[test]#[ignore="isolated incomplete peer frame expires under its original guard"]
fn macos_network_job_root_metadata_channel_unclosed_peer_expires(){
    use std::io::Write;
    let(mut channel,mut peer)=crate::proxy::discovery_channel::Channel::pair().unwrap();peer.write_all(&[0,0,0,1,7]).unwrap();
    let end=Instant::now()+std::time::Duration::from_millis(15);
    assert!(channel.receive(||if Instant::now()<end{Ok(())}else{Err(refused())}).is_err());channel.close().unwrap();drop(peer);
}
