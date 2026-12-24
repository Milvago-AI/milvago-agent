fn relay_client(f:&Fixture,request:lifecycle_wire::Request,pins:lifecycle_wire::Pins)->std::thread::JoinHandle<Result<lifecycle_wire::Reply>>{
    let path=f.installation();std::thread::spawn(move||{
        let root=RootDirectory::fixture(&path,true)?;
        let result=(||{
            let delivery=retirement_relay::fixture_exchange(&root,&request,&pins,BootstrapBudget::capture(std::time::Duration::from_secs(5))?,&|_,_|Ok(()))?.ok_or_else(refused)?;
            lifecycle_wire::Reply::parse(&delivery.bytes(&request)?,&request)
        })();let closed=root.close();closed?;result
    })
}
fn relay_poll(relay:&retirement_relay::Retained<'_>,manager:&RetireManager<'_>,inspector:&impl network_coordinator::Inspector,
    external:&dyn Fn()->Result<()>,authorize:&dyn Fn(&crate::proxy::service_check::Channel,Instant)->Result<()>)->Result<()>{
    let end=Instant::now()+std::time::Duration::from_secs(5);
    loop{if relay.poll_fixture(manager,inspector,external,authorize)?{return Ok(());}if Instant::now()>=end{return Err(refused());}std::thread::sleep(std::time::Duration::from_millis(1));}
}
#[test]#[ignore="isolated real Unix relay drives retirement while both original locks remain held"]
fn macos_retirement_relay_root_round_trip_and_owned_cleanup(){
    use lifecycle_wire::{Kind,Outcome};let(f,manager,identity,global)=retained_retirement_ready();let inspector=CoordinatorInspector::new();let ticket=uuid::Uuid::new_v4();
    let relay=retirement_relay::Retained::open(&identity,&global,identity.operation(),&manager,&||Ok(())).unwrap();
    let pins=network_coordinator::pins(&identity.runtime_binding.lifecycle_peers().unwrap(),network_lifecycle::Context::capture(&identity).unwrap()).unwrap();
    let socket=f.installation().join(files::retirement_relay::NAME);let node=fs::symlink_metadata(&socket).unwrap();assert_eq!(node.mode()&0o7777,0o600);assert_eq!(node.uid(),0);assert_eq!(node.gid(),0);assert_eq!(node.nlink(),1);
    for kind in [Kind::Authenticate,Kind::Retire,Kind::Validate,Kind::ObserveRetirement]{
        let client=relay_client(&f,retained_retirement_request(&inspector,kind,(!matches!(kind,Kind::Authenticate)).then_some(ticket)),pins.clone());
        let admitted=Cell::new(0);relay_poll(&relay,&manager,&inspector,&||Ok(()),&|_,_|{admitted.set(admitted.get()+1);Ok(())}).unwrap();
        let reply=client.join().unwrap().unwrap();assert_eq!(reply.pins,pins);assert_eq!(admitted.get(),3);
        assert!(match kind{Kind::Authenticate=>matches!(reply.outcome,Outcome::Authenticated),Kind::Retire=>matches!(reply.outcome,Outcome::Granted{retiring:true,..}),Kind::Validate=>matches!(reply.outcome,Outcome::Validated{retiring:true,..}),_=>matches!(reply.outcome,Outcome::Settled{retiring:true,..})});
        retained_retirement_locks(&f,true);identity.check().unwrap();
    }
    network_coordinator::seal_retirement_retained(&identity,&global,identity.operation(),&||Ok((ACCOUNT,MACHINE.into())),&manager).unwrap();
    assert!(retained_retirement_state(&f,&identity).sealed());relay.close(&||Ok(())).unwrap();assert!(!socket.exists());retained_retirement_locks(&f,true);retained_retirement_close(&f,identity,global);
}
#[test]#[ignore="isolated only genuine namespace absence permits ordinary worker fallback"]
fn macos_retirement_relay_root_absence_and_foreign_collisions(){
    use std::os::unix::{net::UnixListener,fs::symlink};let(f,manager,identity,global)=retained_retirement_ready();let pins=network_coordinator::pins(&identity.runtime_binding.lifecycle_peers().unwrap(),network_lifecycle::Context::capture(&identity).unwrap()).unwrap();let request=lifecycle_wire::Request::describe();let path=f.installation().join(files::retirement_relay::NAME);
    assert!(retirement_relay::fixture_exchange(&identity.installation,&request,&pins,identity.operation(),&|_,_|panic!("absent relay authenticated")).unwrap().is_none());
    for kind in 0..4{
        let listener=match kind{0=>{fs::write(&path,b"\x89PNG\r\n\x1a\n").unwrap();None},1=>{symlink("foreign-target",&path).unwrap();None},2=>{let name=std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();assert_eq!(unsafe{libc::mkfifo(name.as_ptr(),0o600)},0);None},_=>Some(UnixListener::bind(&path).unwrap())};
        let before=fs::symlink_metadata(&path).unwrap();assert!(retirement_relay::Retained::open(&identity,&global,identity.operation(),&manager,&||Ok(())).is_err());
        assert!(retirement_relay::fixture_exchange(&identity.installation,&request,&pins,identity.operation(),&|_,_|panic!("foreign relay authenticated")).is_err());
        let after=fs::symlink_metadata(&path).unwrap();assert_eq!((before.dev(),before.ino(),before.mode()),(after.dev(),after.ino(),after.mode()));drop(listener);fs::remove_file(&path).unwrap();retained_retirement_locks(&f,true);
    }retained_retirement_close(&f,identity,global);
}
#[test]#[ignore="isolated a present relay cannot route activation or other Root roles to a worker"]
fn macos_retirement_relay_root_refuses_active_and_other_privileged_roles(){
    use lifecycle_wire::Kind;let(f,manager,identity,global)=retained_retirement_ready();let inspector=CoordinatorInspector::new();let relay=retirement_relay::Retained::open(&identity,&global,identity.operation(),&manager,&||Ok(())).unwrap();let pins=network_coordinator::pins(&identity.runtime_binding.lifecycle_peers().unwrap(),network_lifecycle::Context::capture(&identity).unwrap()).unwrap();let before=fs::read(lifecycle_path(&f,false)).unwrap();
    for kind in [Kind::Activate,Kind::RootAuthenticate,Kind::RootReadiness,Kind::ServiceAuthenticate]{
        let request=if kind==Kind::RootReadiness{lifecycle_wire::Request::fixture_readiness(inspector.audit.get(),[21;32])}else{retained_retirement_request(&inspector,kind,(kind==Kind::Activate).then(uuid::Uuid::new_v4))};
        assert!(retirement_relay::fixture_exchange(&identity.installation,&request,&pins,identity.operation(),&|_,_|panic!("forbidden role connected")).is_err());assert!(!relay.poll_fixture(&manager,&inspector,&||Ok(()),&|_,_|Ok(())).unwrap());
    }assert_eq!(inspector.calls.get(),0);assert_eq!(fs::read(lifecycle_path(&f,false)).unwrap(),before);relay.close(&||Ok(())).unwrap();retained_retirement_close(&f,identity,global);
}
#[test]#[ignore="isolated malformed/trailing/oversized frames never reach retained mutation"]
fn macos_retirement_relay_root_rejects_bad_frames_before_backend(){
    use std::io::Write;use std::os::unix::net::UnixStream;let(f,manager,identity,global)=retained_retirement_ready();let inspector=CoordinatorInspector::new();let relay=retirement_relay::Retained::open(&identity,&global,identity.operation(),&manager,&||Ok(())).unwrap();let before=fs::read(lifecycle_path(&f,false)).unwrap();let request=retained_retirement_request(&inspector,lifecycle_wire::Kind::Retire,Some(uuid::Uuid::new_v4())).bytes().unwrap();
    let frame=|raw:&[u8]|{let mut out=(raw.len()as u32).to_be_bytes().to_vec();out.extend_from_slice(raw);out};
    let mut extra=frame(&request);extra.push(1);let mut truncated=frame(&request);truncated.pop();
    for bytes in [frame(b"\x89PNG\r\n\x1a\n"),extra,truncated,8193u32.to_be_bytes().to_vec(),frame(b"{\"schema\":\"image\"}")]{
        let path=f.installation().join(files::retirement_relay::NAME);let client=std::thread::spawn(move||{
            let mut stream=UnixStream::connect(path).unwrap();stream.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();stream.set_write_timeout(Some(std::time::Duration::from_secs(5))).unwrap();let _=stream.write_all(&bytes);let _=stream.shutdown(std::net::Shutdown::Write);let mut byte=[0];let _=std::io::Read::read(&mut stream,&mut byte);
        });assert!(relay_poll(&relay,&manager,&inspector,&||Ok(()),&|_,_|Ok(())).is_err());client.join().unwrap();
        assert_eq!(inspector.calls.get(),0);assert_eq!(fs::read(lifecycle_path(&f,false)).unwrap(),before);retained_retirement_locks(&f,true);
    }relay.close(&||Ok(())).unwrap();retained_retirement_close(&f,identity,global);
}
#[test]#[ignore="isolated admission failure before or after a frame cannot mutate the journal"]
fn macos_retirement_relay_root_rechecks_delegate_before_mutation(){
    let(f,manager,identity,global)=retained_retirement_ready();let inspector=CoordinatorInspector::new();let relay=retirement_relay::Retained::open(&identity,&global,identity.operation(),&manager,&||Ok(())).unwrap();let pins=network_coordinator::pins(&identity.runtime_binding.lifecycle_peers().unwrap(),network_lifecycle::Context::capture(&identity).unwrap()).unwrap();let before=fs::read(lifecycle_path(&f,false)).unwrap();
    for fail_at in [1,2]{let client=relay_client(&f,retained_retirement_request(&inspector,lifecycle_wire::Kind::Retire,Some(uuid::Uuid::new_v4())),pins.clone());let calls=Cell::new(0);
        assert!(relay_poll(&relay,&manager,&inspector,&||Ok(()),&|_,_|{calls.set(calls.get()+1);if calls.get()==fail_at{Err(refused())}else{Ok(())}}).is_err());assert!(client.join().unwrap().is_err());assert_eq!(calls.get(),fail_at);assert_eq!(inspector.calls.get(),0);assert_eq!(fs::read(lifecycle_path(&f,false)).unwrap(),before);retained_retirement_locks(&f,true);
    }relay.close(&||Ok(())).unwrap();retained_retirement_close(&f,identity,global);
}
#[test]#[ignore="isolated even a valid response for the nonce must match the admitted startup pins"]
fn macos_retirement_relay_root_rejects_reply_for_other_pins(){
    let(f,manager,identity,global)=retained_retirement_ready();let inspector=CoordinatorInspector::new();let relay=retirement_relay::Retained::open(&identity,&global,identity.operation(),&manager,&||Ok(())).unwrap();let mut pins=network_coordinator::pins(&identity.runtime_binding.lifecycle_peers().unwrap(),network_lifecycle::Context::capture(&identity).unwrap()).unwrap();pins.context=[99;32];
    let client=relay_client(&f,lifecycle_wire::Request::describe(),pins);relay_poll(&relay,&manager,&inspector,&||Ok(()),&|_,_|Ok(())).unwrap();assert!(client.join().unwrap().is_err());retained_retirement_locks(&f,true);relay.close(&||Ok(())).unwrap();retained_retirement_close(&f,identity,global);
}
#[test]#[ignore="isolated a lost owned successor/policy lease is checked inside backend callbacks"]
fn macos_retirement_relay_root_external_lease_loss_blocks_backend_write(){
    struct Lost<'a>{base:&'a CoordinatorInspector,live:&'a Cell<bool>}
    impl network_coordinator::Inspector for Lost<'_>{
        fn inspect(&self,i:&Identity,p:&runtime::LifecyclePeers,r:&lifecycle_wire::Request,d:Instant)->Result<Option<network_lifecycle::Caller>>{let result=network_coordinator::Inspector::inspect(self.base,i,p,r,d)?;self.live.set(false);Ok(result)}
        fn observe(&self,uid:u32)->Result<(Account,String)>{network_coordinator::Inspector::observe(self.base,uid)}
    }
    let(f,manager,identity,global)=retained_retirement_ready();let inspector=CoordinatorInspector::new();let relay=retirement_relay::Retained::open(&identity,&global,identity.operation(),&manager,&||Ok(())).unwrap();let pins=network_coordinator::pins(&identity.runtime_binding.lifecycle_peers().unwrap(),network_lifecycle::Context::capture(&identity).unwrap()).unwrap();let before=fs::read(lifecycle_path(&f,false)).unwrap();let live=Cell::new(true);let lease=||if live.get(){Ok(())}else{Err(refused())};
    let client=relay_client(&f,retained_retirement_request(&inspector,lifecycle_wire::Kind::Retire,Some(uuid::Uuid::new_v4())),pins);assert!(relay_poll(&relay,&manager,&Lost{base:&inspector,live:&live},&lease,&|_,_|Ok(())).is_err());assert!(client.join().unwrap().is_err());assert!(!live.get());assert_eq!(fs::read(lifecycle_path(&f,false)).unwrap(),before);retained_retirement_locks(&f,true);assert!(relay.close(&lease).is_err());assert!(!f.installation().join(files::retirement_relay::NAME).exists());retained_retirement_close(&f,identity,global);
}
#[test]#[ignore="isolated closing after endpoint substitution never removes a foreign inode"]
fn macos_retirement_relay_root_cleanup_preserves_substituted_endpoint(){
    let(f,manager,identity,global)=retained_retirement_ready();let relay=retirement_relay::Retained::open(&identity,&global,identity.operation(),&manager,&||Ok(())).unwrap();let path=f.installation().join(files::retirement_relay::NAME);let old=path.with_file_name("owned-retirement.sock");fs::rename(&path,&old).unwrap();fs::write(&path,b"foreign-preserve").unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o600)).unwrap();let inode=fs::metadata(&path).unwrap().ino();
    assert!(relay.check(&||Ok(())).is_err());assert!(relay.close(&||Ok(())).is_err());assert_eq!(fs::read(&path).unwrap(),b"foreign-preserve");assert_eq!(fs::metadata(&path).unwrap().ino(),inode);assert!(old.exists());retained_retirement_locks(&f,true);retained_retirement_close(&f,identity,global);
}
#[test]#[ignore="isolated opening a new relay cannot rearm an expired original parent"]
fn macos_retirement_relay_root_expired_owner_cannot_open_fresh_endpoint(){
    let(f,manager,mut identity,global)=retained_retirement_ready();identity.operation_limit=std::time::Duration::from_nanos(1);let before=fs::read(lifecycle_path(&f,false)).unwrap();
    assert!(retirement_relay::Retained::open(&identity,&global,BootstrapBudget::capture(std::time::Duration::from_secs(30)).unwrap(),&manager,&||Ok(())).is_err());assert!(!f.installation().join(files::retirement_relay::NAME).exists());assert_eq!(fs::read(lifecycle_path(&f,false)).unwrap(),before);retained_retirement_locks(&f,true);global.close().unwrap();assert!(identity.finish().is_err());retained_retirement_locks(&f,false);
}
#[test]#[ignore="isolated terminal replies require the original process even after the serving socket closes"]
fn macos_retirement_relay_root_terminal_reply_rechecks_original_process(){
    let(f,manager,identity,global)=retained_retirement_ready();let inspector=CoordinatorInspector::new();let relay=retirement_relay::Retained::open(&identity,&global,identity.operation(),&manager,&||Ok(())).unwrap();let pins=network_coordinator::pins(&identity.runtime_binding.lifecycle_peers().unwrap(),network_lifecycle::Context::capture(&identity).unwrap()).unwrap();
    for reject in [false,true]{let path=f.installation();let pins=pins.clone();let client=std::thread::spawn(move||{
        let root=RootDirectory::fixture(&path,true).unwrap();let live=Cell::new(0);let origin=Cell::new(0);let request=lifecycle_wire::Request::describe();
        let result=retirement_relay::fixture_exchange_with_origin(&root,&request,&pins,BootstrapBudget::capture(std::time::Duration::from_secs(5)).unwrap(),
            &|_,_|{live.set(live.get()+1);Ok(())},&|_,_|{origin.set(origin.get()+1);if reject&&origin.get()==2{Err(refused())}else{Ok(())}});
        assert_eq!(live.get(),1);assert_eq!(origin.get(),2);assert_eq!(result.is_err(),reject);if !reject{let delivery=result.unwrap().unwrap();assert!(matches!(lifecycle_wire::Reply::parse(&delivery.bytes(&request).unwrap(),&request).unwrap().outcome,lifecycle_wire::Outcome::Described));}root.close().unwrap();
    });relay_poll(&relay,&manager,&inspector,&||Ok(()),&|_,_|Ok(())).unwrap();client.join().unwrap();retained_retirement_locks(&f,true);}
    relay.close(&||Ok(())).unwrap();retained_retirement_close(&f,identity,global);
}
