// These exercise the real encrypted Root journal. Only host/peer clocks and
// scanner observations are substituted inside the offline Root fixture.
use files::discovery_quota as dq;
struct QuotaClock<'a>{stamp:RefCell<dq::Stamp>,hook:RefCell<Option<Box<dyn Fn()+'a>>>}
impl QuotaClock<'_>{
    fn new()->Self{Self{stamp:RefCell::new(dq::Stamp{boot:uuid::Uuid::new_v4(),continuous_ns:1_000_000_000,utc:milvago_browser_agent::Timestamp::now()}),hook:RefCell::new(None)}}
    fn advance(&self,raw:u64,utc:i64){let mut s=self.stamp.borrow_mut();s.continuous_ns+=raw;s.utc+=time::Duration::seconds(utc);}
}
impl dq::Clock for QuotaClock<'_>{fn observe(&self)->Result<dq::Stamp>{if let Some(hook)=self.hook.borrow().as_ref(){hook();}Ok(self.stamp.borrow().clone())}fn clock_only(&self)->Result<dq::Stamp>{Ok(self.stamp.borrow().clone())}}
fn quota_signed(identity:&Identity,clock:&QuotaClock<'_>,revision:u64,host:bool,run:Option<&str>)->crate::Envelope{
    use ed25519_dalek::Signer;
    let now=clock.stamp.borrow().utc;
    let mut catalog:serde_json::Value=serde_json::from_slice(include_bytes!("../../discovery-engine/catalog/factory.json")).unwrap();catalog["revision"]=revision.into();
    let value=serde_json::json!({"kind":"discovery_policy","version":1,"device_id":identity.state.0.device_id,"revision":revision,"issued_at":now,"expires_at":now+time::Duration::minutes(5),
        "configuration":{"host":host,"containers":!host,"virtual_machines":false,"guest_read":false,"guest_execute":false,"http":false,"network":false,"interval_seconds":60},"catalog":catalog,"runs":run.into_iter().collect::<Vec<_>>()});
    let bytes=serde_json::to_vec(&value).unwrap();let key=ed25519_dalek::SigningKey::from_bytes(&[81;32]);
    crate::Envelope{payload:STANDARD.encode(&bytes),signature:STANDARD.encode(key.sign(&bytes).to_bytes())}
}
fn quota_consume<T>(identity:&Identity,initial:&dq::Initialization,envelope:&crate::Envelope,clock:&impl dq::Clock,acquire:bool,
    guard:&impl Fn()->Result<()>,scan:impl FnOnce(&crate::discovery::Policy,&dyn Fn()->Result<()>)->Result<T>)->Result<dq::Outcome<T>>{
    let root=&identity.installation;let seed=dq::Seed::capture(identity)?;let intent=root.record_exact("network-job.intent.json",4096,0o600)?;
    let marker=dq::marker(root,initial,&intent)?;
    let result=dq::consume(root,&seed,initial,&intent,&marker,&identity.state.0,envelope,clock,acquire,guard,&||identity.check(),&||Ok(()),scan);
    let closed=marker.close().and(intent.close());let value=result?;closed?;value.finish()
}
fn quota_plain(f:&Fixture,identity:&Identity,initial:&dq::Initialization)->serde_json::Value{
    use aes_gcm::{Aes256Gcm,Nonce,aead::{Aead,KeyInit,Payload}};
    let init=serde_json::to_value(initial).unwrap();let binding:[u8;32]=serde_json::from_value(init["binding"].clone()).unwrap();
    let bytes=fs::read(f.installation().join(dq::CURRENT)).unwrap();
    let aad=[b"milvago.macos.host-discovery-quota.aead.v1".as_slice(),&binding].concat();
    let plaintext=Aes256Gcm::new_from_slice(identity.key_record.bytes()).unwrap().decrypt(Nonce::from_slice(&bytes[1..13]),Payload{msg:&bytes[13..],aad:&aad}).unwrap();
    serde_json::from_slice(&plaintext).unwrap()
}
fn quota_stop_after(f:&Fixture,phase:&str,seen:&Cell<usize>,fired:&Cell<bool>,initial:&[u8])->Result<()>{
    let full=|name|fs::metadata(f.installation().join(name)).is_ok_and(|m|m.len()>29);
    let matched=match phase{"request"=>full(dq::REQUEST)&&!full(dq::STAGE),"stage"=>full(dq::STAGE),"promoted"=>full(dq::REQUEST)&&!full(dq::STAGE)&&fs::read(f.installation().join(dq::CURRENT)).is_ok_and(|b|b!=initial),_=>false};
    if matched{seen.set(seen.get()+1);if phase=="promoted"||seen.get()==2{fired.set(true);return Err(refused());}}Ok(())
}
#[test]#[ignore="isolated durable reservation before scan, UTC jumps and canonical run identity"]
fn macos_network_job_root_quota_reserves_before_scan_and_blocks_replay(){
    let f=co_fixture();let(identity,initial)=quota_setup(&f);quota_initialize(&identity,&initial,true,&||Ok(())).unwrap().close().unwrap();let clock=QuotaClock::new();
    let envelope=quota_signed(&identity,&clock,100,true,None);
    assert!(matches!(quota_consume(&identity,&initial,&envelope,&clock,true,&||Ok(()),|_,check|{check()?;assert!(!f.installation().join(dq::REQUEST).exists());assert_eq!(quota_plain(&f,&identity,&initial)["revision"],1);Ok(17)}).unwrap(),dq::Outcome::Collected(17)));
    clock.advance(1_000_000_000,61);
    match quota_consume::<()>(&identity,&initial,&envelope,&clock,true,&||Ok(()),|_,_|panic!("UTC jump cannot bypass raw interval")).unwrap(){dq::Outcome::Waiting{retry_after}=>assert!(retry_after>=std::time::Duration::from_secs(59)),_=>panic!("quota interval lost")}
    let before=quota_plain(&f,&identity,&initial);assert_eq!(before["last_continuous_ns"],1_000_000_000u64);
    let run=uuid::Uuid::new_v4().to_string();let envelope=quota_signed(&identity,&clock,101,true,Some(&run));
    assert!(matches!(quota_consume(&identity,&initial,&envelope,&clock,true,&||Ok(()),|_,check|{check()?;Ok(())}).unwrap(),dq::Outcome::Collected(())));
    let upper=run.to_uppercase();let envelope=quota_signed(&identity,&clock,102,true,Some(&upper));
    assert!(matches!(quota_consume::<()>(&identity,&initial,&envelope,&clock,true,&||Ok(()),|_,_|panic!("UUID spelling replay")).unwrap(),dq::Outcome::Waiting{..}));
    let ledger=quota_plain(&f,&identity,&initial);assert_eq!(ledger["ledger"]["used_runs"].as_object().unwrap().len(),1);assert!(ledger["ledger"]["used_runs"].get(&run).is_some());identity.finish().unwrap();
}
#[test]#[ignore="isolated signed host revocation persists floors without collecting other sources"]
fn macos_network_job_root_quota_host_false_and_poll_preserve_floors(){
    let f=co_fixture();let(identity,initial)=quota_setup(&f);quota_initialize(&identity,&initial,true,&||Ok(())).unwrap().close().unwrap();let clock=QuotaClock::new();
    let envelope=quota_signed(&identity,&clock,100,false,None);
    assert!(matches!(quota_consume::<()>(&identity,&initial,&envelope,&clock,true,&||Ok(()),|_,_|panic!("non-host source is not host consent")).unwrap(),dq::Outcome::Disabled));
    let state=quota_plain(&f,&identity,&initial);assert_eq!(state["ledger"]["settings_revision"],100);assert!(state["last_boot"].is_null());
    let stale=quota_signed(&identity,&clock,99,true,None);assert!(quota_consume::<()>(&identity,&initial,&stale,&clock,true,&||Ok(()),|_,_|panic!("stale policy")).is_err());
    let envelope=quota_signed(&identity,&clock,101,true,None);
    assert!(matches!(quota_consume::<()>(&identity,&initial,&envelope,&clock,false,&||Ok(()),|_,_|panic!("poll is not acquire")).unwrap(),dq::Outcome::Waiting{..}));
    assert!(quota_plain(&f,&identity,&initial)["last_boot"].is_null());
    assert!(matches!(quota_consume(&identity,&initial,&envelope,&clock,true,&||Ok(()),|_,_|Ok(())).unwrap(),dq::Outcome::Collected(())));identity.finish().unwrap();
}
#[test]#[ignore="isolated interrupted requests and stages recover exact reservation and never scan"]
fn macos_network_job_root_quota_recovery_never_scans_or_rearms(){
    for phase in ["request","stage","promoted"]{
        let f=co_fixture();let(identity,initial)=quota_setup(&f);quota_initialize(&identity,&initial,true,&||Ok(())).unwrap().close().unwrap();let clock=QuotaClock::new();
        let run=uuid::Uuid::new_v4().to_string();let envelope=quota_signed(&identity,&clock,100,true,Some(&run));let original=fs::read(f.installation().join(dq::CURRENT)).unwrap();let seen=Cell::new(0);let fired=Cell::new(false);
        assert!(quota_consume::<()>(&identity,&initial,&envelope,&clock,true,&||quota_stop_after(&f,phase,&seen,&fired,&original),|_,_|panic!("interrupted scan")).is_err());assert!(fired.get(),"phase:{phase}");
        let staged=fs::read(f.installation().join(dq::STAGE)).ok();let request=fs::read(f.installation().join(dq::REQUEST)).unwrap();assert!(!request.windows(envelope.payload.len()).any(|w|w==envelope.payload.as_bytes()));
        clock.advance(600_000_000_000,600);let new_run=uuid::Uuid::new_v4().to_string();let fresh=quota_signed(&identity,&clock,101,true,Some(&new_run));
        assert!(matches!(quota_consume::<()>(&identity,&initial,&fresh,&clock,true,&||Ok(()),|_,_|panic!("QUOTA_RECOVERY_MUST_NOT_SCAN")).unwrap(),dq::Outcome::Recovered),"QUOTA_RECOVERY_MUST_NOT_SCAN");
        assert!(!f.installation().join(dq::REQUEST).exists()&&!f.installation().join(dq::STAGE).exists());
        if let Some(bytes)=staged{assert_eq!(fs::read(f.installation().join(dq::CURRENT)).unwrap(),bytes);}
        let state=quota_plain(&f,&identity,&initial);assert_eq!(state["revision"],1);assert!(state["ledger"]["used_runs"].get(&run).is_some());assert!(state["ledger"]["used_runs"].get(&new_run).is_none());
        identity.finish().unwrap();
    }
}
#[test]#[ignore="isolated invalid authorization is durably requested before pure rejection"]
fn macos_network_job_root_quota_invalid_request_recovery_does_not_burn(){
    let f=co_fixture();let(identity,initial)=quota_setup(&f);quota_initialize(&identity,&initial,true,&||Ok(())).unwrap().close().unwrap();let clock=QuotaClock::new();
    let envelope=crate::Envelope{payload:STANDARD.encode(b"\x89PNG\r\n"),signature:STANDARD.encode([0;64])};let original=fs::read(f.installation().join(dq::CURRENT)).unwrap();let seen=Cell::new(0);let fired=Cell::new(false);
    assert!(quota_consume::<()>(&identity,&initial,&envelope,&clock,true,&||quota_stop_after(&f,"request",&seen,&fired,&original),|_,_|panic!("invalid input")).is_err());assert!(fired.get(),"QUOTA_REQUEST_BEFORE_VERIFY_REQUIRED");
    assert!(matches!(quota_consume::<()>(&identity,&initial,&envelope,&clock,true,&||Ok(()),|_,_|panic!("invalid recovery")).unwrap(),dq::Outcome::Recovered));
    assert_eq!(fs::read(f.installation().join(dq::CURRENT)).unwrap(),original);assert!(!f.installation().join(dq::REQUEST).exists());
    assert!(quota_consume::<()>(&identity,&initial,&envelope,&clock,true,&||Ok(()),|_,_|panic!("invalid input")).is_err());assert_eq!(fs::read(f.installation().join(dq::CURRENT)).unwrap(),original);assert!(!f.installation().join(dq::REQUEST).exists());identity.finish().unwrap();
}
#[test]#[ignore="isolated MAC, modes, symlinks and foreign stages are preserved, never adopted"]
fn macos_network_job_root_quota_tampered_recovery_is_preserved(){
    for mode in ["request-bit","request-mode","request-link","stage-bit","foreign-stage"]{
        let f=co_fixture();let(identity,initial)=quota_setup(&f);quota_initialize(&identity,&initial,true,&||Ok(())).unwrap().close().unwrap();let clock=QuotaClock::new();let envelope=quota_signed(&identity,&clock,100,true,None);
        let original=fs::read(f.installation().join(dq::CURRENT)).unwrap();let seen=Cell::new(0);let fired=Cell::new(false);let phase=if mode=="stage-bit"{"stage"}else{"request"};
        assert!(quota_consume::<()>(&identity,&initial,&envelope,&clock,true,&||quota_stop_after(&f,phase,&seen,&fired,&original),|_,_|panic!("interrupted")).is_err());assert!(fired.get());
        let request=f.installation().join(dq::REQUEST);let stage=f.installation().join(dq::STAGE);
        match mode{
            "request-mode"=>fs::set_permissions(&request,fs::Permissions::from_mode(0o644)).unwrap(),
            "request-link"=>{fs::rename(&request,request.with_extension("prior")).unwrap();symlink("foreign",&request).unwrap();},
            "foreign-stage"=>{fs::write(&stage,b"foreign-pending").unwrap();fs::set_permissions(&stage,fs::Permissions::from_mode(0o600)).unwrap();},
            _=>{let path=if mode=="stage-bit"{&stage}else{&request};let mut bytes=fs::read(path).unwrap();bytes[14]^=1;fs::write(path,bytes).unwrap();},
        }
        let before=fs::symlink_metadata(&request).unwrap();let request_bytes=fs::read(&request).ok();let stage_bytes=fs::read(&stage).ok();
        assert!(quota_consume::<()>(&identity,&initial,&envelope,&clock,true,&||Ok(()),|_,_|panic!("tampered recovery")).is_err());
        assert_eq!(fs::symlink_metadata(&request).unwrap().ino(),before.ino());assert_eq!(fs::read(&request).ok(),request_bytes);assert_eq!(fs::read(&stage).ok(),stage_bytes);assert_eq!(fs::read(f.installation().join(dq::CURRENT)).unwrap(),original);identity.finish().unwrap();
    }
}
#[test]#[ignore="isolated final clock observer cannot substitute the committed quota inode"]
fn macos_network_job_root_quota_final_observer_cannot_replace_current(){
    let f=co_fixture();let(identity,initial)=quota_setup(&f);quota_initialize(&identity,&initial,true,&||Ok(())).unwrap().close().unwrap();
    let armed=Cell::new(false);let fired=Cell::new(false);let path=f.installation().join(dq::CURRENT);let clock=QuotaClock::new();let envelope=quota_signed(&identity,&clock,100,true,None);
    *clock.hook.borrow_mut()=Some(Box::new(||{if armed.get()&&!fired.replace(true){let bytes=fs::read(&path).unwrap();fs::rename(&path,path.with_extension("prior")).unwrap();fs::write(&path,bytes).unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o600)).unwrap();}}));
    assert!(quota_consume(&identity,&initial,&envelope,&clock,true,&||Ok(()),|_,check|{check()?;armed.set(true);Ok(())}).is_err(),"QUOTA_FINAL_CURRENT_ORIGINAL_REQUIRED");assert!(fired.get());drop(clock);identity.finish().unwrap();
}
#[test]#[ignore="isolated callback expiry discards result while keeping the quota consumed"]
fn macos_network_job_root_quota_late_scan_result_is_discarded(){
    for mode in ["scan-time","boot","utc"]{let f=co_fixture();let(identity,initial)=quota_setup(&f);quota_initialize(&identity,&initial,true,&||Ok(())).unwrap().close().unwrap();let clock=QuotaClock::new();let envelope=quota_signed(&identity,&clock,100,true,None);
        assert!(quota_consume(&identity,&initial,&envelope,&clock,true,&||Ok(()),|_,check|{check()?;match mode{"scan-time"=>clock.advance(4_000_000_000,0),"boot"=>clock.stamp.borrow_mut().boot=uuid::Uuid::new_v4(),_=>clock.advance(0,600)}Ok(17)}).is_err());
        assert_eq!(quota_plain(&f,&identity,&initial)["revision"],1);assert!(!f.installation().join(dq::REQUEST).exists());identity.finish().unwrap();}
}
#[test]#[ignore="isolated already-applied recovery confirms durable Current before deleting request"]
fn macos_network_job_root_quota_applied_recovery_sync_failure_retains_request(){
    let f=co_fixture();let(identity,initial)=quota_setup(&f);quota_initialize(&identity,&initial,true,&||Ok(())).unwrap().close().unwrap();let clock=QuotaClock::new();let envelope=quota_signed(&identity,&clock,100,true,None);
    let original=fs::read(f.installation().join(dq::CURRENT)).unwrap();let seen=Cell::new(0);let fired=Cell::new(false);
    assert!(quota_consume::<()>(&identity,&initial,&envelope,&clock,true,&||quota_stop_after(&f,"promoted",&seen,&fired,&original),|_,_|panic!("interrupted")).is_err());assert!(fired.get());
    let current=f.installation().join(dq::CURRENT);let request=f.installation().join(dq::REQUEST);let before=fs::read(&request).unwrap();let m=fs::metadata(&current).unwrap();files::inject_sync_fault(m.dev(),m.ino());
    assert!(quota_consume::<()>(&identity,&initial,&envelope,&clock,true,&||Ok(()),|_,_|panic!("recovery scanner")).is_err(),"QUOTA_APPLIED_SYNC_REQUIRED");assert!(files::sync_fault_consumed());assert_eq!(fs::read(&request).unwrap(),before);
    assert!(matches!(quota_consume::<()>(&identity,&initial,&envelope,&clock,true,&||Ok(()),|_,_|panic!("recovery scanner")).unwrap(),dq::Outcome::Recovered));assert!(!request.exists());assert_eq!(quota_plain(&f,&identity,&initial)["revision"],1);identity.finish().unwrap();
}
#[test]#[ignore="isolated private outcome retains original windows across outer closes"]
fn macos_network_job_root_quota_pending_result_expires_before_delivery(){
    let f=co_fixture();let(identity,initial)=quota_setup(&f);quota_initialize(&identity,&initial,true,&||Ok(())).unwrap().close().unwrap();let clock=QuotaClock::new();let envelope=quota_signed(&identity,&clock,100,true,None);
    let root=&identity.installation;let seed=dq::Seed::capture(&identity).unwrap();let intent=root.record_exact("network-job.intent.json",4096,0o600).unwrap();let marker=dq::marker(root,&initial,&intent).unwrap();
    let pending=dq::consume(root,&seed,&initial,&intent,&marker,&identity.state.0,&envelope,&clock,true,&||Ok(()),&||identity.check(),&||Ok(()),|_,_|Ok(17)).unwrap();
    marker.close().unwrap();intent.close().unwrap();identity.finish().unwrap();clock.advance(4_000_000_000,0);
    assert!(pending.finish().is_err(),"QUOTA_POST_CLOSE_SCAN_WINDOW_REQUIRED");assert!(f.installation().join(dq::CURRENT).exists());
}
#[test]#[ignore="isolated actual published Root job guards quota entry and lifecycle originals"]
fn macos_network_job_root_quota_published_job_entry_checks_lifecycle(){
    let f=co_fixture();quota_direct_publication(&f,&||Ok(())).unwrap();let identity=f.identity().unwrap();let global=launchd_directory(&f);
    let peers=identity.runtime_binding.lifecycle_peers().unwrap();let(team,_,agent)=peers.agent().worker_parts();let(_,_,app)=peers.app().worker_parts();
    let pins=crate::proxy::lifecycle_service::Pins{team:team.into(),edition:crate::extension_update::EDITION.into(),agent:agent[0],app:app[0],context:network_lifecycle::Context::capture(&identity).unwrap().digest()};
    let job=crate::proxy::service_jobs::CoordinatorJob::new(&pins).unwrap();let value:serde_json::Value=serde_json::from_slice(&fs::read(f.installation().join("network-job.intent.json")).unwrap()).unwrap();let context=serde_json::from_value(value["context"].clone()).unwrap();
    let published=files::network_job::reopen(&identity.installation,&global,context,&job).unwrap();let clock=QuotaClock::new();let envelope=quota_signed(&identity,&clock,100,true,None);
    let stage=f.installation().join(".network-lifecycle.pending");fs::write(&stage,b"foreign-lifecycle-stage").unwrap();fs::set_permissions(&stage,fs::Permissions::from_mode(0o600)).unwrap();
    assert!(published.with_host_quota::<()>(&identity,&global,&envelope,&clock,true,&||Ok(()),&||Ok(()),|_,_|panic!("lifecycle stage")).is_err());assert_eq!(fs::read(&stage).unwrap(),b"foreign-lifecycle-stage");assert!(!f.installation().join(dq::REQUEST).exists());fs::remove_file(stage).unwrap();
    let pending=published.with_host_quota(&identity,&global,&envelope,&clock,true,&||Ok(()),&||Ok(()),|_,check|{check()?;Ok(17)}).unwrap();
    published.close().unwrap();global.close().unwrap();identity.finish().unwrap();assert!(matches!(pending.finish().unwrap(),dq::Outcome::Collected(17)));
}

#[test]#[ignore="isolated original caller deadline survives all outer closes"]
fn macos_network_job_root_quota_original_deadline_is_retained_until_delivery(){
    let f=co_fixture();let(identity,initial)=quota_setup(&f);quota_initialize(&identity,&initial,true,&||Ok(())).unwrap().close().unwrap();let clock=QuotaClock::new();let envelope=quota_signed(&identity,&clock,100,true,None);
    let expired=Cell::new(false);let original=||->Result<()>{if expired.get(){Err(refused())}else{Ok(())}};
    let root=&identity.installation;let seed=dq::Seed::capture(&identity).unwrap();let intent=root.record_exact("network-job.intent.json",4096,0o600).unwrap();let marker=dq::marker(root,&initial,&intent).unwrap();
    let pending=dq::consume(root,&seed,&initial,&intent,&marker,&identity.state.0,&envelope,&clock,true,&||Ok(()),&||identity.check(),&original,|_,_|Ok(17)).unwrap();
    marker.close().unwrap();intent.close().unwrap();identity.finish().unwrap();expired.set(true);
    assert!(pending.finish().is_err(),"QUOTA_ORIGINAL_DEADLINE_REQUIRED");
}
