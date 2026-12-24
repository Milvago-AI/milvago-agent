use milvago_proxy_core::{Authority, Context, Decision, Failure, FenceFailure, Lease, Pending, Permit, Request, Scope};
use std::{io::Write, sync::{Arc, mpsc}, thread, time::{Duration, Instant}};

fn context() -> Context { Context::new([1;32], [2;32], [3;32], "uid:1000".into(), [4;32], [5;32], 7, 8).unwrap() }
fn deadline() -> Instant { Instant::now() + Duration::from_secs(5) }
fn request() -> Request {
    Request::parse(&Scope::new(["ai.example.invalid".into()]).unwrap(), "ai.example.invalid",
        b"POST /send HTTP/1.1\r\nHost: ai.example.invalid\r\nContent-Length: 6\r\n\r\nsecret".to_vec()).unwrap()
}
fn permit(lease: &Lease) -> Permit {
    lease.inspect(request(), deadline(), |_| Ok(Decision::Allow)).unwrap().decide(lease.context(), Instant::now(), false).unwrap()
}
fn send(authority: &Authority, permit: Permit, output: &mut Vec<u8>) -> Result<usize, FenceFailure<Failure>> {
    authority.with_permit(permit, |permit, current| permit.forward(current, Instant::now(), output))
}

#[test]
fn authority_starts_closed_and_publishes_a_sealed_snapshot() {
    let authority = Authority::new().unwrap();
    assert!(matches!(authority.lease(), Err(Failure::InspectionUnavailable)));
    let until = deadline(); let lease = authority.publish(context(), until).unwrap();
    assert_eq!(lease.deadline(), until); assert!(lease.context() != &context());
    assert!(authority.lease().unwrap().context() == lease.context());
}
#[test]
fn current_authority_sends_only_the_inspected_frame() {
    let authority = Authority::new().unwrap(); let lease = authority.publish(context(), deadline()).unwrap();
    let mut output = Vec::new(); let count = send(&authority, permit(&lease), &mut output).unwrap();
    assert_eq!(count, output.len()); assert!(output.ends_with(b"\r\n\r\nsecret"));
}
#[test]
fn republishing_identical_facts_invalidates_old_custody() {
    let authority = Authority::new().unwrap(); let old = authority.publish(context(), deadline()).unwrap();
    let permit = permit(&old); let new = authority.publish(context(), deadline()).unwrap();
    assert!(old.context() != new.context());
    let mut output = Vec::new(); assert_eq!(send(&authority, permit, &mut output), Err(FenceFailure::Authority(Failure::ContextChanged))); assert!(output.is_empty());
}
#[test]
fn withdrawal_and_reactivation_never_restore_old_authority() {
    let authority = Authority::new().unwrap(); let lease = authority.publish(context(), deadline()).unwrap();
    let first = permit(&lease); let second = permit(&lease); authority.withdraw().unwrap();
    let mut output = Vec::new(); assert_eq!(send(&authority, first, &mut output), Err(FenceFailure::Authority(Failure::InspectionUnavailable)));
    authority.publish(context(), deadline()).unwrap(); assert_eq!(send(&authority, second, &mut output), Err(FenceFailure::Authority(Failure::ContextChanged))); assert!(output.is_empty());
}
#[test]
fn failed_expired_publication_closes_the_previous_gate() {
    let authority = Authority::new().unwrap(); let lease = authority.publish(context(), deadline()).unwrap();
    let permit = permit(&lease);
    assert!(matches!(authority.publish(context(), Instant::now()), Err(Failure::Expired)));
    assert!(matches!(authority.lease(), Err(Failure::InspectionUnavailable)));
    let mut output = Vec::new(); assert_eq!(send(&authority, permit, &mut output), Err(FenceFailure::Authority(Failure::InspectionUnavailable))); assert!(output.is_empty());
}
#[test]
fn separate_authorities_cannot_accept_each_others_permits() {
    let first = Authority::new().unwrap(); let second = Authority::new().unwrap();
    let lease = first.publish(context(), deadline()).unwrap(); second.publish(context(), deadline()).unwrap();
    let mut output = Vec::new(); assert_eq!(send(&second, permit(&lease), &mut output), Err(FenceFailure::Authority(Failure::ContextChanged))); assert!(output.is_empty());
}
#[test]
fn an_unsealed_context_cannot_forge_a_publication() {
    let authority = Authority::new().unwrap(); authority.publish(context(), deadline()).unwrap();
    let permit = Pending::inspect(request(), context(), deadline(), |_| Ok(Decision::Allow)).unwrap().decide(&context(), Instant::now(), false).unwrap();
    let mut output = Vec::new(); assert_eq!(send(&authority, permit, &mut output), Err(FenceFailure::Authority(Failure::ContextChanged))); assert!(output.is_empty());
}
#[test]
fn final_gate_caps_an_excessive_permit_deadline_without_renewal() {
    let authority = Authority::new().unwrap(); let until = deadline(); let lease = authority.publish(context(), until).unwrap();
    let permit = Pending::inspect(request(), lease.context().clone(), until + Duration::from_secs(60), |_| Ok(Decision::Allow)).unwrap().decide(lease.context(), Instant::now(), false).unwrap();
    authority.with_permit(permit, |permit, _| { assert_eq!(permit.deadline(), until); Ok::<(), Failure>(()) }).unwrap();
}
#[test]
fn publication_waits_until_the_complete_transfer_callback_finishes() {
    let authority = Arc::new(Authority::new().unwrap()); let lease = authority.publish(context(), deadline()).unwrap();
    let waiting_permit = permit(&lease); let permit = permit(&lease); let sending = authority.clone();
    let (started, received_start) = mpsc::channel(); let (release, released) = mpsc::channel();
    let sender = thread::spawn(move || sending.with_permit(permit, |permit, context| {
        started.send(()).unwrap(); released.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(matches!(sending.lease(), Err(Failure::InspectionUnavailable)));
        let mut output = Vec::new(); permit.forward(context, Instant::now(), &mut output).unwrap(); output.write_all(b"flushed").unwrap();
        Ok::<Vec<u8>, Failure>(output)
    }).unwrap());
    received_start.recv_timeout(Duration::from_secs(2)).unwrap();
    let (attempting, attempted) = mpsc::channel(); let (published, publication) = mpsc::channel();
    let publishing = authority.clone(); let publisher = thread::spawn(move || { attempting.send(()).unwrap(); publishing.publish(context(), deadline()).unwrap(); published.send(()).unwrap(); });
    attempted.recv_timeout(Duration::from_secs(2)).unwrap();
    let until = Instant::now() + Duration::from_secs(1);
    while authority.lease().is_ok() { assert!(Instant::now() < until); thread::yield_now(); }
    let denied = authority.with_permit(waiting_permit, |_, _| panic!("new reader must not starve a waiting publication"));
    assert_eq!(denied, Err::<(), FenceFailure<Failure>>(FenceFailure::Authority(Failure::InspectionUnavailable)));
    assert_eq!(publication.recv_timeout(Duration::from_millis(100)), Err(mpsc::RecvTimeoutError::Timeout));
    release.send(()).unwrap(); assert!(sender.join().unwrap().ends_with(b"secretflushed"));
    publication.recv_timeout(Duration::from_secs(2)).unwrap(); publisher.join().unwrap();
}

#[test]
fn stale_withdrawn_or_expired_context_cannot_start_connection_setup() {
    let authority = Authority::new().unwrap(); let old = authority.publish(context(), deadline()).unwrap();
    authority.publish(context(), deadline()).unwrap();
    let stale = authority.with_context(old.context(), deadline(), |_| panic!("stale context reached connection setup"));
    assert_eq!(stale, Err::<(), FenceFailure<Failure>>(FenceFailure::Authority(Failure::ContextChanged)));
    let current = authority.lease().unwrap();
    let expired = authority.with_context(current.context(), Instant::now(), |_| panic!("expired context reached connection setup"));
    assert_eq!(expired, Err::<(), FenceFailure<Failure>>(FenceFailure::Authority(Failure::Expired)));
    authority.withdraw().unwrap();
    let withdrawn = authority.with_context(current.context(), deadline(), |_| panic!("withdrawn context reached connection setup"));
    assert_eq!(withdrawn, Err::<(), FenceFailure<Failure>>(FenceFailure::Authority(Failure::InspectionUnavailable)));
}
#[test]
fn connection_setup_is_capped_by_the_current_authority_lease() {
    let authority = Authority::new().unwrap(); let until = deadline(); let lease = authority.publish(context(), until).unwrap();
    authority.with_context(lease.context(), until + Duration::from_secs(60), |deadline| { assert_eq!(deadline, until); Ok::<(), Failure>(()) }).unwrap();
}

#[test]
fn observation_fence_keeps_identity_but_never_renews_expired_request_custody(){
    let authority=Authority::new().unwrap();let until=Instant::now()+Duration::from_millis(250);
    let lease=authority.publish(context(),until).unwrap();let pending=permit(&lease);
    while Instant::now()<until{thread::yield_now();}
    assert!(authority.lease().is_err());
    authority.with_observation(lease.context(),||Ok::<_,()>(())).unwrap();
    assert_eq!(authority.with_context(lease.context(),deadline(),|_|Ok::<_,()>(())),Err(FenceFailure::Authority(Failure::Expired)));
    assert!(send(&authority,pending,&mut Vec::new()).is_err());
    authority.withdraw().unwrap();
    assert!(authority.with_observation(lease.context(),||Ok::<_,()>(())).is_err());
    authority.publish(context(),deadline()).unwrap();
    assert_eq!(authority.with_observation(lease.context(),||Ok::<_,()>(())),Err(FenceFailure::Authority(Failure::ContextChanged)));
    let other=Authority::new().unwrap();other.publish(context(),deadline()).unwrap();
    assert!(other.with_observation(lease.context(),||Ok::<_,()>(())).is_err());
    assert!(authority.with_observation(&context(),||Ok::<_,()>(())).is_err());
}
