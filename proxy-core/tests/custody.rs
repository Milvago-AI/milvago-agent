use milvago_proxy_core::{Context, Decision, Failure, Pending, Request, Scope};
use std::{io::{self, Write}, time::{Duration, Instant}};

fn context() -> Context {
    Context::new([1;32], [2;32], [3;32], "uid:1000".into(), [4;32], [5;32], 7, 8).unwrap()
}
fn wire() -> Vec<u8> {
    b"POST /send HTTP/1.1\r\nHost: ai.example.invalid\r\nContent-Length: 9\r\n\r\nsynthetic".to_vec()
}
fn request() -> Request {
    Request::parse(&Scope::new(["ai.example.invalid".into()]).unwrap(), "ai.example.invalid", wire()).unwrap()
}
fn pending(decision: Decision, end: Instant) -> Pending {
    Pending::inspect(request(), context(), end, |exact| {
        assert_eq!(exact.body(), b"synthetic");
        Ok(decision)
    }).unwrap()
}
fn changed_contexts() -> Vec<Context> {
    let base = ([1;32], [2;32], [3;32], "uid:1000", [4;32], [5;32], 7, 8);
    (0..8).map(|field| Context::new(
        if field == 0 {[11;32]} else {base.0},
        if field == 1 {[12;32]} else {base.1},
        if field == 2 {[13;32]} else {base.2},
        (if field == 3 {"uid:1001"} else {base.3}).into(),
        if field == 4 {[14;32]} else {base.4},
        if field == 5 {[15;32]} else {base.5},
        if field == 6 {17} else {base.6},
        if field == 7 {18} else {base.7},
    ).unwrap()).collect()
}

#[test]
fn allowed_transfer_writes_only_the_inspected_bytes_once() {
    let now = Instant::now();
    let mut permit = pending(Decision::Allow, now + Duration::from_secs(10)).decide(&context(), now, false).unwrap();
    assert_eq!(permit.deadline(), now + Duration::from_secs(10));
    let mut output = Vec::new();
    assert_eq!(permit.forward(&context(), now, &mut output), Ok(wire().len()));
    assert_eq!(output, wire());
    assert_eq!(permit.forward(&context(), now, &mut output), Err(Failure::AlreadyUsed));
    assert_eq!(output, wire());
}

#[test]
fn block_and_missing_confirmation_never_produce_a_permit() {
    let now = Instant::now(); let end = now + Duration::from_secs(10);
    assert!(matches!(pending(Decision::Block, end).decide(&context(), now, true), Err(Failure::Blocked)));
    assert!(matches!(pending(Decision::Confirm, end).decide(&context(), now, false), Err(Failure::ConfirmationRequired)));
    let mut approved = pending(Decision::Confirm, end).decide(&context(), now, true).unwrap();
    let mut output = Vec::new();
    approved.forward(&context(), now, &mut output).unwrap();
    assert_eq!(output, wire());
}

#[test]
fn installation_policy_catalog_account_process_document_generation_and_revision_are_bound() {
    let now = Instant::now(); let end = now + Duration::from_secs(10);
    for changed in changed_contexts() {
        assert!(matches!(pending(Decision::Confirm, end).decide(&changed, now, true), Err(Failure::ContextChanged)));
        let mut permit = pending(Decision::Allow, end).decide(&context(), now, false).unwrap();
        let mut output = Vec::new();
        assert_eq!(permit.forward(&changed, now, &mut output), Err(Failure::ContextChanged));
        assert!(output.is_empty());
        assert_eq!(permit.forward(&context(), now, &mut output), Err(Failure::AlreadyUsed));
    }
}

#[test]
fn deadline_is_not_extended_by_confirmation_or_retries() {
    let now = Instant::now(); let end = now + Duration::from_secs(10);
    assert!(matches!(pending(Decision::Confirm, end).decide(&context(), end, true), Err(Failure::Expired)));
    let mut permit = pending(Decision::Allow, end).decide(&context(), now, false).unwrap();
    let mut output = Vec::new();
    assert_eq!(permit.forward(&context(), end, &mut output), Err(Failure::Expired));
    assert!(output.is_empty());
    assert_eq!(permit.forward(&context(), now, &mut output), Err(Failure::AlreadyUsed));
}

#[test]
fn expired_or_failed_inspection_cannot_create_pending_authority() {
    let now = Instant::now();
    assert!(matches!(Pending::inspect(request(), context(), now, |_| panic!("expired request reached inspector")), Err(Failure::Expired)));
    assert!(matches!(Pending::inspect(request(), context(), now + Duration::from_secs(10), |_| Err(Failure::InspectionUnavailable)), Err(Failure::InspectionUnavailable)));
}

#[test]
fn empty_identity_or_unbound_context_is_invalid() {
    for principal in ["", " uid:1000", "uid:1000\n", "uid:\0"] {
        assert!(Context::new([1;32], [2;32], [3;32], principal.into(), [4;32], [5;32], 7, 8).is_err());
    }
    assert!(Context::new([0;32], [2;32], [3;32], "uid:1000".into(), [4;32], [5;32], 7, 8).is_err());
    assert!(Context::new([1;32], [2;32], [3;32], "uid:1000".into(), [4;32], [0;32], 7, 8).is_err());
    assert!(Context::new([1;32], [2;32], [3;32], "uid:1000".into(), [4;32], [5;32], 7, 0).is_err());
}

struct PartialWriter { bytes: Vec<u8>, fail: bool }
impl Write for PartialWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.fail && !self.bytes.is_empty() { return Err(io::ErrorKind::BrokenPipe.into()); }
        let count = bytes.len().min(7);
        self.bytes.extend_from_slice(&bytes[..count]);
        Ok(count)
    }
    fn flush(&mut self) -> io::Result<()> { Ok(()) }
}

#[test]
fn partial_writes_are_complete_or_report_the_exact_partial_effect_without_retry() {
    let now = Instant::now(); let end = now + Duration::from_secs(10);
    for fail in [false, true] {
        let mut output = PartialWriter { bytes: Vec::new(), fail };
        let mut permit = pending(Decision::Allow, end).decide(&context(), now, false).unwrap();
        let result = permit.forward(&context(), now, &mut output);
        if fail {
            assert_eq!(result, Err(Failure::Io { written: 7, kind: io::ErrorKind::BrokenPipe }));
            assert_eq!(output.bytes, &wire()[..7]);
        } else { assert_eq!(result, Ok(wire().len())); assert_eq!(output.bytes, wire()); }
        assert_eq!(permit.forward(&context(), now, &mut output), Err(Failure::AlreadyUsed));
    }
}

#[test]
fn interrupted_writer_cannot_create_an_unbounded_busy_loop() {
    struct Interrupted(usize);
    impl Write for Interrupted {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> { self.0 += 1; Err(io::ErrorKind::Interrupted.into()) }
        fn flush(&mut self) -> io::Result<()> { Ok(()) }
    }
    let now = Instant::now();
    let mut permit = pending(Decision::Allow, now + Duration::from_secs(10)).decide(&context(), now, false).unwrap();
    let mut output = Interrupted(0);
    assert_eq!(permit.forward(&context(), now, &mut output), Err(Failure::Io { written: 0, kind: io::ErrorKind::TimedOut }));
    assert_eq!(output.0, 1024);
}

#[test]
fn legitimate_short_writes_are_not_counted_as_an_interrupted_spin() {
    let body = vec![b'x'; 16 * 1024];
    let mut raw = format!("POST /send HTTP/1.1\r\nHost: ai.example.invalid\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
    raw.extend_from_slice(&body);
    let request = Request::parse(&Scope::new(["ai.example.invalid".into()]).unwrap(), "ai.example.invalid", raw.clone()).unwrap();
    let now = Instant::now();
    let mut permit = Pending::inspect(request, context(), now + Duration::from_secs(10), |_| Ok(Decision::Allow))
        .unwrap().decide(&context(), now, false).unwrap();
    let mut writer = PartialWriter { bytes: Vec::new(), fail: false };
    assert_eq!(permit.forward(&context(), now, &mut writer), Ok(raw.len()));
    assert_eq!(writer.bytes, raw);
}
