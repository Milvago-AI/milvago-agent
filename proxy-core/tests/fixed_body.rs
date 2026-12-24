use milvago_proxy_core::{read_fixed_body, FixedBodyError as E, Request, Scope, ReadFailure, Error, MAX_FIXED_BODY_BYTES};
use std::{io::{self, Read}, time::{Duration, Instant}};

const HEAD: &[u8] = b"POST /messages HTTP/1.1\r\nHost: ai.example.invalid\r\nContent-Length: 2\r\n\r\n";
fn scope() -> Scope { Scope::new(["ai.example.invalid".into()]).unwrap() }

#[test]
fn fixed_body_exact_binary_and_empty_output_leave_suffix_unread() {
    let mut input = b"\0\xff\r\nNEXT".as_slice(); let mut output = [0; 4];
    assert_eq!(read_fixed_body(&mut input, &mut output), Ok(())); assert_eq!(output, *b"\0\xff\r\n"); assert_eq!(input, b"NEXT");
    struct NoRead;
    impl Read for NoRead { fn read(&mut self, _: &mut [u8]) -> io::Result<usize> { panic!("unexpected read") } }
    assert_eq!(read_fixed_body(&mut NoRead, &mut []), Ok(()));
}

#[test]
fn fixed_body_capacity_is_bounded_before_io_and_exact_limit_is_accepted() {
    struct Fill(usize);
    impl Read for Fill { fn read(&mut self, out: &mut [u8]) -> io::Result<usize> { self.0 += 1; out.fill(b'x'); Ok(out.len()) } }
    let mut output = vec![0; MAX_FIXED_BODY_BYTES + 1]; let mut source = Fill(0);
    assert_eq!(read_fixed_body(&mut source, &mut output), Err(E::TooLarge)); assert_eq!(source.0, 0);
    output.truncate(MAX_FIXED_BODY_BYTES); assert_eq!(read_fixed_body(&mut source, &mut output), Ok(()));
    assert_eq!(source.0, 1); assert!(output.iter().all(|byte| *byte == b'x'));
}

#[test]
fn fixed_body_distinguishes_physical_eof_from_transport_eof_and_partial_data() {
    let mut output = [0xaa; 2];
    assert_eq!(read_fixed_body(&mut b"x".as_slice(), &mut output), Err(E::Incomplete)); assert_eq!(output, [b'x', 0xaa]);
    struct Broken(io::ErrorKind);
    impl Read for Broken { fn read(&mut self, _: &mut [u8]) -> io::Result<usize> { Err(self.0.into()) } }
    for kind in [io::ErrorKind::UnexpectedEof, io::ErrorKind::TimedOut, io::ErrorKind::PermissionDenied] {
        assert_eq!(read_fixed_body(&mut Broken(kind), &mut output), Err(E::Io(kind)));
    }
}

#[test]
fn fixed_body_caps_interruptions_resets_after_progress_and_rejects_overclaims() {
    struct Source { interruptions: usize, calls: usize }
    impl Read for Source {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            self.calls += 1;
            if self.interruptions > 0 { self.interruptions -= 1; Err(io::ErrorKind::Interrupted.into()) }
            else { out[0] = b'x'; self.interruptions = 1023; Ok(1) }
        }
    }
    let mut source = Source { interruptions: 1023, calls: 0 }; let mut output = [0; 2];
    assert_eq!(read_fixed_body(&mut source, &mut output), Ok(())); assert_eq!(source.calls, 2048); assert_eq!(output, *b"xx");
    let mut source = Source { interruptions: 1024, calls: 0 };
    assert_eq!(read_fixed_body(&mut source, &mut output), Err(E::Io(io::ErrorKind::Interrupted))); assert_eq!(source.calls, 1024);
    struct Overclaim;
    impl Read for Overclaim { fn read(&mut self, out: &mut [u8]) -> io::Result<usize> { Ok(out.len() + 1) } }
    assert_eq!(read_fixed_body(&mut Overclaim, &mut output), Err(E::Io(io::ErrorKind::InvalidData)));
}

#[test]
fn core_fixed_body_preserves_preloaded_prefix_and_its_retry_classification() {
    let wire = [HEAD, b"xy"].concat();
    struct Source<'a> { prefix: &'a [u8], rest: &'a [u8], retries: usize, calls: usize }
    impl Read for Source<'_> {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            if !self.prefix.is_empty() { return self.prefix.read(out); }
            self.calls += 1;
            if self.retries > 0 { self.retries -= 1; Err(io::ErrorKind::Interrupted.into()) } else { self.rest.read(out) }
        }
    }
    for retries in [1023, 1024] {
        let mut source = Source { prefix: &wire[..HEAD.len() + 1], rest: &wire[HEAD.len() + 1..], retries, calls: 0 };
        let result = Request::read_from(&scope(), "ai.example.invalid", &mut source, Instant::now() + Duration::from_secs(5));
        if retries == 1023 { assert_eq!(result.unwrap().body(), b"xy"); } else { assert!(matches!(result, Err(ReadFailure::Expired))); }
        assert_eq!(source.calls, 1024);
    }
}

#[test]
fn core_fixed_body_keeps_transport_error_and_physical_eof_categories() {
    struct Source<'a> { prefix: &'a [u8], error: Option<io::ErrorKind> }
    impl Read for Source<'_> {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            if !self.prefix.is_empty() { self.prefix.read(out) }
            else if let Some(kind) = self.error { Err(kind.into()) } else { Ok(0) }
        }
    }
    for kind in [None, Some(io::ErrorKind::UnexpectedEof), Some(io::ErrorKind::TimedOut)] {
        let mut source = Source { prefix: HEAD, error: kind };
        let result = Request::read_from(&scope(), "ai.example.invalid", &mut source, Instant::now() + Duration::from_secs(5));
        match (result, kind) {
            (Err(ReadFailure::Protocol(Error::Incomplete)), None) => (),
            (Err(ReadFailure::Io(found)), Some(expected)) => assert_eq!(found, expected),
            _ => panic!("body error category changed"),
        }
    }
}

#[test]
fn core_fixed_body_checks_deadline_after_a_fully_preloaded_body() {
    struct Late<'a> { wire: &'a [u8], deadline: Instant }
    impl Read for Late<'_> {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            let count = self.wire.read(out)?;
            std::thread::sleep(self.deadline.saturating_duration_since(Instant::now())); Ok(count)
        }
    }
    let wire = [HEAD, b"xy"].concat(); let deadline = Instant::now() + Duration::from_millis(100);
    let result = Request::read_from(&scope(), "ai.example.invalid", &mut Late { wire: &wire, deadline }, deadline);
    assert!(matches!(result, Err(ReadFailure::Expired)));
}
