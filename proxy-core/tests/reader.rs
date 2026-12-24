use milvago_proxy_core::{Error, ReadFailure, Request, Scope, MAX_HEAD_BYTES};
use std::{io::{self, Read}, time::{Duration, Instant}};

fn scope() -> Scope { Scope::new(["ai.example.invalid".into()]).unwrap() }
fn end() -> Instant { Instant::now() + Duration::from_secs(10) }
fn wire() -> Vec<u8> { b"POST /send HTTP/1.1\r\nHost: ai.example.invalid\r\nContent-Length: 9\r\n\r\nsynthetic".to_vec() }

struct Short<'a> { bytes: &'a [u8], size: usize }
impl Read for Short<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let count = self.bytes.len().min(self.size).min(out.len());
        out[..count].copy_from_slice(&self.bytes[..count]); self.bytes = &self.bytes[count..]; Ok(count)
    }
}

#[test]
fn fragmented_headers_and_body_assemble_one_complete_request() {
    for size in 1..wire().len() {
        let bytes = wire(); let mut reader = Short { bytes: &bytes, size };
        let req = Request::read_from(&scope(), "ai.example.invalid", &mut reader, end()).unwrap();
        assert_eq!(req.body(), b"synthetic"); assert_eq!(req.wire_len(), bytes.len());
    }
}

#[test]
fn every_truncation_is_rejected_before_a_request_is_returned() {
    let bytes = wire();
    for length in 0..bytes.len() {
        assert!(Request::read_from(&scope(), "ai.example.invalid", &mut &bytes[..length], end()).is_err());
    }
}

#[test]
fn invalid_or_unbounded_framing_never_asks_for_the_claimed_body() {
    struct Head<'a>(&'a [u8]);
    impl Read for Head<'_> {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            assert!(!self.0.is_empty(), "invalid head reached a body read");
            let count = self.0.len().min(out.len()); out[..count].copy_from_slice(&self.0[..count]); self.0 = &self.0[count..]; Ok(count)
        }
    }
    for header in ["Content-Length: 999999", "Transfer-Encoding: chunked", "Content-Length: 1\r\nContent-Length: 1", "Content-Length: 01"] {
        let bytes = format!("POST / HTTP/1.1\r\nHost: ai.example.invalid\r\n{header}\r\n\r\n");
        assert!(Request::read_from(&scope(), "ai.example.invalid", &mut Head(bytes.as_bytes()), end()).is_err());
    }
    assert!(matches!(Request::read_from(&scope(), "ai.example.invalid", &mut &vec![b'x'; MAX_HEAD_BYTES][..], end()), Err(ReadFailure::Protocol(Error::TooLarge))));
}

#[test]
fn pipelined_bytes_are_never_included_in_the_admitted_frame() {
    let mut bytes = wire(); bytes.extend_from_slice(&wire());
    assert!(Request::read_from(&scope(), "ai.example.invalid", &mut bytes.as_slice(), end()).is_err());
    let mut fragmented = Short { bytes: &bytes, size: 1 };
    let req = Request::read_from(&scope(), "ai.example.invalid", &mut fragmented, end()).unwrap();
    assert_eq!(req.wire_len(), wire().len()); assert_eq!(fragmented.bytes, wire());
}

#[test]
fn read_deadline_and_repeated_interruptions_are_bounded() {
    struct Interrupted(usize);
    impl Read for Interrupted {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> { self.0 += 1; Err(io::ErrorKind::Interrupted.into()) }
    }
    let mut reader = Interrupted(0);
    assert!(matches!(Request::read_from(&scope(), "ai.example.invalid", &mut reader, Instant::now()), Err(ReadFailure::Expired)));
    assert_eq!(reader.0, 0);
    assert!(matches!(Request::read_from(&scope(), "ai.example.invalid", &mut reader, end()), Err(ReadFailure::Expired)));
    assert_eq!(reader.0, 1024);
}
