use milvago_proxy_core::{Error, Request, Scope, MAX_BODY_BYTES, MAX_HEAD_BYTES};

fn scope() -> Scope { Scope::new(["ai.example.invalid".into()]).unwrap() }
fn parse(wire: impl AsRef<[u8]>) -> Result<Request, Error> {
    Request::parse(&scope(), "ai.example.invalid", wire.as_ref().to_vec())
}
fn packet(head: &str, body: &[u8]) -> Vec<u8> {
    let mut bytes = format!("POST /send HTTP/1.1\r\nHost: ai.example.invalid\r\n{head}\r\n").into_bytes();
    bytes.extend_from_slice(body);
    bytes
}

#[test]
fn complete_request_keeps_exact_bytes_and_routing_facts() {
    let req = parse(packet("Content-Length: 7\r\n", b"example")).unwrap();
    assert_eq!(req.body(), b"example");
    assert_eq!(req.host(), "ai.example.invalid");
    assert_eq!(req.method(), "POST");
    assert_eq!(req.target(), "/send");
    assert_eq!(req.wire_len(), packet("Content-Length: 7\r\n", b"example").len());
    assert_eq!(req.header("CONTENT-LENGTH"), Some("7"));
    assert_eq!(req.header("x-absent"), None);
}

#[test]
fn scope_is_exact_bounded_and_cannot_be_a_wildcard_or_ip() {
    for host in ["", "*.example.invalid", "AI.example.invalid", "ai.example.invalid.",
        "ai.example.invalid:443", "ai.example.invalid@other.invalid", "127.0.0.1", "[::1]",
        "-ai.example.invalid", "ai..invalid"] {
        assert!(Scope::new([host.into()]).is_err(), "{host}");
    }
    assert!(Scope::new(Vec::new()).is_err());
    assert!(Scope::new(["ai.example.invalid".into(), "ai.example.invalid".into()]).is_err());
    assert!(Scope::new((0..257).map(|i| format!("ai{i}.example.invalid"))).is_err());
    let raw = b"GET / HTTP/1.1\r\nHost: other.example.invalid\r\n\r\n".to_vec();
    assert!(matches!(Request::parse(&scope(), "other.example.invalid", raw), Err(Error::OutOfScope)));
}

#[test]
fn host_header_must_match_the_already_identified_tls_destination() {
    for value in ["other.example.invalid", "AI.example.invalid", "ai.example.invalid:443",
        "ai.example.invalid.", "ai.example.invalid,other.invalid", "user@ai.example.invalid"] {
        assert!(matches!(parse(format!("GET / HTTP/1.1\r\nHost: {value}\r\n\r\n")), Err(Error::Host)));
    }
    assert!(matches!(parse("GET / HTTP/1.1\r\nAccept: */*\r\n\r\n"), Err(Error::Host)));
}

#[test]
fn framing_confusion_and_pipelined_requests_never_reach_inspection() {
    for header in ["Transfer-Encoding: chunked\r\n", "Transfer-Encoding: identity\r\n",
        "Trailer: Digest\r\n", "Upgrade: websocket\r\n", "Expect: 100-continue\r\n",
        "Connection: content-length\r\n", "Proxy-Authorization: Bearer synthetic\r\n"] {
        assert!(matches!(parse(packet(header, b"")), Err(Error::UnsupportedFraming)), "{header}");
    }
    for length in ["+1", "-1", "01", "1,1", "1 1", "18446744073709551616", ""] {
        assert!(parse(packet(&format!("Content-Length: {length}\r\n"), b"x")).is_err());
    }
    assert!(parse(packet("Content-Length: 1\r\n", b"xy")).is_err());
    assert!(parse(packet("Content-Length: 2\r\n", b"x")).is_err());
    assert!(parse(packet("", b"unframed")).is_err());
    assert!(parse(packet("Content-Length: 0\r\n", b"GET / HTTP/1.1\r\nHost: ai.example.invalid\r\n\r\n")).is_err());
}

#[test]
fn duplicate_headers_are_rejected_independently_of_case() {
    for header in ["host: ai.example.invalid\r\n", "Content-Length: 0\r\ncontent-length: 0\r\n",
        "X-Synthetic: a\r\nx-synthetic: b\r\n"] {
        assert!(matches!(parse(packet(header, b"")), Err(Error::DuplicateHeader)));
    }
}

#[test]
fn controls_folding_and_header_name_whitespace_are_invalid() {
    for header in [" X-Synthetic: a\r\n", "\tX-Synthetic: a\r\n", "X-Synthetic : a\r\n",
        "X-Synthetic: a\nb\r\n", "X-Synthetic: a\rb\r\n", "X-Synthetic: a\0b\r\n",
        "X-Synthetic: a\tb\r\n", "X-Synthetic: é\r\n"] {
        assert!(matches!(parse(packet(header, b"")), Err(Error::Header)), "{header:?}");
    }
}

#[test]
fn target_and_method_grammar_do_not_accept_alternate_destinations() {
    for target in ["https://other.invalid/send", "//other.invalid/send", "/a#b", "/a\\b",
        "/a%", "/a%2", "/a%zz", "/a\tb", "/é"] {
        assert!(parse(format!("GET {target} HTTP/1.1\r\nHost: ai.example.invalid\r\n\r\n")).is_err(), "{target}");
    }
    for start in ["CONNECT ai.example.invalid:443 HTTP/1.1", "get / HTTP/1.1",
        "GET  / HTTP/1.1", "GET / HTTP/1.0", "GET / HTTP/2", "POST / HTTP/1.1 extra"] {
        assert!(parse(format!("{start}\r\nHost: ai.example.invalid\r\n\r\n")).is_err());
    }
    assert!(parse("GET /send?q=a%20b HTTP/1.1\r\nHost: ai.example.invalid\r\n\r\n").is_ok());
}

#[test]
fn bounds_apply_to_wire_head_count_and_actual_body() {
    assert!(parse(vec![b'x'; MAX_HEAD_BYTES]).is_err());
    assert!(parse(packet(&format!("X-Synthetic: {}\r\n", "a".repeat(MAX_HEAD_BYTES)), b"")).is_err());
    assert!(parse(packet(&(0..100).map(|i|format!("X-{i}: a\r\n")).collect::<String>(), b"")).is_err());
    assert!(parse(packet(&(0..99).map(|i|format!("X-{i}: a\r\n")).collect::<String>(), b"")).is_ok());
    let body = vec![b'x'; MAX_BODY_BYTES];
    assert!(parse(packet(&format!("Content-Length: {}\r\n", body.len()), &body)).is_ok());
    let body = vec![b'x'; MAX_BODY_BYTES + 1];
    assert!(parse(packet(&format!("Content-Length: {}\r\n", body.len()), &body)).is_err());
}

#[test]
fn binary_body_is_opaque_to_the_codec_and_not_implicitly_approved() {
    let body = b"\x89PNG\r\n\x1a\n\0\xff";
    assert_eq!(parse(packet(&format!("Content-Length: {}\r\n", body.len()), body)).unwrap().body(), body);
    assert!(parse("GET / HTTP/1.1\nHost: ai.example.invalid\n\n").is_err());
    assert!(parse("GET / HTTP/1.1\r\nHost: ai.example.invalid\r\n").is_err());
    assert!(parse("GET / HTTP/1.1\r\nHost: ai.example.invalid\r\nContent-Length: 1\r\n\r\nx").is_err());
}

#[test]
fn rebuilt_bodies_reframe_without_changing_destination_or_discarding_integrity() {
    let req = parse(packet("Content-Length: 1\r\nCookie: synthetic=value\r\n", b"x")).unwrap();
    let changed = req.replace_body(b"longer".to_vec()).unwrap();
    assert_eq!(changed.body(), b"longer");
    assert_eq!(changed.header("content-length"), Some("6"));
    assert_eq!(changed.header("cookie"), Some("synthetic=value"));
    assert_eq!(changed.host(), req.host());
    assert_eq!(changed.method(), req.method());
    assert_eq!(changed.target(), req.target());
    for key in ["Content-Encoding", "Content-Range", "Content-MD5", "Digest", "Content-Digest", "Repr-Digest", "Signature", "Signature-Input"] {
        let req = parse(packet(&format!("{key}: synthetic\r\n"), b"")).unwrap();
        assert!(matches!(req.replace_body(b"new".to_vec()), Err(Error::Transformation)));
    }
    assert!(req.replace_body(vec![b'x'; MAX_BODY_BYTES + 1]).is_err());
}
