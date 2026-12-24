use milvago_proxy_core::{ConnectError, ConnectRequest, Scope, MAX_CONNECT_HEAD_BYTES};

fn scope() -> Scope { Scope::new(["ai.example.invalid".into()]).unwrap() }
fn packet(authority: &str, headers: &str) -> Vec<u8> {
    format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n{headers}\r\n").into_bytes()
}

#[test]
fn exact_https_authority_keeps_credentials_as_untrusted_metadata_only() {
    let request = ConnectRequest::parse(&scope(), &packet("ai.example.invalid:443", "Proxy-Connection: keep-alive\r\nProxy-Authorization: Bearer synthetic\r\n")).unwrap();
    assert_eq!(request.host(), "ai.example.invalid");
    assert_eq!(request.port(), 443);
    assert_eq!(request.proxy_authorization(), Some("Bearer synthetic"));
    assert!(ConnectRequest::parse(&scope(), &packet("ai.example.invalid:443", "")).unwrap().proxy_authorization().is_none());
}

#[test]
fn connection_option_values_ignore_ascii_case() {
    for value in ["Keep-Alive", "CLOSE", "kEeP-aLiVe", "Close"] {
        let wire=packet("ai.example.invalid:443",&format!("Connection: {value}\r\nProxy-Connection: {value}\r\n"));
        assert!(ConnectRequest::parse(&scope(),&wire).is_ok(),"{value}");
    }
}

#[test]
fn alternate_destinations_ports_ips_and_url_syntax_cannot_form_a_tunnel() {
    for authority in ["ai.example.invalid", "ai.example.invalid:80", "ai.example.invalid:0443", "AI.example.invalid:443",
        "ai.example.invalid.:443", "https://ai.example.invalid:443", "ai.example.invalid:443/path", "user@ai.example.invalid:443",
        "127.0.0.1:443", "127.1:443", "0x7f.0x1:443", "[::1]:443", "ai.example.invalid%3a443:443"] {
        assert!(ConnectRequest::parse(&scope(), &packet(authority, "")).is_err(), "{authority}");
    }
    assert!(matches!(ConnectRequest::parse(&scope(), &packet("other.example.invalid:443", "")), Err(ConnectError::OutOfScope)));
    assert!(matches!(ConnectRequest::parse(&scope(), b"CONNECT ai.example.invalid:443 HTTP/1.1\r\nHost: other.example.invalid:443\r\n\r\n"), Err(ConnectError::Authority)));
}

#[test]
fn ambiguous_framing_duplicates_controls_and_early_payload_are_rejected() {
    for headers in ["Content-Length: 0\r\n", "Transfer-Encoding: chunked\r\n", "Upgrade: websocket\r\n", "Authorization: Bearer synthetic\r\n",
        "Cookie: synthetic\r\n", "Proxy-Connection: x-forwarded-host\r\n", " Host: ai.example.invalid:443\r\n", "User-Agent: a\nb\r\n",
        "User-Agent: a\0b\r\n", "host: ai.example.invalid:443\r\n", "User-Agent: one\r\nuser-agent: two\r\n"] {
        assert!(ConnectRequest::parse(&scope(), &packet("ai.example.invalid:443", headers)).is_err(), "{headers:?}");
    }
    let mut wire = packet("ai.example.invalid:443", ""); wire.extend_from_slice(b"\x16\x03\x03synthetic");
    assert!(matches!(ConnectRequest::parse(&scope(), &wire), Err(ConnectError::TrailingBytes)));
    assert!(ConnectRequest::parse(&scope(), b"CONNECT ai.example.invalid:443 HTTP/1.1\r\n\r\n").is_err());
}

#[test]
fn connect_and_dns_limits_apply_before_authority_can_be_used() {
    for host in ["127.1", "0177.0.1", "0x7f.0x1", "1.2.3.0x1", "example.123", "example.0x"] {
        assert!(Scope::new([host.into()]).is_err(), "{host}");
    }
    assert!(matches!(ConnectRequest::parse(&scope(), &vec![b'x'; MAX_CONNECT_HEAD_BYTES + 1]), Err(ConnectError::TooLarge)));
    assert!(matches!(ConnectRequest::parse(&scope(), b"CONNECT ai.example.invalid:443 HTTP/1.1\r\n"), Err(ConnectError::Incomplete)));
    for start in ["connect", "GET", "CONNECT "] {
        assert!(ConnectRequest::parse(&scope(), format!("{start} ai.example.invalid:443 HTTP/1.1\r\nHost: ai.example.invalid:443\r\n\r\n").as_bytes()).is_err());
    }
    assert!(ConnectRequest::parse(&scope(), &packet("ai.example.invalid:443", &format!("Proxy-Authorization: {}\r\n", "a".repeat(513)))).is_err());
}
