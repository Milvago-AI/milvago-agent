use milvago_proxy_core::{RequestHead,RequestHeadError as E,Request,Scope,Error,MAX_HEAD_BYTES,MAX_REQUEST_HEAD_BYTES,MAX_REQUEST_HEAD_FIELDS};

fn scope()->Scope{Scope::new(["ai.example.test".into()]).unwrap()}
#[test]
fn request_head_preserves_order_case_repetitions_and_distinct_raw_ows_views(){
    let raw=b"POST /send HTTP/1.1\r\nHost: ai.example.test\r\nX-Test:\t opaque-\xff \t\r\nx-test: second\r\n\r\n";
    let head=RequestHead::parse(raw).unwrap();assert_eq!(head.method(),"POST");assert_eq!(head.target(),"/send");assert_eq!(head.version(),1);
    assert_eq!(head.raw_headers().collect::<Vec<_>>(),vec![("Host",b" ai.example.test".as_slice()),("X-Test",b"\t opaque-\xff \t"),("x-test",b" second")]);
    assert_eq!(head.headers().collect::<Vec<_>>(),vec![("Host",b"ai.example.test".as_slice()),("X-Test",b"opaque-\xff"),("x-test",b"second")]);
}
#[test]
fn request_head_requires_exact_complete_crlf_header_section_without_body_or_pipeline(){
    let prefix=b"GET / HTTP/1.1\r\nHost: ai.example.test\r\n\r\n";
    for suffix in [b"body".as_slice(),b"\x89PNG\r\n\r\n\xff",prefix] {
        let mut raw=prefix.to_vec();raw.extend_from_slice(suffix);assert!(matches!(RequestHead::parse(&raw),Err(E::TrailingBytes)));
    }
    assert!(matches!(RequestHead::parse(&prefix[..prefix.len()-1]),Err(E::Incomplete)));
    for raw in [b"GET / HTTP/1.1\nHost: ai.example.test\r\n\r\n".as_slice(),b"GET / HTTP/1.1\rHost: ai.example.test\r\n\r\n"] {
        assert!(matches!(RequestHead::parse(raw),Err(E::LineEndings)));
    }
}
#[test]
fn request_head_syntax_never_admits_contradictory_framing_or_hosts_through_request(){
    for fields in ["Host: ai.example.test\r\nHost: ai.example.test\r\n","Host: ai.example.test\r\nContent-Length: 0\r\nContent-Length: 0\r\n",
        "Host: ai.example.test\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n","Host: other.example.test\r\n"] {
        let raw=format!("POST /send HTTP/1.1\r\n{fields}\r\n");assert!(RequestHead::parse(raw.as_bytes()).is_ok());assert!(Request::parse(&scope(),"ai.example.test",raw.into_bytes()).is_err());
    }
    let raw=b"GET / HTTP/1.1\r\n\r\n";assert_eq!(RequestHead::parse(raw).unwrap().field_count(),0);assert!(matches!(Request::parse(&scope(),"ai.example.test",raw.to_vec()),Err(Error::Host)));
}
#[test]
fn request_head_exposes_one_leading_empty_line_without_weakening_strict_request(){
    let raw=b"\r\nGET / HTTP/1.1\r\nHost: ai.example.test\r\n\r\n";
    assert!(RequestHead::parse(raw).unwrap().leading_empty_line());assert!(matches!(Request::parse(&scope(),"ai.example.test",raw.to_vec()),Err(Error::StartLine)));
    let mut twice=b"\r\n".to_vec();twice.extend_from_slice(raw);assert!(RequestHead::parse(&twice).is_err());
}
#[test]
fn request_head_exact_32k_and_100_field_bounds_keep_strict_request_16k(){
    let prefix="GET / HTTP/1.1\r\nHost: ai.example.test\r\nX-Padding: ";
    let raw=format!("{prefix}{}\r\n\r\n","x".repeat(MAX_REQUEST_HEAD_BYTES-prefix.len()-4));assert_eq!(raw.len(),MAX_REQUEST_HEAD_BYTES);
    assert!(RequestHead::parse(raw.as_bytes()).is_ok());assert!(matches!(Request::parse(&scope(),"ai.example.test",raw.clone().into_bytes()),Err(Error::TooLarge)));
    assert!(matches!(RequestHead::parse(&[raw.as_bytes(),b"x"].concat()),Err(E::TooLarge)));
    let fields=(0..MAX_REQUEST_HEAD_FIELDS).map(|i|format!("X-{i}: value\r\n")).collect::<String>();let raw=format!("GET / HTTP/1.1\r\n{fields}\r\n");
    assert_eq!(RequestHead::parse(raw.as_bytes()).unwrap().field_count(),MAX_REQUEST_HEAD_FIELDS);
    assert!(matches!(RequestHead::parse(format!("GET / HTTP/1.1\r\n{fields}X-Extra: value\r\n\r\n").as_bytes()),Err(E::TooManyFields)));
    assert!(MAX_HEAD_BYTES<MAX_REQUEST_HEAD_BYTES);
}
#[test]
fn request_head_ows_extraction_cannot_relax_strict_ascii_field_profile(){
    for field in ["Host:\tai.example.test\r\n","Host: ai.example.test\t\r\n","Host: ai.example.test\r\nContent-Length:\t0\r\n","Host: ai.example.test\r\nX-Data: é\r\n"] {
        let raw=format!("GET / HTTP/1.1\r\n{field}\r\n");assert!(RequestHead::parse(raw.as_bytes()).is_ok());assert!(matches!(Request::parse(&scope(),"ai.example.test",raw.into_bytes()),Err(Error::Header)));
    }
}
#[test]
fn request_head_rejects_control_folding_and_name_whitespace_at_the_byte_boundary(){
    for field in [b" Bad: value\r\n".as_slice(),b"\tBad: value\r\n",b"Bad : value\r\n",b"Bad:\0value\r\n",b"Bad: value\x7f\r\n",b"Bad value\r\n",b": empty\r\n"] {
        let raw=[b"GET / HTTP/1.1\r\n".as_slice(),field,b"\r\n"].concat();assert!(RequestHead::parse(&raw).is_err());
    }
}
#[test]
fn request_head_method_target_and_version_are_syntax_not_an_adapters_profile(){
    for (first,version) in [("CUSTOM+METHOD /send HTTP/1.1",1),("CONNECT ai.example.test:443 HTTP/1.1",1),("GET / HTTP/1.0",0),("OPTIONS * HTTP/1.1",1)] {
        let raw=format!("{first}\r\nHost: ai.example.test\r\n\r\n");assert_eq!(RequestHead::parse(raw.as_bytes()).unwrap().version(),version);assert!(Request::parse(&scope(),"ai.example.test",raw.into_bytes()).is_err());
    }
    for first in ["GET / HTTP/2.0","GET  / HTTP/1.1","GET / HTTP/1.1 extra","G(ET / HTTP/1.1","GET /bad\ttarget HTTP/1.1"] {
        assert!(RequestHead::parse(format!("{first}\r\n\r\n").as_bytes()).is_err());
    }
}
