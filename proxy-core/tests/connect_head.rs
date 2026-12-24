use milvago_proxy_core::{ConnectError, ConnectHead, ConnectRequest, Scope, MAX_CONNECT_HEAD_BYTES, MAX_CONNECT_PARSE_BYTES};

fn packet(authority:&str,fields:&[u8])->Vec<u8>{
    let mut bytes=format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n").into_bytes();bytes.extend_from_slice(fields);bytes.extend_from_slice(b"\r\n");bytes
}
fn scope()->Scope{Scope::new(["ai.example.invalid".into()]).unwrap()}

#[test]
fn connect_head_borrows_authority_and_accepts_opaque_extension_fields(){
    let bytes=packet("ai.example.invalid:443",b"X-Tag: one\r\nX-Tag: two\r\nX_Opaque!: \x80\xff\r\n");
    let head=ConnectHead::parse(&bytes).unwrap();assert_eq!(head.host(),"ai.example.invalid");assert_eq!(head.port(),443);
    let address=head.host().as_ptr()as usize;let start=bytes.as_ptr()as usize;assert!(start<=address&&address+head.host().len()<=start+bytes.len());
    let raw=b"CONNECT ai.example.invalid:443 HTTP/1.1\r\nhOsT:\tai.example.invalid:443 \t\r\n\r\n";
    assert_eq!(ConnectHead::parse(raw).unwrap().host(),"ai.example.invalid");
}

#[test]
fn connect_head_requires_canonical_dns_and_matching_host(){
    for authority in ["ai.example.invalid:80","ai.example.invalid:0443","127.1:443","0x7f.0x1:443","[::1]:443","ai.example.invalid.:443","AI.example.invalid:443","example.123:443","https://ai.example.invalid:443","user@ai.example.invalid:443","ai.example.invalid%3a443:443"]{
        assert!(ConnectHead::parse(&packet(authority,b"")).is_err(),"{authority}");
    }
    let too_long=format!("{}.example.invalid:443","a".repeat(64));assert!(ConnectHead::parse(&packet(&too_long,b"")).is_err());
    for bytes in [b"CONNECT ai.example.invalid:443 HTTP/1.1\r\nHost: other.example.invalid:443\r\n\r\n".as_slice(),b"CONNECT ai.example.invalid:443 HTTP/1.1\r\n\r\n",b"GET ai.example.invalid:443 HTTP/1.1\r\nHost: ai.example.invalid:443\r\n\r\n",b"CONNECT ai.example.invalid:443 HTTP/1.0\r\nHost: ai.example.invalid:443\r\n\r\n",b"CONNECT \x89PNG:443 HTTP/1.1\r\nHost: \x89PNG:443\r\n\r\n"]{assert!(ConnectHead::parse(bytes).is_err());}
}

#[test]
fn connect_head_rejects_body_indicators_duplicate_host_and_controls(){
    for fields in [b"Content-Length: 0\r\n".as_slice(),b"Transfer-Encoding: chunked\r\n",b"Upgrade: websocket\r\n",b"Host: ai.example.invalid:443\r\n",b" Host: ai.example.invalid:443\r\n",b"\tX-Value: continuation\r\n",b"X-Value : one\r\n",b"X-Value: a\nb\r\n",b"X-Value: a\rb\r\n",b"X-Value: a\0b\r\n",b"X-Value: a\x7fb\r\n"]{
        assert!(ConnectHead::parse(&packet("ai.example.invalid:443",fields)).is_err(),"{fields:?}");
    }
}

#[test]
fn connect_head_boundaries_preserve_generic_and_scoped_limits(){
    let prefix=b"CONNECT ai.example.invalid:443 HTTP/1.1\r\nHost: ai.example.invalid:443\r\nX-Padding: ";
    let mut bytes=prefix.to_vec();bytes.resize(MAX_CONNECT_PARSE_BYTES-4,b'a');bytes.extend_from_slice(b"\r\n\r\n");
    assert_eq!(bytes.len(),8192);assert!(ConnectHead::parse(&bytes).is_ok());assert!(matches!(ConnectRequest::parse(&scope(),&bytes),Err(ConnectError::TooLarge)));
    bytes.insert(prefix.len(),b'a');assert!(matches!(ConnectHead::parse(&bytes),Err(ConnectError::TooLarge)));
    let fields=b"X-Tag: value\r\n".repeat(31);assert!(ConnectHead::parse(&packet("ai.example.invalid:443",&fields)).is_ok());
    let fields=b"X-Tag: value\r\n".repeat(32);assert!(matches!(ConnectHead::parse(&packet("ai.example.invalid:443",&fields)),Err(ConnectError::Header)));
    assert_eq!(MAX_CONNECT_HEAD_BYTES,4096);
}

#[test]
fn connect_head_requires_exactly_one_complete_head(){
    let bytes=packet("ai.example.invalid:443",b"");
    for length in 0..bytes.len(){assert!(ConnectHead::parse(&bytes[..length]).is_err(),"prefix length={length}");}
    for tail in [b"\x16\x03\x03synthetic".as_slice(),b"CONNECT other.example.invalid:443 HTTP/1.1\r\n\r\n",b"\0"]{
        let mut changed=bytes.clone();changed.extend_from_slice(tail);assert!(matches!(ConnectHead::parse(&changed),Err(ConnectError::TrailingBytes)));
    }
    assert!(ConnectHead::parse(&bytes).is_ok());
}

#[test]
fn connect_head_extension_values_are_opaque_without_control_bytes(){
    for byte in [b'\t',b' ',b'~',0x80,0xff]{let fields=[b'X',b':',b' ',b'a',byte,b'b',b'\r',b'\n'];assert!(ConnectHead::parse(&packet("ai.example.invalid:443",&fields)).is_ok());}
    for byte in [0,8,10,13,31,127]{let fields=[b'X',b':',b' ',b'a',byte,b'b',b'\r',b'\n'];assert!(ConnectHead::parse(&packet("ai.example.invalid:443",&fields)).is_err());}
}

#[test]
fn connect_head_does_not_relax_the_scoped_header_policy(){
    for fields in [b"Authorization: Bearer synthetic\r\n".as_slice(),b"Cookie: synthetic\r\n",b"X-Tag: value\r\n",b"User-Agent: one\r\nuser-agent: two\r\n",b"Proxy-Connection: arbitrary\r\n",b"User-Agent:\tvalue\r\n",b"User-Agent: \x80\xff\r\n"]{
        let bytes=packet("ai.example.invalid:443",fields);assert!(ConnectHead::parse(&bytes).is_ok());assert!(ConnectRequest::parse(&scope(),&bytes).is_err());
    }
    let bytes=packet("other.example.invalid:443",b"");assert!(ConnectHead::parse(&bytes).is_ok());assert!(matches!(ConnectRequest::parse(&scope(),&bytes),Err(ConnectError::OutOfScope)));
    let bytes=packet("ai.example.invalid:443",format!("Proxy-Authorization: {}\r\n","a".repeat(513)).as_bytes());assert!(ConnectHead::parse(&bytes).is_ok());assert!(ConnectRequest::parse(&scope(),&bytes).is_err());
}
