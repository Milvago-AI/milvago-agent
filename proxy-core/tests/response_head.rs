use milvago_proxy_core::{ResponseHead, ResponseHeadError as E, encode_response_head, MAX_RESPONSE_HEAD_BYTES, relay_response, ResponseTo, ResponseError};
use std::{cell::Cell, time::{Duration, Instant}};

#[test]
fn response_head_preserves_status_reason_order_repetitions_and_raw_values() {
    let head=ResponseHead::parse(b"HTTP/1.0 299 opaque\xff\r\nSet-Cookie: a=b\r\nset-cookie:\tc=d \r\nX: \t\xff \t\r\n\r\n").unwrap();
    assert_eq!(head.version(),0);assert_eq!(head.status(),299);assert_eq!(head.reason(),b"opaque\xff");assert_eq!(head.field_count(),3);
    assert_eq!(head.raw_headers().collect::<Vec<_>>(),vec![("Set-Cookie",b" a=b".as_slice()),("set-cookie",b"\tc=d "),("X",b" \t\xff \t")]);
    assert_eq!(head.headers().collect::<Vec<_>>(),vec![("Set-Cookie",b"a=b".as_slice()),("set-cookie",b"c=d"),("X",b"\xff")]);
}

#[test]
fn response_head_encoder_writes_required_empty_reason_separator_and_exact_values() {
    let mut out=Vec::new();encode_response_head(1,200,b"",[],&mut out).unwrap();assert_eq!(out,b"HTTP/1.1 200 \r\n\r\n");
    for (version,status,reason) in [(0,0,b"".as_slice()),(1,999,b"opaque\xff".as_slice())] {
        out.clear();encode_response_head(version,status,reason,[("X",b" \t\xff\t ".as_slice()),("X",b"again")],&mut out).unwrap();
        let head=ResponseHead::parse(&out).unwrap();assert_eq!(head.version(),version);assert_eq!(head.status(),status);assert_eq!(head.reason(),reason);
        assert_eq!(head.raw_headers().collect::<Vec<_>>(),vec![("X",b"  \t\xff\t ".as_slice()),("X",b" again")]);
    }
}

#[test]
fn response_head_requires_exact_complete_crlf_head_without_prefix_or_suffix() {
    let wire=b"HTTP/1.1 200 \r\nX: y\r\n\r\n";
    for end in 0..wire.len(){assert!(ResponseHead::parse(&wire[..end]).is_err());}
    for suffix in [b"x".as_slice(),b"HTTP/1.1 204 \r\n\r\n"] {
        assert!(matches!(ResponseHead::parse(&[wire.as_slice(),suffix].concat()),Err(E::TrailingBytes)));
    }
    for wire in [b"\r\nHTTP/1.1 200 \r\n\r\n".as_slice(),b"HTTP/1.1 200\r\n\r\n",b"HTTP/2.0 200 \r\n\r\n",b"HTTP/1.1 20X \r\n\r\n",b"HTTP/1.1 200 \nX: y\r\n\r\n",b"HTTP/1.1 200 \r\nX : y\r\n\r\n",b"HTTP/1.1 200 \r\n X:y\r\n\r\n",b"HTTP/1.1 200 \r\nX: y\r\n folded\r\n\r\n"] {
        assert!(ResponseHead::parse(wire).is_err());
    }
}

#[test]
fn response_head_encoder_rejects_controls_late_fields_and_nonempty_output_atomically() {
    for byte in (0..=31).chain(std::iter::once(127)).filter(|byte|*byte!=b'\t') {
        let mut out=Vec::new();assert_eq!(encode_response_head(1,200,&[byte],[],&mut out),Err(E::Reason));assert!(out.is_empty());
        assert_eq!(encode_response_head(1,200,b"",[("X",b"safe".as_slice()),("Y",&[byte])],&mut out),Err(E::HeaderValue));assert!(out.is_empty());
    }
    for name in ["", "X "," X","x:y","x\r\ny","x\0","é"] {
        let mut out=Vec::new();assert_eq!(encode_response_head(1,200,b"",[("X",b"safe".as_slice()),(name,b"value")],&mut out),Err(E::HeaderName));assert!(out.is_empty());
    }
    let mut out=b"existing".to_vec();assert_eq!(encode_response_head(1,200,b"",[],&mut out),Err(E::OutputNotEmpty));assert_eq!(out,b"existing");
    for (version,status,error) in [(2,200,E::Version),(1,1000,E::StatusLine)] {
        let mut out=Vec::new();assert_eq!(encode_response_head(version,status,b"",[],&mut out),Err(error));assert!(out.is_empty());
    }
}

#[test]
fn response_head_exact_byte_bound_and_stricter_core_head_limit_are_preserved() {
    for (extra,accepted) in [(0,true),(1,false)] {
        let value=vec![b'x';MAX_RESPONSE_HEAD_BYTES-22+extra];let mut out=Vec::new();
        let result=encode_response_head(1,200,b"",[("X",value.as_slice())],&mut out);
        if accepted {
            result.unwrap();assert_eq!(out.len(),MAX_RESPONSE_HEAD_BYTES);assert!(ResponseHead::parse(&out).is_ok());
            let mut sink=Vec::new();let error=relay_response(&mut out.as_slice(),&mut sink,ResponseTo::Other,Instant::now()+Duration::from_secs(5)).unwrap_err();
            assert_eq!(error.kind,ResponseError::TooLarge);assert!(sink.is_empty());
        } else {assert_eq!(result,Err(E::TooLarge));assert!(out.is_empty());}
    }
    assert!(matches!(ResponseHead::parse(&vec![b'x';MAX_RESPONSE_HEAD_BYTES+1]),Err(E::TooLarge)));
}

#[test]
fn response_head_field_bound_retains_repeated_fields_as_syntax_only() {
    for (count,accepted) in [(100,true),(101,false)] {
        let mut out=Vec::new();let result=encode_response_head(1,200,b"",std::iter::repeat_n(("X",b"".as_slice()),count),&mut out);
        if accepted {result.unwrap();assert_eq!(ResponseHead::parse(&out).unwrap().field_count(),100);}
        else {assert_eq!(result,Err(E::TooManyFields));assert!(out.is_empty());}
    }
}

#[test]
fn response_head_syntax_does_not_authorize_status_or_ambiguous_framing() {
    for wire in [b"HTTP/1.1 101 \r\n\r\n".as_slice(),b"HTTP/1.1 600 \r\n\r\n",b"HTTP/1.1 000 \r\n\r\n",b"HTTP/1.1 200 \r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n",b"HTTP/1.1 200 \r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n"] {
        assert!(ResponseHead::parse(wire).is_ok());let mut sink=Vec::new();
        assert!(relay_response(&mut wire.as_ref(),&mut sink,ResponseTo::Other,Instant::now()+Duration::from_secs(5)).is_err());assert!(sink.is_empty());
    }
}

#[test]
fn response_head_encoder_consumes_input_once_and_stops_at_the_field_cap() {
    let calls=Cell::new(0);let fields=std::iter::from_fn(||{let n=calls.get();calls.set(n+1);(n<2).then_some(("X",b"value".as_slice()))});
    let mut out=Vec::new();encode_response_head(1,200,b"",fields,&mut out).unwrap();assert_eq!(calls.get(),3);
    assert_eq!(ResponseHead::parse(&out).unwrap().field_count(),2);
    let calls=Cell::new(0);let infinite=std::iter::from_fn(||{calls.set(calls.get()+1);Some(("X",b"".as_slice()))});
    let mut out=Vec::new();assert_eq!(encode_response_head(1,200,b"",infinite,&mut out),Err(E::TooManyFields));assert_eq!(calls.get(),101);assert!(out.is_empty());
}
