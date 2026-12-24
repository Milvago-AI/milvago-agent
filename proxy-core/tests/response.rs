use milvago_proxy_core::{relay_response, ResponseError, ResponseFailure, ResponseReport, ResponseTo, MAX_RESPONSE_BODY_BYTES, MAX_RESPONSE_WIRE_BYTES};
use std::{io::{self, Read, Write}, time::{Duration, Instant}};

fn deadline() -> Instant { Instant::now() + Duration::from_secs(5) }
fn run(wire: &[u8], response_to: ResponseTo) -> (Result<ResponseReport, ResponseFailure>, Vec<u8>) {
    let mut output = Vec::new(); let result = relay_response(&mut wire.as_ref(), &mut output, response_to, deadline()); (result, output)
}
struct Short<'a> { bytes: &'a [u8], size: usize }
impl Read for Short<'_> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        let count = output.len().min(self.bytes.len()).min(self.size); output[..count].copy_from_slice(&self.bytes[..count]); self.bytes = &self.bytes[count..]; Ok(count)
    }
}

#[test]
fn response_fixed_body_is_complete_fragmented_and_preserves_multiple_cookies() {
    let wire = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nSet-Cookie: a=b\r\nSet-Cookie: c=d\r\nConnection: keep-alive\r\n\r\nhello";
    for size in 1..wire.len() {
        let mut source = Short { bytes: wire, size }; let mut output = Vec::new();
        let report = relay_response(&mut source, &mut output, ResponseTo::Other, deadline()).unwrap();
        assert_eq!(report.status, 200); assert_eq!(report.body_bytes, 5); assert_eq!(report.written, output.len());
        assert_eq!(output, b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nSet-Cookie: a=b\r\nSet-Cookie: c=d\r\nConnection: close\r\n\r\nhello");
    }
}
#[test]
fn response_chunked_sse_preserves_payload_and_qualified_trailers() {
    let wire = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: text/event-stream\r\nTrailer: Server-Timing\r\n\r\n9;note=\"safe\\\"value\"\r\ndata: x\n\n\r\n0\r\nServer-Timing: done\r\n\r\n";
    for size in 1..wire.len() {
        let mut reader = Short { bytes: wire, size }; let mut output = Vec::new();
        let report = relay_response(&mut reader, &mut output, ResponseTo::Other, deadline()).unwrap();
        assert_eq!(report.body_bytes, 9); assert!(output.ends_with(b"0\r\nServer-Timing: done\r\n\r\n")); assert!(output.windows(9).any(|bytes| bytes == b"data: x\n\n"));
    }
}
#[test]
fn response_close_delimited_body_is_bounded_and_ends_at_eof() {
    let (result, output) = run(b"HTTP/1.0 200 OK\r\n\r\nhello", ResponseTo::Other);
    assert_eq!(result.unwrap().body_bytes, 5); assert_eq!(output, b"HTTP/1.0 200 OK\r\nConnection: close\r\n\r\nhello");
}
#[test]
fn response_head_and_no_content_never_forward_a_trailing_body_or_response() {
    for (wire, kind) in [(b"HTTP/1.1 200 OK\r\nContent-Length: 999999999999\r\n\r\nignored".as_slice(), ResponseTo::Head),
        (b"HTTP/1.1 204 No Content\r\n\r\nignored".as_slice(), ResponseTo::Other),
        (b"HTTP/1.1 304 Not Modified\r\nContent-Length: 99\r\n\r\nignored".as_slice(), ResponseTo::Other)] {
        let (result, output) = run(wire, kind); assert_eq!(result.unwrap().body_bytes, 0); assert!(!output.windows(7).any(|bytes| bytes == b"ignored"));
    }
    let (result, output) = run(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nxHTTP/1.1 200 OK\r\n\r\ny", ResponseTo::Other);
    assert_eq!(result.unwrap().body_bytes, 1); assert!(output.ends_with(b"\r\n\r\nx"));
}
#[test]
fn response_informational_messages_are_bounded_and_upgrades_are_refused() {
    let (result, output) = run(b"HTTP/1.1 103 Early Hints\r\nLink: </style>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nx", ResponseTo::Other);
    assert_eq!(result.unwrap().informational, 1); assert!(output.starts_with(b"HTTP/1.1 103 Early Hints"));
    let wire = b"HTTP/1.1 103 Early Hints\r\n\r\n".repeat(5); let (result, _) = run(&wire, ResponseTo::Other); assert_eq!(result.unwrap_err().kind, ResponseError::TooLarge);
    let (result, output) = run(b"HTTP/1.1 101 Switching Protocols\r\n\r\n", ResponseTo::Other); assert!(result.is_err()); assert!(output.is_empty());
}
#[test]
fn response_framing_ambiguities_are_refused_before_any_final_header() {
    for header in ["Content-Length: 1\r\nContent-Length: 1", "Content-Length: 1\r\nTransfer-Encoding: chunked", "Content-Length: 01", "Content-Length: +1", "Content-Length: 18446744073709551616", "Transfer-Encoding: gzip, chunked", "Connection: Content-Length", "Trailer: Content-Length\r\nTransfer-Encoding: chunked", "Trailer: Server-Timing", "Upgrade: websocket", "Content-Length: 9000000"] {
        let wire = format!("HTTP/1.1 200 OK\r\n{header}\r\n\r\nx"); let (result, output) = run(wire.as_bytes(), ResponseTo::Other);
        assert!(result.is_err(), "{header}"); assert!(output.is_empty(), "{header}");
    }
}
#[test]
fn response_header_controls_folding_and_invalid_status_lines_are_refused() {
    for wire in [b"HTTP/1.1 200 OK\r\n Folded: bad\r\n\r\n".as_slice(), b"HTTP/1.1 200 OK\r\nX: bad\x00value\r\n\r\n", b"HTTP/1.1 200 OK\r\nX : bad\r\n\r\n", b"HTTP/2 200 OK\r\n\r\n", b"HTTP/1.1 099 Bad\r\n\r\n", b"HTTP/1.1 200\r\n\r\n", b"HTTP/1.1 200 OK\n\n"] {
        let (result, output) = run(wire, ResponseTo::Other); assert!(result.is_err()); assert!(output.is_empty());
    }
}
#[test]
fn response_truncated_fixed_or_chunked_frames_report_partial_effects() {
    for wire in [b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello".as_slice(), b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"] {
        for end in 0..wire.len() {
            let (result, output) = run(&wire[..end], ResponseTo::Other); let error = result.unwrap_err(); assert_eq!(error.written, output.len());
        }
    }
}
#[test]
fn response_bad_chunks_extensions_and_undeclared_or_unsafe_trailers_fail_closed() {
    for body in ["+1\r\nx\r\n0\r\n\r\n", "0x1\r\nx\r\n0\r\n\r\n", "1;name=\r\nx\r\n0\r\n\r\n", "1;name=\"unterminated\r\nx\r\n0\r\n\r\n", "1\r\nxBAD", "0\r\nX-Undeclared: bad\r\n\r\n", "0\r\nContent-Length: 1\r\n\r\n", "fffffffffffffffff\r\n"] {
        let wire = format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{body}"); let (result, output) = run(wire.as_bytes(), ResponseTo::Other);
        let error = result.unwrap_err(); assert_eq!(error.written, output.len(), "{body}");
    }
}
#[test]
fn response_shared_chunk_grammar_keeps_strict_terminal_whitespace_profile() {
    for size in ["1 \t", "1;x=\"opaque\" \t"] {
        let wire = format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{size}\r\nx\r\n0\r\n\r\n");
        let (result, output) = run(wire.as_bytes(), ResponseTo::Other);
        let error = result.unwrap_err(); assert_eq!(error.kind, ResponseError::Chunk); assert_eq!(error.written, output.len());
        assert!(output.ends_with(b"\r\n\r\n"));
    }
}
#[test]
fn response_shared_chunk_grammar_keeps_line_limit_excluding_crlf() {
    for (padding, accepted) in [(1020, true), (1021, false)] {
        let wire = format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1;x={}\r\nx\r\n0\r\n\r\n", "a".repeat(padding));
        let (result, output) = run(wire.as_bytes(), ResponseTo::Other);
        if accepted { let report = result.unwrap(); assert_eq!(report.body_bytes, 1); assert_eq!(report.written, output.len()); }
        else { let error = result.unwrap_err(); assert_eq!(error.kind, ResponseError::TooLarge); assert_eq!(error.written, output.len()); }
    }
}
#[test]
fn response_wire_body_chunk_count_and_head_limits_are_enforced() {
    let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", MAX_RESPONSE_BODY_BYTES + 1); assert!(run(head.as_bytes(), ResponseTo::Other).1.is_empty());
    let mut wire = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec(); wire.extend_from_slice(b"1\r\nx\r\n".repeat(16_385).as_slice());
    assert_eq!(run(&wire, ResponseTo::Other).0.unwrap_err().kind, ResponseError::TooLarge);
    let wire = format!("HTTP/1.1 200 OK\r\nX: {}\r\n\r\n", "x".repeat(16_384)); assert!(run(wire.as_bytes(), ResponseTo::Other).1.is_empty());
}
#[test]
fn response_hop_fields_and_proxy_challenges_do_not_reach_the_browser() {
    let (result, output) = run(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=internal\r\nKeep-Alive: timeout=30\r\nProxy-Connection: keep-alive\r\nContent-Length: 0\r\n\r\n", ResponseTo::Other);
    assert!(result.is_ok()); assert_eq!(output, b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
}
#[test]
fn response_deadlines_interrupt_spins_and_short_writes_are_accounted_for() {
    struct Interrupted;
    impl Read for Interrupted { fn read(&mut self, _: &mut [u8]) -> io::Result<usize> { Err(io::ErrorKind::Interrupted.into()) } }
    let mut output = Vec::new(); assert_eq!(relay_response(&mut Interrupted, &mut output, ResponseTo::Other, deadline()).unwrap_err().kind, ResponseError::Expired);
    assert_eq!(relay_response(&mut &b""[..], &mut output, ResponseTo::Other, Instant::now()).unwrap_err().kind, ResponseError::Expired);
    struct ShortWriter(Vec<u8>);
    impl Write for ShortWriter {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> { self.0.push(bytes[0]); Ok(1) }
        fn flush(&mut self) -> io::Result<()> { Ok(()) }
    }
    let mut writer = ShortWriter(Vec::new()); let report = relay_response(&mut &b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nx"[..], &mut writer, ResponseTo::Other, deadline()).unwrap();
    assert_eq!(report.written, writer.0.len()); assert!(writer.0.ends_with(b"\r\n\r\nx"));
}
#[test]
fn response_failed_writes_and_flush_never_claim_complete_delivery() {
    struct Broken { bytes: Vec<u8>, flush: bool }
    impl Write for Broken {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if self.flush { self.bytes.extend_from_slice(bytes); Ok(bytes.len()) }
            else if self.bytes.is_empty() { self.bytes.push(bytes[0]); Ok(1) } else { Err(io::ErrorKind::BrokenPipe.into()) }
        }
        fn flush(&mut self) -> io::Result<()> { Err(io::ErrorKind::BrokenPipe.into()) }
    }
    for flush in [true, false] {
        let mut writer = Broken { bytes: Vec::new(), flush }; let error = relay_response(&mut &b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nx"[..], &mut writer, ResponseTo::Other, deadline()).unwrap_err();
        assert_eq!(error.kind, ResponseError::Io(io::ErrorKind::BrokenPipe)); assert_eq!(error.written, writer.bytes.len());
    }
}

#[test]
fn response_streaming_limits_also_cover_close_bodies_and_chunk_metadata() {
    let mut wire = b"HTTP/1.1 200 OK\r\n\r\n".to_vec(); wire.resize(wire.len() + MAX_RESPONSE_BODY_BYTES + 1, b'x');
    let (result, output) = run(&wire, ResponseTo::Other); let error = result.unwrap_err();
    assert_eq!(error.kind, ResponseError::TooLarge); assert_eq!(error.written, output.len()); assert!(output.len() < MAX_RESPONSE_BODY_BYTES + 100);
    let wire = format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n", MAX_RESPONSE_BODY_BYTES + 1);
    assert_eq!(run(wire.as_bytes(), ResponseTo::Other).0.unwrap_err().kind, ResponseError::TooLarge);
    let mut chunk = b"1;x=".to_vec(); chunk.extend_from_slice(&vec![b'a'; 1020]); chunk.extend_from_slice(b"\r\nx\r\n");
    let mut wire = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec(); wire.extend_from_slice(&chunk.repeat(16_384));
    let mut output = Vec::new(); let error = relay_response(&mut wire.as_slice(), &mut output, ResponseTo::Other, Instant::now() + Duration::from_secs(30)).unwrap_err();
    assert_eq!(error.kind, ResponseError::TooLarge); assert_eq!(error.written, output.len()); assert!(output.len() <= MAX_RESPONSE_WIRE_BYTES + 16_384);
}
#[test]
fn response_write_and_flush_interruption_spins_are_finite() {
    struct Interrupted { writes: usize, flushes: usize, interrupt_write: bool }
    impl Write for Interrupted {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> { self.writes += 1; if self.interrupt_write { Err(io::ErrorKind::Interrupted.into()) } else { Ok(bytes.len()) } }
        fn flush(&mut self) -> io::Result<()> { self.flushes += 1; Err(io::ErrorKind::Interrupted.into()) }
    }
    for interrupt_write in [true, false] {
        let mut writer = Interrupted { writes: 0, flushes: 0, interrupt_write };
        let error = relay_response(&mut &b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"[..], &mut writer, ResponseTo::Other, deadline()).unwrap_err();
        assert_eq!(error.kind, ResponseError::Expired);
        if interrupt_write { assert_eq!(writer.writes, 1024); assert_eq!(error.written, 0); }
        else { assert_eq!(writer.flushes, 1024); assert!(error.written != 0); }
    }
}


#[derive(Default)]
struct ObservedBody { heads: Vec<milvago_proxy_core::ResponseMetadata>, bytes: Vec<u8>, discarded: usize }
impl milvago_proxy_core::ResponseObserver for ObservedBody {
    fn begin(&mut self, metadata: milvago_proxy_core::ResponseMetadata) { self.heads.push(metadata); }
    fn body(&mut self, bytes: &[u8]) { self.bytes.extend_from_slice(bytes); }
    fn discard(&mut self) { self.heads.clear(); self.bytes.clear(); self.discarded += 1; }
}
#[test]
fn response_observer_receives_only_deframed_final_body_across_every_fragment(){
    use milvago_proxy_core::{relay_response_observed,ResponseMedia};
    let cases=[
        (b"HTTP/1.1 103 Early Hints\r\nLink: </private>\r\n\r\nHTTP/1.1 200 OK\r\nSet-Cookie: synthetic=value\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}".as_slice(),b"{}".as_slice(),ResponseMedia::Json),
        (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: text/event-stream\r\nTrailer: Server-Timing\r\n\r\n4;note=value\r\ndata\r\n5\r\n: x\n\n\r\n0\r\nServer-Timing: synthetic\r\n\r\n".as_slice(),b"data: x\n\n".as_slice(),ResponseMedia::EventStream),
        (b"HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n{}".as_slice(),b"{}".as_slice(),ResponseMedia::Json),
    ];
    for(wire,body,media)in cases{
        let(expected,wire_out)=run(wire,ResponseTo::Other);let expected=expected.unwrap();
        for size in 1..=wire.len(){
            let mut reader=Short{bytes:wire,size};let mut output=Vec::new();let mut observed=ObservedBody::default();
            let report=relay_response_observed(&mut reader,&mut output,ResponseTo::Other,deadline(),&mut observed).unwrap();
            assert_eq!(report,expected);assert_eq!(output,wire_out);assert_eq!(observed.bytes,body);
            assert_eq!(observed.heads,vec![milvago_proxy_core::ResponseMetadata{status:200,media,identity_encoding:true}]);assert_eq!(observed.discarded,0);
        }
    }
}
#[test]
fn response_observer_marks_unqualified_media_and_encoding_without_changing_the_relay(){
    use milvago_proxy_core::{relay_response_observed,ResponseMedia};
    for(header,media,identity)in[
        ("Content-Type: APPLICATION/JSON; charset=UTF-8\r\nContent-Encoding: identity",ResponseMedia::Json,true),
        ("Content-Type: text/event-stream\r\nContent-Encoding: gzip",ResponseMedia::EventStream,false),
        ("Content-Type: application/json; charset=utf-16",ResponseMedia::Other,true),
        ("Content-Type: text/html",ResponseMedia::Other,true),
    ]{
        let wire=format!("HTTP/1.1 200 OK\r\n{header}\r\nContent-Length: 2\r\n\r\n{{}}");
        let mut observed=ObservedBody::default();let mut output=Vec::new();
        relay_response_observed(&mut wire.as_bytes(),&mut output,ResponseTo::Other,deadline(),&mut observed).unwrap();
        assert_eq!(observed.heads[0].media,media);assert_eq!(observed.heads[0].identity_encoding,identity);
        assert_eq!(output,run(wire.as_bytes(),ResponseTo::Other).1);
    }
    let mut observed=ObservedBody::default();let mut output=Vec::new();
    relay_response_observed(&mut &b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nforbidden"[..],&mut output,ResponseTo::Head,deadline(),&mut observed).unwrap();
    assert!(observed.bytes.is_empty());assert_eq!(observed.heads.len(),1);
}
#[test]
fn response_observer_discards_provisional_bytes_on_framing_truncation_and_deadline_errors(){
    use milvago_proxy_core::relay_response_observed;
    for wire in [b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nshort".as_slice(),
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\nBad: trailer\r\n\r\n".as_slice(),
        b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\nx".as_slice()]{
        let mut source=if wire.ends_with(b"short"){&wire[..wire.len()-1]}else{wire};
        let mut output=Vec::new();let mut observed=ObservedBody::default();
        assert!(relay_response_observed(&mut source,&mut output,ResponseTo::Other,deadline(),&mut observed).is_err());
        assert!(observed.bytes.is_empty()&&observed.heads.is_empty());assert_eq!(observed.discarded,1);
    }
    let mut observed=ObservedBody::default();let mut output=Vec::new();
    assert!(relay_response_observed(&mut &b"HTTP/1.1 200 OK\r\n\r\n{}"[..],&mut output,ResponseTo::Other,Instant::now(),&mut observed).is_err());
    assert_eq!(observed.discarded,1);assert!(observed.heads.is_empty());
}
#[test]
fn response_observer_discards_after_partial_write_or_final_flush_failure(){
    use milvago_proxy_core::relay_response_observed;
    struct Broken { bytes: Vec<u8>, fail_write: bool }
    impl Write for Broken{
        fn write(&mut self,bytes:&[u8])->io::Result<usize>{
            if self.fail_write&&!self.bytes.is_empty(){return Err(io::ErrorKind::BrokenPipe.into());}
            let count=if self.fail_write{1}else{bytes.len()};self.bytes.extend_from_slice(&bytes[..count]);Ok(count)
        }
        fn flush(&mut self)->io::Result<()>{Err(io::ErrorKind::BrokenPipe.into())}
    }
    for fail_write in [false,true]{
        let mut writer=Broken{bytes:Vec::new(),fail_write};let mut observed=ObservedBody::default();
        let error=relay_response_observed(&mut &b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}"[..],&mut writer,ResponseTo::Other,deadline(),&mut observed).unwrap_err();
        assert_eq!(error.written,writer.bytes.len());assert!(observed.bytes.is_empty()&&observed.heads.is_empty());assert_eq!(observed.discarded,1);
    }
}
