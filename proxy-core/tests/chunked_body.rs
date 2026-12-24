use milvago_proxy_core::{read_chunked_body, ChunkedBodyError as E, MAX_CHUNK_LINE_BYTES, MAX_DECODED_CHUNK_BYTES};
use std::io::{self, Read};

fn decode(reader: &mut impl Read, output: &mut [u8]) -> Result<usize, E> {
    read_chunked_body(reader, output, &mut [0; MAX_CHUNK_LINE_BYTES])
}

struct Short<'a> { bytes: &'a [u8], size: usize }
impl Read for Short<'_> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        let count = output.len().min(self.bytes.len()).min(self.size);
        output[..count].copy_from_slice(&self.bytes[..count]);
        self.bytes = &self.bytes[count..]; Ok(count)
    }
}

#[test]
fn chunk_body_preserves_binary_across_short_reads_and_leaves_suffix_unread() {
    let wire = b"3;x=\"opaque\\\"value\"\r\n\0\xffx\r\n2\r\n\r\n\r\n0\r\n\r\nNEXT";
    for size in 1..wire.len() {
        let mut reader = Short { bytes: wire, size }; let mut output = [0xaa; 8];
        assert_eq!(decode(&mut reader, &mut output), Ok(5));
        assert_eq!(&output[..5], b"\0\xffx\r\n");
        assert_eq!(&output[5..], &[0xaa; 3]); assert_eq!(reader.bytes, b"NEXT");
    }
}

#[test]
fn chunk_body_zero_limit_accepts_only_complete_empty_body_and_opaque_extensions() {
    for wire in [b"0\r\n\r\nNEXT".as_slice(), b"000 ; flag ; x=\"\xff\\\"\" \t\r\n\r\nNEXT"] {
        let mut reader = wire; assert_eq!(decode(&mut reader, &mut []), Ok(0)); assert_eq!(reader, b"NEXT");
    }
    let mut reader = b"1\r\nx\r\n0\r\n\r\n".as_slice();
    assert_eq!(decode(&mut reader, &mut []), Err(E::TooLarge));
    assert_eq!(reader, b"x\r\n0\r\n\r\n");
}

#[test]
fn chunk_body_every_truncation_is_incomplete_and_trailers_are_never_merged() {
    let wire = b"2\r\nxy\r\n0;done\r\n\r\n";
    for end in 0..wire.len() {
        assert_eq!(decode(&mut &wire[..end], &mut [0; 2]), Err(E::Io(io::ErrorKind::UnexpectedEof)));
    }
    let mut reader = b"0\r\nX-Extra: dummy\r\n\r\nNEXT".as_slice();
    assert_eq!(decode(&mut reader, &mut []), Err(E::Trailer));
    assert_eq!(reader, b"\r\nNEXT");
}

#[test]
fn chunk_body_decoded_bounds_are_checked_before_payload_and_no_length_escapes_on_error() {
    let mut reader = b"2\r\nxy\r\n0\r\n\r\n".as_slice(); let mut output = [0xaa];
    assert_eq!(decode(&mut reader, &mut output), Err(E::TooLarge));
    assert_eq!(reader, b"xy\r\n0\r\n\r\n"); assert_eq!(output, [0xaa]);
    let mut oversized = vec![0; MAX_DECODED_CHUNK_BYTES + 1]; let original = b"0\r\n\r\n".as_slice(); let mut reader = original;
    assert_eq!(decode(&mut reader, &mut oversized), Err(E::TooLarge)); assert_eq!(reader, original);
    let mut wire = format!("{:x}\r\n", MAX_DECODED_CHUNK_BYTES).into_bytes();
    wire.extend(std::iter::repeat_n(b'x', MAX_DECODED_CHUNK_BYTES)); wire.extend_from_slice(b"\r\n0\r\n\r\nNEXT");
    let mut reader = wire.as_slice(); let mut output = vec![0; MAX_DECODED_CHUNK_BYTES];
    assert_eq!(decode(&mut reader, &mut output), Ok(MAX_DECODED_CHUNK_BYTES));
    assert!(output.iter().all(|byte| *byte == b'x')); assert_eq!(reader, b"NEXT");
    let mut reader = b"1\r\nx\r\n0\r\n".as_slice(); let mut output = [0];
    assert_eq!(decode(&mut reader, &mut output), Err(E::Io(io::ErrorKind::UnexpectedEof)));
    assert_eq!(output, [b'x']); // Partial bytes are provisional, never a successful decoded length.
}

#[test]
fn chunk_body_line_bound_includes_both_crlf_bytes() {
    for (padding, expected) in [(1018, Ok(1)), (1019, Err(E::Overhead))] {
        let wire = [b"1;x=".as_slice(), &vec![b'a'; padding], b"\r\nx\r\n0\r\n\r\n"].concat();
        assert_eq!(decode(&mut wire.as_slice(), &mut [0]), expected);
    }
}

#[test]
fn chunk_body_overhead_bound_counts_data_separators_zero_chunk_and_final_crlf() {
    for (extension, expected) in [(b";xx".as_slice(), Ok(6552)), (b";xxx".as_slice(), Err(E::Overhead))] {
        let wire = [b"1".as_slice(), extension, b"\r\nx\r\n", &b"1\r\nx\r\n".repeat(6551), b"0\r\n\r\nNEXT"].concat();
        let mut reader = wire.as_slice(); let mut output = vec![0; 6552];
        assert_eq!(decode(&mut reader, &mut output), expected);
        if expected.is_ok() { assert_eq!(reader, b"NEXT"); assert!(output.iter().all(|byte| *byte == b'x')); }
    }
}

#[test]
fn chunk_body_rejects_ambiguous_numbers_bad_extensions_and_line_endings() {
    for line in [b"".as_slice(), b"+1", b"0x1", b"fffffffffffffffff", b"1;x=", b"1;=x", b"1;x=\"unterminated", b"1;x=\"a\"garbage", b"1\n", b"1\rx", b"1; x==y"] {
        let wire = [line, b"\r\nx\r\n0\r\n\r\n"].concat();
        assert_eq!(decode(&mut wire.as_slice(), &mut [0; 8]), Err(E::Syntax), "{line:?}");
    }
    for tail in [b"BAD\r\n".as_slice(), b"\n", b"\rx"] {
        let wire = [b"1\r\nx".as_slice(), tail].concat();
        assert_eq!(decode(&mut wire.as_slice(), &mut [0]), Err(E::Syntax));
    }
}

#[test]
fn chunk_body_quotes_and_escapes_never_hide_control_bytes() {
    for byte in (0..=31).chain(std::iter::once(127)).filter(|byte| *byte != b'\t') {
        for prefix in [b"1;x=\"".as_slice(), b"1;x=\"\\"] {
            let wire = [prefix, &[byte], b"\"\r\nx\r\n0\r\n\r\n"].concat();
            assert!(decode(&mut wire.as_slice(), &mut [0]).is_err());
        }
    }
    let mut reader = b"1;x=\"\t\\\t\xff\"\r\nx\r\n0\r\n\r\n".as_slice();
    assert_eq!(decode(&mut reader, &mut [0]), Ok(1));
}

#[test]
fn chunk_body_io_errors_overclaims_and_interrupt_spins_remain_bounded() {
    struct Broken { calls: usize, kind: io::ErrorKind }
    impl Read for Broken {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> { self.calls += 1; Err(self.kind.into()) }
    }
    for (kind, calls) in [(io::ErrorKind::Interrupted, 1024), (io::ErrorKind::TimedOut, 1), (io::ErrorKind::PermissionDenied, 1)] {
        let mut reader = Broken { calls: 0, kind }; assert_eq!(decode(&mut reader, &mut []), Err(E::Io(kind))); assert_eq!(reader.calls, calls);
    }
    struct Overclaim;
    impl Read for Overclaim { fn read(&mut self, output: &mut [u8]) -> io::Result<usize> { Ok(output.len() + 1) } }
    assert_eq!(decode(&mut Overclaim, &mut []), Err(E::Io(io::ErrorKind::InvalidData)));
    struct InterruptedProgress<'a> { bytes: &'a [u8], interrupted: bool }
    impl Read for InterruptedProgress<'_> {
        fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
            self.interrupted = !self.interrupted;
            if self.interrupted { Err(io::ErrorKind::Interrupted.into()) }
            else { let mut reader = Short { bytes: self.bytes, size: 1 }; let result = reader.read(output); self.bytes = reader.bytes; result }
        }
    }
    let mut reader = InterruptedProgress { bytes: b"2\r\nxy\r\n0\r\n\r\nNEXT", interrupted: false }; let mut output = [0; 2];
    assert_eq!(decode(&mut reader, &mut output), Ok(2)); assert_eq!(output, *b"xy"); assert_eq!(reader.bytes, b"NEXT");
}
