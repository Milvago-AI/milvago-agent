//! Chunk syntax and bounded headerless body decoding. These helpers provide no
//! request admission, policy, identity, inspection, retention or write authority.
use std::io::{self, Read};

pub const MAX_CHUNK_LINE_BYTES: usize = 1024;
pub const MAX_CHUNK_OVERHEAD_BYTES: usize = 32 * 1024;
pub const MAX_DECODED_CHUNK_BYTES: usize = 8 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChunkedBodyError { Syntax, Overhead, TooLarge, Trailer, Io(io::ErrorKind) }

fn token(byte: u8) -> bool { crate::http1::token(&[byte]) }
fn value_byte(byte: u8) -> bool { byte == b'\t' || byte >= 0x20 && byte != 0x7f }

pub(crate) fn chunk_size(line: &[u8]) -> Result<usize, ChunkedBodyError> {
    let mut cursor = 0; let mut size = 0usize;
    while cursor < line.len() && line[cursor].is_ascii_hexdigit() {
        if cursor == 16 { return Err(ChunkedBodyError::Syntax); }
        let byte = line[cursor]; let digit = if byte.is_ascii_digit() { byte - b'0' } else { byte.to_ascii_lowercase() - b'a' + 10 };
        size = size.checked_mul(16).and_then(|size| size.checked_add(usize::from(digit))).ok_or(ChunkedBodyError::Syntax)?; cursor += 1;
    }
    if cursor == 0 { return Err(ChunkedBodyError::Syntax); }
    while cursor < line.len() {
        while cursor < line.len() && matches!(line[cursor], b' ' | b'\t') { cursor += 1; }
        if line.get(cursor) != Some(&b';') { return Err(ChunkedBodyError::Syntax); } cursor += 1;
        while cursor < line.len() && matches!(line[cursor], b' ' | b'\t') { cursor += 1; }
        let start = cursor; while cursor < line.len() && token(line[cursor]) { cursor += 1; }
        if start == cursor { return Err(ChunkedBodyError::Syntax); }
        while cursor < line.len() && matches!(line[cursor], b' ' | b'\t') { cursor += 1; }
        if line.get(cursor) == Some(&b'=') {
            cursor += 1; while cursor < line.len() && matches!(line[cursor], b' ' | b'\t') { cursor += 1; }
            if line.get(cursor) == Some(&b'"') {
                cursor += 1;
                loop {
                    let byte = *line.get(cursor).ok_or(ChunkedBodyError::Syntax)?; cursor += 1;
                    if byte == b'"' { break; }
                    if byte == b'\\' {
                        let escaped = *line.get(cursor).ok_or(ChunkedBodyError::Syntax)?; cursor += 1;
                        if !value_byte(escaped) { return Err(ChunkedBodyError::Syntax); }
                    } else if !value_byte(byte) { return Err(ChunkedBodyError::Syntax); }
                }
            } else {
                let start = cursor; while cursor < line.len() && token(line[cursor]) { cursor += 1; }
                if start == cursor { return Err(ChunkedBodyError::Syntax); }
            }
            if cursor < line.len() && !matches!(line[cursor], b';' | b' ' | b'\t') { return Err(ChunkedBodyError::Syntax); }
        }
    }
    Ok(size)
}

fn exact(reader: &mut impl Read, output: &mut [u8]) -> Result<(), ChunkedBodyError> {
    crate::body_io::exact(reader, output).map_err(|error| match error {
        crate::FixedBodyError::Incomplete => ChunkedBodyError::Io(io::ErrorKind::UnexpectedEof),
        crate::FixedBodyError::TooLarge => ChunkedBodyError::TooLarge,
        crate::FixedBodyError::Io(kind) => ChunkedBodyError::Io(kind),
    })
}

fn metadata_line(reader: &mut impl Read, scratch: &mut [u8; MAX_CHUNK_LINE_BYTES], overhead: &mut usize) -> Result<usize, ChunkedBodyError> {
    let mut used = 0;
    loop {
        if used == scratch.len() || *overhead == MAX_CHUNK_OVERHEAD_BYTES { return Err(ChunkedBodyError::Overhead); }
        exact(reader, &mut scratch[used..used + 1])?;
        used += 1; *overhead += 1;
        if used >= 2 && &scratch[used - 2..used] == b"\r\n" { return Ok(used - 2); }
        if scratch[used - 1] == b'\n' || used >= 2 && scratch[used - 2] == b'\r' { return Err(ChunkedBodyError::Syntax); }
    }
}

/// Decode exactly one headerless chunked body, refusing all trailers and leaving
/// following bytes unread. Output capacity is the decoded limit (at most 8 MiB).
/// Metadata has separate 32 KiB aggregate / 1024-byte line limits, CRLF included.
/// Only terminal SP/HTAB is tolerated before parsing a size line; extensions are
/// syntax-checked and discarded, never treated as instructions or integrity proof.
///
/// The caller must first authorize this framing from the complete request head,
/// enforce an absolute IO deadline, and discard the stream on error. A blocking
/// Read cannot be interrupted here. At most 1024 consecutive EINTRs are attempted
/// per exact read. Only a complete zero chunk and empty trailer returns a length.
/// Buffers are caller-owned and provisional on failure: erase both as required.
/// This helper makes no secure-erasure guarantee and exposes no transmission gate.
pub fn read_chunked_body(reader: &mut impl Read, output: &mut [u8], scratch: &mut [u8; MAX_CHUNK_LINE_BYTES]) -> Result<usize, ChunkedBodyError> {
    if output.len() > MAX_DECODED_CHUNK_BYTES { return Err(ChunkedBodyError::TooLarge); }
    let mut total = 0; let mut overhead = 0;
    loop {
        let length = metadata_line(reader, scratch, &mut overhead)?;
        let end = scratch[..length].iter().rposition(|byte| !matches!(byte, b' ' | b'\t')).map_or(0, |index| index + 1);
        let size = chunk_size(&scratch[..end])?;
        if size == 0 {
            if metadata_line(reader, scratch, &mut overhead)? != 0 { return Err(ChunkedBodyError::Trailer); }
            return Ok(total);
        }
        if size > output.len() - total { return Err(ChunkedBodyError::TooLarge); }
        exact(reader, &mut output[total..total + size])?;
        total += size;
        if metadata_line(reader, scratch, &mut overhead)? != 0 { return Err(ChunkedBodyError::Syntax); }
    }
}
