use crate::chunked::chunk_size;
use std::{collections::BTreeSet, io::{self, Read, Write}, time::Instant};

pub const MAX_RESPONSE_BODY_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_RESPONSE_WIRE_BYTES: usize = 16 * 1024 * 1024;
const MAX_HEAD: usize = 16 * 1024;
const MAX_CHUNKS: usize = 16_384;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResponseTo { Head, Other }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResponseError { Header, Framing, Chunk, TooLarge, Incomplete, Expired, Io(io::ErrorKind) }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResponseFailure { pub kind: ResponseError, pub written: usize }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResponseReport { pub status: u16, pub body_bytes: usize, pub written: usize, pub informational: u8 }


#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResponseMedia { Json, EventStream, Other }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResponseMetadata { pub status: u16, pub media: ResponseMedia, pub identity_encoding: bool }

/// The trusted adapter must authorize body access before starting the relay.
/// Only final-response metadata and deframed body slices are exposed, never
/// headers/trailers. Buffers remain provisional until the complete TLS relay
/// succeeds; discard must be idempotent. This grants no DLP or retention consent.
pub trait ResponseObserver {
    fn begin(&mut self, metadata: ResponseMetadata);
    fn body(&mut self, bytes: &[u8]);
    fn discard(&mut self);
}
impl ResponseObserver for () {
    fn begin(&mut self, _: ResponseMetadata) {}
    fn body(&mut self, _: &[u8]) {}
    fn discard(&mut self) {}
}
fn response_media(value: &[u8]) -> ResponseMedia {
    for (kind, name) in [(ResponseMedia::Json,"application/json"),(ResponseMedia::EventStream,"text/event-stream")] {
        if [name.to_owned(),format!("{name}; charset=utf-8"),format!("{name};charset=utf-8")]
            .iter().any(|candidate| value.eq_ignore_ascii_case(candidate.as_bytes())) { return kind; }
    }
    ResponseMedia::Other
}

fn token(byte: u8) -> bool { byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte) }
fn trim(bytes: &[u8]) -> &[u8] { bytes.trim_ascii() }
fn field(line: &[u8]) -> Result<(String, &[u8]), ResponseError> {
    let (name, value) = crate::response_head::field(line).map_err(|_| ResponseError::Header)?;
    Ok((name.to_ascii_lowercase(), trim(value)))
}

fn forbidden_trailer(name: &str) -> bool {
    matches!(name, "content-length" | "transfer-encoding" | "host" | "connection" | "trailer" | "upgrade"
        | "content-type" | "content-encoding" | "location" | "authorization" | "proxy-authorization"
        | "proxy-authenticate" | "www-authenticate" | "cookie" | "set-cookie" | "proxy-connection" | "keep-alive" | "te")
}
fn names(value: &[u8]) -> Result<BTreeSet<String>, ResponseError> {
    let mut result = BTreeSet::new();
    for part in value.split(|byte| *byte == b',') {
        let part = trim(part);
        if result.len() == 32 || part.is_empty() || !part.iter().copied().all(token) { return Err(ResponseError::Header); }
        let name = String::from_utf8(part.to_ascii_lowercase()).map_err(|_| ResponseError::Header)?;
        if !result.insert(name) { return Err(ResponseError::Header); }
    }
    Ok(result)
}

struct Input<'a, R> { reader: &'a mut R, bytes: [u8; 8192], pos: usize, end: usize, consumed: usize, deadline: Instant }
impl<R: Read> Input<'_, R> {
    fn check(&self) -> Result<(), ResponseError> { if Instant::now() >= self.deadline { Err(ResponseError::Expired) } else { Ok(()) } }
    fn fill(&mut self) -> Result<bool, ResponseError> {
        self.check()?;
        if self.pos < self.end { return Ok(true); }
        for _ in 0..1024 {
            self.check()?;
            match self.reader.read(&mut self.bytes) {
                Ok(count) if count <= self.bytes.len() => { self.pos = 0; self.end = count; return Ok(count != 0); }
                Ok(_) => return Err(ResponseError::Io(io::ErrorKind::InvalidData)),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => (),
                Err(error) => return Err(ResponseError::Io(error.kind())),
            }
        }
        Err(ResponseError::Expired)
    }
    fn advance(&mut self, count: usize) -> Result<(), ResponseError> {
        if count > MAX_RESPONSE_WIRE_BYTES - self.consumed { return Err(ResponseError::TooLarge); }
        self.pos += count; self.consumed += count; Ok(())
    }
    fn byte(&mut self) -> Result<u8, ResponseError> {
        if !self.fill()? { return Err(ResponseError::Incomplete); }
        let byte = self.bytes[self.pos]; self.advance(1)?; Ok(byte)
    }
    fn line(&mut self, max: usize) -> Result<Vec<u8>, ResponseError> {
        let mut line = Vec::new();
        loop {
            let byte = self.byte()?;
            if byte == b'\r' { if self.byte()? == b'\n' { return Ok(line); } return Err(ResponseError::Header); }
            if byte == b'\n' { return Err(ResponseError::Header); }
            if line.len() == max { return Err(ResponseError::TooLarge); }
            line.push(byte);
        }
    }
    fn head(&mut self) -> Result<Vec<Vec<u8>>, ResponseError> {
        let mut lines = Vec::new(); let mut total = 0;
        loop {
            let line = self.line(MAX_HEAD)?;
            total += line.len() + 2;
            if total > MAX_HEAD || lines.len() > 101 { return Err(ResponseError::TooLarge); }
            if line.is_empty() { return Ok(lines); }
            lines.push(line);
        }
    }
    fn copy(&mut self, mut count: usize, output: &mut Output<'_, impl Write>, observer: &mut dyn ResponseObserver) -> Result<(), ResponseError> {
        while count != 0 {
            if !self.fill()? { return Err(ResponseError::Incomplete); }
            let part = count.min(self.end - self.pos);
            if part > MAX_RESPONSE_WIRE_BYTES - self.consumed { return Err(ResponseError::TooLarge); }
            output.write(&self.bytes[self.pos..self.pos + part])?;
            observer.body(&self.bytes[self.pos..self.pos + part]); self.advance(part)?; count -= part;
        }
        Ok(())
    }
}

fn stream_error(error: crate::StreamError) -> ResponseError {
    match error {
        crate::StreamError::Expired => ResponseError::Expired,
        crate::StreamError::Write(kind) | crate::StreamError::Flush(kind) | crate::StreamError::Read(kind) => ResponseError::Io(kind),
        _ => ResponseError::TooLarge,
    }
}

struct Output<'a, W> { writer: &'a mut W, written: usize, deadline: Instant }
impl<W: Write> Output<'_, W> {
    fn write(&mut self, bytes: &[u8]) -> Result<(), ResponseError> {
        if bytes.len() > MAX_RESPONSE_WIRE_BYTES + MAX_HEAD - self.written { return Err(ResponseError::TooLarge); }
        match crate::write_stream_chunk(self.writer, bytes, self.deadline) {
            Ok(count) => { self.written += count; Ok(()) }
            Err(failure) => { self.written += failure.written as usize; Err(stream_error(failure.kind)) }
        }
    }
    fn flush(&mut self) -> Result<(), ResponseError> {
        crate::flush_stream(self.writer, self.deadline).map_err(stream_error)
    }

}

enum Body { None, Fixed(usize), Chunked, Close }
struct Head { status: u16, metadata: ResponseMetadata, wire: Vec<u8>, body: Body, trailers: BTreeSet<String>, body_limit: usize }
fn parse_head(lines: Vec<Vec<u8>>, response_to: ResponseTo) -> Result<Head, ResponseError> {
    let first = lines.first().ok_or(ResponseError::Header)?;
    let parsed = crate::ResponseHead::from_lines(&lines).map_err(|_| ResponseError::Header)?;
    let status = parsed.status();
    if !(100..=599).contains(&status) || status == 101 { return Err(ResponseError::Framing); }
    let mut wire = first.clone(); wire.extend_from_slice(b"\r\n");
    let mut seen = BTreeSet::new(); let mut length = None; let mut chunked = false; let mut trailers = BTreeSet::new();
    let mut metadata = ResponseMetadata { status, media: ResponseMedia::Other, identity_encoding: true };
    for ((name, value), line) in parsed.headers().zip(lines.iter().skip(1)) {
        let name = name.to_ascii_lowercase();
        if !seen.insert(name.clone()) && !matches!(name.as_str(), "set-cookie" | "link" | "vary" | "www-authenticate" | "cache-control" | "warning") { return Err(ResponseError::Header); }
        match name.as_str() {
            "content-type" => metadata.media = response_media(value),
            "content-encoding" => metadata.identity_encoding = value.eq_ignore_ascii_case(b"identity"),
            "content-length" => {
                if value.is_empty() || value.len() > 20 || value.len() > 1 && value[0] == b'0' || !value.iter().all(u8::is_ascii_digit) { return Err(ResponseError::Framing); }
                let text = std::str::from_utf8(value).map_err(|_| ResponseError::Framing)?;
                length = Some(text.parse::<u64>().map_err(|_| ResponseError::Framing)?);
            }
            "transfer-encoding" => {
                if !value.eq_ignore_ascii_case(b"chunked") || parsed.version() != 1 { return Err(ResponseError::Framing); }
                chunked = true;
            }
            "trailer" => { trailers = names(value)?; if trailers.iter().any(|name| forbidden_trailer(name)) { return Err(ResponseError::Framing); } }
            "connection" => { if names(value)?.iter().any(|name| !matches!(name.as_str(), "close" | "keep-alive")) { return Err(ResponseError::Framing); } continue; }
            "upgrade" => return Err(ResponseError::Framing),
            "keep-alive" | "proxy-connection" | "proxy-authenticate" | "proxy-authorization" | "te" => continue,
            _ => (),
        }
        wire.extend_from_slice(line); wire.extend_from_slice(b"\r\n");
    }
    if chunked && length.is_some() || !chunked && !trailers.is_empty() { return Err(ResponseError::Framing); }
    if (status < 200 || status == 204) && (length.is_some() || chunked) { return Err(ResponseError::Framing); }
    let no_body = response_to == ResponseTo::Head || status < 200 || matches!(status, 204 | 304);
    let body_limit = if status == 205 { 0 } else { MAX_RESPONSE_BODY_BYTES };
    let body = if no_body { Body::None } else if chunked { Body::Chunked } else if let Some(length) = length {
        if length > body_limit as u64 { return Err(ResponseError::TooLarge); } Body::Fixed(length as usize)
    } else { Body::Close };
    if status >= 200 { wire.extend_from_slice(b"Connection: close\r\n"); }
    wire.extend_from_slice(b"\r\n");
    Ok(Head { status, metadata, wire, body, trailers, body_limit })
}

fn relay<R: Read, W: Write>(input: &mut Input<'_, R>, output: &mut Output<'_, W>, response_to: ResponseTo, observer: &mut dyn ResponseObserver) -> Result<ResponseReport, ResponseError> {
    let mut informational = 0;
    let head = loop {
        let head = parse_head(input.head()?, response_to)?;
        if head.status >= 200 { break head; }
        if informational == 4 { return Err(ResponseError::TooLarge); }
        output.write(&head.wire)?; informational += 1;
    };
    output.write(&head.wire)?;
    observer.begin(head.metadata);
    let mut body_bytes = 0;
    match head.body {
        Body::None => (),
        Body::Fixed(size) => { input.copy(size, output, observer)?; body_bytes = size; }
        Body::Close => {
            while input.fill()? {
                let count = input.end - input.pos;
                if count > head.body_limit - body_bytes { return Err(ResponseError::TooLarge); }
                input.copy(count, output, observer)?; body_bytes += count;
            }
        }
        Body::Chunked => {
            let mut complete = false;
            for _ in 0..MAX_CHUNKS {
                let line = input.line(1024)?; let size = chunk_size(&line).map_err(|_| ResponseError::Chunk)?;
                if size > head.body_limit - body_bytes { return Err(ResponseError::TooLarge); }
                if size == 0 {
                    let lines = input.head()?; let mut seen = BTreeSet::new(); let mut ending = Vec::new();
                    for trailer in lines {
                        let (name, _) = field(&trailer)?;
                        if forbidden_trailer(&name) || !head.trailers.contains(&name) || !seen.insert(name) { return Err(ResponseError::Framing); }
                        ending.extend_from_slice(&trailer); ending.extend_from_slice(b"\r\n");
                    }
                    output.write(&line)?; output.write(b"\r\n")?; output.write(&ending)?; output.write(b"\r\n")?;
                    complete = true; break;
                }
                output.write(&line)?; output.write(b"\r\n")?; input.copy(size, output, observer)?;
                if input.byte()? != b'\r' || input.byte()? != b'\n' { return Err(ResponseError::Chunk); }
                output.write(b"\r\n")?; body_bytes += size;
            }
            if !complete { return Err(ResponseError::TooLarge); }
        }
    }
    output.flush()?;
    Ok(ResponseReport { status: head.status, body_bytes, written: output.written, informational })
}

/// Relay one bounded HTTP/1 response, closing the connection after use. The
/// caller must enforce absolute IO timeouts no later than `deadline` and discard
/// both streams on failure. Late failures may follow partial client writes;
/// `written` records accepted bytes, never provider/browser consumption.
/// This direction is not DLP inspection or retained conversation capture.
pub fn relay_response(reader: &mut impl Read, writer: &mut impl Write, response_to: ResponseTo, deadline: Instant) -> Result<ResponseReport, ResponseFailure> {
    relay_response_observed(reader, writer, response_to, deadline, &mut ())
}

/// Provisional body observation for an already authorized adapter. A successful
/// report proves accepted writes, not consumption by the client or persistence.
pub fn relay_response_observed(reader: &mut impl Read, writer: &mut impl Write, response_to: ResponseTo, deadline: Instant,
    observer: &mut dyn ResponseObserver) -> Result<ResponseReport, ResponseFailure> {
    let mut input = Input { reader, bytes: [0; 8192], pos: 0, end: 0, consumed: 0, deadline };
    let mut output = Output { writer, written: 0, deadline };
    let result = relay(&mut input, &mut output, response_to, observer).map_err(|kind| ResponseFailure { kind, written: output.written });
    if result.is_err() { observer.discard(); }
    result
}
