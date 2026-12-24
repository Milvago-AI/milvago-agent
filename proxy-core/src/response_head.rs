//! Response syntax only. Status semantics, framing, hop fields, privacy and
//! authenticated delivery remain the adapter's responsibility.
use std::fmt;

pub const MAX_RESPONSE_HEAD_BYTES: usize = 32 * 1024;
pub const MAX_RESPONSE_HEAD_FIELDS: usize = 100;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResponseHeadError {
    TooLarge, Incomplete, TrailingBytes, LineEndings, Version, StatusLine,
    Reason, HeaderName, HeaderValue, TooManyFields, OutputNotEmpty,
}
impl fmt::Display for ResponseHeadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TooLarge => "response_head_limit", Self::Incomplete => "response_head_incomplete",
            Self::TrailingBytes => "response_head_suffix", Self::LineEndings => "response_head_line_endings",
            Self::Version => "response_head_version", Self::StatusLine => "response_head_status",
            Self::Reason => "response_head_reason", Self::HeaderName => "response_head_name",
            Self::HeaderValue => "response_head_value", Self::TooManyFields => "response_head_fields",
            Self::OutputNotEmpty => "response_head_output",
        })
    }
}
impl std::error::Error for ResponseHeadError {}

fn value_byte(byte: u8) -> bool { byte == b'\t' || byte >= 0x20 && byte != 0x7f }
fn ows(bytes: &[u8]) -> &[u8] {
    let start = bytes.iter().position(|byte| !matches!(byte, b' ' | b'\t')).unwrap_or(bytes.len());
    let end = bytes.iter().rposition(|byte| !matches!(byte, b' ' | b'\t')).map_or(start, |index| index + 1);
    &bytes[start..end]
}
pub(crate) fn field(line: &[u8]) -> Result<(&str, &[u8]), ResponseHeadError> {
    let colon = line.iter().position(|byte| *byte == b':').ok_or(ResponseHeadError::HeaderName)?;
    let (name, value) = (&line[..colon], &line[colon + 1..]);
    if !crate::http1::token(name) { return Err(ResponseHeadError::HeaderName); }
    if !value.iter().copied().all(value_byte) { return Err(ResponseHeadError::HeaderValue); }
    Ok((std::str::from_utf8(name).map_err(|_| ResponseHeadError::HeaderName)?, value))
}
fn status_line(first: &[u8]) -> Result<(u8, u16, &[u8]), ResponseHeadError> {
    if first.len() < 13 || first[8] != b' ' || first[12] != b' '
        || !first[9..12].iter().all(u8::is_ascii_digit) { return Err(ResponseHeadError::StatusLine); }
    let version = match &first[..8] { b"HTTP/1.0" => 0, b"HTTP/1.1" => 1, _ => return Err(ResponseHeadError::Version) };
    if !first[13..].iter().copied().all(value_byte) { return Err(ResponseHeadError::Reason); }
    let status = u16::from(first[9] - b'0') * 100 + u16::from(first[10] - b'0') * 10 + u16::from(first[11] - b'0');
    Ok((version, status, &first[13..]))
}
fn line<'a>(remaining: &mut &'a [u8]) -> Option<&'a [u8]> {
    if remaining.is_empty() { return None; }
    let bytes = *remaining;
    match bytes.windows(2).position(|part| part == b"\r\n") {
        Some(end) => { *remaining = &bytes[end + 2..]; Some(&bytes[..end]) }
        None => { *remaining = &[]; Some(bytes) }
    }
}

/// Borrowed status/field syntax with order, case, repetitions and raw bytes.
/// No Debug or serialization may expose cookies, authentication or reason text.
pub struct ResponseHead<'a> {
    version: u8,
    status: u16,
    reason: &'a [u8],
    fields: Vec<(&'a str, &'a [u8])>,
}
impl<'a> ResponseHead<'a> {
    fn from_parts(first: &'a [u8], lines: impl IntoIterator<Item = &'a [u8]>) -> Result<Self, ResponseHeadError> {
        let mut total = first.len().checked_add(4).filter(|size| *size <= MAX_RESPONSE_HEAD_BYTES).ok_or(ResponseHeadError::TooLarge)?;
        let (version, status, reason) = status_line(first)?;
        let mut fields = Vec::new();
        for bytes in lines {
            if fields.len() == MAX_RESPONSE_HEAD_FIELDS { return Err(ResponseHeadError::TooManyFields); }
            total = total.checked_add(bytes.len()).and_then(|size| size.checked_add(2))
                .filter(|size| *size <= MAX_RESPONSE_HEAD_BYTES).ok_or(ResponseHeadError::TooLarge)?;
            fields.push(field(bytes)?);
        }
        Ok(Self { version, status, reason, fields })
    }
    pub(crate) fn from_lines(lines: &'a [Vec<u8>]) -> Result<Self, ResponseHeadError> {
        Self::from_parts(lines.first().ok_or(ResponseHeadError::Incomplete)?, lines.iter().skip(1).map(Vec::as_slice))
    }
    /// Parse exactly one complete HTTP/1.0/1.1 head, without following body or
    /// pipeline bytes. Three-digit status syntax is not a supported-status claim.
    pub fn parse(wire: &'a [u8]) -> Result<Self, ResponseHeadError> {
        if wire.len() > MAX_RESPONSE_HEAD_BYTES { return Err(ResponseHeadError::TooLarge); }
        let end = wire.windows(4).position(|part| part == b"\r\n\r\n").ok_or(ResponseHeadError::Incomplete)?;
        if end + 4 != wire.len() { return Err(ResponseHeadError::TrailingBytes); }
        if wire.iter().enumerate().any(|(index, byte)| {
            *byte == b'\n' && (index == 0 || wire[index - 1] != b'\r')
                || *byte == b'\r' && wire.get(index + 1) != Some(&b'\n')
        }) { return Err(ResponseHeadError::LineEndings); }
        let mut rest = &wire[..end]; let first = line(&mut rest).ok_or(ResponseHeadError::Incomplete)?;
        Self::from_parts(first, std::iter::from_fn(|| line(&mut rest)))
    }
    pub fn version(&self) -> u8 { self.version }
    pub fn status(&self) -> u16 { self.status }
    pub fn reason(&self) -> &'a [u8] { self.reason }
    pub fn field_count(&self) -> usize { self.fields.len() }
    pub fn raw_headers(&self) -> impl Iterator<Item = (&'a str, &'a [u8])> + '_ { self.fields.iter().copied() }
    pub fn headers(&self) -> impl Iterator<Item = (&'a str, &'a [u8])> + '_ {
        self.fields.iter().map(|(name, value)| (*name, ows(value)))
    }
}

/// Encode syntax into an EMPTY caller-owned buffer, unchanged on validation
/// failure. Every field is captured once as bounded borrowed metadata before any
/// output mutation. Values, order and repetitions are preserved; `: ` is added.
/// No IO, framing authorization, hop filtering or secure erasure is performed.
pub fn encode_response_head<'a>(version: u8, status: u16, reason: &[u8], headers: impl IntoIterator<Item = (&'a str, &'a [u8])>, output: &mut Vec<u8>) -> Result<(), ResponseHeadError> {
    if !output.is_empty() { return Err(ResponseHeadError::OutputNotEmpty); }
    if version > 1 { return Err(ResponseHeadError::Version); }
    if status > 999 { return Err(ResponseHeadError::StatusLine); }
    let mut total = 17usize.checked_add(reason.len()).filter(|size| *size <= MAX_RESPONSE_HEAD_BYTES).ok_or(ResponseHeadError::TooLarge)?;
    if !reason.iter().copied().all(value_byte) { return Err(ResponseHeadError::Reason); }
    let mut fields = Vec::new();
    for (name, value) in headers {
        if fields.len() == MAX_RESPONSE_HEAD_FIELDS { return Err(ResponseHeadError::TooManyFields); }
        total = total.checked_add(name.len()).and_then(|size| size.checked_add(value.len())).and_then(|size| size.checked_add(4))
            .filter(|size| *size <= MAX_RESPONSE_HEAD_BYTES).ok_or(ResponseHeadError::TooLarge)?;
        if !crate::http1::token(name.as_bytes()) { return Err(ResponseHeadError::HeaderName); }
        if !value.iter().copied().all(value_byte) { return Err(ResponseHeadError::HeaderValue); }
        fields.push((name, value));
    }
    output.reserve_exact(total);
    output.extend_from_slice(if version == 0 { b"HTTP/1.0 " } else { b"HTTP/1.1 " });
    output.extend_from_slice(&[b'0' + (status / 100) as u8, b'0' + (status / 10 % 10) as u8, b'0' + (status % 10) as u8, b' ']);
    output.extend_from_slice(reason); output.extend_from_slice(b"\r\n");
    for (name, value) in fields {
        output.extend_from_slice(name.as_bytes()); output.extend_from_slice(b": "); output.extend_from_slice(value); output.extend_from_slice(b"\r\n");
    }
    output.extend_from_slice(b"\r\n");
    Ok(())
}
