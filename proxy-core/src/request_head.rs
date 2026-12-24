//! Bounded HTTP/1.x syntax only. Adapters still own target form, Host, framing,
//! body limits, catalogue admission and authenticated transmission custody.

pub const MAX_REQUEST_HEAD_BYTES: usize = 32 * 1024;
pub const MAX_REQUEST_HEAD_FIELDS: usize = 100;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequestHeadError {
    TooLarge,
    Incomplete,
    TrailingBytes,
    LineEndings,
    StartLine,
    Method,
    Target,
    Version,
    HeaderName,
    HeaderValue,
    TooManyFields,
}

/// Borrowed, uninterpreted header syntax, never a request or permission. No
/// Debug/serialization may accidentally expose cookies or credentials. Field
/// repetitions, original order/case and raw value bytes are retained.
pub struct RequestHead<'a> {
    method: &'a str,
    target: &'a str,
    version: u8,
    leading_empty_line: bool,
    fields: Vec<(&'a str, &'a [u8])>,
}

fn line<'a>(remaining: &mut &'a [u8]) -> Option<&'a [u8]> {
    let bytes = *remaining;
    if bytes.is_empty() { return None; }
    match bytes.windows(2).position(|part| part == b"\r\n") {
        Some(end) => { *remaining = &bytes[end + 2..]; Some(&bytes[..end]) }
        None => { *remaining = &[]; Some(bytes) }
    }
}

fn ows(bytes: &[u8]) -> &[u8] {
    let start = bytes.iter().position(|byte| !matches!(byte, b' ' | b'\t')).unwrap_or(bytes.len());
    let end = bytes.iter().rposition(|byte| !matches!(byte, b' ' | b'\t')).map_or(start, |index| index + 1);
    &bytes[start..end]
}

impl<'a> RequestHead<'a> {
    /// Parse exactly one complete header section, with no following body or
    /// pipeline bytes. One leading CRLF is exposed explicitly; the adapter must
    /// decide whether its own protocol profile permits it. HTTP/1.0 syntax is
    /// reported as version 0, never silently upgraded to HTTP/1.1.
    pub fn parse(wire: &'a [u8]) -> Result<Self, RequestHeadError> {
        if wire.len() > MAX_REQUEST_HEAD_BYTES { return Err(RequestHeadError::TooLarge); }
        let end = wire.windows(4).position(|part| part == b"\r\n\r\n").ok_or(RequestHeadError::Incomplete)?;
        if end + 4 != wire.len() { return Err(RequestHeadError::TrailingBytes); }
        if wire.iter().enumerate().any(|(index, byte)| {
            (*byte == b'\n' && (index == 0 || wire[index - 1] != b'\r'))
                || (*byte == b'\r' && wire.get(index + 1) != Some(&b'\n'))
        }) { return Err(RequestHeadError::LineEndings); }
        let leading_empty_line = wire.starts_with(b"\r\n");
        let mut remaining = &wire[..end];
        if leading_empty_line { remaining = remaining.get(2..).ok_or(RequestHeadError::Incomplete)?; }
        let first = line(&mut remaining).ok_or(RequestHeadError::Incomplete)?;
        let mut parts = first.split(|byte| *byte == b' ');
        let method = parts.next().ok_or(RequestHeadError::StartLine)?;
        let target = parts.next().ok_or(RequestHeadError::StartLine)?;
        let version = parts.next().ok_or(RequestHeadError::StartLine)?;
        if parts.next().is_some() { return Err(RequestHeadError::StartLine); }
        if !crate::http1::token(method) { return Err(RequestHeadError::Method); }
        if target.is_empty() || target.iter().any(|byte| *byte <= 0x20 || *byte == 0x7f) { return Err(RequestHeadError::Target); }
        let method = std::str::from_utf8(method).map_err(|_| RequestHeadError::Method)?;
        let target = std::str::from_utf8(target).map_err(|_| RequestHeadError::Target)?;
        let version = match version {
            b"HTTP/1.0" => 0,
            b"HTTP/1.1" => 1,
            _ => return Err(RequestHeadError::Version),
        };
        let mut fields = Vec::new();
        while let Some(bytes) = line(&mut remaining) {
            if fields.len() == MAX_REQUEST_HEAD_FIELDS { return Err(RequestHeadError::TooManyFields); }
            let colon = bytes.iter().position(|byte| *byte == b':').ok_or(RequestHeadError::HeaderName)?;
            let (name, value) = (&bytes[..colon], &bytes[colon + 1..]);
            if !crate::http1::token(name) { return Err(RequestHeadError::HeaderName); }
            if !value.iter().all(|byte| *byte == b'\t' || *byte >= 0x20 && *byte != 0x7f) { return Err(RequestHeadError::HeaderValue); }
            let name = std::str::from_utf8(name).map_err(|_| RequestHeadError::HeaderName)?;
            fields.push((name, value));
        }
        Ok(Self { method, target, version, leading_empty_line, fields })
    }

    pub fn method(&self) -> &'a str { self.method }
    pub fn target(&self) -> &'a str { self.target }
    pub fn version(&self) -> u8 { self.version }
    pub fn leading_empty_line(&self) -> bool { self.leading_empty_line }
    pub fn field_count(&self) -> usize { self.fields.len() }

    /// Use this view when a stricter adapter must reject raw HTAB/obs-text even
    /// at field boundaries. Trimming first would weaken that adapter's profile.
    pub fn raw_headers(&self) -> impl Iterator<Item = (&'a str, &'a [u8])> + '_ {
        self.fields.iter().copied()
    }

    /// Field values without surrounding SP/HTAB, as required by generic HTTP
    /// field extraction. This does not interpret any framing or control field.
    pub fn headers(&self) -> impl Iterator<Item = (&'a str, &'a [u8])> + '_ {
        self.fields.iter().map(|(name, value)| (*name, ows(value)))
    }
}
