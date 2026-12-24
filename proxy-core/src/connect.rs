use crate::Scope;
use std::collections::BTreeSet;

pub const MAX_CONNECT_HEAD_BYTES: usize = 4096;
pub const MAX_CONNECT_PARSE_BYTES: usize = 8192;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectError {
    TooLarge,
    Incomplete,
    StartLine,
    Authority,
    OutOfScope,
    Header,
    DuplicateHeader,
    Unsupported,
    TrailingBytes,
}

/// A borrowed, syntactically checked CONNECT head. This is not a catalogue
/// admission, authenticated peer, route, tunnel permit or DLP custody. Generic
/// header values remain opaque bytes and never supply application authority.
pub struct ConnectHead<'a> {
    host: &'a str,
    headers: Vec<(&'a str, &'a [u8])>,
}

fn line<'a>(remaining: &mut &'a [u8]) -> Option<&'a [u8]> {
    let bytes = *remaining;
    if bytes.is_empty() { return None; }
    match bytes.windows(2).position(|v| v == b"\r\n") {
        Some(end) => { *remaining = &bytes[end + 2..]; Some(&bytes[..end]) }
        None => { *remaining = &[]; Some(bytes) }
    }
}

fn ows(value: &[u8]) -> &[u8] {
    let start = value.iter().position(|v| !matches!(v, b' ' | b'\t')).unwrap_or(value.len());
    let end = value.iter().rposition(|v| !matches!(v, b' ' | b'\t')).map_or(start, |i| i + 1);
    &value[start..end]
}

impl<'a> ConnectHead<'a> {
    /// Parse exactly one complete head, with no payload/trailing bytes. Up to
    /// 32 fields and 8KiB are accepted. Unknown fields (including repetitions)
    /// are syntax only, never instructions to authenticate or forward them.
    pub fn parse(wire: &'a [u8]) -> Result<Self, ConnectError> {
        if wire.len() > MAX_CONNECT_PARSE_BYTES { return Err(ConnectError::TooLarge); }
        let end = wire.windows(4).position(|v| v == b"\r\n\r\n").ok_or(ConnectError::Incomplete)?;
        if end + 4 != wire.len() { return Err(ConnectError::TrailingBytes); }
        let mut remaining = &wire[..end];
        let first = std::str::from_utf8(line(&mut remaining).ok_or(ConnectError::StartLine)?).map_err(|_| ConnectError::StartLine)?;
        let mut parts = first.split(' ');
        if parts.next() != Some("CONNECT") { return Err(ConnectError::StartLine); }
        let authority = parts.next().ok_or(ConnectError::StartLine)?;
        if parts.next() != Some("HTTP/1.1") || parts.next().is_some() { return Err(ConnectError::StartLine); }
        let host = authority.strip_suffix(":443").ok_or(ConnectError::Authority)?;
        if !crate::http1::dns_name(host) { return Err(ConnectError::Authority); }
        let mut headers = Vec::new();
        let mut has_host = false;
        while let Some(bytes) = line(&mut remaining) {
            if headers.len() == 32 || bytes.starts_with(b" ") || bytes.starts_with(b"\t") { return Err(ConnectError::Header); }
            let colon = bytes.iter().position(|v| *v == b':').ok_or(ConnectError::Header)?;
            let (name, value) = (&bytes[..colon], &bytes[colon + 1..]);
            if !crate::http1::token(name) || !value.iter().all(|v| *v == b'\t' || *v >= 0x20 && *v != 0x7f) { return Err(ConnectError::Header); }
            let name = std::str::from_utf8(name).map_err(|_| ConnectError::Header)?;
            if name.eq_ignore_ascii_case("content-length") || name.eq_ignore_ascii_case("transfer-encoding") || name.eq_ignore_ascii_case("upgrade") { return Err(ConnectError::Unsupported); }
            if name.eq_ignore_ascii_case("host") {
                if has_host { return Err(ConnectError::DuplicateHeader); }
                if ows(value) != authority.as_bytes() { return Err(ConnectError::Authority); }
                has_host = true;
            }
            headers.push((name, value));
        }
        if !has_host { return Err(ConnectError::Authority); }
        Ok(Self { host, headers })
    }

    pub fn host(&self) -> &str { self.host }
    pub fn port(&self) -> u16 { 443 }
}

/// An outer HTTP CONNECT request, not an authenticated peer or a tunnel permit.
/// Debug must never disclose proxy credentials. Header credentials are untrusted
/// hints; an adapter still needs verified OS identity and current authorization.
pub struct ConnectRequest {
    host: String,
    proxy_authorization: Option<String>,
}

impl ConnectRequest {
    pub fn parse(scope: &Scope, wire: &[u8]) -> Result<Self, ConnectError> {
        if wire.len() > MAX_CONNECT_HEAD_BYTES { return Err(ConnectError::TooLarge); }
        let head = ConnectHead::parse(wire)?;
        if !scope.contains(head.host) { return Err(ConnectError::OutOfScope); }
        let mut seen = BTreeSet::new();
        let mut proxy_authorization = None;
        for (name, value) in head.headers {
            if !value.iter().all(|v| (0x20..=0x7e).contains(v)) { return Err(ConnectError::Header); }
            let name = name.to_ascii_lowercase();
            if !seen.insert(name.clone()) { return Err(ConnectError::DuplicateHeader); }
            let value = std::str::from_utf8(value).map_err(|_| ConnectError::Header)?;
            let value = value.trim_matches(' ');
            match name.as_str() {
                "host" => (),
                "proxy-authorization" if !value.is_empty() && value.len() <= 512 => proxy_authorization = Some(value.to_owned()),
                "user-agent" if !value.is_empty() && value.len() <= 512 => (),
                "proxy-connection" | "connection" if value.eq_ignore_ascii_case("keep-alive") || value.eq_ignore_ascii_case("close") => (),
                _ => return Err(ConnectError::Unsupported),
            }
        }
        Ok(Self { host: head.host.to_owned(), proxy_authorization })
    }

    pub fn host(&self) -> &str { &self.host }
    pub fn port(&self) -> u16 { 443 }
    pub fn proxy_authorization(&self) -> Option<&str> { self.proxy_authorization.as_deref() }
}
