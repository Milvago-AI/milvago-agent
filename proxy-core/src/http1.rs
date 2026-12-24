use std::collections::BTreeSet;
use std::{io::{ErrorKind, Read}, time::Instant};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_INGRESS: AtomicU64 = AtomicU64::new(1);
/// An opaque in-process ingress identity, never a serialized bearer credential.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Ingress(u64);

pub const MAX_HEAD_BYTES: usize = 16 * 1024;
pub const MAX_BODY_BYTES: usize = 256 * 1024;
const MAX_HEADERS: usize = 100;
const MAX_HOSTS: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Scope,
    TooLarge,
    Incomplete,
    StartLine,
    Target,
    Header,
    DuplicateHeader,
    Host,
    OutOfScope,
    UnsupportedFraming,
    BodyLength,
    Transformation,
    Ingress,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadFailure {
    Protocol(Error),
    Expired,
    Io(ErrorKind),
}

/// Exact DNS names from an authenticated, edition-filtered catalogue.
/// This is not an IP-address admission or a DNS-rebinding defence.
pub struct Scope {
    hosts: BTreeSet<String>,
}

impl Scope {
    pub fn new(hosts: impl IntoIterator<Item = String>) -> Result<Self, Error> {
        let mut result = BTreeSet::new();
        for host in hosts {
            if result.len() == MAX_HOSTS || !dns_name(&host) || !result.insert(host) {
                return Err(Error::Scope);
            }
        }
        if result.is_empty() {
            return Err(Error::Scope);
        }
        Ok(Self { hosts: result })
    }

    pub fn contains(&self, host: &str) -> bool { self.hosts.contains(host) }
}

pub(crate) fn dns_name(host: &str) -> bool {
    let last = host.rsplit('.').next().unwrap_or_default();
    // URL implementations can interpret legacy numeric hosts as IP addresses.
    // A signed DNS scope must not silently admit those alternate spellings.
    let numeric_last = last.bytes().all(|byte| byte.is_ascii_digit())
        || last.strip_prefix("0x").is_some_and(|digits| digits.bytes().all(|byte| byte.is_ascii_hexdigit()));
    !host.is_empty()
        && host.len() <= 253
        && host.split('.').count() >= 2
        && host.parse::<std::net::IpAddr>().is_err()
        && !numeric_last
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        })
}

pub(crate) fn token(bytes: &[u8]) -> bool {
    !bytes.is_empty()
        && bytes.iter().all(|c| c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(c))
}

/// Immutable bytes that will be inspected and subsequently offered to the writer.
/// Debug output must never accidentally include prompts, cookies or API keys.
pub struct Request {
    pub(crate) wire: Vec<u8>,
    body_offset: usize,
    host: String,
    method: String,
    target: String,
    ingress: Option<Ingress>,
}

impl Request {
    /// Parse exactly one origin-form request inside an already identified TLS
    /// destination. CONNECT and absolute-form requests need a separate outer codec.
    pub fn parse(scope: &Scope, tls_host: &str, wire: Vec<u8>) -> Result<Self, Error> {
        Self::parse_inner(scope, tls_host, wire, true).map(|(request, _)| request)
    }

    fn parse_inner(scope: &Scope, tls_host: &str, wire: Vec<u8>, complete: bool) -> Result<(Self, usize), Error> {
        if wire.len() > MAX_HEAD_BYTES + MAX_BODY_BYTES {
            return Err(Error::TooLarge);
        }
        if !dns_name(tls_host) {
            return Err(Error::Host);
        }
        if !scope.hosts.contains(tls_host) {
            return Err(Error::OutOfScope);
        }
        let end = wire.windows(4).take(MAX_HEAD_BYTES).position(|v| v == b"\r\n\r\n")
            .ok_or(if wire.len() >= MAX_HEAD_BYTES { Error::TooLarge } else { Error::Incomplete })?;
        let body_offset = end + 4;
        if body_offset > MAX_HEAD_BYTES {
            return Err(Error::TooLarge);
        }
        let head = crate::RequestHead::parse(&wire[..body_offset]).map_err(|error| match error {
            crate::RequestHeadError::TooLarge => Error::TooLarge,
            crate::RequestHeadError::Incomplete => Error::Incomplete,
            crate::RequestHeadError::StartLine | crate::RequestHeadError::Method | crate::RequestHeadError::Version => Error::StartLine,
            crate::RequestHeadError::Target => Error::Target,
            _ => Error::Header,
        })?;
        if head.leading_empty_line() || head.version() != 1
            || !matches!(head.method(), "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS")
        {
            return Err(Error::StartLine);
        }
        let (method, target) = (head.method().to_owned(), head.target().to_owned());
        if !valid_target(&target) {
            return Err(Error::Target);
        }
        let mut seen = BTreeSet::new();
        let mut host = None;
        let mut length = None;
        if head.field_count() > MAX_HEADERS { return Err(Error::Header); }
        for (name, raw_value) in head.raw_headers() {
            if !raw_value.iter().all(|c| (0x20..=0x7e).contains(c)) {
                return Err(Error::Header);
            }
            let value = std::str::from_utf8(raw_value).map_err(|_| Error::Header)?;
            let name = name.to_ascii_lowercase();
            if !seen.insert(name.clone()) {
                return Err(Error::DuplicateHeader);
            }
            let value = value.trim_matches(' ');
            match name.as_str() {
                "host" => {
                    // No userinfo, suffix, port, alternate spelling or fronting.
                    if value != tls_host { return Err(Error::Host); }
                    host = Some(value.to_owned());
                }
                "content-length" => {
                    if value.is_empty() || value.len() > 6
                        || value.len() > 1 && value.starts_with('0')
                        || !value.bytes().all(|c| c.is_ascii_digit())
                    {
                        return Err(Error::BodyLength);
                    }
                    let parsed = value.parse::<usize>().map_err(|_| Error::BodyLength)?;
                    if parsed > MAX_BODY_BYTES { return Err(Error::TooLarge); }
                    length = Some(parsed);
                }
                // Never turn an unsupported tunnel or HTTP framing into an allow.
                "transfer-encoding" | "trailer" | "upgrade" | "expect"
                    | "proxy-authorization" | "proxy-connection" => return Err(Error::UnsupportedFraming),
                "connection" if !matches!(value, "close" | "keep-alive") => return Err(Error::UnsupportedFraming),
                _ => (),
            }
        }
        drop(head);
        let host = host.ok_or(Error::Host)?;
        let body_length = wire.len() - body_offset;
        let expected = length.unwrap_or(0);
        if (if complete { body_length != expected } else { body_length > expected })
            || matches!(method.as_str(), "GET" | "HEAD") && expected != 0
        {
            return Err(Error::BodyLength);
        }
        Ok((Self { wire, body_offset, host, method, target, ingress: None }, expected))
    }

    /// Assemble one bounded frame before inspection. Set the reader's absolute IO
    /// deadline no later than `deadline`; a blocking Read cannot be interrupted here.
    /// The adapter must close/discard this client stream after this single transfer;
    /// unread pipelined bytes never acquire authority for another transfer.
    pub fn read_from(scope: &Scope, tls_host: &str, reader: &mut impl Read, deadline: Instant) -> Result<Self, ReadFailure> {
        let mut wire = Vec::new();
        let mut chunk = [0u8; 4096];
        let mut interruptions = 0;
        let mut search = 0;
        loop {
            if wire[search..].windows(4).any(|part| part == b"\r\n\r\n") { break; }
            search = wire.len().saturating_sub(3);
            let available = MAX_HEAD_BYTES - wire.len();
            if available == 0 { return Err(ReadFailure::Protocol(Error::TooLarge)); }
            let count = bounded_read(reader, &mut chunk[..available.min(4096)], deadline, &mut interruptions)?;
            if count == 0 { return Err(ReadFailure::Protocol(Error::Incomplete)); }
            wire.extend_from_slice(&chunk[..count]);
        }
        let (mut request, expected) = Self::parse_inner(scope, tls_host, wire, false).map_err(ReadFailure::Protocol)?;
        let total = request.body_offset + expected;
        let received = request.wire.len();
        request.wire.resize(total, 0);
        let mut guarded = DeadlineReader { reader, deadline, expired: false };
        crate::read_fixed_body(&mut guarded, &mut request.wire[received..]).map_err(|error| match error {
            crate::FixedBodyError::TooLarge => ReadFailure::Protocol(Error::TooLarge),
            crate::FixedBodyError::Incomplete => ReadFailure::Protocol(Error::Incomplete),
            crate::FixedBodyError::Io(kind) if guarded.expired || kind == ErrorKind::Interrupted => ReadFailure::Expired,
            crate::FixedBodyError::Io(kind) => ReadFailure::Io(kind),
        })?;
        if Instant::now() >= deadline { return Err(ReadFailure::Expired); }
        Ok(request)
    }

    pub fn body(&self) -> &[u8] { &self.wire[self.body_offset..] }
    pub fn host(&self) -> &str { &self.host }
    pub fn method(&self) -> &str { &self.method }
    pub fn target(&self) -> &str { &self.target }
    pub fn wire_len(&self) -> usize { self.wire.len() }

    /// Called once by the receiving transport. The opaque identity follows
    /// custody and body rebuilding, so replies cannot be swapped across clients.
    pub fn bind_ingress(mut self) -> Result<(Self, Ingress), Error> {
        if self.ingress.is_some() { return Err(Error::Ingress); }
        let id = NEXT_INGRESS.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |value| value.checked_add(1)).map_err(|_| Error::Ingress)?;
        let ingress = Ingress(id); self.ingress = Some(ingress); Ok((self, ingress))
    }
    pub fn ingress(&self) -> Option<Ingress> { self.ingress }

    /// Rebuild framing without silently discarding integrity or encoding fields.
    /// The resulting request has no approval: inspect it before creating custody.
    pub fn replace_body(&self, body: Vec<u8>) -> Result<Self, Error> {
        if body.len() > MAX_BODY_BYTES { return Err(Error::TooLarge); }
        for name in ["content-encoding", "content-range", "content-md5", "digest",
            "content-digest", "repr-digest", "signature", "signature-input"] {
            if self.header(name).is_some() { return Err(Error::Transformation); }
        }
        let head = std::str::from_utf8(&self.wire[..self.body_offset - 4]).map_err(|_| Error::Header)?;
        let mut wire = Vec::new();
        for (index, line) in head.split("\r\n").enumerate() {
            if index != 0 && line.split_once(':').is_some_and(|(key, _)| key.eq_ignore_ascii_case("content-length")) { continue; }
            wire.extend_from_slice(line.as_bytes());
            wire.extend_from_slice(b"\r\n");
        }
        wire.extend_from_slice(format!("Content-Length: {}\r\n\r\n", body.len()).as_bytes());
        wire.extend_from_slice(&body);
        let scope = Scope::new([self.host.clone()])?;
        let mut rebuilt = Self::parse(&scope, &self.host, wire)?;
        rebuilt.ingress = self.ingress;
        Ok(rebuilt)
    }

    /// Header values are available to the trusted route decoder, but remain
    /// untrusted input and must never supply OS or document identity.
    pub fn headers(&self)->impl Iterator<Item=(&str,&str)> {
        let head=std::str::from_utf8(&self.wire[..self.body_offset-4]).unwrap_or("");
        head.split("\r\n").skip(1).filter_map(|line|line.split_once(':')).map(|(key,value)|(key,value.trim_matches(' ')))
    }
    pub fn header(&self, name: &str) -> Option<&str> {
        let head = std::str::from_utf8(&self.wire[..self.body_offset - 4]).ok()?;
        head.split("\r\n").skip(1).filter_map(|line| line.split_once(':'))
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.trim_matches(' '))
    }
}

struct DeadlineReader<'a, R> { reader: &'a mut R, deadline: Instant, expired: bool }
impl<R: Read> Read for DeadlineReader<'_, R> {
    fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
        if Instant::now() >= self.deadline { self.expired = true; return Err(ErrorKind::TimedOut.into()); }
        self.reader.read(output)
    }
}

fn bounded_read(reader: &mut impl Read, buffer: &mut [u8], deadline: Instant, interruptions: &mut usize) -> Result<usize, ReadFailure> {
    loop {
        if Instant::now() >= deadline || *interruptions == 1024 { return Err(ReadFailure::Expired); }
        match reader.read(buffer) {
            Ok(count) if count <= buffer.len() => { *interruptions = 0; return Ok(count); }
            Ok(_) => return Err(ReadFailure::Io(ErrorKind::InvalidData)),
            Err(error) if error.kind() == ErrorKind::Interrupted => *interruptions += 1,
            Err(error) => return Err(ReadFailure::Io(error.kind())),
        }
    }
}

fn valid_target(target: &str) -> bool {
    if !target.starts_with('/') || target.starts_with("//") || target.len() > 8192 {
        return false;
    }
    let bytes = target.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let byte = bytes[i];
        if !(0x21..=0x7e).contains(&byte) || matches!(byte, b'#' | b'\\') {
            return false;
        }
        if byte == b'%' {
            if i + 2 >= bytes.len() || !bytes[i+1].is_ascii_hexdigit() || !bytes[i+2].is_ascii_hexdigit() {
                return false;
            }
            i += 2;
        }
        i += 1;
    }
    true
}
