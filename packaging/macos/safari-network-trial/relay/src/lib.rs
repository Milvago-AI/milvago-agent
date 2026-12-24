//! One HTTPS connection of Safari, opened, read and forwarded. Trial only: it answers
//! whether this traffic can be inspected at all and is linked into no product binary.
//! Reports name routes and shapes, never a header, a cookie, a prompt or an answer.
use rustls::{ClientConfig, ClientConnection, ServerConfig, ServerConnection, StreamOwned, pki_types::ServerName, server::Acceptor};
use std::{io::{self, Read, Write}, net::TcpStream, sync::Arc};

pub mod tls;

const HEAD_LIMIT: usize = 64 * 1024;
const PROMPT_LIMIT: u64 = 1024 * 1024;

pub enum Verdict { Forward, Replace(String), Refuse }
pub struct Relay<'a> {
    pub host: &'a str,
    pub server: Arc<ServerConfig>,
    pub client: Arc<ClientConfig>,
    pub decide: &'a dyn Fn(&str) -> Verdict,
    pub report: &'a dyn Fn(String),
}

fn bad(reason: &str) -> io::Error { io::Error::new(io::ErrorKind::InvalidData, reason) }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Body { None, Length(u64), Chunked, Close }
struct Head { start: String, fields: Vec<(String, String)> }
impl Head {
    // Byte by byte over a buffered TLS session: nothing after the head may be consumed.
    fn read(stream: &mut impl Read) -> io::Result<Option<Self>> {
        let mut raw = Vec::new();
        let mut byte = [0];
        while !raw.ends_with(b"\r\n\r\n") {
            if stream.read(&mut byte)? == 0 {
                return if raw.is_empty() { Ok(None) } else { Err(bad("truncated head")) };
            }
            raw.push(byte[0]);
            if raw.len() > HEAD_LIMIT { return Err(bad("head too large")); }
        }
        let text = String::from_utf8(raw).map_err(|_| bad("head encoding"))?;
        let mut lines = text[..text.len() - 4].split("\r\n");
        let start = lines.next().unwrap_or("").to_owned();
        let mut fields = Vec::new();
        for line in lines {
            let (name, value) = line.split_once(':').ok_or_else(|| bad("field"))?;
            // A folded or padded name is read differently by different servers.
            if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)) || value.contains(['\r', '\n', '\0']) {
                return Err(bad("field name"));
            }
            fields.push((name.to_owned(), value.trim().to_owned()));
        }
        Ok(Some(Self { start, fields }))
    }
    fn one(&self, name: &str) -> io::Result<Option<&str>> {
        let mut found = self.fields.iter().filter(|(key, _)| key.eq_ignore_ascii_case(name));
        let first = found.next().map(|(_, value)| value.as_str());
        if found.next().is_some() { return Err(bad("repeated framing field")); }
        Ok(first)
    }
    fn body(&self, absent: Body) -> io::Result<Body> {
        match (self.one("transfer-encoding")?, self.one("content-length")?) {
            (Some(_), Some(_)) => Err(bad("ambiguous framing")),
            (Some(value), None) if value.eq_ignore_ascii_case("chunked") => Ok(Body::Chunked),
            (Some(_), None) => Err(bad("transfer coding")),
            (None, Some(value)) if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) =>
                Ok(Body::Length(value.parse().map_err(|_| bad("length"))?)),
            (None, Some(_)) => Err(bad("length")),
            (None, None) => Ok(absent),
        }
    }
    fn closes(&self) -> bool {
        self.fields.iter().any(|(name, value)| name.eq_ignore_ascii_case("connection") && value.to_ascii_lowercase().contains("close"))
    }
    fn set_length(&mut self, length: usize) {
        self.fields.retain(|(name, _)| !name.eq_ignore_ascii_case("content-length") && !name.eq_ignore_ascii_case("transfer-encoding"));
        self.fields.push(("Content-Length".into(), length.to_string()));
    }
    fn write(&self, out: &mut impl Write) -> io::Result<()> {
        let mut raw = format!("{}\r\n", self.start);
        for (name, value) in &self.fields { raw.push_str(&format!("{name}: {value}\r\n")); }
        raw.push_str("\r\n");
        out.write_all(raw.as_bytes())
    }
}

fn line(stream: &mut impl Read) -> io::Result<String> {
    let (mut raw, mut byte) = (Vec::new(), [0]);
    while !raw.ends_with(b"\r\n") {
        stream.read_exact(&mut byte)?;
        raw.push(byte[0]);
        if raw.len() > 1024 { return Err(bad("chunk line")); }
    }
    raw.truncate(raw.len() - 2);
    String::from_utf8(raw).map_err(|_| bad("chunk line"))
}
fn chunk_size(text: &str) -> io::Result<u64> {
    let digits = text.split(';').next().unwrap_or("").trim_end();
    if digits.is_empty() || digits.len() > 15 || !digits.bytes().all(|b| b.is_ascii_hexdigit()) { return Err(bad("chunk size")); }
    u64::from_str_radix(digits, 16).map_err(|_| bad("chunk size"))
}
// Flushed as it arrives: an answer is streamed over minutes.
fn copy_exact(from: &mut impl Read, to: &mut impl Write, mut left: u64) -> io::Result<()> {
    let mut buffer = [0; 16 * 1024];
    while left > 0 {
        let wanted = buffer.len().min(usize::try_from(left).unwrap_or(usize::MAX));
        let read = from.read(&mut buffer[..wanted])?;
        if read == 0 { return Err(bad("truncated body")); }
        to.write_all(&buffer[..read])?;
        to.flush()?;
        left -= read as u64;
    }
    Ok(())
}
fn copy_body(from: &mut impl Read, to: &mut impl Write, body: Body) -> io::Result<()> {
    match body {
        Body::None => Ok(()),
        Body::Length(length) => copy_exact(from, to, length),
        Body::Chunked => loop {
            let size_line = line(from)?;
            let size = chunk_size(&size_line)?;
            to.write_all(format!("{size_line}\r\n").as_bytes())?;
            if size == 0 {
                loop { let trailer = line(from)?; to.write_all(format!("{trailer}\r\n").as_bytes())?; if trailer.is_empty() { return to.flush(); } }
            }
            copy_exact(from, to, size)?;
            if !line(from)?.is_empty() { return Err(bad("chunk end")); }
            to.write_all(b"\r\n")?;
        },
        Body::Close => {
            let mut buffer = [0; 16 * 1024];
            loop {
                let read = match from.read(&mut buffer) { Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => 0, other => other? };
                if read == 0 { return Ok(()); }
                to.write_all(&buffer[..read])?;
                to.flush()?;
            }
        }
    }
}
fn read_body(from: &mut impl Read, body: Body) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    match body {
        Body::Length(length) if length <= PROMPT_LIMIT => copy_exact(from, &mut out, length)?,
        Body::Chunked => loop {
            let size = chunk_size(&line(from)?)?;
            if size == 0 { while !line(from)?.is_empty() {} break; }
            if out.len() as u64 + size > PROMPT_LIMIT { return Err(bad("prompt too large")); }
            copy_exact(from, &mut out, size)?;
            if !line(from)?.is_empty() { return Err(bad("chunk end")); }
        },
        _ => return Err(bad("prompt body")),
    }
    Ok(out)
}

/// The route without its identifiers or its query.
pub fn template(target: &str) -> String {
    let path = target.split(['?', '#']).next().unwrap_or("");
    path.split('/').map(|part| if part.len() > 24 || part.bytes().any(|b| b.is_ascii_digit()) { ":id" } else { part })
        .collect::<Vec<_>>().join("/")
}
fn carries_prompt(method: &str, target: &str) -> bool {
    let path = target.split(['?', '#']).next().unwrap_or("").trim_end_matches('/').to_ascii_lowercase();
    !matches!(method, "GET" | "HEAD" | "OPTIONS") && path.contains("/chat_conversations/") && path.ends_with("completion")
}

fn refuse(stream: &mut impl Write, status: &str) -> io::Result<()> {
    write!(stream, "HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")?;
    stream.flush()
}

/// Serves requests in turn until either side closes. An error closes both sides:
/// nothing is ever forwarded after a request this code did not understand.
pub fn serve(client: TcpStream, upstream: impl FnOnce() -> io::Result<TcpStream>, relay: &Relay) -> io::Result<()> {
    let mut client = client;
    let mut acceptor = Acceptor::default();
    let accepted = loop {
        if acceptor.read_tls(&mut client)? == 0 { return Err(bad("no client hello")); }
        if let Some(accepted) = acceptor.accept().map_err(|_| bad("client hello"))? { break accepted; }
    };
    let hello = accepted.client_hello();
    let offered = hello.alpn().map(|list| list.map(|name| String::from_utf8_lossy(name).into_owned()).collect::<Vec<_>>().join(",")).unwrap_or_default();
    (relay.report)(format!("client offers={offered}"));
    if hello.server_name() != Some(relay.host) { return Err(bad("another server name")); }
    let mut session: ServerConnection = accepted.into_connection(relay.server.clone()).map_err(|_| bad("handshake"))?;
    while session.is_handshaking() {
        // A certificate the browser distrusts fails here.
        if let Err(error) = session.complete_io(&mut client) { (relay.report)("client handshake=failed".into()); return Err(error); }
    }
    let chosen = session.alpn_protocol().map(|name| String::from_utf8_lossy(name).into_owned()).unwrap_or_else(|| "none".into());
    (relay.report)(format!("client handshake=ok protocol={chosen}"));
    let mut client = StreamOwned::new(session, client);

    let name = ServerName::try_from(relay.host.to_owned()).map_err(|_| bad("host"))?;
    let session = ClientConnection::new(relay.client.clone(), name).map_err(|_| bad("upstream"))?;
    let mut upstream = StreamOwned::new(session, upstream()?);

    while let Some(mut head) = Head::read(&mut client)? {
        let parts = head.start.split(' ').map(str::to_owned).collect::<Vec<_>>();
        let [method, target, version] = parts.as_slice() else { return Err(bad("request line")); };
        if version != "HTTP/1.1" || !target.starts_with('/') { return Err(bad("request line")); }
        let route = template(target);
        if !head.one("host")?.is_some_and(|host| host.eq_ignore_ascii_case(relay.host)) {
            return refuse(&mut client, "421 Misdirected Request");
        }
        if head.one("upgrade")?.is_some() {
            (relay.report)(format!("request {method} {route} upgrade=refused"));
            return refuse(&mut client, "501 Not Implemented");
        }
        let body = head.body(Body::None)?;
        if carries_prompt(method, target) {
            let encoded = head.one("content-encoding")?.is_some_and(|value| !value.eq_ignore_ascii_case("identity"));
            let mut value = if encoded { None } else {
                serde_json::from_slice::<serde_json::Value>(&read_body(&mut client, body)?).ok().filter(|value| value["prompt"].is_string())
            };
            let verdict = value.as_ref().map(|value| (relay.decide)(value["prompt"].as_str().unwrap_or("")));
            let label = match &verdict { None => "unreadable", Some(Verdict::Forward) => "forwarded", Some(Verdict::Replace(_)) => "masked", Some(Verdict::Refuse) => "refused" };
            (relay.report)(format!("request {method} {route} prompt={label}"));
            let (Some(value), Some(verdict)) = (value.as_mut(), verdict) else { return refuse(&mut client, "403 Forbidden"); };
            match verdict {
                Verdict::Refuse => return refuse(&mut client, "403 Forbidden"),
                Verdict::Replace(text) => value["prompt"] = text.into(),
                Verdict::Forward => {}
            }
            // Always the body that was read, never the bytes received: one meaning only.
            let raw = serde_json::to_vec(value)?;
            head.set_length(raw.len());
            head.write(&mut upstream)?;
            upstream.write_all(&raw)?;
        } else {
            (relay.report)(format!("request {method} {route}"));
            head.write(&mut upstream)?;
            copy_body(&mut client, &mut upstream, body)?;
        }
        upstream.flush()?;
        loop {
            let answer = Head::read(&mut upstream)?.ok_or_else(|| bad("no answer"))?;
            let code = answer.start.strip_prefix("HTTP/1.1 ").and_then(|rest| rest.get(..3)).and_then(|code| code.parse::<u16>().ok()).ok_or_else(|| bad("status line"))?;
            if code == 101 { return Err(bad("unexpected upgrade")); }
            answer.write(&mut client)?;
            client.flush()?;
            if code < 200 { continue; }
            let body = if method == "HEAD" || matches!(code, 204 | 304) { Body::None } else { answer.body(Body::Close)? };
            copy_body(&mut upstream, &mut client, body)?;
            if body == Body::Close || answer.closes() || head.closes() {
                client.conn.send_close_notify();
                return client.flush();
            }
            break;
        }
    }
    Ok(())
}

/// A certificate authority good for one host and seven days. Its key is dropped here:
/// what is trusted on the test Mac can never sign another certificate.
pub struct Issued { pub authority_pem: String, pub leaf_pem: String, pub leaf_key_pem: String }
pub fn issue(host: &str) -> Result<Issued, rcgen::Error> {
    use rcgen::*;
    let (from, to) = (time::OffsetDateTime::now_utc() - time::Duration::hours(1), time::OffsetDateTime::now_utc() + time::Duration::days(7));
    let mut root = CertificateParams::new(Vec::new())?;
    root.distinguished_name.push(DnType::CommonName, "Milvago Safari network trial");
    root.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    root.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    root.name_constraints = Some(NameConstraints { permitted_subtrees: vec![GeneralSubtree::DnsName(host.into())], excluded_subtrees: Vec::new() });
    (root.not_before, root.not_after) = (from, to);
    let root_key = KeyPair::generate()?;
    let authority_pem = root.self_signed(&root_key)?.pem();
    let mut leaf = CertificateParams::new(vec![host.to_owned()])?;
    leaf.distinguished_name.push(DnType::CommonName, host);
    leaf.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    leaf.use_authority_key_identifier_extension = true;
    (leaf.not_before, leaf.not_after) = (from, to);
    let leaf_key = KeyPair::generate()?;
    let leaf_pem = leaf.signed_by(&leaf_key, &Issuer::new(root, root_key))?.pem();
    Ok(Issued { authority_pem, leaf_pem, leaf_key_pem: leaf_key.serialize_pem() })
}

#[cfg(test)]
mod tests;
