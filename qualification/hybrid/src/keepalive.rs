//! Test two HTTP requests on exactly one local TLS connection. No redirects,
//! retries, proxy, disk credentials, or responses containing application data.
use super::{Result, agent_channel, fixture};
use rustls::{ClientConnection, StreamOwned, pki_types::PrivatePkcs8KeyDer};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::time::Duration;

pub(super) fn run() -> Result<()> {
    let port: u16 = std::env::args().nth(2).ok_or("missing port")?.parse()?;
    if port < 1024 {
        return Err("invalid ephemeral port".into());
    }
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let anchor = fixture()?.into();
    let config = match std::env::args().nth(3).as_deref() {
        Some("enroll") => agent_channel::enrollment(provider, anchor)?,
        Some("live") => agent_channel::operational(
            provider,
            anchor,
            agent_channel::DeviceIdentity {
                certificate: fixture()?.into(),
                key: PrivatePkcs8KeyDer::from(fixture()?).into(),
            },
        )?,
        _ => return Err("invalid test listener".into()),
    };
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let connect = || -> Result<_> {
        let client = ClientConnection::new(std::sync::Arc::new(config.clone()), addr.ip().into())?;
        let limit = Duration::from_secs(5);
        let socket = TcpStream::connect_timeout(&addr, limit)?;
        socket.set_read_timeout(Some(limit))?;
        socket.set_write_timeout(Some(limit))?;
        Ok(BufReader::new(StreamOwned::new(client, socket)))
    };
    let mut stream = connect()?;
    let request = format!("GET /v5/profile HTTP/1.1\r\nHost: {addr}\r\n\r\n");
    for _ in 0..2 {
        stream.get_mut().write_all(request.as_bytes())?;
        stream.get_mut().flush()?;
        let mut response = (&mut stream).take(8192);
        let mut line = String::new();
        response.read_line(&mut line)?;
        let status = match line.as_str() {
            "HTTP/1.1 204 No Content\r\n" => 204,
            "HTTP/1.1 503 Service Unavailable\r\n" => 503,
            _ => return Err("unexpected response".into()),
        };
        let mut close = false;
        let mut private = false;
        loop {
            line.clear();
            if response.read_line(&mut line)? == 0 || !line.ends_with("\r\n") {
                return Err("invalid response headers".into());
            }
            if line == "\r\n" {
                break;
            }
            close |= line.eq_ignore_ascii_case("Connection: close\r\n");
            private |= line.eq_ignore_ascii_case("Cache-Control: no-store\r\n");
        }
        println!("{status} {close} {private}");
    }
    if stream.read(&mut [0])? != 0 {
        return Err("unexpected response body".into());
    }
    // A TLS 1.3 server may send its rejection after the client Finished.
    // Wait for that alert without sending another application request.
    let mut fresh = connect()?;
    fresh.read_exact(&mut [0])?;
    Err("fresh connection not rejected".into())
}
