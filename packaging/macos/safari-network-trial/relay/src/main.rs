//! `issue <dir>` writes the trial certificates; `run <dir> <roots.pem>` serves them.
use milvago_safari_network_trial::{Relay, Verdict, issue, serve, tls};
use std::{fs, io::Write, net::{TcpListener, TcpStream, ToSocketAddrs}, path::Path, sync::{Arc, atomic::{AtomicUsize, Ordering}}, time::Duration};

const HOST: &str = "claude.ai";
const PORT: u16 = 47443;
const CONNECTIONS: usize = 64;

// Markers, not real rules: the trial proves a prompt can be rewritten or stopped here.
fn decide(prompt: &str) -> Verdict {
    if prompt.contains("MILVAGO-BLOCK") { return Verdict::Refuse; }
    if prompt.contains("MILVAGO-MASK") { return Verdict::Replace(prompt.replace("MILVAGO-MASK", "[MASKED]")); }
    Verdict::Forward
}
fn private(path: &Path, text: &str) -> std::io::Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)?.write_all(text.as_bytes())
}
fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["issue", dir] => {
            let dir = Path::new(dir);
            let made = issue(HOST)?;
            private(&dir.join("trial-ca.pem"), &made.authority_pem)?;
            private(&dir.join("leaf.pem"), &made.leaf_pem)?;
            private(&dir.join("leaf-key.pem"), &made.leaf_key_pem)?;
            Ok(())
        }
        ["run", dir, roots] => {
            let dir = Path::new(dir);
            let server = tls::server(&fs::read(dir.join("leaf.pem"))?, &fs::read(dir.join("leaf-key.pem"))?)?;
            let client = tls::client(&fs::read(roots)?)?;
            let listener = TcpListener::bind(("127.0.0.1", PORT))?;
            let active = Arc::new(AtomicUsize::new(0));
            println!("listening on 127.0.0.1:{PORT} for {HOST}");
            for (number, stream) in listener.incoming().enumerate() {
                let stream = stream?;
                if active.fetch_add(1, Ordering::AcqRel) >= CONNECTIONS { active.fetch_sub(1, Ordering::AcqRel); continue; }
                let (server, client, active) = (server.clone(), client.clone(), active.clone());
                std::thread::spawn(move || {
                    let report = |text: String| println!("[{number}] {text}");
                    let limit = Some(Duration::from_secs(180));
                    let result = stream.set_read_timeout(limit).and_then(|()| stream.set_write_timeout(limit)).and_then(|()| serve(stream, || {
                        let address = (HOST, 443).to_socket_addrs()?.next().ok_or(std::io::ErrorKind::NotFound)?;
                        let upstream = TcpStream::connect_timeout(&address, Duration::from_secs(10))?;
                        upstream.set_read_timeout(limit)?;
                        upstream.set_write_timeout(limit)?;
                        Ok(upstream)
                    }, &Relay { host: HOST, server, client, decide: &decide, report: &report }));
                    if let Err(error) = result { report(format!("closed: {error}")); }
                    active.fetch_sub(1, Ordering::AcqRel);
                });
            }
            Ok(())
        }
        _ => Err("usage: issue <dir> | run <dir> <roots.pem>".into()),
    }
}
