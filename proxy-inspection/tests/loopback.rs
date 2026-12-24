use milvago_proxy_core::{Context, Failure, Request, Scope};
use milvago_proxy_inspection::{dlp::*, inspect_json, Field, JsonRoute, Schema, Snapshot};
use std::{collections::BTreeMap, io::{self, Read, Write}, net::{Shutdown, TcpListener, TcpStream}, thread, time::{Duration, Instant}};

fn context() -> Context { Context::new([1;32], [2;32], [3;32], "uid:1000".into(), [4;32], [5;32], 7, 8).unwrap() }

struct DeadlineStream { stream: TcpStream, deadline: Instant }
impl DeadlineStream {
    fn remaining(&self) -> io::Result<Duration> {
        self.deadline.checked_duration_since(Instant::now()).filter(|left| !left.is_zero()).ok_or_else(|| io::ErrorKind::TimedOut.into())
    }
}
impl Read for DeadlineStream {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        self.stream.set_read_timeout(Some(self.remaining()?))?;
        self.stream.read(out)
    }
}
impl Write for DeadlineStream {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.stream.set_write_timeout(Some(self.remaining()?))?;
        self.stream.write(bytes)
    }
    fn flush(&mut self) -> io::Result<()> { self.stream.flush() }
}

fn packet(text: &str) -> Vec<u8> {
    let body = serde_json::to_vec(&serde_json::json!({"prompt":text})).unwrap();
    let mut wire = format!("POST /send HTTP/1.1\r\nHost: ai.example.invalid\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
    wire.extend_from_slice(&body); wire
}

// Run only in the isolated loopback namespace. These synthetic peers establish
// framing and write effects, not OS peer identity, TLS or browser qualification.
fn exchange(effect: Effect, confirmed: bool) -> (Result<usize, Failure>, Vec<u8>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let upstream_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let upstream = TcpStream::connect(upstream_listener.local_addr().unwrap()).unwrap();
    let (mut sink, _) = upstream_listener.accept().unwrap();
    sink.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let sink_task = thread::spawn(move || { let mut observed = Vec::new(); sink.read_to_end(&mut observed).unwrap(); observed });
    let proxy_task = thread::spawn(move || {
        let (incoming, _) = listener.accept().unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut incoming = DeadlineStream { stream: incoming, deadline };
        let mut upstream = DeadlineStream { stream: upstream, deadline };
        let scope = Scope::new(["ai.example.invalid".into()]).unwrap();
        let request = Request::read_from(&scope, "ai.example.invalid", &mut incoming, deadline).unwrap();
        let policy = Policy { schema_version: 1, domain: Domain::Endpoint, inspection: true, native_inspection: false, journal: false, detectors: vec![], rules: vec![Rule {
            application: None, id: "synthetic.rule".into(), revision: 1, name: "Synthetic rule".into(), mode: Mode::Active, priority: 1,
            condition: Expr::Contains { field: "prompt".into(), value: "restricted".into(), ignore_case: false, whole_word: false },
            scope: Expr::True, consequence: effect, review: false, message: "Synthetic confirmation".into(),
        }] };
        let snapshot = Snapshot::new(context(), policy, BTreeMap::from([("channel".into(), "browser".into()), ("tool".into(), "safari".into()), ("provider".into(), "synthetic".into())])).unwrap();
        let route = JsonRoute::new("synthetic".into(), "ai.example.invalid".into(), "POST".into(), "/send".into(), Schema::Object(vec![Field { name: "prompt".into(), required: true, schema: Schema::Text }])).unwrap();
        let pending = inspect_json(request, &snapshot, &route, deadline).unwrap().into_pending();
        let result = pending.decide(&context(), Instant::now(), confirmed).and_then(|mut permit| {
            upstream.deadline = permit.deadline();
            permit.forward(&context(), Instant::now(), &mut upstream)
        });
        upstream.stream.shutdown(Shutdown::Write).unwrap();
        result
    });
    client.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
    let wire = packet("restricted");
    for chunk in wire.chunks(3) { client.write_all(chunk).unwrap(); }
    client.shutdown(Shutdown::Write).unwrap();
    let result = proxy_task.join().unwrap();
    (result, sink_task.join().unwrap())
}

#[test]
fn a_blocked_tcp_transfer_writes_no_upstream_bytes() {
    let (result, upstream) = exchange(Effect::Block, true);
    assert_eq!(result, Err(Failure::Blocked)); assert!(upstream.is_empty());
}

#[test]
fn a_tcp_warning_has_no_effect_without_confirmation_and_sends_once_with_it() {
    let (result, upstream) = exchange(Effect::Warn, false);
    assert_eq!(result, Err(Failure::ConfirmationRequired)); assert!(upstream.is_empty());
    let (result, upstream) = exchange(Effect::Warn, true);
    assert_eq!(result, Ok(upstream.len())); assert_eq!(upstream, packet("restricted"));
}

#[test]
fn transformed_tcp_transfer_never_exposes_the_original_prompt() {
    let (result, upstream) = exchange(Effect::Replace { value: "restricted".into(), replacement: "safe".into(), ignore_case: false, whole_word: false }, false);
    assert_eq!(result, Ok(upstream.len())); assert_eq!(upstream, packet("safe"));
    assert!(!String::from_utf8(upstream).unwrap().contains("restricted"));
}
