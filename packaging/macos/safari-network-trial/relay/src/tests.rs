use super::*;
use std::{net::TcpListener, sync::Mutex, thread};

const HOST: &str = "ai.example.invalid";
struct Outcome { answers: String, received: Vec<String>, reports: Vec<String> }

// A real TLS client and a real TLS origin around the relay, on loopback.
fn exchange(offers: &[&[u8]], requests: &str, answers: &'static [&'static str]) -> Outcome {
    let (front, back) = (issue(HOST).unwrap(), issue(HOST).unwrap());
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin_at = origin.local_addr().unwrap();
    let config = tls::server(back.leaf_pem.as_bytes(), back.leaf_key_pem.as_bytes()).unwrap();
    let origin = thread::spawn(move || {
        let (stream, _) = origin.accept().unwrap();
        let mut stream = StreamOwned::new(ServerConnection::new(config).unwrap(), stream);
        let mut received = Vec::new();
        for answer in answers {
            let Ok(Some(head)) = Head::read(&mut stream) else { break };
            let body = head.body(Body::None).unwrap();
            let mut raw = Vec::new();
            copy_body(&mut stream, &mut raw, body).unwrap();
            received.push(format!("{}|{}", head.start, String::from_utf8(raw).unwrap()));
            stream.write_all(answer.as_bytes()).unwrap();
            stream.flush().unwrap();
        }
        received
    });
    let door = TcpListener::bind("127.0.0.1:0").unwrap();
    let door_at = door.local_addr().unwrap();
    let reports = Arc::new(Mutex::new(Vec::new()));
    let held = reports.clone();
    let (server, client) = (tls::server(front.leaf_pem.as_bytes(), front.leaf_key_pem.as_bytes()).unwrap(), tls::client(back.authority_pem.as_bytes()).unwrap());
    let relay = thread::spawn(move || {
        let (stream, _) = door.accept().unwrap();
        let decide = |prompt: &str| if prompt.contains("stop") { Verdict::Refuse } else if prompt.contains("secret") { Verdict::Replace(prompt.replace("secret", "[MASKED]")) } else { Verdict::Forward };
        let _ = serve(stream, || TcpStream::connect(origin_at), &Relay { host: HOST, server, client, decide: &decide, report: &|text| held.lock().unwrap().push(text) });
    });
    let mut config = (*tls::client(front.authority_pem.as_bytes()).unwrap()).clone();
    config.alpn_protocols = offers.iter().map(|name| name.to_vec()).collect();
    let session = ClientConnection::new(Arc::new(config), ServerName::try_from(HOST).unwrap()).unwrap();
    let mut stream = StreamOwned::new(session, TcpStream::connect(door_at).unwrap());
    stream.write_all(requests.as_bytes()).unwrap();
    stream.conn.send_close_notify();
    stream.flush().unwrap();
    let mut out = Vec::new();
    let _ = stream.read_to_end(&mut out);
    drop(stream);
    relay.join().unwrap();
    // A refused first request never reaches the origin: unblock its accept.
    let _ = TcpStream::connect(origin_at);
    let received = origin.join().unwrap();
    let reports = reports.lock().unwrap().clone();
    Outcome { answers: String::from_utf8_lossy(&out).into_owned(), received, reports }
}
fn post(path: &str, extra: &str, body: &str) -> String {
    format!("POST {path} HTTP/1.1\r\nHost: {HOST}\r\n{extra}Content-Length: {}\r\n\r\n{body}", body.len())
}
const SEND: &str = "/api/organizations/11111111-1111-4111-8111-111111111111/chat_conversations/22222222-2222-4222-8222-222222222222/completion";
const OK: &str = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";

#[test]
fn a_browser_offering_http2_falls_back_and_its_prompt_is_masked() {
    let page = format!("GET /new?q=private HTTP/1.1\r\nHost: {HOST}\r\nCookie: a=synthetic\r\n\r\n");
    let seen = exchange(&[b"h2", b"http/1.1"], &(page + &post(SEND, "", r#"{"prompt":"my secret","model":"m"}"#)), &[OK, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n"]);
    assert_eq!(seen.received.len(), 2);
    assert!(seen.received[1].contains(r#""prompt":"my [MASKED]""#));
    assert!(!seen.received[1].contains("secret"));
    assert!(seen.answers.contains("3\r\nabc\r\n0\r\n\r\n"));
    let reports = seen.reports.join("\n");
    assert!(reports.contains("offers=h2,http/1.1") && reports.contains("protocol=http/1.1") && reports.contains("prompt=masked"));
    for private in ["my ", "private", "synthetic", "11111111"] { assert!(!reports.contains(private), "{private} was reported"); }
}
#[test]
fn a_refused_or_unreadable_prompt_never_reaches_the_origin() {
    for (extra, body) in [("", r#"{"prompt":"stop"}"#), ("", r#"{"prompt":{"image":"synthetic"}}"#), ("", "not json"), ("", "\u{1}\u{2}"),
        ("Content-Encoding: gzip\r\n", r#"{"prompt":"hidden"}"#), ("Transfer-Encoding: chunked\r\n", r#"{"prompt":"twice framed"}"#),
        ("Host: other.example.invalid\r\n", r#"{"prompt":"x"}"#)] {
        let seen = exchange(&[b"http/1.1"], &post(SEND, extra, body), &[OK]);
        assert!(seen.received.is_empty(), "{extra:?} {body:?}");
        assert!(!seen.answers.contains("200 OK"));
    }
}
#[test]
fn route_spelling_does_not_step_around_the_inspection() {
    for path in [format!("{SEND}/"), format!("{SEND}?x=1"), SEND.replace("completion", "Completion"), SEND.replace("completion", "retry_completion")] {
        let seen = exchange(&[], &post(&path, "", r#"{"prompt":"stop"}"#), &[OK]);
        assert!(seen.received.is_empty(), "{path}");
    }
}
#[test]
fn upgrades_and_foreign_hosts_are_refused() {
    for request in [format!("GET /ws HTTP/1.1\r\nHost: {HOST}\r\nUpgrade: websocket\r\n\r\n"), "GET / HTTP/1.1\r\nHost: other.example.invalid\r\n\r\n".into(), "GET / HTTP/1.0\r\n\r\n".into()] {
        assert!(exchange(&[], &request, &[OK]).received.is_empty());
    }
}
#[test]
fn route_reports_hold_no_identifier() {
    assert_eq!(template(&format!("{SEND}?token=x")), "/api/organizations/:id/chat_conversations/:id/completion");
}
