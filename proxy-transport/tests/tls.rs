use milvago_proxy_core::{Authority, Context, Decision, Failure, Pending, Request, RoutePolicy, Scope};
use milvago_proxy_inspection::{dlp::*, inspect_json, Field, JsonRoute, Schema, Snapshot};
use milvago_proxy_transport::{Error, Incoming, InboundIdentity, JsonAdmission, JsonSession, SessionBudget, SessionError, IoDeadline, Upstream, UpstreamTrust};
use rcgen::{BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName}};
use std::{collections::BTreeMap, io::{Read, Write}, net::{TcpListener, TcpStream}, sync::Arc, thread, time::{Duration, Instant, SystemTime}};

const HOST: &str = "ai.example.invalid";
const OTHER: &str = "other.example.invalid";

struct Identity { root: CertificateDer<'static>, leaf: CertificateDer<'static>, key: Vec<u8> }
impl Identity {
    fn new(host: &str) -> Self {
        let mut root = CertificateParams::default();
        root.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        root.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let root_key = KeyPair::generate().unwrap();
        let root_cert = root.self_signed(&root_key).unwrap();
        let issuer = Issuer::new(root, root_key);
        let key = KeyPair::generate().unwrap();
        let mut leaf = CertificateParams::new(vec![host.into()]).unwrap();
        leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        leaf.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        let leaf = leaf.signed_by(&key, &issuer).unwrap();
        Self { root: root_cert.der().clone(), leaf: leaf.der().clone(), key: key.serialize_der() }
    }
    fn key(&self) -> PrivateKeyDer<'static> { PrivatePkcs8KeyDer::from(self.key.clone()).into() }
    fn inbound(&self) -> InboundIdentity { InboundIdentity::new(&scope(), HOST.into(), vec![self.leaf.clone()], self.key()).unwrap() }
    fn client(&self, alpn: &[&[u8]], sni: bool) -> Arc<ClientConfig> {
        let mut roots = RootCertStore::empty(); roots.add(self.root.clone()).unwrap();
        let mut config = ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions().unwrap().with_root_certificates(roots).with_no_client_auth();
        config.alpn_protocols = alpn.iter().map(|name| name.to_vec()).collect(); config.enable_sni = sni;
        Arc::new(config)
    }
    fn server(&self) -> Arc<ServerConfig> {
        let mut config = ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions().unwrap().with_no_client_auth()
            .with_single_cert(vec![self.leaf.clone()], self.key()).unwrap();
        config.alpn_protocols = vec![b"http/1.1".to_vec()]; Arc::new(config)
    }
}
fn scope() -> Scope { Scope::new([HOST.into(), OTHER.into()]).unwrap() }
fn deadline() -> Instant { Instant::now() + Duration::from_secs(5) }
fn context() -> Context { Context::new([1;32], [2;32], [3;32], "uid:1000".into(), [4;32], [5;32], 7, 8).unwrap() }
fn packet(host: &str, text: &str) -> Vec<u8> {
    let body = serde_json::to_vec(&serde_json::json!({"prompt":text})).unwrap();
    let mut wire = format!("POST /send HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
    wire.extend_from_slice(&body); wire
}
fn raw_client(stream: TcpStream, config: Arc<ClientConfig>, name: &str) -> StreamOwned<ClientConnection, TcpStream> {
    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap(); stream.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
    StreamOwned::new(ClientConnection::new(config, ServerName::try_from(name.to_string()).unwrap()).unwrap(), stream)
}
fn inbound_case(name: &str, sni: bool, alpn: &[&[u8]], host_header: &str) -> Result<Vec<u8>, Error> {
    let identity = Identity::new(HOST);
    let incoming_identity = identity.inbound();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let mut client = raw_client(peer, identity.client(alpn, sni), name);
    let (stream, _) = listener.accept().unwrap();
    let worker = thread::spawn(move || {
        let mut incoming = Incoming::accept(stream, &incoming_identity, deadline())?;
        let request = incoming.read_request(&scope())?;
        assert_eq!(incoming.read_request(&scope()).err(), Some(Error::AlreadyRead));
        Ok(request.body().to_vec())
    });
    for part in packet(host_header, "synthetic prompt").chunks(3) { if client.write_all(part).is_err() { break; } }
    let _ = client.flush(); drop(client);
    worker.join().unwrap()
}

#[test]
fn incoming_tls_reads_one_fragmented_request_and_closes_on_second_attempt() {
    assert_eq!(inbound_case(HOST, true, &[b"http/1.1"], HOST).unwrap(), br#"{"prompt":"synthetic prompt"}"#);
}
#[test]
fn incoming_tls_accepts_legacy_http1_without_alpn() { assert!(inbound_case(HOST, true, &[], HOST).is_ok()); }
#[test]
fn incoming_tls_refuses_wrong_or_missing_sni() {
    assert_eq!(inbound_case(OTHER, true, &[b"http/1.1"], HOST), Err(Error::Handshake));
    assert_eq!(inbound_case(HOST, false, &[b"http/1.1"], HOST), Err(Error::Handshake));
}
#[test]
fn incoming_tls_refuses_unqualified_http2_and_host_confusion() {
    assert_eq!(inbound_case(HOST, true, &[b"h2"], HOST), Err(Error::Handshake));
    assert!(matches!(inbound_case(HOST, true, &[b"http/1.1"], OTHER), Err(Error::Request(_))));
}

fn upstream_server(identity: &Identity) -> (TcpStream, thread::JoinHandle<Vec<u8>>) {
    observed_upstream(identity, |_| {})
}

fn observed_upstream(identity: &Identity, report: impl Fn(usize) + Send + 'static) -> (TcpStream, thread::JoinHandle<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let config = identity.server();
    let worker = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap(); stream.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut tls = StreamOwned::new(ServerConnection::new(config).unwrap(), stream);
        let mut received = Vec::new();
        let mut chunk = [0; 4096];
        loop {
            match tls.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    received.extend_from_slice(&chunk[..n]);
                    report(received.len());
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        received
    });
    (peer, worker)
}

#[test]
fn upstream_tls_decoded_anchors_keep_chain_name_verification_and_bounds() {
    assert!(matches!(UpstreamTrust::from_trust_anchors(vec![]), Err(Error::Configuration)));
    let identity = Identity::new(HOST);
    let mut roots = RootCertStore::empty(); roots.add(identity.root.clone()).unwrap();
    assert!(matches!(UpstreamTrust::from_trust_anchors(vec![roots.roots[0].clone(); 257]), Err(Error::Configuration)));
    for valid in [true, false] {
        let selected = if valid { identity.root.clone() } else { Identity::new(HOST).root };
        let mut roots = RootCertStore::empty(); roots.add(selected).unwrap();
        let trust = UpstreamTrust::from_trust_anchors(roots.roots).unwrap();
        let (peer, worker) = upstream_server(&identity);
        let result = Upstream::establish(&scope(), HOST.into(), peer, &trust, deadline());
        assert_eq!(result.is_ok(), valid); drop(result); let _ = worker.join().unwrap();
    }
    let other = Identity::new(OTHER); let mut roots = RootCertStore::empty(); roots.add(other.root.clone()).unwrap();
    let trust = UpstreamTrust::from_trust_anchors(roots.roots).unwrap(); let (peer, worker) = upstream_server(&other);
    assert!(Upstream::establish(&scope(), HOST.into(), peer, &trust, deadline()).is_err()); let _ = worker.join().unwrap();
}
#[test]
fn upstream_tls_requires_a_trusted_chain_and_matching_certificate_name() {
    for wrong_name in [false, true] {
        let identity = Identity::new(if wrong_name { OTHER } else { HOST });
        let roots = if wrong_name { identity.root.clone() } else { Identity::new(HOST).root };
        let trust = UpstreamTrust::new(vec![roots]).unwrap();
        let (peer, worker) = upstream_server(&identity);
        assert!(matches!(Upstream::establish(&scope(), HOST.into(), peer, &trust, deadline()), Err(Error::Handshake)));
        assert!(worker.join().unwrap().is_empty());
    }
}

#[test]
fn upstream_tls_consumes_cross_host_custody_without_sending_plaintext() {
    let identity = Identity::new(HOST); let trust = UpstreamTrust::new(vec![identity.root.clone()]).unwrap();
    let (peer, worker) = upstream_server(&identity);
    let upstream = Upstream::establish(&scope(), HOST.into(), peer, &trust, deadline()).unwrap();
    let request = Request::parse(&scope(), OTHER, packet(OTHER, "restricted")).unwrap();
    let permit = Pending::inspect(request, context(), deadline(), |_| Ok(Decision::Allow)).unwrap().decide(&context(), Instant::now(), false).unwrap();
    assert!(matches!(upstream.forward(permit, &context()), Err(Error::HostMismatch)));
    assert!(worker.join().unwrap().is_empty());
}

fn exchange(effect: Effect, confirmed: bool, changed_context: bool) -> (Result<usize, Error>, Vec<u8>) {
    let authority = Authority::new().unwrap(); let lease = authority.publish(context(), deadline()).unwrap();
    let client_identity = Identity::new(HOST);
    let incoming_identity = client_identity.inbound();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let mut client = raw_client(peer, client_identity.client(&[b"http/1.1"], true), HOST);
    let sender = thread::spawn(move || { client.write_all(&packet(HOST, "restricted")).unwrap(); client.flush().unwrap(); });
    let (peer, _) = listener.accept().unwrap();
    let mut incoming = Incoming::accept(peer, &incoming_identity, deadline()).unwrap();
    let request = incoming.read_request(&scope()).unwrap(); sender.join().unwrap();
    let policy = Policy { schema_version: 1, domain: Domain::Endpoint, inspection: true, native_inspection: false, journal: false,
        detectors: vec![], rules: vec![Rule { application: None, id: "synthetic.rule".into(), revision: 1, name: "Synthetic rule".into(),
            mode: Mode::Active, priority: 1, condition: Expr::Contains { field: "prompt".into(), value: "restricted".into(), ignore_case: false, whole_word: false },
            scope: Expr::True, consequence: effect, review: false, message: "Synthetic confirmation".into() }] };
    let snapshot = Snapshot::new(lease.context().clone(), policy, BTreeMap::from([("channel".into(), "browser".into()), ("tool".into(), "safari".into()), ("provider".into(), "synthetic".into())])).unwrap();
    let route = JsonRoute::new("synthetic".into(), HOST.into(), "POST".into(), "/send".into(), Schema::Object(vec![Field { name: "prompt".into(), required: true, schema: Schema::Text }])).unwrap();
    let pending = inspect_json(request, &snapshot, &route, deadline()).unwrap().into_pending();
    let identity = Identity::new(HOST); let trust = UpstreamTrust::new(vec![identity.root.clone()]).unwrap();
    let (progress, received) = std::sync::mpsc::channel();
    let (peer, worker) = observed_upstream(&identity, move |n| { let _ = progress.send(n); });
    let upstream = Upstream::establish(&scope(), HOST.into(), peer, &trust, deadline()).unwrap();
    if changed_context { authority.publish(Context::new([1;32], [9;32], [3;32], "uid:1000".into(), [4;32], [5;32], 7, 8).unwrap(), deadline()).unwrap(); }
    let result = pending.decide(lease.context(), Instant::now(), confirmed).map_err(Error::Forward)
        .and_then(|permit| upstream.forward_authorized(permit, &authority)).map(|sent| {
            // A successful write can still be in flight when Windows shuts down the socket.
            // Keep the connection alive until the peer has observed the complete frame.
            let expected = sent.request_bytes_written();
            let until = deadline();
            while received.recv_timeout(until.saturating_duration_since(Instant::now())).unwrap() < expected {}
            expected
        });
    (result, worker.join().unwrap())
}

#[test]
fn tls_dlp_block_sends_zero_upstream_application_bytes() {
    let (result, wire) = exchange(Effect::Block, true, false); assert_eq!(result, Err(Error::Forward(Failure::Blocked))); assert!(wire.is_empty());
}
#[test]
fn tls_dlp_confirmation_is_required_and_forwards_the_exact_frame() {
    let (result, wire) = exchange(Effect::Warn, false, false); assert_eq!(result, Err(Error::Forward(Failure::ConfirmationRequired))); assert!(wire.is_empty());
    let (result, wire) = exchange(Effect::Warn, true, false); assert_eq!(result, Ok(wire.len())); assert_eq!(wire, packet(HOST, "restricted"));
}
#[test]
fn tls_dlp_transform_never_sends_the_original_prompt() {
    let (result, wire) = exchange(Effect::Replace { value: "restricted".into(), replacement: "safe".into(), ignore_case: false, whole_word: false }, false, false);
    assert_eq!(result, Ok(wire.len())); assert_eq!(wire, packet(HOST, "safe")); assert!(!String::from_utf8(wire).unwrap().contains("restricted"));
}
#[test]
fn tls_dlp_policy_change_before_final_write_sends_zero_plaintext() {
    let (result, wire) = exchange(Effect::Warn, true, true); assert_eq!(result, Err(Error::Forward(Failure::ContextChanged))); assert!(wire.is_empty());
}
#[test]
fn tls_configuration_refuses_unscoped_identity_and_empty_roots() {
    let identity = Identity::new(HOST);
    assert!(matches!(InboundIdentity::new(&scope(), "unscoped.example.invalid".into(), vec![identity.leaf.clone()], identity.key()), Err(Error::Scope)));
    assert!(matches!(UpstreamTrust::new(vec![]), Err(Error::Configuration)));
    assert!(matches!(UpstreamTrust::new(vec![CertificateDer::from(vec![0;16])]), Err(Error::Configuration)));
}
#[test]
fn tls_expired_or_unbounded_deadline_is_rejected_before_handshake() {
    let identity = Identity::new(HOST).inbound();
    for deadline in [Instant::now(), Instant::now() + Duration::from_secs(60)] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let _peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (stream, _) = listener.accept().unwrap();
        assert!(matches!(Incoming::accept(stream, &identity, deadline), Err(Error::Deadline)));
    }
}

#[test]
fn silent_tls_peers_cannot_extend_the_handshake_deadline() {
    let identity = Identity::new(HOST);
    let inbound_identity = identity.inbound();
    let trust = UpstreamTrust::new(vec![identity.root.clone()]).unwrap();
    for inbound in [true, false] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        let started = Instant::now();
        let until = started + Duration::from_millis(75);
        if inbound {
            assert!(matches!(Incoming::accept(server, &inbound_identity, until), Err(Error::Handshake)));
        } else {
            assert!(matches!(Upstream::establish(&scope(), HOST.into(), peer, &trust, until), Err(Error::Handshake)));
        }
        assert!(started.elapsed() < Duration::from_secs(2));
    }
}

#[test]
fn oversized_certificate_handshake_is_refused_without_application_bytes() {
    let identity = Identity::new(HOST);
    let trust = UpstreamTrust::new(vec![identity.root.clone()]).unwrap();
    let mut config = ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions().unwrap().with_no_client_auth()
        .with_single_cert(vec![identity.leaf.clone(); 1024], identity.key()).unwrap();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let worker = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(2))).unwrap(); stream.set_write_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut tls = StreamOwned::new(ServerConnection::new(Arc::new(config)).unwrap(), stream);
        let mut bytes = Vec::new(); let _ = tls.read_to_end(&mut bytes); bytes
    });
    assert!(matches!(Upstream::establish(&scope(), HOST.into(), peer, &trust, deadline()), Err(Error::Handshake)));
    assert!(worker.join().unwrap().is_empty());
}

#[test]
fn a_substituted_socket_is_refused_before_sending_any_tls_bytes() {
    let identity = Identity::new(HOST); let trust = UpstreamTrust::new(vec![identity.root.clone()]).unwrap();
    let route = RoutePolicy::new(&scope(), HOST.into(), context(), []).unwrap().resolve(["8.8.8.8".parse().unwrap()], deadline()).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap(); let peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (mut sink, _) = listener.accept().unwrap(); sink.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    assert!(matches!(Upstream::establish_on_resolved_socket(route, peer, &trust, deadline()), Err(Error::Destination)));
    let mut observed = Vec::new(); sink.read_to_end(&mut observed).unwrap(); assert!(observed.is_empty());
}

fn receiving_client(wire: Vec<u8>) -> (Incoming, Request, thread::JoinHandle<Vec<u8>>) {
    let identity = Identity::new(HOST); let inbound = identity.inbound();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let mut client = raw_client(peer, identity.client(&[b"http/1.1"], true), HOST);
    let worker = thread::spawn(move || {
        client.write_all(&wire).unwrap(); client.flush().unwrap();
        let mut output = Vec::new(); let _ = client.read_to_end(&mut output); output
    });
    let (peer, _) = listener.accept().unwrap();
    let mut incoming = Incoming::accept(peer, &inbound, deadline()).unwrap();
    let request = incoming.read_request(&scope()).unwrap(); (incoming, request, worker)
}
fn responding_server(identity: &Identity, response: Vec<u8>, delay: Duration) -> (TcpStream, thread::JoinHandle<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap(); let peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let config = identity.server();
    let worker = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap(); stream.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut tls = StreamOwned::new(ServerConnection::new(config).unwrap(), stream);
        let request = Request::read_from(&scope(), HOST, &mut tls, deadline()).unwrap();
        if !delay.is_zero() { thread::sleep(delay); }
        for part in response.chunks(3) { if tls.write_all(part).is_err() { break; } }
        tls.conn.send_close_notify(); let _ = tls.flush(); request.body().to_vec()
    });
    (peer, worker)
}
fn returning_response(response: Vec<u8>, transform: bool, head: bool, delay: Duration) -> (Result<milvago_proxy_core::ResponseReport, Error>, Vec<u8>, Vec<u8>) {
    returning_response_observed(response,transform,head,delay,&mut ())
}
fn returning_response_observed(response: Vec<u8>, transform: bool, head: bool, delay: Duration, observer: &mut dyn milvago_proxy_core::ResponseObserver) -> (Result<milvago_proxy_core::ResponseReport, Error>, Vec<u8>, Vec<u8>) {
    let wire = if head { format!("HEAD /send HTTP/1.1\r\nHost: {HOST}\r\n\r\n").into_bytes() } else { packet(HOST, "restricted") };
    let (incoming, request, client) = receiving_client(wire);
    let authority = Authority::new().unwrap(); let lease = authority.publish(context(), deadline()).unwrap();
    let pending = if transform {
        let policy = Policy { schema_version: 1, domain: Domain::Endpoint, inspection: true, native_inspection: false, journal: false,
            detectors: vec![], rules: vec![Rule { application: None, id: "synthetic.rule".into(), revision: 1, name: "Synthetic rule".into(),
                mode: Mode::Active, priority: 1, condition: Expr::Contains { field: "prompt".into(), value: "restricted".into(), ignore_case: false, whole_word: false },
                scope: Expr::True, consequence: Effect::Replace { value: "restricted".into(), replacement: "safe".into(), ignore_case: false, whole_word: false }, review: false, message: "Synthetic notice".into() }] };
        let snapshot = Snapshot::new(lease.context().clone(), policy, BTreeMap::from([("channel".into(), "browser".into()), ("tool".into(), "safari".into()), ("provider".into(), "synthetic".into())])).unwrap();
        let route = JsonRoute::new("synthetic".into(), HOST.into(), "POST".into(), "/send".into(), Schema::Object(vec![Field { name: "prompt".into(), required: true, schema: Schema::Text }])).unwrap();
        inspect_json(request, &snapshot, &route, deadline()).unwrap().into_pending()
    } else { lease.inspect(request, deadline(), |_| Ok(Decision::Allow)).unwrap() };
    let permit = pending.decide(lease.context(), Instant::now(), false).unwrap();
    let identity = Identity::new(HOST); let trust = UpstreamTrust::new(vec![identity.root.clone()]).unwrap();
    let (peer, server) = responding_server(&identity, response, delay);
    let sent = Upstream::establish(&scope(), HOST.into(), peer, &trust, deadline()).unwrap().forward_authorized(permit, &authority).unwrap();
    let until = if delay.is_zero() { deadline() } else { Instant::now() + Duration::from_millis(30) };
    let result = sent.relay_to_bounded_observed(incoming,IoDeadline::from_instant(until).unwrap(),observer);
    (result, client.join().unwrap(), server.join().unwrap())
}

#[test]
fn tls_response_round_trip_returns_a_framed_response_to_the_original_client() {
    let response = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nSet-Cookie: a=b\r\nSet-Cookie: c=d\r\n\r\nhello".to_vec();
    let (result, client, upstream) = returning_response(response, false, false, Duration::ZERO);
    assert_eq!(result.unwrap().body_bytes, 5); assert!(client.ends_with(b"\r\n\r\nhello"));
    assert!(client.windows(19).any(|part| part == b"Connection: close\r\n")); assert_eq!(upstream, br#"{"prompt":"restricted"}"#);
}
#[test]
fn tls_response_sse_and_close_delimited_bodies_are_forwarded_without_capture() {
    for response in [b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: text/event-stream\r\n\r\n9\r\ndata: x\n\n\r\n0\r\n\r\n".as_slice(), b"HTTP/1.0 200 OK\r\n\r\ndata: x\n\n"] {
        let (result, client, _) = returning_response(response.to_vec(), false, false, Duration::ZERO);
        assert_eq!(result.unwrap().body_bytes, 9); assert!(client.windows(9).any(|part| part == b"data: x\n\n"));
    }
}
#[test]
fn transformed_tls_request_keeps_its_reply_binding_and_response_is_not_outbound_dlp() {
    let (result, client, upstream) = returning_response(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nrestricted".to_vec(), true, false, Duration::ZERO);
    assert!(result.is_ok()); assert_eq!(upstream, br#"{"prompt":"safe"}"#); assert!(client.ends_with(b"\r\n\r\nrestricted"));
}
#[test]
fn tls_response_smuggling_or_stalled_peer_never_produces_a_successful_relay() {
    let (result, client, _) = returning_response(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\nx".to_vec(), false, false, Duration::ZERO);
    assert!(matches!(result, Err(Error::Response(_)))); assert!(client.is_empty());
    let (result, client, _) = returning_response(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nx".to_vec(), false, false, Duration::from_millis(100));
    assert!(matches!(result, Err(Error::Response(_)))); assert!(client.is_empty());
}
#[test]
fn tls_head_response_never_relays_an_upstream_body() {
    let (result, client, upstream) = returning_response(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nforbidden".to_vec(), false, true, Duration::ZERO);
    assert_eq!(result.unwrap().body_bytes, 0); assert!(upstream.is_empty()); assert!(client.ends_with(b"\r\n\r\n"));
}
#[test]
fn tls_responses_cannot_be_swapped_between_two_clients_of_the_same_host() {
    let (first, request, client_a) = receiving_client(packet(HOST, "first"));
    let (second, _, client_b) = receiving_client(packet(HOST, "second"));
    let authority = Authority::new().unwrap(); let lease = authority.publish(context(), deadline()).unwrap();
    let permit = lease.inspect(request, deadline(), |_| Ok(Decision::Allow)).unwrap().decide(lease.context(), Instant::now(), false).unwrap();
    let identity = Identity::new(HOST); let trust = UpstreamTrust::new(vec![identity.root.clone()]).unwrap();
    let (peer, server) = responding_server(&identity, b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nsecret".to_vec(), Duration::ZERO);
    let sent = Upstream::establish(&scope(), HOST.into(), peer, &trust, deadline()).unwrap().forward_authorized(permit, &authority).unwrap();
    assert_eq!(server.join().unwrap(), br#"{"prompt":"first"}"#);
    assert!(matches!(sent.relay_to(second, deadline()), Err(Error::IngressMismatch)));
    drop(first); assert!(client_a.join().unwrap().is_empty()); assert!(client_b.join().unwrap().is_empty());
}

#[test]
fn an_expired_response_window_cannot_be_renewed_when_the_relay_starts() {
    let (incoming, request, client) = receiving_client(packet(HOST, "first"));
    let authority = Authority::new().unwrap(); let lease = authority.publish(context(), deadline()).unwrap();
    let permit = lease.inspect(request, deadline(), |_| Ok(Decision::Allow)).unwrap().decide(lease.context(), Instant::now(), false).unwrap();
    let identity = Identity::new(HOST); let trust = UpstreamTrust::new(vec![identity.root.clone()]).unwrap();
    let (peer, server) = responding_server(&identity, b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nsecret".to_vec(), Duration::ZERO);
    let mut sent = Upstream::establish(&scope(), HOST.into(), peer, &trust, deadline()).unwrap().forward_authorized(permit, &authority).unwrap();
    sent.cap_response_deadline(Instant::now()); sent.cap_response_deadline(Instant::now() + Duration::from_secs(3600));
    assert_eq!(server.join().unwrap(), br#"{"prompt":"first"}"#);
    assert!(matches!(sent.relay_to(incoming, deadline()), Err(Error::Deadline)));
    assert!(client.join().unwrap().is_empty());
}

#[test]
fn expired_raw_response_reads_do_not_expose_buffered_plaintext() {
    let (incoming, request, client) = receiving_client(packet(HOST, "first"));
    let authority = Authority::new().unwrap(); let lease = authority.publish(context(), deadline()).unwrap();
    let permit = lease.inspect(request, deadline(), |_| Ok(Decision::Allow)).unwrap().decide(lease.context(), Instant::now(), false).unwrap();
    let identity = Identity::new(HOST); let trust = UpstreamTrust::new(vec![identity.root.clone()]).unwrap();
    let (peer, server) = responding_server(&identity, b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nsecret".to_vec(), Duration::ZERO);
    let mut sent = Upstream::establish(&scope(), HOST.into(), peer, &trust, deadline()).unwrap().forward_authorized(permit, &authority).unwrap();
    let mut first = [0]; assert_eq!(sent.read(&mut first).unwrap(), 1); assert_eq!(first[0], b'H');
    sent.cap_response_deadline(Instant::now()); sent.cap_response_deadline(deadline());
    let mut output = [0x42; 64]; assert_eq!(sent.read(&mut output).unwrap_err().kind(), std::io::ErrorKind::TimedOut); assert_eq!(output, [0x42; 64]);
    drop(sent); drop(incoming); assert!(client.join().unwrap().is_empty()); server.join().unwrap();
}

fn admitting_session(budget: &SessionBudget, lease: &milvago_proxy_core::Lease, effect: Effect, text: &str) -> (JsonSession, thread::JoinHandle<Vec<u8>>) {
    admitting_session_for(budget, lease, effect, text, Duration::from_secs(5))
}
fn admitting_session_for(budget: &SessionBudget, lease: &milvago_proxy_core::Lease, effect: Effect, text: &str, lifetime: Duration) -> (JsonSession, thread::JoinHandle<Vec<u8>>) {
    admitting_session_limits(budget,lease,effect,text,lifetime,None)
}
fn admitting_session_limits(budget: &SessionBudget, lease: &milvago_proxy_core::Lease, effect: Effect, text: &str, lifetime: Duration, wall_lifetime:Option<Duration>) -> (JsonSession, thread::JoinHandle<Vec<u8>>) {
    let identity = Identity::new(HOST); let inbound = identity.inbound();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap(); let peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let mut client = raw_client(peer, identity.client(&[b"http/1.1"], true), HOST); let wire = packet(HOST, text);
    let worker = thread::spawn(move || { client.write_all(&wire).unwrap(); client.flush().unwrap(); let mut bytes = Vec::new(); let _ = client.read_to_end(&mut bytes); bytes });
    let policy = Policy { schema_version: 1, domain: Domain::Endpoint, inspection: true, native_inspection: false, journal: false,
        detectors: vec![], rules: vec![Rule { application: None, id: "synthetic.rule".into(), revision: 1, name: "Synthetic rule".into(),
            mode: Mode::Active, priority: 1, condition: Expr::Contains { field: "prompt".into(), value: "restricted".into(), ignore_case: false, whole_word: false },
            scope: Expr::True, consequence: effect, review: false, message: "Synthetic notice".into() }] };
    let snapshot = Snapshot::new(lease.context().clone(), policy, BTreeMap::from([("channel".into(), "browser".into()), ("tool".into(), "safari".into()), ("provider".into(), "synthetic".into())])).unwrap();
    let route = JsonRoute::new("synthetic".into(), HOST.into(), "POST".into(), "/send".into(), Schema::Object(vec![Field { name: "prompt".into(), required: true, schema: Schema::Text }])).unwrap();
    let scope = scope(); let until=Instant::now()+lifetime;
    let admission=if let Some(wall)=wall_lifetime{
        JsonAdmission::new_bounded(&scope,lease,&snapshot,&route,IoDeadline::new(until,SystemTime::now()+wall).unwrap()).unwrap()
    }else{JsonAdmission::new(&scope,lease,&snapshot,&route,until).unwrap()};
    let (peer, _) = listener.accept().unwrap();
    (budget.reserve().unwrap().accept_json(peer, &inbound, admission).unwrap(), worker)
}

#[test]
fn session_budget_bounds_pending_work_and_refunds_dropped_slots() {
    assert!(matches!(SessionBudget::new(0), Err(SessionError::Configuration))); assert!(matches!(SessionBudget::new(65), Err(SessionError::Configuration)));
    let budget = SessionBudget::new(1).unwrap(); let slot = budget.reserve().unwrap();
    assert!(matches!(budget.clone().reserve(), Err(SessionError::Capacity))); drop(slot); assert!(budget.reserve().is_ok());
}
#[test]
fn blocked_or_unconfirmed_sessions_never_invoke_an_upstream_factory() {
    for (effect, expected) in [(Effect::Block, Failure::Blocked), (Effect::Warn, Failure::ConfirmationRequired)] {
        let authority = Authority::new().unwrap(); let lease = authority.publish(context(), deadline()).unwrap(); let budget = SessionBudget::new(1).unwrap();
        let (session, client) = admitting_session(&budget, &lease, effect, "restricted");
        let result = session.authorize(&authority, None); assert!(matches!(result, Err(SessionError::Context(error)) if error == expected));
        assert!(client.join().unwrap().is_empty()); assert!(budget.reserve().is_ok());
    }
}
#[test]
fn a_review_handle_is_unique_and_rejects_wrong_nonce_or_context() {
    for wrong_context in [false, true] {
        let authority = Authority::new().unwrap(); let lease = authority.publish(context(), deadline()).unwrap(); let budget = SessionBudget::new(1).unwrap();
        let (mut session, client) = admitting_session(&budget, &lease, Effect::Warn, "restricted");
        assert_eq!(session.decision(), Decision::Confirm); let handle = session.review().unwrap(); let mut nonce = handle.nonce();
        assert!(matches!(session.review(), Err(SessionError::ReviewAlreadyIssued)));
        let context = if wrong_context { context() } else { nonce[0] ^= 1; lease.context().clone() };
        assert!(matches!(handle.accept(nonce, &context), Err(SessionError::ReviewMismatch)));
        drop(session); assert!(client.join().unwrap().is_empty()); assert!(budget.reserve().is_ok());
    }
}
#[test]
fn a_confirmation_cannot_authorize_another_session_of_the_same_context_and_host() {
    let authority = Authority::new().unwrap(); let lease = authority.publish(context(), deadline()).unwrap(); let budget = SessionBudget::new(2).unwrap();
    let (mut first, client_a) = admitting_session(&budget, &lease, Effect::Warn, "restricted");
    let (second, client_b) = admitting_session(&budget, &lease, Effect::Warn, "restricted");
    let handle = first.review().unwrap(); let nonce = handle.nonce(); let confirmation = handle.accept(nonce, lease.context()).unwrap();
    assert!(matches!(second.authorize(&authority, Some(confirmation)), Err(SessionError::ReviewMismatch)));
    drop(first); assert!(client_a.join().unwrap().is_empty()); assert!(client_b.join().unwrap().is_empty());
}
#[test]
fn a_confirmed_session_keeps_its_budget_until_the_exact_response_returns() {
    let authority = Authority::new().unwrap(); let lease = authority.publish(context(), deadline()).unwrap(); let budget = SessionBudget::new(1).unwrap();
    let (mut session, client) = admitting_session(&budget, &lease, Effect::Warn, "restricted");
    let handle = session.review().unwrap(); let nonce = handle.nonce(); let confirmation = handle.accept(nonce, lease.context()).unwrap();
    let ready = session.authorize(&authority, Some(confirmation)).unwrap();
    let identity = Identity::new(HOST); let trust = UpstreamTrust::new(vec![identity.root.clone()]).unwrap();
    let (peer, server) = responding_server(&identity, b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello".to_vec(), Duration::ZERO);
    let result = ready.exchange_via(&authority, |deadline| {
        assert!(matches!(budget.reserve(), Err(SessionError::Capacity)));
        Upstream::establish(&scope(), HOST.into(), peer, &trust, deadline)
    }, deadline()).unwrap();
    assert_eq!(result.body_bytes, 5); assert_eq!(server.join().unwrap(), br#"{"prompt":"restricted"}"#);
    assert!(client.join().unwrap().ends_with(b"\r\n\r\nhello")); assert!(budget.reserve().is_ok());
}
#[test]
fn session_transform_preserves_the_reply_binding_through_the_whole_pipeline() {
    let authority = Authority::new().unwrap(); let lease = authority.publish(context(), deadline()).unwrap(); let budget = SessionBudget::new(1).unwrap();
    let (mut session, client) = admitting_session(&budget, &lease, Effect::Replace { value: "restricted".into(), replacement: "safe".into(), ignore_case: false, whole_word: false }, "restricted");
    assert!(session.transformed()); assert_eq!(session.decision(), Decision::Allow); assert!(matches!(session.review(), Err(SessionError::NotReviewable)));
    let ready = session.authorize(&authority, None).unwrap();
    let identity = Identity::new(HOST); let trust = UpstreamTrust::new(vec![identity.root.clone()]).unwrap();
    let (peer, server) = responding_server(&identity, b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nrestricted".to_vec(), Duration::ZERO);
    ready.exchange_via(&authority, |deadline| Upstream::establish(&scope(), HOST.into(), peer, &trust, deadline), deadline()).unwrap();
    assert_eq!(server.join().unwrap(), br#"{"prompt":"safe"}"#); assert!(client.join().unwrap().ends_with(b"\r\n\r\nrestricted"));
}
#[test]
fn withdrawal_or_republication_before_connect_never_invokes_the_factory() {
    for withdraw in [true, false] {
        let authority = Authority::new().unwrap(); let lease = authority.publish(context(), deadline()).unwrap(); let budget = SessionBudget::new(1).unwrap();
        let (session, client) = admitting_session(&budget, &lease, Effect::Warn, "public"); let ready = session.authorize(&authority, None).unwrap();
        if withdraw { authority.withdraw().unwrap(); } else { authority.publish(context(), deadline()).unwrap(); }
        let result = ready.exchange_via(&authority, |_| panic!("revoked session reached connector"), deadline());
        assert!(matches!(result, Err(SessionError::Context(_)))); assert!(client.join().unwrap().is_empty()); assert!(budget.reserve().is_ok());
    }
}
#[test]
fn publication_after_connection_setup_is_rechecked_before_any_application_write() {
    let authority = Arc::new(Authority::new().unwrap()); let lease = authority.publish(context(), deadline()).unwrap(); let budget = SessionBudget::new(1).unwrap();
    let (session, client) = admitting_session(&budget, &lease, Effect::Warn, "public"); let ready = session.authorize(&authority, None).unwrap();
    let identity = Identity::new(HOST); let trust = UpstreamTrust::new(vec![identity.root.clone()]).unwrap();
    let (peer, server) = upstream_server(&identity); let mut publisher = None;
    let result = ready.exchange_via(&authority, |until| {
        let upstream = Upstream::establish(&scope(), HOST.into(), peer, &trust, until)?;
        let publishing = authority.clone(); publisher = Some(thread::spawn(move || { publishing.publish(context(), deadline()).unwrap(); }));
        let until = Instant::now() + Duration::from_secs(2);
        while authority.lease().is_ok() { assert!(Instant::now() < until); thread::yield_now(); }
        Ok(upstream)
    }, deadline());
    assert!(matches!(result, Err(SessionError::Transport(Error::Forward(_)))));
    publisher.unwrap().join().unwrap(); assert!(server.join().unwrap().is_empty()); assert!(client.join().unwrap().is_empty()); assert!(budget.reserve().is_ok());
}
#[test]
fn connection_errors_close_the_session_and_refund_its_budget() {
    let authority = Authority::new().unwrap(); let lease = authority.publish(context(), deadline()).unwrap(); let budget = SessionBudget::new(1).unwrap();
    let (session, client) = admitting_session(&budget, &lease, Effect::Warn, "public"); let ready = session.authorize(&authority, None).unwrap();
    assert!(matches!(ready.exchange_via(&authority, |_| Err(Error::Handshake), deadline()), Err(SessionError::Transport(Error::Handshake))));
    assert!(client.join().unwrap().is_empty()); assert!(budget.reserve().is_ok());
}

#[test]
fn review_and_confirmation_expiry_never_renew_a_session_or_start_a_connection() {
    for before_accept in [true, false] {
        let authority = Authority::new().unwrap(); let lease = authority.publish(context(), deadline()).unwrap(); let budget = SessionBudget::new(1).unwrap();
        let (mut session, client) = admitting_session_for(&budget, &lease, Effect::Warn, "restricted", Duration::from_secs(2));
        let handle = session.review().unwrap(); let nonce = handle.nonce();
        if before_accept {
            thread::sleep(session.deadline().saturating_duration_since(Instant::now()) + Duration::from_millis(1));
            assert!(matches!(handle.accept(nonce, lease.context()), Err(SessionError::Context(Failure::Expired))));
            assert!(matches!(budget.reserve(), Err(SessionError::Capacity))); drop(session);
        } else {
            let confirmation = handle.accept(nonce, lease.context()).unwrap();
            thread::sleep(session.deadline().saturating_duration_since(Instant::now()) + Duration::from_millis(1));
            assert!(matches!(session.authorize(&authority, Some(confirmation)), Err(SessionError::Context(Failure::Expired))));
        }
        assert!(client.join().unwrap().is_empty()); assert!(budget.reserve().is_ok());
    }
}
#[test]
fn admission_refuses_a_snapshot_from_another_publication_before_any_socket_use() {
    let authority = Authority::new().unwrap(); let lease = authority.publish(context(), deadline()).unwrap();
    let policy = Policy { schema_version: 1, domain: Domain::Endpoint, inspection: true, native_inspection: false, journal: false, detectors: vec![], rules: vec![] };
    let snapshot = Snapshot::new(context(), policy, BTreeMap::from([("channel".into(), "browser".into()), ("tool".into(), "safari".into()), ("provider".into(), "synthetic".into())])).unwrap();
    let route = JsonRoute::new("synthetic".into(), HOST.into(), "POST".into(), "/send".into(), Schema::Text).unwrap();
    assert!(matches!(JsonAdmission::new(&scope(), &lease, &snapshot, &route, deadline()), Err(SessionError::Context(Failure::ContextChanged))));
}


fn await_wall_expiry(deadline:IoDeadline){
    thread::sleep(deadline.wall().duration_since(SystemTime::now()).unwrap_or_default()+Duration::from_millis(5));
    assert!(Instant::now()<deadline.monotonic());
}
#[test]
fn bounded_tls_wall_expiry_consumes_custody_without_upstream_plaintext(){
    let identity=Identity::new(HOST);let trust=UpstreamTrust::new(vec![identity.root.clone()]).unwrap();
    let (peer,worker)=upstream_server(&identity);
    let budget=IoDeadline::new(deadline(),SystemTime::now()+Duration::from_secs(1)).unwrap();
    let upstream=Upstream::establish_bounded(&scope(),HOST.into(),peer,&trust,budget).unwrap();
    let permit=Pending::inspect(Request::parse(&scope(),HOST,packet(HOST,"restricted")).unwrap(),context(),deadline(),|_|Ok(Decision::Allow)).unwrap().decide(&context(),Instant::now(),false).unwrap();
    await_wall_expiry(budget);
    assert!(matches!(upstream.forward(permit,&context()),Err(Error::Forward(_))|Err(Error::Io(std::io::ErrorKind::TimedOut))));
    assert!(worker.join().unwrap().is_empty());
}
#[test]
fn bounded_session_preserves_the_original_wall_cap_through_review(){
    let authority=Authority::new().unwrap();let lease=authority.publish(context(),deadline()).unwrap();let budget=SessionBudget::new(1).unwrap();
    let (mut session,client)=admitting_session_limits(&budget,&lease,Effect::Warn,"restricted",Duration::from_secs(5),Some(Duration::from_secs(1)));
    let original=session.io_deadline();let handle=session.review().unwrap();assert_eq!(handle.io_deadline(),original);let nonce=handle.nonce();
    await_wall_expiry(original);
    assert!(matches!(handle.accept(nonce,lease.context()),Err(SessionError::Context(Failure::Expired))));
    assert!(matches!(session.authorize(&authority,None),Err(SessionError::Context(Failure::Expired))));
    assert!(client.join().unwrap().is_empty());assert!(budget.reserve().is_ok());
}
#[test]
fn bounded_expired_response_budget_never_starts_the_factory(){
    let authority=Authority::new().unwrap();let lease=authority.publish(context(),deadline()).unwrap();let budget=SessionBudget::new(1).unwrap();
    let (session,client)=admitting_session(&budget,&lease,Effect::Warn,"public");let ready=session.authorize(&authority,None).unwrap();
    let response=IoDeadline::new(deadline(),SystemTime::now()+Duration::from_millis(100)).unwrap();await_wall_expiry(response);
    assert!(matches!(ready.exchange_via_bounded(&authority,|_|panic!("expired response reached connector"),response),Err(SessionError::Context(Failure::Expired))));
    assert!(client.join().unwrap().is_empty());assert!(budget.reserve().is_ok());
}
#[test]
fn bounded_response_expiry_during_factory_sends_no_application_bytes(){
    let authority=Authority::new().unwrap();let lease=authority.publish(context(),deadline()).unwrap();let budget=SessionBudget::new(1).unwrap();
    let (session,client)=admitting_session(&budget,&lease,Effect::Warn,"public");let ready=session.authorize(&authority,None).unwrap();
    let identity=Identity::new(HOST);let trust=UpstreamTrust::new(vec![identity.root.clone()]).unwrap();let (peer,worker)=upstream_server(&identity);
    let response=IoDeadline::new(deadline(),SystemTime::now()+Duration::from_secs(1)).unwrap();
    let result=ready.exchange_via_bounded(&authority,|until|{
        assert_eq!(until.wall(),response.wall());
        let upstream=Upstream::establish_bounded(&scope(),HOST.into(),peer,&trust,until)?;
        await_wall_expiry(until);Ok(upstream)
    },response);
    assert!(matches!(result,Err(SessionError::Transport(Error::Io(std::io::ErrorKind::TimedOut)))));
    assert!(worker.join().unwrap().is_empty());assert!(client.join().unwrap().is_empty());assert!(budget.reserve().is_ok());
}
#[test]
fn bounded_session_round_trip_keeps_custody_and_returns_the_exact_reply(){
    let authority=Authority::new().unwrap();let lease=authority.publish(context(),deadline()).unwrap();let budget=SessionBudget::new(1).unwrap();
    let (session,client)=admitting_session_limits(&budget,&lease,Effect::Warn,"public",Duration::from_secs(5),Some(Duration::from_secs(4)));
    let original=session.io_deadline();let ready=session.authorize(&authority,None).unwrap();
    let identity=Identity::new(HOST);let trust=UpstreamTrust::new(vec![identity.root.clone()]).unwrap();
    let (peer,server)=responding_server(&identity,b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello".to_vec(),Duration::ZERO);
    let result=ready.exchange_via_bounded(&authority,|until|{
        assert_eq!(until,original);assert!(matches!(budget.reserve(),Err(SessionError::Capacity)));
        Upstream::establish_bounded(&scope(),HOST.into(),peer,&trust,until)
    },IoDeadline::new(deadline(),SystemTime::now()+Duration::from_secs(5)).unwrap()).unwrap();
    assert_eq!(result.body_bytes,5);assert_eq!(server.join().unwrap(),br#"{"prompt":"public"}"#);
    assert!(client.join().unwrap().ends_with(b"\r\n\r\nhello"));assert!(budget.reserve().is_ok());
}
#[test]
fn bounded_send_releases_authority_before_reply_but_retains_the_session_slot(){
    let authority=Authority::new().unwrap();let lease=authority.publish(context(),deadline()).unwrap();let budget=SessionBudget::new(1).unwrap();
    let (session,client)=admitting_session(&budget,&lease,Effect::Warn,"public");let ready=session.authorize(&authority,None).unwrap();
    let identity=Identity::new(HOST);let trust=UpstreamTrust::new(vec![identity.root.clone()]).unwrap();
    let (peer,server)=responding_server(&identity,b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello".to_vec(),Duration::ZERO);
    let reply=ready.send_via_bounded(&authority,|until|Upstream::establish_bounded(&scope(),HOST.into(),peer,&trust,until),IoDeadline::new(deadline(),SystemTime::now()+Duration::from_secs(5)).unwrap()).unwrap();
    assert!(matches!(budget.reserve(),Err(SessionError::Capacity)));authority.withdraw().unwrap();assert!(authority.lease().is_err());
    assert_eq!(reply.relay().unwrap().body_bytes,5);assert_eq!(server.join().unwrap(),br#"{"prompt":"public"}"#);
    assert!(client.join().unwrap().ends_with(b"\r\n\r\nhello"));assert!(budget.reserve().is_ok());
}

#[test]
fn bounded_raw_response_rejects_already_buffered_plaintext_after_wall_expiry(){
    let (incoming,request,client)=receiving_client(packet(HOST,"public"));
    let authority=Authority::new().unwrap();let lease=authority.publish(context(),deadline()).unwrap();
    let permit=lease.inspect(request,deadline(),|_|Ok(Decision::Allow)).unwrap().decide(lease.context(),Instant::now(),false).unwrap();
    let identity=Identity::new(HOST);let trust=UpstreamTrust::new(vec![identity.root.clone()]).unwrap();
    let (peer,server)=responding_server(&identity,b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nsecret".to_vec(),Duration::ZERO);
    let mut sent=Upstream::establish_bounded(&scope(),HOST.into(),peer,&trust,IoDeadline::new(deadline(),SystemTime::now()+Duration::from_secs(5)).unwrap()).unwrap().forward_authorized(permit,&authority).unwrap();
    let mut first=[0];assert_eq!(sent.read(&mut first).unwrap(),1);assert_eq!(first[0],b'H');
    let response=IoDeadline::new(deadline(),SystemTime::now()+Duration::from_millis(100)).unwrap();sent.cap_response_io_deadline(response);await_wall_expiry(response);
    let mut output=[0x42;64];assert_eq!(sent.read(&mut output).unwrap_err().kind(),std::io::ErrorKind::TimedOut);
    sent.cap_response_io_deadline(IoDeadline::new(deadline(),SystemTime::now()+Duration::from_secs(5)).unwrap());
    assert_eq!(sent.read(&mut output).unwrap_err().kind(),std::io::ErrorKind::TimedOut);assert_eq!(output,[0x42;64]);
    drop(sent);drop(incoming);assert!(client.join().unwrap().is_empty());assert_eq!(server.join().unwrap(),br#"{"prompt":"public"}"#);
}

#[test]
fn private_review_preview_belongs_to_the_exact_live_session_and_keeps_its_slot(){
    let authority=Authority::new().unwrap();let lease=authority.publish(context(),deadline()).unwrap();let budget=SessionBudget::new(1).unwrap();
    let(mut session,client)=admitting_session(&budget,&lease,Effect::Warn,"restricted exact text");let original=session.io_deadline();
    assert_eq!(session.review_preview().unwrap().host(),HOST);assert_eq!(session.review_preview().unwrap().texts(),["restricted exact text"]);
    assert!(matches!(budget.reserve(),Err(SessionError::Capacity)));let _handle=session.review().unwrap();
    assert_eq!(session.review_preview().unwrap().texts(),["restricted exact text"]);assert_eq!(session.io_deadline(),original);
    drop(session);assert!(client.join().unwrap().is_empty());assert!(budget.reserve().is_ok());
    let(session,client)=admitting_session(&budget,&lease,Effect::Block,"restricted");assert!(matches!(session.review_preview(),Err(SessionError::NotReviewable)));drop(session);assert!(client.join().unwrap().is_empty());
}

#[test]
fn private_review_preview_expires_on_original_utc_without_renewing_after_a_read(){
    let authority=Authority::new().unwrap();let lease=authority.publish(context(),deadline()).unwrap();let budget=SessionBudget::new(1).unwrap();
    let(session,client)=admitting_session_limits(&budget,&lease,Effect::Warn,"restricted exact text",Duration::from_secs(5),Some(Duration::from_secs(1)));
    let original=session.io_deadline();assert!(session.review_preview().is_ok());await_wall_expiry(original);assert!(original.monotonic()>Instant::now());
    for _ in 0..2{assert!(matches!(session.review_preview(),Err(SessionError::Context(Failure::Expired))));}
    drop(session);assert!(client.join().unwrap().is_empty());assert!(budget.reserve().is_ok());
}

#[test]
fn private_review_deadline_cap_shortens_the_handle_and_never_renews_the_session(){
    let authority=Authority::new().unwrap();let lease=authority.publish(context(),deadline()).unwrap();let budget=SessionBudget::new(1).unwrap();
    let(mut session,client)=admitting_session(&budget,&lease,Effect::Warn,"restricted");let original=session.io_deadline();
    let cap=IoDeadline::new(Instant::now()+Duration::from_secs(4),SystemTime::now()+Duration::from_secs(1)).unwrap();session.cap_io_deadline(cap).unwrap();
    let exact=session.io_deadline();assert_eq!(exact,original.capped(cap));let handle=session.review().unwrap();assert_eq!(handle.io_deadline(),exact);
    session.cap_io_deadline(original).unwrap();assert_eq!(session.io_deadline(),exact);let nonce=handle.nonce();await_wall_expiry(exact);
    assert!(matches!(session.cap_io_deadline(original),Err(SessionError::Context(Failure::Expired))));assert!(matches!(handle.accept(nonce,lease.context()),Err(SessionError::Context(Failure::Expired))));
    drop(session);assert!(client.join().unwrap().is_empty());assert!(budget.reserve().is_ok());
}

#[cfg(unix)]
mod unix_guarded{
    use super::*;
    use milvago_proxy_transport::{DeadlineGuard,MediatedStream};
    use std::{io,os::unix::net::UnixStream,sync::atomic::{AtomicBool,AtomicUsize,Ordering}};
    struct ReplyGuard(Arc<AtomicBool>);
    impl DeadlineGuard for ReplyGuard{fn remaining(&self)->io::Result<Duration>{if self.0.load(Ordering::Acquire){Err(io::ErrorKind::TimedOut.into())}else{Ok(Duration::from_secs(180))}}}
    struct Gate{request:Arc<AtomicBool>,reply:Arc<AtomicBool>,prepared:Arc<AtomicUsize>,supported:bool,drop_probe:Option<(SessionBudget,Arc<AtomicBool>)>}
    impl DeadlineGuard for Gate{
        fn remaining(&self)->io::Result<Duration>{if self.request.load(Ordering::Acquire){Err(io::ErrorKind::TimedOut.into())}else{Ok(Duration::from_secs(5))}}
        fn response_supported(&self)->bool{self.supported}
        fn prepare_response(&self)->io::Result<Arc<dyn DeadlineGuard>>{self.prepared.fetch_add(1,Ordering::AcqRel);Ok(Arc::new(ReplyGuard(self.reply.clone())))}
    }
    impl Drop for Gate{fn drop(&mut self){if let Some((budget,probe))=&self.drop_probe{probe.store(budget.reserve().is_err(),Ordering::Release);}}}
    fn gate(supported:bool,probe:Option<(SessionBudget,Arc<AtomicBool>)>)->(Arc<dyn DeadlineGuard>,Arc<AtomicBool>,Arc<AtomicUsize>){
        let request=Arc::new(AtomicBool::new(false));let prepared=Arc::new(AtomicUsize::new(0));
        (Arc::new(Gate{request:request.clone(),reply:Arc::new(AtomicBool::new(false)),prepared:prepared.clone(),supported,drop_probe:probe}),request,prepared)
    }
    fn io_deadline()->IoDeadline{IoDeadline::new(deadline(),SystemTime::now()+Duration::from_secs(5)).unwrap()}
    fn session(budget:&SessionBudget,lease:&milvago_proxy_core::Lease,guard:Arc<dyn DeadlineGuard>)->(JsonSession,thread::JoinHandle<Vec<u8>>){
        let identity=Identity::new(HOST);let inbound=identity.inbound();let(client,server)=UnixStream::pair().unwrap();
        client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();client.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut client=StreamOwned::new(ClientConnection::new(identity.client(&[b"http/1.1"],true),ServerName::try_from(HOST).unwrap()).unwrap(),client);
        let task=thread::spawn(move||{for part in packet(HOST,"safe").chunks(3){client.write_all(part).unwrap();}client.flush().unwrap();let mut bytes=Vec::new();let _=client.read_to_end(&mut bytes);bytes});
        let policy=Policy{schema_version:1,domain:Domain::Endpoint,inspection:true,native_inspection:false,journal:false,detectors:vec![],rules:vec![]};
        let snapshot=Snapshot::new(lease.context().clone(),policy,BTreeMap::from([("channel".into(),"browser".into()),("tool".into(),"safari".into()),("provider".into(),"synthetic".into())])).unwrap();
        let route=JsonRoute::new("synthetic".into(),HOST.into(),"POST".into(),"/send".into(),Schema::Object(vec![Field{name:"prompt".into(),required:true,schema:Schema::Text}])).unwrap();
        let scope=scope();let admission=JsonAdmission::new_bounded(&scope,lease,&snapshot,&route,io_deadline()).unwrap();
        (budget.reserve().unwrap().accept_json_unix_guarded(server,&inbound,admission,guard).unwrap(),task)
    }
    fn unit_channel(body:&[u8])->(UnixStream,InboundIdentity,thread::JoinHandle<Vec<u8>>){
        let identity=Identity::new(HOST);let inbound=identity.inbound();let(client,server)=UnixStream::pair().unwrap();
        client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();client.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut client=StreamOwned::new(ClientConnection::new(identity.client(&[b"http/1.1"],true),ServerName::try_from(HOST).unwrap()).unwrap(),client);
        let mut wire=format!("POST /send HTTP/1.1\r\nHost: {HOST}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",body.len()).into_bytes();wire.extend_from_slice(body);
        let task=thread::spawn(move||{for part in wire.chunks(3){if client.write_all(part).is_err(){break;}}let _=client.flush();let mut bytes=Vec::new();let _=client.read_to_end(&mut bytes);bytes});
        (server,inbound,task)
    }
    fn unit_inspection(authority:&Authority,request:Request)->Result<milvago_proxy_inspection::Inspection,SessionError>{
        let context=authority.publish(context(),deadline()).map_err(SessionError::Context)?;
        let policy=Policy{schema_version:1,domain:Domain::Endpoint,inspection:true,native_inspection:true,journal:false,detectors:vec![],rules:vec![]};
        let facts=BTreeMap::from([("channel".into(),"native".into()),("tool".into(),"fixture-app".into()),("provider".into(),"synthetic".into()),("model".into(),"qualified-model".into())]);
        let snapshot=Snapshot::new_native(context.context().clone(),policy,facts).map_err(SessionError::Inspection)?;
        let route=JsonRoute::new("synthetic".into(),HOST.into(),"POST".into(),"/send".into(),Schema::Object(vec![Field{name:"model".into(),required:true,schema:Schema::Choice(vec!["qualified-model".into()])},Field{name:"prompt".into(),required:true,schema:Schema::Text}])).unwrap();
        inspect_json(request,&snapshot,&route,deadline()).map_err(SessionError::Inspection)
    }
    #[test]
    fn unix_tls_unit_factory_binds_the_actual_complete_request_before_fenced_exchange(){
        // Actual Unix TLS and upstream TLS; contexts/guards here are explicit
        // fixtures, not macOS application or Network Extension observations.
        let authority=Authority::new().unwrap();let budget=SessionBudget::new(1).unwrap();let called=AtomicUsize::new(0);
        let body=br#"{"model":"qualified-model","prompt":"safe"}"#;
        let(server,inbound,client)=unit_channel(body);let(guard,closed,prepared)=gate(true,None);
        assert!(authority.lease().is_err());
        let session=budget.reserve().unwrap().accept_json_unix_guarded_with(server,&inbound,&scope(),io_deadline(),guard,|request|{
            called.fetch_add(1,Ordering::AcqRel);assert_eq!(request.body(),body);assert!(budget.reserve().is_err());unit_inspection(&authority,request)
        }).unwrap();
        assert_eq!(called.load(Ordering::Acquire),1);assert_eq!(session.decision(),Decision::Allow);
        let ready=session.authorize(&authority,None).unwrap();let upstream=Identity::new(HOST);let trust=UpstreamTrust::new(vec![upstream.root.clone()]).unwrap();
        let(peer,remote)=responding_server(&upstream,b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nreply".to_vec(),Duration::ZERO);
        let reply=ready.send_via_budget(&authority,|binding|Upstream::establish_with_budget(&scope(),HOST.into(),peer,&trust,binding),io_deadline()).unwrap();
        closed.store(true,Ordering::Release);assert!(budget.reserve().is_err());reply.relay().unwrap();
        assert_eq!(remote.join().unwrap(),body);assert!(client.join().unwrap().ends_with(b"\r\n\r\nreply"));assert_eq!(prepared.load(Ordering::Acquire),1);assert!(budget.reserve().is_ok());
    }
    #[test]
    fn unix_tls_unit_factory_closes_images_duplicates_or_wrong_models_without_a_send_permit(){
        for body in [br#"{"model":"qualified-model","prompt":{"image":"synthetic"}}"#.as_slice(),br#"{"model":"qualified-model","prompt":"safe","prompt":"secret"}"#.as_slice(),br#"{"model":"unqualified-model","prompt":"safe"}"#.as_slice()]{
            let authority=Authority::new().unwrap();let budget=SessionBudget::new(1).unwrap();let observed=Arc::new(AtomicBool::new(false));let(server,inbound,client)=unit_channel(body);
            let(guard,_,_)=gate(true,Some((budget.clone(),observed.clone())));let called=AtomicUsize::new(0);
            let result=budget.reserve().unwrap().accept_json_unix_guarded_with(server,&inbound,&scope(),io_deadline(),guard,|request|{
                called.fetch_add(1,Ordering::AcqRel);unit_inspection(&authority,request)
            });
            assert!(matches!(result,Err(SessionError::Inspection(milvago_proxy_inspection::Error::Json))));assert_eq!(called.load(Ordering::Acquire),1);
            assert!(client.join().unwrap().is_empty());assert!(observed.load(Ordering::Acquire));assert!(budget.reserve().is_ok());
        }
    }
    #[test]
    fn unix_tls_reads_fragmented_request_with_the_original_guard_and_rejects_reuse(){
        let authority=Authority::new().unwrap();let lease=authority.publish(context(),deadline()).unwrap();let budget=SessionBudget::new(1).unwrap();
        let(guard,closed,_)=gate(true,None);let(session,client)=session(&budget,&lease,guard);
        assert_eq!(session.decision(),Decision::Allow);assert!(budget.reserve().is_err());closed.store(true,Ordering::Release);
        assert!(session.authorize(&authority,None).is_err());assert!(client.join().unwrap().is_empty());assert!(budget.reserve().is_ok());
    }
    #[test]
    fn unix_tls_rejects_an_expired_guard_before_touching_the_client(){
        let identity=Identity::new(HOST).inbound();let(_client,server)=UnixStream::pair().unwrap();let(guard,closed,_)=gate(true,None);closed.store(true,Ordering::Release);
        assert!(Incoming::accept_unix_guarded(server,&identity,io_deadline(),guard).is_err());
    }
    #[test]
    fn unix_tls_response_uses_its_preflush_cap_after_the_request_cap_expires(){
        let authority=Authority::new().unwrap();let lease=authority.publish(context(),deadline()).unwrap();let budget=SessionBudget::new(1).unwrap();
        let(guard,closed,prepared)=gate(true,None);let(session,client)=session(&budget,&lease,guard);let ready=session.authorize(&authority,None).unwrap();
        let identity=Identity::new(HOST);let trust=UpstreamTrust::new(vec![identity.root.clone()]).unwrap();let(peer,server)=responding_server(&identity,b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nreply".to_vec(),Duration::ZERO);
        let reply=ready.send_via_budget(&authority,|binding|Upstream::establish_with_budget(&scope(),HOST.into(),peer,&trust,binding),io_deadline()).unwrap();
        closed.store(true,Ordering::Release);assert!(budget.reserve().is_err());assert!(reply.relay().is_ok());
        assert!(client.join().unwrap().ends_with(b"\r\n\r\nreply"));assert_eq!(server.join().unwrap(),br#"{"prompt":"safe"}"#);assert_eq!(prepared.load(Ordering::Acquire),1);assert!(budget.reserve().is_ok());
    }
    #[test]
    fn unix_guarded_session_refuses_the_legacy_connector_without_invoking_it(){
        let authority=Authority::new().unwrap();let lease=authority.publish(context(),deadline()).unwrap();let budget=SessionBudget::new(1).unwrap();
        let(guard,_,_)=gate(true,None);let(session,client)=session(&budget,&lease,guard);let ready=session.authorize(&authority,None).unwrap();let mut called=false;
        assert!(matches!(ready.send_via_bounded(&authority,|_|{called=true;Err(Error::Configuration)},io_deadline()),Err(SessionError::Configuration)));
        assert!(!called);assert!(client.join().unwrap().is_empty());assert!(budget.reserve().is_ok());
    }
    #[test]
    fn unix_guarded_session_rejects_an_upstream_that_did_not_retain_its_budget(){
        let authority=Authority::new().unwrap();let lease=authority.publish(context(),deadline()).unwrap();let budget=SessionBudget::new(1).unwrap();
        let(guard,_,_)=gate(true,None);let(session,client)=session(&budget,&lease,guard);let ready=session.authorize(&authority,None).unwrap();
        let identity=Identity::new(HOST);let trust=UpstreamTrust::new(vec![identity.root.clone()]).unwrap();let(peer,server)=upstream_server(&identity);
        assert!(matches!(ready.send_via_budget(&authority,|_|Upstream::establish(&scope(),HOST.into(),peer,&trust,deadline()),io_deadline()),Err(SessionError::Transport(Error::Configuration))));
        assert!(server.join().unwrap().is_empty());assert!(client.join().unwrap().is_empty());assert!(budget.reserve().is_ok());
    }
    #[test]
    fn unix_session_destroys_its_channel_guards_before_refunding_the_slot(){
        let authority=Authority::new().unwrap();let lease=authority.publish(context(),deadline()).unwrap();let budget=SessionBudget::new(1).unwrap();let observed=Arc::new(AtomicBool::new(false));
        let(guard,_,_)=gate(true,Some((budget.clone(),observed.clone())));let(session,client)=session(&budget,&lease,guard);drop(session);
        assert!(client.join().unwrap().is_empty());assert!(observed.load(Ordering::Acquire));assert!(budget.reserve().is_ok());
    }
    struct FixtureNetwork{stream:TcpStream,flushes:Arc<AtomicUsize>,fail_flush:Arc<AtomicBool>}
    struct PhaseNetwork{inner:FixtureNetwork,phase:Arc<AtomicUsize>,activations:Arc<AtomicUsize>,fail_activate:bool}
    impl MediatedStream for PhaseNetwork{
        fn read(&mut self,bytes:&mut[u8],remaining:&dyn Fn()->io::Result<Duration>)->io::Result<usize>{self.inner.read(bytes,remaining)}
        fn write(&mut self,bytes:&[u8],remaining:&dyn Fn()->io::Result<Duration>)->io::Result<usize>{self.inner.write(bytes,remaining)}
        fn flush(&mut self,remaining:&dyn Fn()->io::Result<Duration>)->io::Result<()>{
            self.inner.flush(remaining)?;if self.phase.load(Ordering::Acquire)==1{self.phase.store(2,Ordering::Release);}Ok(())
        }
        fn shutdown(&mut self){self.inner.shutdown();}
        fn prepare_response(&mut self,request:&dyn Fn()->io::Result<Duration>,response:&dyn Fn()->io::Result<Duration>)->io::Result<()>{
            request()?;response()?;assert_eq!(self.phase.swap(1,Ordering::AcqRel),0);Ok(())
        }
        fn activate_response(&mut self,request:&dyn Fn()->io::Result<Duration>,response:&dyn Fn()->io::Result<Duration>)->io::Result<()>{
            request()?;response()?;assert_eq!(self.phase.load(Ordering::Acquire),2);self.activations.fetch_add(1,Ordering::AcqRel);
            if self.fail_activate{return Err(io::ErrorKind::BrokenPipe.into());}self.phase.store(3,Ordering::Release);Ok(())
        }
    }
    impl milvago_proxy_transport::MediatedStream for FixtureNetwork{
        fn read(&mut self,bytes:&mut[u8],remaining:&dyn Fn()->io::Result<Duration>)->io::Result<usize>{loop{
            self.stream.set_read_timeout(Some(remaining()?.min(Duration::from_millis(50))))?;
            match self.stream.read(bytes){Err(error)if matches!(error.kind(),io::ErrorKind::Interrupted|io::ErrorKind::TimedOut|io::ErrorKind::WouldBlock)=>continue,result=>{remaining()?;return result}}
        }}
        fn write(&mut self,bytes:&[u8],remaining:&dyn Fn()->io::Result<Duration>)->io::Result<usize>{remaining()?;self.stream.set_write_timeout(Some(remaining()?))?;self.stream.write(bytes)}
        fn flush(&mut self,remaining:&dyn Fn()->io::Result<Duration>)->io::Result<()>{
            remaining()?;self.flushes.fetch_add(1,Ordering::AcqRel);
            if self.fail_flush.load(Ordering::Acquire){return Err(io::ErrorKind::BrokenPipe.into());}self.stream.flush()?;remaining()?;Ok(())
        }
        fn shutdown(&mut self){let _=self.stream.shutdown(std::net::Shutdown::Both);}
    }
    #[test]
    fn mediated_tls_keeps_the_current_guard_through_send_and_response(){
        // This substitutes a loopback fixture for an authenticated OS carrier.
        // It tests actual TLS/guard plumbing, never native destination proof.
        let authority=Authority::new().unwrap();let lease=authority.publish(context(),deadline()).unwrap();let budget=SessionBudget::new(1).unwrap();
        let(guard,closed,prepared)=gate(true,None);let(session,client)=session(&budget,&lease,guard);let ready=session.authorize(&authority,None).unwrap();
        let identity=Identity::new(HOST);let trust=UpstreamTrust::new(vec![identity.root.clone()]).unwrap();let(peer,server)=responding_server(&identity,b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nreply".to_vec(),Duration::ZERO);
        let route=RoutePolicy::new(&scope(),HOST.into(),lease.context().clone(),[]).unwrap().resolve(["8.8.8.8".parse().unwrap()],deadline()).unwrap();
        let flushes=Arc::new(AtomicUsize::new(0));let probe=flushes.clone();
        let reply=ready.send_via_budget(&authority,|budget|Upstream::establish_mediated_with_budget(route,&trust,budget,|address,budget|{
            assert_eq!(address,"8.8.8.8:443".parse().unwrap());budget.remaining().unwrap();
            Ok(Box::new(FixtureNetwork{stream:peer,flushes,fail_flush:Arc::new(AtomicBool::new(false))}))
        }),io_deadline()).unwrap();
        closed.store(true,Ordering::Release);assert!(budget.reserve().is_err());reply.relay().unwrap();
        assert_eq!(server.join().unwrap(),br#"{"prompt":"safe"}"#);assert!(client.join().unwrap().ends_with(b"\r\n\r\nreply"));assert!(probe.load(Ordering::Acquire)>0);assert_eq!(prepared.load(Ordering::Acquire),1);assert!(budget.reserve().is_ok());
    }
    #[test]
    fn mediated_final_flush_failure_consumes_the_transfer_and_closes_its_slot(){
        let authority=Authority::new().unwrap();let lease=authority.publish(context(),deadline()).unwrap();let budget=SessionBudget::new(1).unwrap();
        let(guard,_,_)=gate(true,None);let(session,client)=session(&budget,&lease,guard);let ready=session.authorize(&authority,None).unwrap();
        let identity=Identity::new(HOST);let trust=UpstreamTrust::new(vec![identity.root.clone()]).unwrap();let(peer,server)=upstream_server(&identity);
        let route=RoutePolicy::new(&scope(),HOST.into(),lease.context().clone(),[]).unwrap().resolve(["8.8.8.8".parse().unwrap()],deadline()).unwrap();
        let fail=Arc::new(AtomicBool::new(false));let flushes=Arc::new(AtomicUsize::new(0));
        let result=ready.send_via_budget(&authority,|budget|{
            let upstream=Upstream::establish_mediated_with_budget(route,&trust,budget,|_,_|Ok(Box::new(FixtureNetwork{stream:peer,flushes:flushes.clone(),fail_flush:fail.clone()})))?;
            fail.store(true,Ordering::Release);Ok(upstream)
        },io_deadline());
        assert!(result.is_err());assert!(flushes.load(Ordering::Acquire)>0);
        // An error is terminal even if some request bytes already reached the
        // fixture. Do not infer zero delivery or retry the consumed request.
        let observed=server.join().unwrap();assert!(packet(HOST,"safe").starts_with(&observed));assert!(client.join().unwrap().is_empty());assert!(budget.reserve().is_ok());
    }
    #[test]
    fn mediated_connect_factory_receives_the_shorter_route_budget(){
        let authority=Authority::new().unwrap();let lease=authority.publish(context(),deadline()).unwrap();let budget=SessionBudget::new(1).unwrap();
        let(guard,_,_)=gate(true,None);let(session,client)=session(&budget,&lease,guard);let ready=session.authorize(&authority,None).unwrap();
        let until=Instant::now()+Duration::from_secs(1);let route=RoutePolicy::new(&scope(),HOST.into(),lease.context().clone(),[]).unwrap().resolve(["8.8.8.8".parse().unwrap()],until).unwrap();
        let identity=Identity::new(HOST);let trust=UpstreamTrust::new(vec![identity.root.clone()]).unwrap();let mut called=false;
        let result=ready.send_via_budget(&authority,|budget|Upstream::establish_mediated_with_budget(route,&trust,budget,|_,capped|{
            called=true;assert_eq!(capped.deadline().monotonic(),until);Err(Error::Configuration)
        }),io_deadline());
        assert!(called);assert!(matches!(result,Err(SessionError::Transport(Error::Configuration))));assert!(client.join().unwrap().is_empty());assert!(budget.reserve().is_ok());
    }
    #[test]
    fn mediated_reply_phase_activates_only_after_a_successful_network_barrier(){
        for mode in 0..3{
            let authority=Authority::new().unwrap();let lease=authority.publish(context(),deadline()).unwrap();let budget=SessionBudget::new(1).unwrap();let(guard,request_closed,_)=gate(true,None);
            let(session,client)=session(&budget,&lease,guard);let ready=session.authorize(&authority,None).unwrap();
            let identity=Identity::new(HOST);let trust=UpstreamTrust::new(vec![identity.root.clone()]).unwrap();let(peer,server)=if mode==0{responding_server(&identity,b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nreply".to_vec(),Duration::ZERO)}else{upstream_server(&identity)};
            let route=RoutePolicy::new(&scope(),HOST.into(),lease.context().clone(),[]).unwrap().resolve(["8.8.8.8".parse().unwrap()],deadline()).unwrap();
            let phase=Arc::new(AtomicUsize::new(0));let activations=Arc::new(AtomicUsize::new(0));let fail_flush=Arc::new(AtomicBool::new(false));
            let result=ready.send_via_budget(&authority,|budget|{
                let upstream=Upstream::establish_mediated_with_budget(route,&trust,budget,|_,_|Ok(Box::new(PhaseNetwork{inner:FixtureNetwork{stream:peer,flushes:Arc::new(AtomicUsize::new(0)),fail_flush:fail_flush.clone()},phase:phase.clone(),activations:activations.clone(),fail_activate:mode==2})))?;
                fail_flush.store(mode==1,Ordering::Release);Ok(upstream)
            },io_deadline());
            if mode==0{
                let reply=result.unwrap();assert_eq!(phase.load(Ordering::Acquire),3);assert_eq!(activations.load(Ordering::Acquire),1);request_closed.store(true,Ordering::Release);reply.relay().unwrap();assert!(client.join().unwrap().ends_with(b"\r\n\r\nreply"));
            }else{
                assert!(result.is_err());assert_ne!(phase.load(Ordering::Acquire),3);assert_eq!(activations.load(Ordering::Acquire),usize::from(mode==2));assert!(client.join().unwrap().is_empty());
            }
            let received=server.join().unwrap();if mode==0{assert_eq!(received,br#"{"prompt":"safe"}"#);}else{assert!(packet(HOST,"safe").starts_with(&received));}assert!(budget.reserve().is_ok());
        }
    }
}


#[derive(Default)]
struct ObservedReply { metadata: Vec<milvago_proxy_core::ResponseMetadata>, body: Vec<u8>, discarded: usize }
impl milvago_proxy_core::ResponseObserver for ObservedReply {
    fn begin(&mut self,value:milvago_proxy_core::ResponseMetadata){self.metadata.push(value);}
    fn body(&mut self,bytes:&[u8]){self.body.extend_from_slice(bytes);}
    fn discard(&mut self){self.metadata.clear();self.body.clear();self.discarded+=1;}
}
#[test]
fn tls_observed_response_keeps_the_exact_reply_and_does_not_reapply_request_dlp(){
    let mut observed=ObservedReply::default();
    let (result,client,upstream)=returning_response_observed(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nSet-Cookie: synthetic=value\r\nContent-Length: 10\r\n\r\nrestricted".to_vec(),true,false,Duration::ZERO,&mut observed);
    assert_eq!(result.unwrap().body_bytes,10);assert_eq!(upstream,br#"{"prompt":"safe"}"#);assert!(client.ends_with(b"\r\n\r\nrestricted"));
    assert_eq!(observed.body,b"restricted");assert_eq!(observed.metadata.len(),1);assert_eq!(observed.discarded,0);
}
#[test]
fn tls_observed_response_discards_when_framing_or_the_original_response_window_fails(){
    for(response,delay)in[
        (b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n{}".as_slice(),Duration::ZERO),
        (b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}".as_slice(),Duration::from_millis(100)),
        (b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n{}".as_slice(),Duration::ZERO),
    ]{
        let mut observed=ObservedReply::default();let(result,_,_)=returning_response_observed(response.to_vec(),false,false,delay,&mut observed);
        assert!(result.is_err());assert!(observed.body.is_empty()&&observed.metadata.is_empty());assert!(observed.discarded>0);
    }
}
#[test]
fn session_observed_reply_retains_the_same_custody_and_budget_until_relay_finishes(){
    let authority=Authority::new().unwrap();let lease=authority.publish(context(),deadline()).unwrap();let budget=SessionBudget::new(1).unwrap();
    let(session,client)=admitting_session(&budget,&lease,Effect::Warn,"public");let ready=session.authorize(&authority,None).unwrap();
    let identity=Identity::new(HOST);let trust=UpstreamTrust::new(vec![identity.root.clone()]).unwrap();
    let(peer,server)=responding_server(&identity,b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: 9\r\n\r\ndata: x\n\n".to_vec(),Duration::ZERO);
    let reply=ready.send_via_bounded(&authority,|until|Upstream::establish_bounded(&scope(),HOST.into(),peer,&trust,until),IoDeadline::new(deadline(),SystemTime::now()+Duration::from_secs(5)).unwrap()).unwrap();
    assert!(matches!(budget.reserve(),Err(SessionError::Capacity)));let mut observed=ObservedReply::default();
    assert_eq!(reply.relay_observed(&mut observed).unwrap().body_bytes,9);assert_eq!(observed.body,b"data: x\n\n");assert_eq!(observed.discarded,0);
    assert_eq!(server.join().unwrap(),br#"{"prompt":"public"}"#);assert!(client.join().unwrap().ends_with(b"data: x\n\n"));assert!(budget.reserve().is_ok());
}
