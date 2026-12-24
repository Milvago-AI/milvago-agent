//! Bounded TLS 1.2/1.3 streams for an authenticated local AI proxy adapter.
//!
//! This crate creates no listener, resolves no DNS and installs no certificate.
//! The adapter must authorize the OS peer, scope, upstream socket/IP and trust
//! material before using it. Only one inspected request may cross each stream.
#![forbid(unsafe_code)]

mod session;
mod deadline;
mod stream;
pub use deadline::{IoDeadline,DeadlineGuard};
pub use stream::MediatedStream;
use deadline::{CheckedIo,IoState,finish_response_window};
use stream::{DeadlineSocket,Socket};
pub use session::{Confirmation, JsonAdmission, JsonSession, ReadySession, ReplySession, ReviewHandle, SessionBudget, SessionError, SessionSlot};

use milvago_proxy_core::{Authority, Context, Failure, FenceFailure, Permit, ReadFailure, Request, ResolvedRoute, Scope,
    relay_response_observed, ResponseObserver, Ingress, ResponseError, ResponseFailure, ResponseReport, ResponseTo};
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned,
    client::Resumption, pki_types::{CertificateDer, PrivateKeyDer, ServerName},
    server::{ClientHello, NoServerSessionStorage, ResolvesServerCert}, sign::CertifiedKey};
use std::{fmt, io::{self, Read, Write}, net::{SocketAddr, TcpStream}, sync::Arc, time::{Duration, Instant}};

const HTTP1: &[u8] = b"http/1.1";
pub const MAX_CONNECTION_LIFETIME: Duration = Duration::from_secs(30);
pub const MAX_RESPONSE_LIFETIME: Duration = Duration::from_secs(180);

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Scope, Configuration, Deadline, Handshake, Protocol, HostMismatch, IngressMismatch, Destination, AlreadyRead,
    Io(io::ErrorKind), Request(ReadFailure), Forward(Failure), Response(ResponseFailure),
}

fn io_error(error: io::Error) -> Error { Error::Io(error.kind()) }

struct FixedIdentity { host: String, key: Arc<CertifiedKey> }
impl fmt::Debug for FixedIdentity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result { formatter.write_str("FixedIdentity") }
}
impl ResolvesServerCert for FixedIdentity {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        (hello.server_name() == Some(self.host.as_str())).then(|| self.key.clone())
    }
}

/// An in-memory, single-host identity supplied by the trusted certificate broker.
/// It cannot answer SNI for another name or export its TLS configuration.
pub struct InboundIdentity { host: String, config: Arc<ServerConfig> }
impl InboundIdentity {
    pub fn new(scope: &Scope, host: String, chain: Vec<CertificateDer<'static>>, key: PrivateKeyDer<'static>) -> Result<Self, Error> {
        if !scope.contains(&host) { return Err(Error::Scope); }
        if chain.is_empty() || chain.len() > 8 || chain.iter().any(|cert| cert.is_empty() || cert.len() > 16 * 1024)
            || chain.iter().map(|cert| cert.len()).sum::<usize>() > 64 * 1024
            || key.secret_der().is_empty() || key.secret_der().len() > 16 * 1024 { return Err(Error::Configuration); }
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let certified = CertifiedKey::from_der(chain, key, &provider).map_err(|_| Error::Configuration)?;
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions().map_err(|_| Error::Configuration)?
            .with_no_client_auth().with_cert_resolver(Arc::new(FixedIdentity { host: host.clone(), key: Arc::new(certified) }));
        config.alpn_protocols = vec![HTTP1.to_vec()];
        config.max_early_data_size = 0;
        config.send_half_rtt_data = false;
        config.send_tls13_tickets = 0;
        config.session_storage = Arc::new(NoServerSessionStorage {});
        config.enable_secret_extraction = false;
        Ok(Self { host, config: Arc::new(config) })
    }
}

/// A validated TLS client configuration with mandatory chain/name verification.
/// Trust anchors come from authenticated administration, never a request body.
pub struct UpstreamTrust { config: Arc<ClientConfig> }
impl UpstreamTrust {
    pub fn new(anchors: Vec<CertificateDer<'static>>) -> Result<Self, Error> {
        if anchors.is_empty() || anchors.len() > 256 || anchors.iter().any(|cert| cert.is_empty() || cert.len() > 16 * 1024)
            || anchors.iter().map(|cert| cert.len()).sum::<usize>() > 1024 * 1024 { return Err(Error::Configuration); }
        let mut roots = RootCertStore::empty();
        for anchor in anchors { roots.add(anchor).map_err(|_| Error::Configuration)?; }
        Self::from_trust_anchors(roots.roots)
    }
    /// Trusted adapters may use an already decoded, authenticated root set.
    /// This keeps the same mandatory chain/name verifier as DER input.
    pub fn from_trust_anchors(anchors: Vec<rustls::pki_types::TrustAnchor<'static>>) -> Result<Self, Error> {
        if anchors.is_empty() || anchors.len() > 256 { return Err(Error::Configuration); }
        let mut total = 0usize;
        for anchor in &anchors {
            if anchor.subject.is_empty() || anchor.subject_public_key_info.is_empty() { return Err(Error::Configuration); }
            for field in [anchor.subject.as_ref(), anchor.subject_public_key_info.as_ref(), anchor.name_constraints.as_ref().map_or(&[][..], |value| value.as_ref())] {
                if field.len() > 16 * 1024 { return Err(Error::Configuration); }
                total = total.checked_add(field.len()).ok_or(Error::Configuration)?;
                if total > 1024 * 1024 { return Err(Error::Configuration); }
            }
        }
        let roots = RootCertStore { roots: anchors };
        let mut config = ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions().map_err(|_| Error::Configuration)?
            .with_root_certificates(roots).with_no_client_auth();
        config.alpn_protocols = vec![HTTP1.to_vec()];
        config.enable_early_data = false;
        config.resumption = Resumption::disabled();
        config.enable_secret_extraction = false;
        Ok(Self { config: Arc::new(config) })
    }
}

pub struct Incoming {
    host: String,
    stream: Option<StreamOwned<ServerConnection, DeadlineSocket>>,
    request_read: bool,
    ingress: Option<Ingress>,
}
impl Incoming {
    pub fn accept(stream: TcpStream, identity: &InboundIdentity, deadline: Instant) -> Result<Self, Error> {
        Self::accept_bounded(stream,identity,IoDeadline::from_instant(deadline)?)
    }
    pub fn accept_bounded(stream:TcpStream,identity:&InboundIdentity,deadline:IoDeadline)->Result<Self,Error>{
        Self::accept_socket(Socket::Tcp(stream),identity,deadline,IoState::default())
    }
    pub fn accept_guarded(stream:TcpStream,identity:&InboundIdentity,deadline:IoDeadline,guard:Arc<dyn DeadlineGuard>)->Result<Self,Error>{
        Self::accept_socket(Socket::Tcp(stream),identity,deadline,IoState::guarded(guard))
    }
    /// The OS adapter must authenticate and retain this owned channel's actual
    /// sender before calling. A Unix FD and a deadline guard are not OS proof.
    #[cfg(unix)]
    pub fn accept_unix_guarded(stream:std::os::unix::net::UnixStream,identity:&InboundIdentity,deadline:IoDeadline,guard:Arc<dyn DeadlineGuard>)->Result<Self,Error>{
        Self::accept_socket(Socket::Unix(stream),identity,deadline,IoState::guarded(guard))
    }
    fn accept_socket(socket:Socket,identity:&InboundIdentity,deadline:IoDeadline,state:IoState)->Result<Self,Error>{
        let mut sock = DeadlineSocket::new(socket,deadline,state)?;
        let mut conn = ServerConnection::new(identity.config.clone()).map_err(|_| Error::Configuration)?;
        conn.set_buffer_limit(Some(256 * 1024));
        while conn.is_handshaking() { conn.complete_io(&mut sock).map_err(|_| Error::Handshake)?; }
        sock.state.check(deadline).map_err(io_error)?;
        if conn.server_name() != Some(identity.host.as_str()) { return Err(Error::HostMismatch); }
        if conn.alpn_protocol().is_some_and(|protocol| protocol != HTTP1) { return Err(Error::Protocol); }
        sock.handshake_budget = None;
        Ok(Self { host: identity.host.clone(), stream: Some(StreamOwned::new(conn, sock)), request_read: false, ingress: None })
    }

    /// A second request or any failed read permanently closes this stream.
    pub fn read_request(&mut self, scope: &Scope) -> Result<Request, Error> {
        if self.request_read { self.stream.take(); return Err(Error::AlreadyRead); }
        self.request_read = true;
        let stream = self.stream.as_mut().ok_or(Error::AlreadyRead)?;
        let deadline = stream.sock.deadline;
        let state=stream.sock.state.clone();
        let result = Request::read_from(scope, &self.host, &mut CheckedIo::new(stream,deadline,state), deadline.monotonic()).map_err(Error::Request)
            .and_then(|request| request.bind_ingress().map_err(|error| Error::Request(ReadFailure::Protocol(error))))
            .map(|(request, ingress)| { self.ingress = Some(ingress); request });
        if result.is_err() { self.stream.take(); }
        result
    }
}

/// One connector call's original clocks and extra OS limits, bound to the
/// already inspected host/context. It issues no route or process authority.
pub struct ConnectBudget{deadline:IoDeadline,state:IoState,context:Context,host:String}
impl ConnectBudget{
    pub fn remaining(&self)->io::Result<Duration>{self.state.check(self.deadline)}
    pub fn deadline(&self)->IoDeadline{self.deadline}
}

/// A handshaken connection to one authorized upstream host. Prefer the resolved
/// constructors; the raw entry point requires an already verified OS adapter.
pub struct Upstream { host: String, route_context: Option<Context>, stream: StreamOwned<ClientConnection, DeadlineSocket> }
impl Upstream {
    pub fn establish(scope: &Scope, host: String, stream: TcpStream, trust: &UpstreamTrust, deadline: Instant) -> Result<Self, Error> {
        Self::establish_bounded(scope,host,stream,trust,IoDeadline::from_instant(deadline)?)
    }
    pub fn establish_bounded(scope:&Scope,host:String,stream:TcpStream,trust:&UpstreamTrust,deadline:IoDeadline)->Result<Self,Error>{
        Self::establish_state(scope,host,stream,trust,deadline,IoState::default())
    }
    /// Low-level adapter entry: the adapter must have vetted the connected
    /// destination. Prefer the resolved-socket entry when a route is available.
    pub fn establish_with_budget(scope:&Scope,host:String,stream:TcpStream,trust:&UpstreamTrust,budget:&ConnectBudget)->Result<Self,Error>{
        if host!=budget.host{return Err(Error::HostMismatch);}
        let mut upstream=Self::establish_state(scope,host,stream,trust,budget.deadline,budget.state.clone())?;
        upstream.route_context=Some(budget.context.clone());Ok(upstream)
    }
    fn establish_state(scope:&Scope,host:String,stream:TcpStream,trust:&UpstreamTrust,deadline:IoDeadline,state:IoState)->Result<Self,Error>{
        Self::establish_socket_state(scope,host,Socket::Tcp(stream),trust,deadline,state)
    }
    fn establish_socket_state(scope:&Scope,host:String,stream:Socket,trust:&UpstreamTrust,deadline:IoDeadline,state:IoState)->Result<Self,Error>{
        if !scope.contains(&host) { return Err(Error::Scope); }
        let name = ServerName::try_from(host.clone()).map_err(|_| Error::Scope)?;
        let mut sock = DeadlineSocket::new(stream,deadline,state)?;
        let mut conn = ClientConnection::new(trust.config.clone(), name).map_err(|_| Error::Configuration)?;
        conn.set_buffer_limit(Some(256 * 1024));
        while conn.is_handshaking() { conn.complete_io(&mut sock).map_err(|_| Error::Handshake)?; }
        sock.state.check(deadline).map_err(io_error)?;
        if conn.alpn_protocol().is_some_and(|protocol| protocol != HTTP1) { return Err(Error::Protocol); }
        sock.handshake_budget = None;
        Ok(Self { host, route_context: None, stream: StreamOwned::new(conn, sock) })
    }

    /// Dial concrete validated addresses only, with no second DNS lookup, no
    /// environment proxy and one absolute deadline shared by every candidate.
    pub fn establish_resolved(route: ResolvedRoute, trust: &UpstreamTrust, deadline: Instant) -> Result<Self, Error> {
        let deadline=IoDeadline::from_instant(deadline.min(route.deadline()))?;
        Self::establish_resolved_bounded(route,trust,deadline)
    }
    pub fn establish_resolved_bounded(route:ResolvedRoute,trust:&UpstreamTrust,deadline:IoDeadline)->Result<Self,Error>{
        Self::resolve_state(route,trust,deadline,IoState::default())
    }
    pub fn establish_resolved_with_budget(route:ResolvedRoute,trust:&UpstreamTrust,budget:&ConnectBudget)->Result<Self,Error>{
        Self::match_budget(&route,budget)?;Self::resolve_state(route,trust,budget.deadline,budget.state.clone())
    }
    /// The authenticated adapter must independently bind the concrete address
    /// to its retained OS flow. There is one attempt and no hostname redial.
    /// All subsequent carrier calls receive the current request/response guard.
    pub fn establish_mediated_with_budget(route:ResolvedRoute,trust:&UpstreamTrust,budget:&ConnectBudget,connect:impl FnOnce(SocketAddr,&ConnectBudget)->Result<Box<dyn MediatedStream>,Error>)->Result<Self,Error>{
        Self::match_budget(&route,budget)?;
        let deadline=budget.deadline.cap_monotonic(route.deadline());
        budget.state.check(deadline).map_err(io_error)?;
        let address=*route.addresses().first().ok_or(Error::Destination)?;
        let capped=ConnectBudget{deadline,state:budget.state.clone(),context:budget.context.clone(),host:budget.host.clone()};
        let stream=connect(SocketAddr::new(address,443),&capped)?;
        capped.remaining().map_err(io_error)?;
        let scope=Scope::new([route.host().to_owned()]).map_err(|_|Error::Scope)?;
        let mut upstream=Self::establish_socket_state(&scope,route.host().to_owned(),Socket::Mediated(stream),trust,deadline,budget.state.clone())?;
        upstream.route_context=Some(route.context().clone());Ok(upstream)
    }
    fn match_budget(route:&ResolvedRoute,budget:&ConnectBudget)->Result<(),Error>{
        if route.context()!=&budget.context||route.host()!=budget.host{return Err(Error::Destination);}Ok(())
    }
    fn resolve_state(route:ResolvedRoute,trust:&UpstreamTrust,deadline:IoDeadline,state:IoState)->Result<Self,Error>{
        let deadline=deadline.capped(IoDeadline::from_instant(deadline.monotonic().min(route.deadline()))?);
        let mut last = io::ErrorKind::NotConnected;
        for address in route.addresses() {
            let left = state.check(deadline).map_err(io_error)?;
            let destination = SocketAddr::new(*address, 443);
            match TcpStream::connect_timeout(&destination, left) {
                Ok(stream) => {state.check(deadline).map_err(io_error)?;return Self::resolved_socket_state(route,stream,trust,deadline,state);},
                Err(error) => last = error.kind(),
            }
        }
        Err(Error::Io(last))
    }

    /// For an OS adapter that already owns the connected socket. Peer IP/port
    /// must be one of the exact validated candidates before any TLS bytes leave.
    pub fn establish_on_resolved_socket(route: ResolvedRoute, stream: TcpStream, trust: &UpstreamTrust, deadline: Instant) -> Result<Self, Error> {
        let deadline=IoDeadline::from_instant(deadline.min(route.deadline()))?;
        Self::establish_on_resolved_socket_bounded(route,stream,trust,deadline)
    }
    pub fn establish_on_resolved_socket_bounded(route:ResolvedRoute,stream:TcpStream,trust:&UpstreamTrust,deadline:IoDeadline)->Result<Self,Error>{
        Self::resolved_socket_state(route,stream,trust,deadline,IoState::default())
    }
    pub fn establish_on_resolved_socket_with_budget(route:ResolvedRoute,stream:TcpStream,trust:&UpstreamTrust,budget:&ConnectBudget)->Result<Self,Error>{
        Self::match_budget(&route,budget)?;Self::resolved_socket_state(route,stream,trust,budget.deadline,budget.state.clone())
    }
    fn resolved_socket_state(route:ResolvedRoute,stream:TcpStream,trust:&UpstreamTrust,deadline:IoDeadline,state:IoState)->Result<Self,Error>{
        let deadline=deadline.capped(IoDeadline::from_instant(deadline.monotonic().min(route.deadline()))?);
        state.check(deadline).map_err(io_error)?;
        let peer = stream.peer_addr().map_err(io_error)?;
        if peer.port() != 443 || !route.addresses().contains(&peer.ip()) { return Err(Error::Destination); }
        let scope = Scope::new([route.host().to_owned()]).map_err(|_| Error::Scope)?;
        let mut upstream = Self::establish_state(&scope,route.host().to_owned(),stream,trust,deadline,state)?;
        upstream.route_context = Some(route.context().clone());
        Ok(upstream)
    }

    pub fn cap_io_deadline(&mut self,deadline:IoDeadline){self.stream.sock.deadline=self.stream.sock.deadline.capped(deadline);}
    fn bind_budget(&mut self,budget:&ConnectBudget)->Result<(),Error>{
        budget.remaining().map_err(io_error)?;
        if self.host!=budget.host||self.route_context.as_ref().is_some_and(|context|context!=&budget.context){return Err(Error::Destination);}
        self.stream.sock.state.terminal().map_err(io_error)?;
        if !self.stream.sock.state.same_channel(&budget.state){
            if self.stream.sock.state.has_guard()||budget.state.has_guard(){return Err(Error::Configuration);}
            self.stream.sock.state=budget.state.clone();
        }
        self.cap_io_deadline(budget.deadline);Ok(())
    }

    /// Hold the adapter's authority publication fence for this complete call.
    /// Both values are consumed even on error; no partial request may be retried.
    pub fn forward(mut self, mut permit: Permit, current: &Context) -> Result<Sent, Error> {
        let (written, response_to, ingress, response_deadline) = self.forward_inner(&mut permit, current)?;
        Ok(Sent { stream: self.stream, host: self.host, ingress, written, response_to, response_deadline, response_started: false })
    }

    /// Prefer this entry point when the adapter uses the shared authority gate.
    /// Its fence covers deadline capping, final validation and the TLS flush.
    pub fn forward_authorized(mut self, permit: Permit, authority: &Authority) -> Result<Sent, Error> {
        let (written, response_to, ingress, response_deadline) = authority.with_permit(permit, |permit, current| self.forward_inner(permit, current))
            .map_err(|error| match error { FenceFailure::Authority(error) => Error::Forward(error), FenceFailure::Transfer(error) => error })?;
        Ok(Sent { stream: self.stream, host: self.host, ingress, written, response_to, response_deadline, response_started: false })
    }

    fn forward_inner(&mut self, permit: &mut Permit, current: &Context) -> Result<(usize, ResponseTo, Option<Ingress>, IoDeadline), Error> {
        if permit.host() != Some(self.host.as_str()) { return Err(Error::HostMismatch); }
        if self.route_context.as_ref().is_some_and(|context| !permit.matches_context(context)) { return Err(Error::Forward(Failure::ContextChanged)); }
        self.stream.sock.cap_deadline(permit.deadline());
        let response_to = if permit.method() == Some("HEAD") { ResponseTo::Head } else { ResponseTo::Other };
        let ingress = permit.ingress();
        let deadline=self.stream.sock.deadline;
        let state=self.stream.sock.state.clone();
        state.preflight_response(deadline).map_err(io_error)?;
        let mut checked=CheckedIo::new(&mut self.stream,deadline,state.clone());
        let written = permit.forward(current, Instant::now(), &mut checked).map_err(Error::Forward)?;
        drop(checked);
        let prepared=state.prepare_response(deadline).map_err(io_error)?;
        self.stream.sock.prepare_response(&prepared).map_err(io_error)?;
        let response=finish_response_window(&mut CheckedIo::new(&mut self.stream,deadline,state.clone()))?;
        // A TLS implementation may have no buffered record left to flush.
        // The mediated network barrier is still required for this phase.
        CheckedIo::new(&mut self.stream.sock,deadline,state.clone()).flush().map_err(io_error)?;
        self.stream.sock.activate_response(&prepared).map_err(io_error)?;
        self.stream.sock.state=prepared.finish(response).map_err(io_error)?;
        Ok((written, response_to, ingress, response))
    }
}

/// Read-only upstream response channel: it cannot send another request. Prefer
/// relay_to for framing/budgets; raw readers must enforce their own codec bounds.
pub struct Sent { stream: StreamOwned<ClientConnection, DeadlineSocket>, host: String, ingress: Option<Ingress>, written: usize, response_to: ResponseTo, response_deadline: IoDeadline, response_started: bool }
impl Sent {
    pub fn request_bytes_written(&self) -> usize { self.written }
    pub fn cap_response_deadline(&mut self, deadline: Instant) { self.response_deadline=self.response_deadline.cap_monotonic(deadline); }
    pub fn cap_response_io_deadline(&mut self,deadline:IoDeadline){self.response_deadline=self.response_deadline.capped(deadline);}

    /// Return exactly one HTTP/1 response to the matching client stream, then
    /// close both TLS connections. A separate bounded response lifetime cannot
    /// authorize another request or renew the consumed outbound permit.
    pub fn relay_to(self, incoming: Incoming, deadline: Instant) -> Result<ResponseReport, Error> {
        let budget=IoDeadline::from_instant(deadline.min(self.response_deadline.monotonic()))?;
        self.relay_to_bounded(incoming,budget)
    }
    pub fn relay_to_bounded(self,incoming:Incoming,deadline:IoDeadline)->Result<ResponseReport,Error>{
        self.relay_to_bounded_observed(incoming,deadline,&mut ())
    }
    /// Observation never renews the admitted response window or its guards.
    pub fn relay_to_bounded_observed(mut self,mut incoming:Incoming,deadline:IoDeadline,observer:&mut dyn ResponseObserver)->Result<ResponseReport,Error>{
        let result=(||{
        if self.response_started || !incoming.request_read { return Err(Error::AlreadyRead); }
        if incoming.host != self.host { return Err(Error::HostMismatch); }
        if self.ingress.is_none() || self.ingress != incoming.ingress { return Err(Error::IngressMismatch); }
        let deadline=deadline.capped(self.response_deadline);deadline.remaining()?;
        let client = incoming.stream.as_mut().ok_or(Error::AlreadyRead)?;
        client.sock.state=client.sock.state.bind_response(&self.stream.sock.state).map_err(io_error)?;
        self.stream.sock.deadline = deadline;
        client.sock.deadline = deadline;
        let upstream_state=self.stream.sock.state.clone();let client_state=client.sock.state.clone();
        let result = relay_response_observed(&mut CheckedIo::new(&mut self.stream,deadline,upstream_state), &mut CheckedIo::new(client,deadline,client_state.clone()), self.response_to, deadline.monotonic(), observer).map_err(Error::Response)?;
        client.conn.send_close_notify(); CheckedIo::new(client,deadline,client_state).flush().map_err(|error| Error::Response(ResponseFailure { kind: ResponseError::Io(error.kind()), written: result.written }))?;
        Ok(result)
        })();
        // Includes a late TLS close/flush failure, after HTTP framing succeeded.
        if result.is_err(){observer.discard();}
        result
    }
}
impl Read for Sent {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.response_started = true;
        self.stream.sock.state.check(self.response_deadline)?;
        if bytes.is_empty() { return Ok(0); }
        self.stream.sock.deadline = self.response_deadline;
        // A late TLS read must not leave post-deadline plaintext in the caller's
        // buffer even when rustls had already buffered part of the response.
        let state=self.stream.sock.state.clone();
        CheckedIo::new(&mut self.stream,self.response_deadline,state).read(bytes)
    }
}
