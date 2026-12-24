use crate::{Error,Incoming,InboundIdentity,Upstream,UpstreamTrust,IoDeadline,Sent,ConnectBudget,DeadlineGuard,deadline::IoState};
use milvago_proxy_core::{Authority, Context, Decision, Failure, FenceFailure, Ingress, Lease, Permit, ResolvedRoute, ResponseReport, Scope};
use milvago_proxy_inspection::{self as inspection, Inspection, JsonRoute, Snapshot};
use std::{net::TcpStream, sync::{Arc, atomic::{AtomicUsize, Ordering}}, time::Instant};
use subtle::ConstantTimeEq;

#[derive(Debug, PartialEq, Eq)]
pub enum SessionError { Capacity, Configuration, Entropy, ReviewMismatch, ReviewAlreadyIssued, NotReviewable,
    Context(Failure), Inspection(inspection::Error), Transport(Error) }

struct Budget { limit: usize, held: AtomicUsize }
#[derive(Clone)]
pub struct SessionBudget(Arc<Budget>);
impl SessionBudget {
    /// Keep one budget across a listener's policy reloads, and reserve before
    /// spawning a worker. Holding a review or streaming reply retains its slot.
    pub fn new(limit: usize) -> Result<Self, SessionError> {
        if !(1..=64).contains(&limit) { return Err(SessionError::Configuration); }
        Ok(Self(Arc::new(Budget { limit, held: AtomicUsize::new(0) })))
    }
    pub fn reserve(&self) -> Result<SessionSlot, SessionError> {
        self.0.held.fetch_update(Ordering::AcqRel, Ordering::Acquire, |held| (held < self.0.limit).then_some(held + 1))
            .map_err(|_| SessionError::Capacity)?;
        Ok(SessionSlot(self.0.clone()))
    }
}
pub struct SessionSlot(Arc<Budget>);
impl Drop for SessionSlot { fn drop(&mut self) { self.0.held.fetch_sub(1, Ordering::AcqRel); } }

/// Inputs are already authenticated by the OS/policy adapter. Construction only
/// checks their consistency; it never verifies a signature or an OS identity.
pub struct JsonAdmission<'a> {
    scope: &'a Scope, lease: &'a Lease, snapshot: &'a Snapshot, route: &'a JsonRoute, deadline: IoDeadline,
}
impl<'a> JsonAdmission<'a> {
    pub fn new(scope: &'a Scope, lease: &'a Lease, snapshot: &'a Snapshot, route: &'a JsonRoute, deadline: Instant) -> Result<Self, SessionError> {
        let deadline=deadline.min(lease.deadline()).min(Instant::now()+crate::MAX_CONNECTION_LIFETIME);
        Self::new_bounded(scope,lease,snapshot,route,IoDeadline::from_instant(deadline).map_err(SessionError::Transport)?)
    }
    pub fn new_bounded(scope:&'a Scope,lease:&'a Lease,snapshot:&'a Snapshot,route:&'a JsonRoute,deadline:IoDeadline)->Result<Self,SessionError>{
        if snapshot.context() != lease.context() { return Err(SessionError::Context(Failure::ContextChanged)); }
        let mono=deadline.monotonic().min(lease.deadline()).min(Instant::now()+crate::MAX_CONNECTION_LIFETIME);
        let deadline=deadline.capped(IoDeadline::from_instant(mono).map_err(SessionError::Transport)?);
        deadline.remaining().map_err(|_|SessionError::Context(Failure::Expired))?;
        Ok(Self { scope, lease, snapshot, route, deadline })
    }
}

pub struct JsonSession {
    incoming:Incoming,inspection:Inspection,context:Context,ingress:Ingress,
    deadline:IoDeadline,state:IoState,review_issued:bool,slot:SessionSlot,
}
impl SessionSlot {
    pub fn accept_json(self, stream: TcpStream, identity: &InboundIdentity, admission: JsonAdmission<'_>) -> Result<JsonSession, SessionError> {
        let incoming=Incoming::accept_bounded(stream,identity,admission.deadline).map_err(SessionError::Transport)?;
        self.inspect_incoming(incoming,admission)
    }
    pub fn accept_json_guarded(self,stream:TcpStream,identity:&InboundIdentity,admission:JsonAdmission<'_>,guard:Arc<dyn DeadlineGuard>)->Result<JsonSession,SessionError>{
        let incoming=Incoming::accept_guarded(stream,identity,admission.deadline,guard).map_err(SessionError::Transport)?;
        self.inspect_incoming(incoming,admission)
    }
    #[cfg(unix)]
    pub fn accept_json_unix_guarded(self,stream:std::os::unix::net::UnixStream,identity:&InboundIdentity,admission:JsonAdmission<'_>,guard:Arc<dyn DeadlineGuard>)->Result<JsonSession,SessionError>{
        let incoming=Incoming::accept_unix_guarded(stream,identity,admission.deadline,guard).map_err(SessionError::Transport)?;
        self.inspect_incoming(incoming,admission)
    }
    /// The authenticated adapter selects the codec before TLS. Only its trusted
    /// callback may create the inspection context from a complete, held unit
    /// (for example binding an outgoing protocol model). The callback must run
    /// the closed codec and canonical inspection; this API supplies no OS proof.
    #[cfg(unix)]
    pub fn accept_json_unix_guarded_with(self,stream:std::os::unix::net::UnixStream,identity:&InboundIdentity,scope:&Scope,deadline:IoDeadline,guard:Arc<dyn DeadlineGuard>,inspect:impl FnOnce(milvago_proxy_core::Request)->Result<Inspection,SessionError>)->Result<JsonSession,SessionError>{
        let mut incoming=Incoming::accept_unix_guarded(stream,identity,deadline,guard).map_err(SessionError::Transport)?;
        let request=incoming.read_request(scope).map_err(SessionError::Transport)?;
        let ingress=request.ingress().ok_or(SessionError::Configuration)?;
        let inspection=inspect(request)?;
        let context=inspection.context().clone();
        let state=incoming.stream.as_ref().ok_or(SessionError::Configuration)?.sock.state.clone();
        state.check(deadline).map_err(|_|SessionError::Context(Failure::Expired))?;
        Ok(JsonSession{incoming,inspection,context,ingress,deadline,state,review_issued:false,slot:self})
    }
    fn inspect_incoming(self,mut incoming:Incoming,admission:JsonAdmission<'_>)->Result<JsonSession,SessionError>{
        let request = incoming.read_request(admission.scope).map_err(SessionError::Transport)?;
        let ingress = request.ingress().ok_or(SessionError::Configuration)?;
        let inspection = inspection::inspect_json(request, admission.snapshot, admission.route, admission.deadline.monotonic()).map_err(SessionError::Inspection)?;
        let state=incoming.stream.as_ref().ok_or(SessionError::Configuration)?.sock.state.clone();
        state.check(admission.deadline).map_err(|_|SessionError::Context(Failure::Expired))?;
        Ok(JsonSession { slot: self, incoming, inspection, context: admission.lease.context().clone(), ingress,
            deadline: admission.deadline, state, review_issued: false })
    }
}

/// This handle belongs to a private, authenticated user interface. Its nonce
/// must never be delivered to page script or treated as OS-peer authentication.
/// accept() follows an actual approval from the person for this exact transfer.
pub struct ReviewHandle { nonce: [u8;32], context: Context, ingress: Ingress, deadline: IoDeadline,state:IoState }
pub struct Confirmation { context: Context, ingress: Ingress, deadline: IoDeadline,state:IoState }
impl ReviewHandle {
    pub fn nonce(&self) -> [u8;32] { self.nonce }
    pub fn deadline(&self) -> Instant { self.deadline.monotonic() }
    pub fn io_deadline(&self)->IoDeadline{self.deadline}
    pub fn accept(self, response: [u8;32], authenticated_context: &Context) -> Result<Confirmation, SessionError> {
        self.state.check(self.deadline).map_err(|_|SessionError::Context(Failure::Expired))?;
        if authenticated_context != &self.context || !bool::from(self.nonce.ct_eq(&response)) { return Err(SessionError::ReviewMismatch); }
        Ok(Confirmation { context: self.context, ingress: self.ingress, deadline: self.deadline,state:self.state.clone() })
    }
}

impl JsonSession {
    pub fn context(&self) -> &Context { &self.context }
    pub fn decision(&self) -> Decision { self.inspection.decision() }
    pub fn decisions(&self) -> &[inspection::dlp::Decision] { self.inspection.decisions() }
    pub fn reason(&self) -> &str { self.inspection.reason() }
    pub fn transformed(&self) -> bool { self.inspection.transformed() }
    pub fn deadline(&self) -> Instant { self.deadline.monotonic() }
    pub fn io_deadline(&self)->IoDeadline{self.deadline}

    /// An authenticated review adapter may shorten this original budget before
    /// issuing its handle. Neither later reads nor retries can extend it.
    pub fn cap_io_deadline(&mut self,deadline:IoDeadline)->Result<(),SessionError>{
        self.deadline=self.deadline.capped(deadline);
        self.state.check(self.deadline).map_err(|_|SessionError::Context(Failure::Expired))?;Ok(())
    }

    /// Only the private OS review adapter may publish this complete final text.
    /// Reading it proves neither OS provenance nor an actual person's approval.
    pub fn review_preview(&self)->Result<&inspection::ReviewPreview,SessionError>{
        self.state.check(self.deadline).map_err(|_|SessionError::Context(Failure::Expired))?;
        self.inspection.review_preview().ok_or(SessionError::NotReviewable)
    }

    pub fn review(&mut self) -> Result<ReviewHandle, SessionError> {
        if self.review_issued { return Err(SessionError::ReviewAlreadyIssued); }
        if self.decision() != Decision::Confirm { return Err(SessionError::NotReviewable); }
        self.state.check(self.deadline).map_err(|_|SessionError::Context(Failure::Expired))?;
        let mut nonce = [0;32];
        rustls::crypto::ring::default_provider().secure_random.fill(&mut nonce).map_err(|_| SessionError::Entropy)?;
        self.review_issued = true;
        Ok(ReviewHandle { nonce, context: self.context.clone(), ingress: self.ingress, deadline: self.deadline,state:self.state.clone() })
    }

    /// A consumed/invalid/missing confirmation closes this session. It cannot
    /// approve a new transfer or extend the original inspection/lease deadline.
    pub fn authorize(self, authority: &Authority, confirmation: Option<Confirmation>) -> Result<ReadySession, SessionError> {
        self.state.check(self.deadline).map_err(|_|SessionError::Context(Failure::Expired))?;
        let current = authority.lease().map_err(SessionError::Context)?;
        let confirmed = if let Some(confirmation) = confirmation {
            if confirmation.context != self.context || confirmation.ingress != self.ingress { return Err(SessionError::ReviewMismatch); }
            confirmation.state.check(confirmation.deadline).map_err(|_|SessionError::Context(Failure::Expired))?;
            true
        } else { false };
        let permit = self.inspection.into_pending().decide(current.context(), Instant::now(), confirmed).map_err(SessionError::Context)?;
        Ok(ReadySession { slot: self.slot, incoming: self.incoming, permit, context: self.context,deadline:self.deadline,state:self.state })
    }
}

pub struct ReadySession { incoming:Incoming,permit:Permit,context:Context,deadline:IoDeadline,state:IoState,slot:SessionSlot }
fn fence(error: FenceFailure<Error>) -> SessionError {
    match error { FenceFailure::Authority(error) => SessionError::Context(error), FenceFailure::Transfer(error) => SessionError::Transport(error) }
}
impl ReadySession {
    pub fn exchange(self, authority: &Authority, route: ResolvedRoute, trust: &UpstreamTrust, response_deadline: Instant) -> Result<ResponseReport, SessionError> {
        let response=IoDeadline::from_instant(response_deadline.min(Instant::now()+crate::MAX_RESPONSE_LIFETIME)).map_err(SessionError::Transport)?;
        self.exchange_bounded(authority,route,trust,response)
    }
    pub fn exchange_bounded(self,authority:&Authority,route:ResolvedRoute,trust:&UpstreamTrust,response_deadline:IoDeadline)->Result<ResponseReport,SessionError>{
        self.send_bounded(authority,route,trust,response_deadline)?.relay()
    }

    /// Hold the authenticated configuration fence through send_bounded(), then
    /// release it before ReplySession::relay(). A reply retains its budget slot.
    pub fn send_bounded(self,authority:&Authority,route:ResolvedRoute,trust:&UpstreamTrust,response_deadline:IoDeadline)->Result<ReplySession,SessionError>{
        if route.context() != &self.context { return Err(SessionError::Context(Failure::ContextChanged)); }
        if route.host() != self.incoming.host { return Err(SessionError::Transport(Error::HostMismatch)); }
        self.send_via_budget(authority,|budget|Upstream::establish_resolved_with_budget(route,trust,budget),response_deadline)
    }

    /// A vetted OS adapter can supply a connected stream through this factory.
    /// It must enforce the signed destination/IP route and the supplied deadline.
    /// The factory is never invoked after authority withdrawal or expiry.
    pub fn exchange_via(self, authority: &Authority, connect: impl FnOnce(Instant) -> Result<Upstream, Error>, response_deadline: Instant) -> Result<ResponseReport, SessionError> {
        let response=IoDeadline::from_instant(response_deadline.min(Instant::now()+crate::MAX_RESPONSE_LIFETIME)).map_err(SessionError::Transport)?;
        self.exchange_via_bounded(authority,|deadline|connect(deadline.monotonic()),response)
    }

    /// The OS dialer must use the complete budget for every connect/handshake.
    /// A compatibility factory receiving only Instant cannot prove that contract.
    pub fn exchange_via_bounded(self,authority:&Authority,connect:impl FnOnce(IoDeadline)->Result<Upstream,Error>,response_deadline:IoDeadline)->Result<ResponseReport,SessionError>{
        self.send_via_bounded(authority,connect,response_deadline)?.relay()
    }

    /// The adapter's configuration fence covers this entire phase, including
    /// connect and the final TLS flush. This consumes all request authority.
    pub fn send_via_bounded(self,authority:&Authority,connect:impl FnOnce(IoDeadline)->Result<Upstream,Error>,response_deadline:IoDeadline)->Result<ReplySession,SessionError>{
        // This compatibility callback cannot carry the extra OS guard through
        // dial/handshake. Guarded adapters must use the complete ConnectBudget.
        if self.state.has_guard(){return Err(SessionError::Configuration);}
        self.send_via_budget(authority,|budget|connect(budget.deadline()),response_deadline)
    }
    pub fn send_via_budget(self,authority:&Authority,connect:impl FnOnce(&ConnectBudget)->Result<Upstream,Error>,response_deadline:IoDeadline)->Result<ReplySession,SessionError>{
        let Self { slot, incoming, permit, context,deadline,state } = self;
        let deadline=deadline.cap_monotonic(permit.deadline()).capped(response_deadline);
        state.check(deadline).map_err(|_|SessionError::Context(Failure::Expired))?;
        let upstream = authority.with_context(&context, deadline.monotonic(), |until|{
            let deadline=deadline.cap_monotonic(until);state.check(deadline).map_err(crate::io_error)?;
            let budget=ConnectBudget{deadline,state:state.clone(),context:context.clone(),host:incoming.host.clone()};
            let mut upstream=connect(&budget)?;state.check(deadline).map_err(crate::io_error)?;upstream.bind_budget(&budget)?;Ok(upstream)
        }).map_err(fence)?;
        let mut sent = upstream.forward_authorized(permit, authority).map_err(SessionError::Transport)?;
        sent.cap_response_io_deadline(response_deadline);
        Ok(ReplySession{_slot:slot,incoming,sent,response_deadline})
    }
}

/// A consumed request's single response. It owns the admission slot and both
/// streams, but exposes no request permit, connector or retry operation.
pub struct ReplySession{incoming:Incoming,sent:Sent,response_deadline:IoDeadline,_slot:SessionSlot}
impl ReplySession{
    pub fn relay(self)->Result<ResponseReport,SessionError>{
        self.sent.relay_to_bounded(self.incoming,self.response_deadline).map_err(SessionError::Transport)
    }
    pub fn relay_observed(self,observer:&mut dyn milvago_proxy_core::ResponseObserver)->Result<ResponseReport,SessionError>{
        self.sent.relay_to_bounded_observed(self.incoming,self.response_deadline,observer).map_err(SessionError::Transport)
    }
}
