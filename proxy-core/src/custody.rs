use crate::Request;
use std::{io::Write, time::Instant};

/// A trusted adapter supplies these from verified authority and OS credentials,
/// never from request headers, a web page, a process name or a claimed bundle ID.
#[derive(Clone, PartialEq, Eq)]
pub struct Context {
    authority: [u8; 32],
    policy: [u8; 32],
    catalog: [u8; 32],
    principal: String,
    process: [u8; 32],
    document: [u8; 32],
    generation: u64,
    revision: u64,
    binding: Option<(u64, u64)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    InvalidContext,
    InspectionUnavailable,
    Expired,
    ContextChanged,
    Blocked,
    ConfirmationRequired,
    AlreadyUsed,
    Io { written: usize, kind: std::io::ErrorKind },
}

impl Context {
    /// An immutable, OS-adapter-issued principal. Platform review adapters must
    /// bind their authenticated helper account to this same principal.
    pub fn principal(&self) -> &str { &self.principal }

    #[allow(clippy::too_many_arguments)]
    pub fn new(authority: [u8; 32], policy: [u8; 32], catalog: [u8; 32],
        principal: String, process: [u8; 32], document: [u8; 32], generation: u64, revision: u64,
    ) -> Result<Self, Failure> {
        if [authority, policy, catalog, process, document].contains(&[0; 32])
            || principal.is_empty() || principal.len() > 184 || revision == 0
            || principal.trim() != principal || principal.chars().any(char::is_control)
        {
            return Err(Failure::InvalidContext);
        }
        Ok(Self { authority, policy, catalog, principal, process, document, generation, revision, binding: None })
    }

    pub(crate) fn bind(&mut self, authority: u64, epoch: u64) { self.binding = Some((authority, epoch)); }
}

/// The verified inspection result for the exact bytes held by this transfer.
/// Transformed requests must be rebuilt, parsed and inspected before admission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision { Allow, Block, Confirm }

pub struct Pending {
    request: Request,
    context: Context,
    deadline: Instant,
    decision: Decision,
}

fn valid(context: &Context, expected: &Context, deadline: Instant, now: Instant) -> Result<(), Failure> {
    if now >= deadline { return Err(Failure::Expired); }
    if context != expected { return Err(Failure::ContextChanged); }
    Ok(())
}

impl Pending {
    pub fn decision(&self) -> Decision { self.decision }
    pub fn context(&self)->&Context{&self.context}

    /// The adapter must cap this deadline by its authorization lease and the
    /// confirmation TTL, using a monotonic clock. No TTL is renewed here.
    pub fn inspect(request: Request, context: Context, deadline: Instant,
        inspect: impl FnOnce(&Request) -> Result<Decision, Failure>,
    ) -> Result<Self, Failure> {
        if Instant::now() >= deadline { return Err(Failure::Expired); }
        let decision = inspect(&request)?;
        if Instant::now() >= deadline { return Err(Failure::Expired); }
        Ok(Self { request, context, decision, deadline })
    }

    /// Consuming the pending value prevents a review answer from authorizing a
    /// second request. Confirmation belongs on a private, authenticated channel.
    pub fn decide(self, current: &Context, now: Instant, confirmed: bool) -> Result<Permit, Failure> {
        valid(current, &self.context, self.deadline, now)?;
        match self.decision {
            Decision::Block => return Err(Failure::Blocked),
            Decision::Confirm if !confirmed => return Err(Failure::ConfirmationRequired),
            _ => (),
        }
        Ok(Permit { request: Some(self.request), context: self.context, deadline: self.deadline })
    }
}

/// In-process custody only: this is not a serializable bearer credential.
pub struct Permit {
    request: Option<Request>,
    context: Context,
    deadline: Instant,
}

impl Permit {
    /// Host metadata only; plaintext request bytes remain private to custody.
    pub fn host(&self) -> Option<&str> { self.request.as_ref().map(Request::host) }
    pub fn method(&self) -> Option<&str> { self.request.as_ref().map(Request::method) }
    pub fn ingress(&self) -> Option<crate::Ingress> { self.request.as_ref().and_then(Request::ingress) }

    pub fn matches_context(&self, context: &Context) -> bool { self.request.is_some() && &self.context == context }

    /// Use this absolute monotonic deadline to cap every adapter IO timeout.
    pub fn deadline(&self) -> Instant { self.deadline }

    pub(crate) fn constrain(&mut self, current: &Context, deadline: Instant) -> Result<(), Failure> {
        if self.request.is_none() { return Err(Failure::AlreadyUsed); }
        self.deadline = self.deadline.min(deadline);
        valid(current, &self.context, self.deadline, Instant::now())
    }

    /// Call at the final write boundary while holding the adapter's authority
    /// publication fence. The writer's IO deadline must not exceed `deadline()`.
    /// Routing,
    /// peer attribution and upstream TLS remain the adapter's responsibility.
    /// A partial or failed write consumes custody; it never authorizes a retry.
    pub fn forward(&mut self, current: &Context, now: Instant, writer: &mut impl Write) -> Result<usize, Failure> {
        let request = self.request.take().ok_or(Failure::AlreadyUsed)?;
        valid(current, &self.context, self.deadline, now)?;
        let mut written = 0;
        let mut interruptions = 0;
        while written < request.wire.len() {
            // An Interrupted loop must not spin forever even if a custom writer
            // fails to honour the adapter's timeout contract.
            if Instant::now() >= self.deadline || interruptions == 1024 {
                return Err(Failure::Io { written, kind: std::io::ErrorKind::TimedOut });
            }
            match writer.write(&request.wire[written..]) {
                Ok(0) => return Err(Failure::Io { written, kind: std::io::ErrorKind::WriteZero }),
                Ok(count) if count <= request.wire.len() - written => {
                    written += count;
                    interruptions = 0;
                }
                Ok(_) => return Err(Failure::Io { written, kind: std::io::ErrorKind::InvalidData }),
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => interruptions += 1,
                Err(error) => return Err(Failure::Io { written, kind: error.kind() }),
            }
        }
        Ok(written)
    }
}
