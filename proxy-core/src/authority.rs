use crate::{Context, Decision, Failure, Pending, Permit, Request};
use std::{sync::{RwLock, atomic::{AtomicU64, AtomicUsize, Ordering}}, time::Instant};

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Clone)]
struct Entry { context: Context, deadline: Instant }
struct State { epoch: u64, current: Option<Entry> }

/// A snapshot of one authenticated publication, never a self-renewing credential.
pub struct Lease { entry: Entry }
impl Lease {
    pub fn context(&self) -> &Context { &self.entry.context }
    pub fn deadline(&self) -> Instant { self.entry.deadline }

    pub fn inspect(&self, request: Request, deadline: Instant,
        inspect: impl FnOnce(&Request) -> Result<Decision, Failure>,
    ) -> Result<Pending, Failure> {
        Pending::inspect(request, self.entry.context.clone(), deadline.min(self.entry.deadline), inspect)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum FenceFailure<E> { Authority(Failure), Transfer(E) }

/// An in-process publication fence, owned by a trusted authority adapter.
/// Signature, entitlement and OS-peer checks must precede `publish`.
pub struct Authority { id: u64, writers: AtomicUsize, state: RwLock<State> }
struct Publishing<'a>(&'a AtomicUsize);
impl Drop for Publishing<'_> { fn drop(&mut self) { self.0.fetch_sub(1, Ordering::AcqRel); } }
impl Authority {
    pub fn new() -> Result<Self, Failure> {
        let id = NEXT_ID.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |value| value.checked_add(1))
            .map_err(|_| Failure::InspectionUnavailable)?;
        Ok(Self { id, writers: AtomicUsize::new(0), state: RwLock::new(State { epoch: 0, current: None }) })
    }

    fn publishing(&self) -> Result<Publishing<'_>, Failure> {
        self.writers.fetch_update(Ordering::AcqRel, Ordering::Acquire, |value| value.checked_add(1))
            .map_err(|_| Failure::InspectionUnavailable)?;
        Ok(Publishing(&self.writers))
    }

    /// Every publication invalidates all previous snapshots, even if the signed
    /// facts are identical. A failed or expired publication leaves the gate shut.
    pub fn publish(&self, mut context: Context, deadline: Instant) -> Result<Lease, Failure> {
        let _publishing = self.publishing()?;
        let mut state = self.state.write().map_err(|_| Failure::InspectionUnavailable)?;
        state.current = None;
        state.epoch = state.epoch.checked_add(1).ok_or(Failure::InspectionUnavailable)?;
        if Instant::now() >= deadline { return Err(Failure::Expired); }
        context.bind(self.id, state.epoch);
        let entry = Entry { context, deadline };
        state.current = Some(entry.clone());
        Ok(Lease { entry })
    }

    pub fn withdraw(&self) -> Result<(), Failure> {
        let _publishing = self.publishing()?;
        self.state.write().map_err(|_| Failure::InspectionUnavailable)?.current = None;
        Ok(())
    }

    pub fn lease(&self) -> Result<Lease, Failure> {
        if self.writers.load(Ordering::Acquire) != 0 { return Err(Failure::InspectionUnavailable); }
        let state = self.state.try_read().map_err(|_| Failure::InspectionUnavailable)?;
        if self.writers.load(Ordering::Acquire) != 0 { return Err(Failure::InspectionUnavailable); }
        let entry = state.current.as_ref().ok_or(Failure::InspectionUnavailable)?;
        if Instant::now() >= entry.deadline { return Err(Failure::Expired); }
        Ok(Lease { entry: entry.clone() })
    }

    /// Fence connection setup against a stale publication before any handshake
    /// bytes leave. The operation must honour the capped deadline and must not
    /// publish/withdraw recursively. Application bytes still require a Permit.
    pub fn with_context<T, E>(&self, context: &Context, deadline: Instant,
        operation: impl FnOnce(Instant) -> Result<T, E>,
    ) -> Result<T, FenceFailure<E>> {
        if self.writers.load(Ordering::Acquire) != 0 { return Err(FenceFailure::Authority(Failure::InspectionUnavailable)); }
        let state = self.state.try_read().map_err(|_| FenceFailure::Authority(Failure::InspectionUnavailable))?;
        if self.writers.load(Ordering::Acquire) != 0 { return Err(FenceFailure::Authority(Failure::InspectionUnavailable)); }
        let entry = state.current.as_ref().ok_or(FenceFailure::Authority(Failure::InspectionUnavailable))?;
        let deadline = deadline.min(entry.deadline);
        if Instant::now() >= deadline { return Err(FenceFailure::Authority(Failure::Expired)); }
        if context != &entry.context { return Err(FenceFailure::Authority(Failure::ContextChanged)); }
        operation(deadline).map_err(FenceFailure::Transfer)
    }

    /// Fence telemetry for an already admitted exchange against withdrawal or
    /// replacement. This deliberately supplies no transfer context or deadline:
    /// callers must retain their original, independently bounded response guard.
    /// It cannot issue a Permit or extend the request publication's lifetime.
    /// Do not connect/send or recursively publish/withdraw from the callback.
    /// Acquire any installed Store lock before entering this fence.
    pub fn with_observation<T,E>(&self,context:&Context,operation:impl FnOnce()->Result<T,E>)->Result<T,FenceFailure<E>>{
        if self.writers.load(Ordering::Acquire)!=0{return Err(FenceFailure::Authority(Failure::InspectionUnavailable));}
        let state=self.state.try_read().map_err(|_|FenceFailure::Authority(Failure::InspectionUnavailable))?;
        if self.writers.load(Ordering::Acquire)!=0{return Err(FenceFailure::Authority(Failure::InspectionUnavailable));}
        let entry=state.current.as_ref().ok_or(FenceFailure::Authority(Failure::InspectionUnavailable))?;
        if context!=&entry.context{return Err(FenceFailure::Authority(Failure::ContextChanged));}
        operation().map_err(FenceFailure::Transfer)
    }

    /// The read fence remains held through the complete transfer callback,
    /// including TLS flush. Publication/revocation waits for an admitted send to
    /// finish; already transmitted bytes cannot be revoked. The callback must
    /// cap each IO deadline by the permit and must not publish recursively.
    pub fn with_permit<T, E>(&self, mut permit: Permit,
        transfer: impl FnOnce(&mut Permit, &Context) -> Result<T, E>,
    ) -> Result<T, FenceFailure<E>> {
        // RwLock fairness differs across OSes. Stop admitting new readers as
        // soon as any publisher waits, rather than relying on writer priority.
        if self.writers.load(Ordering::Acquire) != 0 { return Err(FenceFailure::Authority(Failure::InspectionUnavailable)); }
        let state = self.state.try_read().map_err(|_| FenceFailure::Authority(Failure::InspectionUnavailable))?;
        if self.writers.load(Ordering::Acquire) != 0 { return Err(FenceFailure::Authority(Failure::InspectionUnavailable)); }
        let entry = state.current.as_ref().ok_or(FenceFailure::Authority(Failure::InspectionUnavailable))?;
        permit.constrain(&entry.context, entry.deadline).map_err(FenceFailure::Authority)?;
        transfer(&mut permit, &entry.context).map_err(FenceFailure::Transfer)
    }
}
