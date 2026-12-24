//! A header-only readiness endpoint on the installed system Mach namespace.
use super::{Error, ReceiveRight, fresh_io};
use super::handoff::{Destination, Inbox};
use crate::proxy::{macos, runtime, service_health, transport::IoDeadline};
use std::{path::PathBuf, sync::{Arc, atomic::{AtomicBool, Ordering}}, thread::JoinHandle, time::{Duration, Instant}};

static IDS: super::super::IdSequence = super::super::IdSequence::new();

pub(crate) struct Server {
    closed: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl Server {
    pub(crate) fn start(home: PathBuf, stop: Arc<AtomicBool>, handler: Arc<crate::ipc::Handler>) -> crate::Result<Self> {
        if !service_health::installed_home(&home) { return Err("health requires the installed service state".into()); }
        let deadline = IoDeadline::from_instant(Instant::now() + Duration::from_secs(5))
            .map_err(|_| "health startup expired")?;
        let inbox = super::rendezvous::health_check_in(deadline).map_err(|_| "health service check-in refused")?;
        let closed = Arc::new(AtomicBool::new(false));
        let closing = closed.clone();
        let worker = std::thread::Builder::new().name("milvago-health".into()).stack_size(256 * 1024).spawn(move || {
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                serve(inbox, &home, &stop, &closing, handler.as_ref())
            }));
            if !matches!(result, Ok(Ok(()))) { stop.store(true, Ordering::Release); }
        })?;
        Ok(Self { closed, worker: Some(worker) })
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() { let _ = worker.join(); }
    }
}

fn serve(inbox: Inbox, home: &std::path::Path, stop: &AtomicBool, closed: &AtomicBool, handler: &crate::ipc::Handler) -> crate::Result<()> {
    while !closed.load(Ordering::Acquire) && !crate::proxy::service::stopping(stop) {
        let deadline = IoDeadline::from_instant(Instant::now() + Duration::from_secs(1))
            .map_err(|_| "health receive deadline unavailable")?;
        let received = service_health::poll_result(inbox.receive_poll(deadline, Duration::from_millis(50)))
            .map_err(|error| format!("health receive failed: {error:?}"))?;
        let Some(hello) = received else { continue; };
        if macos::kernel_audit_identity(hello.audit()).map_err(|_| "health sender identity unavailable")?.0 != 0 {
            continue;
        }
        let sender = hello.audit();
        let id = hello.id();
        let deadline = IoDeadline::from_instant(Instant::now() + Duration::from_secs(5))
            .map_err(|_| "health binding deadline unavailable")?;
        let request = match hello.private_endpoint(deadline) {
            Ok(request) => request,
            Err(Error::Expired | Error::QueuedAfterDeadline | Error::Kernel(0x10000003 | 0x10000004 | 0x10000007)) => continue,
            Err(error) => return Err(format!("health private endpoint failed: {error:?}").into()),
        };
        let completed = receive_facts(&request, sender, id, deadline);
        let (facts, commit) = match completed {
            Ok(value) => value,
            Err(Error::Expired | Error::Packet | Error::Kernel(0x10004003 | 0x10004004)) => continue,
            Err(error) => return Err(format!("health facts receive failed: {error:?}").into()),
        };
        if crate::proxy::policy::installation::verify_running_facts(facts, deadline.monotonic()).is_err() {
            continue;
        }
        let response = handler(home, serde_json::json!({"op":"health"}));
        if response.as_ref().is_ok_and(|value| service_health::ready(value))
            && !closed.load(Ordering::Acquire) && !crate::proxy::service::stopping(stop)
            && crate::proxy::policy::installation::verify_running_facts(facts, deadline.monotonic()).is_ok()
            && !closed.load(Ordering::Acquire) && !crate::proxy::service::stopping(stop)
        {
            // The reply carries the kernel identity of this sending process.
            // The installer verifies its installed role and exact signing pins.
            match commit.acknowledge(deadline) {
                Ok(()) | Err(Error::Expired | Error::QueuedAfterDeadline) => {}
                Err(Error::Kernel(0x10000003 | 0x10000004 | 0x10000007)) => {}
                Err(error) => return Err(format!("health reply failed: {error:?}").into()),
            }
        }
    }
    Ok(())
}

fn receive_facts(inbox: &Inbox, sender: [u32; 8], id: u32, deadline: IoDeadline)
    -> Result<([u8; 32], super::handoff::Hello), Error>
{
    let mut facts = [0; 32];
    for chunk in facts.chunks_exact_mut(4) {
        let message = inbox.0.receive_buffer_bounded(deadline)?;
        let word = service_health::digest_word(&message.words, inbox.0.0, sender)?;
        chunk.copy_from_slice(&word.to_le_bytes());
    }
    let commit = inbox.receive(deadline)?;
    if facts == [0; 32] || commit.id() != id || commit.audit() != sender { return Err(Error::Packet); }
    fresh_io(deadline)?;
    Ok((facts, commit))
}

pub(in crate::proxy) fn probe(pins: &runtime::ClientPins, uid: u32, facts: [u8; 32], deadline: Instant) -> crate::Result<[u8; 32]> {
    if unsafe { libc::getuid() } != 0 || unsafe { libc::geteuid() } != 0 || matches!(uid, 0 | u32::MAX) || facts == [0; 32] {
        return Err("health probe requires the installer and its service account".into());
    }
    if pins.service_uid() != uid { return Err("health service account changed".into()); }
    let limit = IoDeadline::from_instant(deadline).map_err(|_| "health probe expired")?;
    // The installer can be newer than the service whose signature it will verify below.
    let names = pins.service_names().map_err(|_| "health service identity unavailable")?;
    let destination = super::rendezvous::health_lookup(names, limit).map_err(|_| "health lookup unavailable")?;
    let id = IDS.next().map_err(|error| format!("health request unavailable: {error:?}"))?;
    let reply: ReceiveRight = destination.request_header(id, limit).map_err(|error| format!("health send failed: {error:?}"))?;
    let mut message = reply.receive_buffer_bounded(limit).map_err(|error| format!("health endpoint unavailable: {error:?}"))?;
    let (right, audit) = service_health::private_grant(&message.words, reply.0, id)
        .map_err(|_| "invalid health endpoint")?;
    let destination = Destination(right);
    message.words[2] = 0;
    message.words[0] &= !0x1f;
    let peer = macos::inspect_installer_audit(audit, pins.agent(), uid, deadline).map_err(|_| "health signing identity refused")?;
    for chunk in facts.chunks_exact(4) {
        let word = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        destination.copy().and_then(|copy| copy.send_word(word, limit))
            .map_err(|error| format!("health facts send failed: {error:?}"))?;
    }
    let reply = destination.request_header(id, limit).map_err(|error| format!("health commit failed: {error:?}"))?;
    let message = reply.receive_buffer_bounded(limit).map_err(|error| format!("health acknowledgement unavailable: {error:?}"))?;
    let confirmed = service_health::acknowledgement(&message.words, reply.0, id)
        .map_err(|_| "invalid health acknowledgement")?;
    if confirmed != audit { return Err("health responder changed during fact verification".into()); }
    let current = macos::inspect_installer_audit(confirmed, pins.agent(), uid, deadline).map_err(|_| "health signing identity changed")?;
    if current.process_digest() != peer.process_digest() { return Err("health process changed during fact verification".into()); }
    fresh_io(limit).map_err(|_| "health response expired")?;
    Ok(current.process_digest())
}
