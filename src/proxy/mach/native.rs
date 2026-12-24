//! One private receive right and one send-once grant per pending review.
//! Registration is explicit in rendezvous; no factory is called at startup yet.
use super::{AUDIT_BYTES, Choice, Error, HEADER_BYTES, Packet, RECEIVE_WORDS, SEND_ONCE, decode};
use crate::proxy::{custody::{Authority, Context, Failure}, macos::{ConnectedPeer, inspect_kernel_audit}, peer::MacPeerPolicy,
    transport::{Confirmation, JsonSession, ReadySession, ReviewHandle,IoDeadline}};
use std::{mem::ManuallyDrop, time::Instant};

pub mod handoff;
mod rendezvous;
pub(in crate::proxy) mod flow;
pub(in crate::proxy) mod health;
pub(in crate::proxy) mod lifecycle;
pub(in crate::proxy) mod discovery;

#[repr(C)]
struct Header { bits: u32, size: u32, remote: u32, local: u32, voucher: u32, id: i32 }
const _: () = assert!(size_of::<Header>() == HEADER_BYTES);

unsafe extern "C" {
    fn mach_port_allocate(task: u32, right: u32, name: *mut u32) -> i32;
    fn mach_port_mod_refs(task:u32,name:u32,right:u32,delta:i32)->i32;
    fn mach_port_deallocate(task: u32, name: u32) -> i32;
    fn mach_port_set_attributes(task: u32, name: u32, flavor: i32, info: *mut i32, count: u32) -> i32;
    fn mach_port_extract_right(task: u32, name: u32, disposition: u32, acquired: *mut u32, acquired_type: *mut u32) -> i32;
    fn mach_msg(message: *mut Header, options: u32, send_size: u32, receive_size: u32, receive_name: u32, timeout: u32, notify: u32) -> i32;
    fn mach_msg_destroy(message: *mut Header);
}

const RECEIVE_OPTIONS: u32 = 0x2 | 0x100 | 0x400 | (3 << 24); // MSG, TIMEOUT, INTERRUPT, AUDIT
const SEND_OPTIONS: u32 = 0x1 | 0x10 | 0x40; // MSG, TIMEOUT, INTERRUPT
static SEND_STATE:super::SendState=super::SendState::new();

fn task() -> u32 { unsafe { libc::mach_task_self() } }
fn fresh(deadline: Instant) -> Result<(), Error> {
    if !SEND_STATE.available(){return Err(Error::Closed);}
    if Instant::now() >= deadline { Err(Error::Expired) } else { Ok(()) }
}
fn fresh_io(deadline:IoDeadline)->Result<(),Error>{
    fresh(deadline.monotonic())?;deadline.remaining().map(|_|()).map_err(|_|Error::Expired)
}
fn millis(deadline: Instant) -> Result<u32, Error> {
    fresh(deadline)?;
    let remaining = deadline.checked_duration_since(Instant::now()).filter(|value| !value.is_zero()).ok_or(Error::Expired)?;
    Ok(remaining.as_millis().clamp(1,30_000) as u32)
}

// A name may also carry separately owned send urefs. Destroying every right
// under that name would invalidate those owners and allow stale-name reuse.
struct ReceiveRight(u32);
impl Drop for ReceiveRight { fn drop(&mut self) { unsafe { mach_port_mod_refs(task(),self.0,1,-1); } } }
impl ReceiveRight {
    fn allocate() -> Result<Self,Error>{
        if !SEND_STATE.available(){return Err(Error::Closed);}
        let mut name = 0;
        let result = unsafe { mach_port_allocate(task(), 1, &mut name) }; // MACH_PORT_RIGHT_RECEIVE
        if result != 0 { return Err(Error::Kernel(result)); }
        let port = Self(name);
        port.limit()
    }
    fn limit(self)->Result<Self,Error>{
        let mut limit = 1i32;
        let result = unsafe { mach_port_set_attributes(task(), self.0, 1, &mut limit, 1) }; // MACH_PORT_LIMITS_INFO
        if result != 0 { return Err(Error::Kernel(result)); }
        Ok(self)
    }
    fn new() -> Result<(Self, SendOnceRight), Error> {
        let port=Self::allocate()?;let name=port.0;
        // Send-once traffic bypasses the ordinary queue limit. The actual bound
        // is this ONE grant, no ordinary send right and no receive-right export.
        let (mut grant, mut kind) = (0,0);
        let result = unsafe { mach_port_extract_right(task(), name, 21, &mut grant, &mut kind) }; // MAKE_SEND_ONCE
        if result != 0 { return Err(Error::Kernel(result)); }
        let grant = SendOnceRight(grant);
        if kind != SEND_ONCE || grant.0 == 0 || grant.0 == u32::MAX { return Err(Error::Packet); }
        Ok((port,grant))
    }

    fn receive_buffer(&self, deadline: Instant) -> Result<Received, Error> {
        let mut buffer = Received { words: [0;RECEIVE_WORDS], success: false };
        // EXACTLY header + audit trailer, not a larger struct/rounded allocation.
        // The kernel checks this limit before body/OOL copyout. No RCV_LARGE:
        // oversized messages are dequeued/destroyed, never accepted as headers.
        let result = unsafe { mach_msg(buffer.words.as_mut_ptr().cast(), RECEIVE_OPTIONS, 0,
            (HEADER_BYTES + AUDIT_BYTES) as u32, self.0, millis(deadline)?, 0) };
        if result != 0 { return Err(Error::Kernel(result)); }
        buffer.success = true;
        fresh(deadline)?;
        Ok(buffer)
    }
    fn receive_buffer_once(&self,deadline:IoDeadline,wait:std::time::Duration)->Result<Option<Received>,Error>{
        fresh_io(deadline)?;let timeout=super::receive_wait(deadline,wait)?;
        let mut buffer=Received{words:[0;RECEIVE_WORDS],success:false};
        let result=unsafe{mach_msg(buffer.words.as_mut_ptr().cast(),RECEIVE_OPTIONS,0,
            (HEADER_BYTES+AUDIT_BYTES) as u32,self.0,timeout,0)};
        if result==0x10004003{fresh_io(deadline)?;return super::poll_result(deadline,None);} // RCV_TIMED_OUT
        if result!=0{return Err(Error::Kernel(result));}
        buffer.success=true;fresh_io(deadline)?;super::poll_result(deadline,Some(buffer))
    }
    fn receive_buffer_bounded(&self,deadline:IoDeadline)->Result<Received,Error>{
        self.receive_buffer_checked(deadline,&||Ok(()))
    }
    fn receive_buffer_checked(&self,deadline:IoDeadline,check:&impl Fn()->Result<(),Error>)->Result<Received,Error>{
        loop{
            check()?;
            let received=self.receive_buffer_once(deadline,std::time::Duration::from_millis(50))?;
            check()?;
            if let Some(buffer)=received{return Ok(buffer);}
        }
    }
    fn receive(&self, deadline: Instant) -> Result<Packet, Error> {
        let buffer=self.receive_buffer(deadline)?;
        let packet=decode(&buffer.words,self.0)?;fresh(deadline)?;Ok(packet)
    }
}

struct Received { words: [u32;RECEIVE_WORDS], success: bool }
impl Drop for Received {
    fn drop(&mut self) {
        // A successful kernel receive has translated rights. This also cleans
        // any unexpected reply/voucher right on a rejected header. Failed
        // receives have already been handled by the kernel and are not parsed.
        if self.success { unsafe { mach_msg_destroy(self.words.as_mut_ptr().cast()); } }
    }
}

/// A Mach right, not a serializable integer credential. A native UI bridge must
/// transfer it as a Mach right to the qualified UI; JSON port names do not grant
/// rights in another task. Dropping it cancels its one pending decision.
pub struct SendOnceRight(u32);
impl Drop for SendOnceRight { fn drop(&mut self) { if self.0 != 0 { unsafe { mach_port_deallocate(task(), self.0); } } } }
impl SendOnceRight {
    /// Transfers ownership to the native Mach bridge in this same task. That
    /// bridge must move/deallocate the right exactly once, including on errors.
    pub fn into_raw(self) -> u32 { ManuallyDrop::new(self).0 }

    /// Called by the qualified UI only after the actual review interaction.
    /// A queued decision still has to pass the receiver's checks. In particular,
    /// QueuedAfterDeadline reports an already-consumed right, never a retry.
    /// OwnershipAmbiguous closes this process's Mach subsystem until restart;
    /// uncertain names are deliberately not deallocated and may remain leaked.
    pub fn respond(mut self, choice: Choice, deadline: Instant) -> Result<(), Error> {
        let mut header = Header { bits: SEND_ONCE, size: HEADER_BYTES as u32, remote: self.0, local: 0, voucher: 0, id: choice.id() as i32 };
        let result = unsafe { mach_msg(&mut header, SEND_OPTIONS, HEADER_BYTES as u32, 0, 0, millis(deadline)?, 0) };
        let mut owned=[self.0,0];
        let finished=SEND_STATE.finish(result,[header.remote,header.local],&mut owned);
        // Update the RAII owner BEFORE propagating any failure. Ambiguous names
        // may already be consumed/reused; the terminal state permits no retry.
        self.0=owned[0];
        finished?;
        match fresh(deadline){Err(Error::Expired)=>Err(Error::QueuedAfterDeadline),other=>other}
    }
}

/// Own alongside the JSON session's slot. This consumes the exact ReviewHandle,
/// so it cannot produce a confirmation for a second ingress or renewed deadline.
pub struct ApprovalPort {
    port: ReceiveRight, review: ReviewHandle, context: Context,
    helper: [u8;32], uid: u32, deadline: IoDeadline,
}
impl ApprovalPort {
    pub fn new(review: ReviewHandle, context: Context, helper: &ConnectedPeer, deadline: Instant) -> Result<(Self,SendOnceRight), Error> {
        let deadline=review.io_deadline().cap_monotonic(deadline.min(review.deadline()));fresh_io(deadline)?;
        super::account(&context, helper.uid())?;
        let (port,grant) = ReceiveRight::new()?;
        fresh_io(deadline)?;
        Ok((Self { port, review, context, helper: helper.process_digest(), uid: helper.uid(), deadline },grant))
    }
    /// The per-message kernel trailer, not a sender-provided token/PID, selects
    /// the signed process. Private UI rendering/document binding/click handling
    /// must be qualified before this is used to authorize a product transfer.
    pub fn wait(self, policy: &MacPeerPolicy, verifier: &crate::proxy::worker::Verifier) -> Result<Confirmation, Error> {
        self.wait_checked(policy,verifier,&||Ok(()))
    }
    fn wait_checked(self,policy:&MacPeerPolicy,verifier:&crate::proxy::worker::Verifier,check:&impl Fn()->Result<(),Error>)->Result<Confirmation,Error>{
        let buffer=self.port.receive_buffer_checked(self.deadline,check)?;
        let packet=decode(&buffer.words,self.port.0)?;fresh_io(self.deadline)?;
        check()?;
        let peer=inspect_kernel_audit(packet.audit,policy,self.uid,self.deadline.monotonic(),verifier).map_err(Error::Peer)?;
        check()?;
        if peer.process_digest() != self.helper { return Err(Error::Peer(crate::proxy::peer::PeerError::Changed)); }
        if packet.choice != Choice::Approve { return Err(Error::Declined); }
        fresh_io(self.deadline)?;
        let nonce = self.review.nonce();
        let confirmation = self.review.accept(nonce, &self.context).map_err(|_| Error::Confirmation)?;
        fresh_io(self.deadline)?;check()?;
        Ok(confirmation)
    }
}

/// Holds the request and its session-budget slot while the private UI reviews it.
/// Dropping or failing this value also drops the original JSON session; no later
/// request can inherit a response, confirmation or abandoned slot from this one.
pub struct PendingReview { session: JsonSession, approval: ApprovalPort }
impl PendingReview {
    pub fn begin(mut session: JsonSession, authority: &Authority, helper: &ConnectedPeer) -> Result<(Self,SendOnceRight), Error> {
        let lease = authority.lease().map_err(Error::Authority)?;
        if lease.context() != session.context() { return Err(Error::Authority(Failure::ContextChanged)); }
        let context = lease.context().clone();
        let deadline = session.deadline().min(lease.deadline());
        let review = session.review().map_err(Error::Session)?;
        let (approval,grant) = ApprovalPort::new(review, context, helper, deadline)?;
        Ok((Self { session,approval },grant))
    }
    pub(in crate::proxy) fn valid(&self,authority:&Authority)->bool{
        fresh_io(self.approval.deadline).is_ok()&&self.session.review_preview().is_ok()
            &&authority.lease().is_ok_and(|lease|lease.context()==self.session.context())
    }
    pub fn reason(&self) -> &str { self.session.reason() }
    pub fn transformed(&self) -> bool { self.session.transformed() }
    pub fn deadline(&self) -> Instant { self.approval.deadline.monotonic() }
    pub(in crate::proxy) fn io_deadline(&self)->IoDeadline{self.approval.deadline}
    pub(in crate::proxy) fn cap_io_deadline(&mut self,deadline:IoDeadline)->Result<(),Error>{
        self.session.cap_io_deadline(deadline).map_err(Error::Session)?;
        self.approval.deadline=self.approval.deadline.capped(self.session.io_deadline());fresh_io(self.approval.deadline)
    }
    pub(in crate::proxy) fn preview(&self)->Result<&crate::proxy::inspection::ReviewPreview,Error>{self.session.review_preview().map_err(Error::Session)}
    pub fn wait(self, authority: &Authority, policy: &MacPeerPolicy, verifier: &crate::proxy::worker::Verifier) -> Result<ReadySession, Error> {
        self.wait_checked(authority,policy,verifier,||Ok(()))
    }
    pub(in crate::proxy) fn wait_checked(self,authority:&Authority,policy:&MacPeerPolicy,verifier:&crate::proxy::worker::Verifier,check:impl Fn()->Result<(),Error>)->Result<ReadySession,Error>{
        let confirmation = self.approval.wait_checked(policy,verifier,&check)?;
        // The authority can change while the person reviews. A new lease is
        // checked by authorize(), before connection setup and application bytes.
        check()?;
        let ready=self.session.authorize(authority, Some(confirmation)).map_err(Error::Session)?;
        check()?;Ok(ready)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    #[test]
    fn macos_mach_guard_refuses_before_waiting_for_a_decision(){
        let port=ReceiveRight::allocate().unwrap();let deadline=IoDeadline::from_instant(Instant::now()+Duration::from_secs(5)).unwrap();
        let calls=std::cell::Cell::new(0);
        assert!(matches!(port.receive_buffer_checked(deadline,&||{calls.set(calls.get()+1);Err(Error::Closed)}),Err(Error::Closed)));
        assert_eq!(calls.get(),1);
    }
    #[test]
    fn macos_mach_guard_discards_a_received_decision_when_revoked(){
        let(port,once)=ReceiveRight::new().unwrap();let deadline=IoDeadline::from_instant(Instant::now()+Duration::from_secs(5)).unwrap();
        once.respond(Choice::Approve,deadline.monotonic()).unwrap();let calls=std::cell::Cell::new(0);
        assert!(matches!(port.receive_buffer_checked(deadline,&||{
            calls.set(calls.get()+1);if calls.get()==1{Ok(())}else{Err(Error::Closed)}
        }),Err(Error::Closed)));
        assert_eq!(calls.get(),2);
        assert!(port.receive_buffer_once(deadline,Duration::from_millis(1)).unwrap().is_none());
    }
    #[test]
    fn macos_mach_poll_retains_a_received_packet_after_the_wait_slice_elapsed(){
        let(port,once)=ReceiveRight::new().unwrap();let original=IoDeadline::from_instant(Instant::now()+Duration::from_secs(2)).unwrap();
        once.respond(Choice::Approve,original.monotonic()).unwrap();let buffer=port.receive_buffer_once(original,Duration::from_millis(20)).unwrap().unwrap();
        std::thread::sleep(Duration::from_millis(30));fresh_io(original).unwrap();assert_eq!(decode(&buffer.words,port.0).unwrap().choice,Choice::Approve);
    }
    #[test]
    fn macos_mach_bounded_receive_observes_original_utc_before_monotonic_expiry(){
        let port=ReceiveRight::allocate().unwrap();
        let deadline=IoDeadline::new(Instant::now()+Duration::from_secs(5),std::time::SystemTime::now()+Duration::from_millis(30)).unwrap();
        assert!(matches!(port.receive_buffer_bounded(deadline),Err(Error::Expired)));assert!(deadline.monotonic()>Instant::now());
    }
    #[test]
    fn macos_mach_receives_kernel_sender_for_each_header_only_decision() {
        for choice in [Choice::Approve, Choice::Decline] {
            let (port,grant) = ReceiveRight::new().unwrap();
            grant.respond(choice, Instant::now()+Duration::from_secs(2)).unwrap();
            let packet = port.receive(Instant::now()+Duration::from_secs(2)).unwrap();
            assert_eq!(packet.choice,choice);
            let (uid,pid) = crate::proxy::macos::kernel_audit_identity(packet.audit).unwrap();
            assert_eq!(uid,unsafe { libc::geteuid() }); assert_eq!(pid,std::process::id());
        }
    }
    #[test]
    fn macos_mach_timeout_expiry_and_dropped_grant_never_approve() {
        let (port,grant) = ReceiveRight::new().unwrap();
        assert!(matches!(port.receive(Instant::now()), Err(Error::Expired)));
        assert!(port.receive(Instant::now()+Duration::from_millis(20)).is_err());
        drop(grant);
        assert!(port.receive(Instant::now()+Duration::from_secs(2)).is_err());
    }
}
