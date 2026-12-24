//! Header-only right delivery for an already authenticated private review view.
//! Explicit bootstrap factories are separate; no socket or UI is activated here.
//! The adapter must bind the view/Context and observe the actual daemon, never
//! the creator of a launchd socket. Native kernel behavior remains unqualified.
use super::{Header,ReceiveRight,Received,SendOnceRight,PendingReview,SEND_OPTIONS,SEND_STATE,
    HEADER_BYTES,SEND_ONCE,Error,mach_msg,mach_port_extract_right,
    mach_port_deallocate,task,fresh_io};
use crate::proxy::{custody::Authority,macos::ConnectedPeer,
    peer::PeerError,transport::{JsonSession,IoDeadline},private_ipc::{ReviewConnection,AgentConnection},review::{View,Display}};
use std::time::{Duration,Instant};

static IDS:super::super::IdSequence=super::super::IdSequence::new();

/// A task-owned ordinary send right. No constructor accepts a numeric wire name.
pub struct Destination(pub(super) u32);
impl Drop for Destination{
    fn drop(&mut self){if self.0!=0{unsafe{mach_port_deallocate(task(),self.0);}}}
}
impl Destination {
    pub(super) fn copy(&self) -> Result<Self, Error> {
        if !SEND_STATE.available() { return Err(Error::Closed); }
        let (mut name, mut kind) = (0, 0);
        let status = unsafe { mach_port_extract_right(task(), self.0, 19, &mut name, &mut kind) };
        if status != 0 { return Err(Error::Kernel(status)); }
        let copied = Self(name);
        if kind != 17 || matches!(name, 0 | u32::MAX) { return Err(Error::Packet); }
        Ok(copied)
    }

    pub(super) fn send_word(mut self, word: u32, deadline: IoDeadline) -> Result<(), Error> {
        let mut header = Header { bits: 17, size: HEADER_BYTES as u32,
            remote: self.0, local: 0, voucher: 0, id: word as i32 };
        let mut owned = [self.0, 0];
        let result = moved_send(&mut header, &mut owned, deadline);
        self.0 = owned[0];
        result
    }

    pub(super) fn discovery_callback(mut self,mut callback:Destination,id:u32,deadline:IoDeadline)->Result<(),Error>{
        if !(1..=i32::MAX as u32).contains(&id){return Err(Error::Packet);}
        let mut header=Header{bits:17|(17<<8),size:HEADER_BYTES as u32,remote:self.0,local:callback.0,voucher:0,id:id as i32};
        let mut owned=[self.0,callback.0];let result=moved_send(&mut header,&mut owned,deadline);self.0=owned[0];callback.0=owned[1];result
    }

    pub(super) fn request_header(mut self, id: u32, deadline: IoDeadline) -> Result<ReceiveRight, Error> {
        if !(1..=i32::MAX as u32).contains(&id) { return Err(Error::Packet); }
        fresh_io(deadline)?;
        let (reply, mut once) = ReceiveRight::new()?;
        let mut header = Header { bits: 17 | (SEND_ONCE << 8), size: HEADER_BYTES as u32,
            remote: self.0, local: once.0, voucher: 0, id: id as i32 };
        let mut owned = [self.0, once.0];
        let result = moved_send(&mut header, &mut owned, deadline);
        self.0 = owned[0];
        once.0 = owned[1];
        result?;
        Ok(reply)
    }
}

/// A bounded private inbox. Publishing its destination to another task still
/// requires an authenticated native bridge; integer port names cannot do that.
pub struct Inbox(pub(super) ReceiveRight);
impl Inbox{
    pub fn private()->Result<(Self,Destination),Error>{
        let port=ReceiveRight::allocate()?;
        let(mut name,mut kind)=(0,0);
        let status=unsafe{mach_port_extract_right(task(),port.0,20,&mut name,&mut kind)}; // MAKE_SEND
        if status!=0{return Err(Error::Kernel(status));}
        let send=Destination(name);
        if kind!=17||name==0||name==u32::MAX{return Err(Error::Packet);}
        if !SEND_STATE.available(){return Err(Error::Closed);}
        Ok((Self(port),send))
    }
    pub fn receive(&self,deadline:IoDeadline)->Result<Hello,Error>{
        let mut buffer=self.0.receive_buffer_bounded(deadline)?;
        let packet=super::super::decode_right(&buffer.words,self.0.0,false)?;
        fresh_io(deadline)?;
        let reply=detach(&mut buffer,packet.right);
        Ok(Hello{reply,id:packet.id,audit:packet.audit})
    }
    pub(in crate::proxy) fn receive_poll(&self,deadline:IoDeadline,wait:std::time::Duration)->Result<Option<Hello>,Error>{
        let Some(mut buffer)=self.0.receive_buffer_once(deadline,wait)? else{return Ok(None);};
        let packet=super::super::decode_right(&buffer.words,self.0.0,false)?;fresh_io(deadline)?;
        let reply=detach(&mut buffer,packet.right);Ok(Some(Hello{reply,id:packet.id,audit:packet.audit}))
    }

}

// Only called after a successful exact receive and closed right-envelope parse.
// The remote send-once is now RAII-owned. mach_msg_destroy must not consume it.
fn detach(buffer:&mut Received,right:u32)->SendOnceRight{
    buffer.words[2]=0;buffer.words[0]&=!0x1f;
    SendOnceRight(right)
}

/// An untrusted request with a kernel-observed sender and owned reply right.
/// Inspecting its correlation number is only dispatch, never authentication.
pub struct Hello{reply:SendOnceRight,id:u32,audit:[u32;8]}
impl Hello{
    pub fn id(&self)->u32{self.id}
    pub(in crate::proxy) fn kernel_sender(&self)->super::super::KernelSender{super::super::KernelSender{audit:self.audit}}
    pub(super) fn lifecycle_reply(mut self,body:[u32;16],deadline:IoDeadline)->Result<(),Error>{
        fresh_io(deadline)?;
        // Own the entire initialized buffer while mach_msg reads beyond Header.
        let mut message=[0u32;22];message[0]=SEND_ONCE;message[1]=88;
        message[2]=self.reply.0;message[5]=self.id;message[6..].copy_from_slice(&body);
        let mut owned=[self.reply.0];
        let timeout=deadline.remaining().map_err(|_|Error::Expired)?.as_millis().clamp(1,30_000)as u32;
        let status=unsafe{mach_msg(message.as_mut_ptr().cast(),SEND_OPTIONS,88,0,0,timeout,0)};
        let result=super::SEND_STATE.finish(status,[message[2]],&mut owned);self.reply.0=owned[0];result?;
        fresh_io(deadline).map_err(|error|if error==Error::Expired{Error::QueuedAfterDeadline}else{error})
    }
    pub(in crate::proxy) fn matches_peer(&self,peer:&ConnectedPeer)->bool{peer.matches_kernel_audit(self.audit)}
    pub(super) fn audit(&self) -> [u32; 8] { self.audit }
    pub(super) fn private_endpoint(mut self, deadline: IoDeadline) -> Result<Inbox, Error> {
        let (inbox, mut destination) = Inbox::private()?;
        let mut header = Header { bits: SEND_ONCE | (17 << 8), size: HEADER_BYTES as u32,
            remote: self.reply.0, local: destination.0, voucher: 0, id: self.id as i32 };
        let mut owned = [self.reply.0, destination.0];
        let result = moved_send(&mut header, &mut owned, deadline);
        self.reply.0 = owned[0];
        destination.0 = owned[1];
        result?;
        Ok(inbox)
    }
    pub(super) fn acknowledge(mut self, deadline: IoDeadline) -> Result<(), Error> {
        let mut header = Header { bits: SEND_ONCE, size: HEADER_BYTES as u32,
            remote: self.reply.0, local: 0, voucher: 0, id: self.id as i32 };
        let mut owned = [self.reply.0, 0];
        let result = moved_send(&mut header, &mut owned, deadline);
        self.reply.0 = owned[0];
        result
    }
}

/// One exact pending session, grant and signed helper observation. A foreign
/// message loses only its own reply right; it cannot consume this offer.
struct Held{pending:Option<PendingReview>,grant:Option<SendOnceRight>,connection:Option<ReviewConnection>,published:bool}
pub struct Offer{id:u32,helper:ConnectedPeer,held:super::super::Terminal<Held>}
impl Offer{
    pub(in crate::proxy) fn begin(mut session:JsonSession,authority:&Authority,mut connection:ReviewConnection)->Result<Self,Error>{
        connection.restrict(session.io_deadline()).map_err(|_|Error::Closed)?;
        session.cap_io_deadline(connection.deadline()).map_err(Error::Session)?;
        let id=IDS.next()?;let helper=connection.peer().retained();
        let(pending,grant)=PendingReview::begin(session,authority,&helper)?;
        Ok(Self{id,helper,held:super::super::Terminal::new(Held{pending:Some(pending),grant:Some(grant),connection:Some(connection),published:false})})
    }
    pub(in crate::proxy) fn publish(&mut self)->Result<(),Error>{
        let id=self.id;self.held.run(|held|{
            if held.published{return Err(Error::Closed);}
            let pending=held.pending.as_ref().ok_or(Error::Closed)?;
            let connection=held.connection.as_mut().ok_or(Error::Closed)?;
            crate::proxy::review::publish(id,pending,connection).map_err(|_|Error::Closed)?;
            held.published=true;Ok(())
        })
    }
    pub fn id(&self)->u32{self.id}
    pub fn deadline(&self)->Option<Instant>{self.held.get()?.pending.as_ref().map(PendingReview::deadline)}
    pub(in crate::proxy) fn valid(&self,authority:&Authority)->bool{self.held.get().and_then(|held|held.pending.as_ref()).is_some_and(|pending|pending.valid(authority))}
    pub fn try_deliver(&mut self,hello:Hello)->Result<Option<Delivered>,Error>{
        let id=self.id;let helper=&self.helper;self.held.run(|held|{
            let pending=held.pending.as_ref().ok_or(Error::Closed)?;
            let deadline=pending.io_deadline();fresh_io(deadline)?;
            if !held.published||hello.id!=id||!helper.matches_kernel_audit(hello.audit){return Ok(None);}
            held.connection.as_mut().ok_or(Error::Closed)?.verify_message(hello.audit).map_err(|_|Error::Peer(PeerError::Changed))?;
            fresh_io(deadline)?;
            let pending=held.pending.take().ok_or(Error::Closed)?;
            let grant=held.grant.take().ok_or(Error::Closed)?;
            deliver(hello.reply,grant,id,deadline)?;
            let connection=held.connection.take().ok_or(Error::Closed)?;
            Ok(Some(Delivered{id,pending,connection}))
        })
    }
}
/// The server side of the private channel lives through the actual decision.
/// Removing the emptied Offer from a dispatcher must not close that channel.
pub struct Delivered{id:u32,pending:PendingReview,connection:ReviewConnection}
impl Delivered{
    pub fn wait(self,authority:&Authority)->Result<crate::proxy::transport::ReadySession,Error>{
        self.connection.wait_for_approval(self.pending,authority,self.id)
    }
}

fn moved_send(header:&mut Header,owned:&mut[u32;2],deadline:IoDeadline)->Result<(),Error>{
    fresh_io(deadline)?;
    let timeout=deadline.remaining().map_err(|_|Error::Expired)?.as_millis().clamp(1,30_000) as u32;
    let status=unsafe{mach_msg(header,SEND_OPTIONS,HEADER_BYTES as u32,0,0,timeout,0)};
    SEND_STATE.finish(status,[header.remote,header.local],owned)?;
    match fresh_io(deadline){Err(Error::Expired)=>Err(Error::QueuedAfterDeadline),other=>other}
}
fn deliver(mut reply:SendOnceRight,mut grant:SendOnceRight,id:u32,deadline:IoDeadline)->Result<(),Error>{
    let mut header=Header{bits:SEND_ONCE|(SEND_ONCE<<8),size:HEADER_BYTES as u32,
        remote:reply.0,local:grant.0,voucher:0,id:id as i32};
    let mut owned=[reply.0,grant.0];
    let result=moved_send(&mut header,&mut owned,deadline);
    // Even an error may consume either right. Update both owners before return.
    reply.0=owned[0];grant.0=owned[1];result
}

/// Owns a view read from the typed private Agent channel; callers cannot
/// nominate an ID, PID, policy or deadline independently of that live view.
pub struct Request{reply:ReceiveRight,id:u32,connection:AgentConnection,display:Display,deadline:IoDeadline}
impl Request{
    pub(in crate::proxy) fn send(destination:Destination,view:View)->Result<Self,Error>{
        let(id,deadline,mut connection,display)=view.into_parts();fresh_io(deadline)?;
        connection.recheck().map_err(|_|Error::Closed)?;
        let reply=destination.request_header(id,deadline)?;
        Ok(Self{reply,id,connection,display,deadline})
    }
    pub(in crate::proxy) fn receive(mut self)->Result<Decision,Error>{
        let mut buffer=self.reply.receive_buffer_bounded(self.deadline)?;
        let packet=super::super::decode_right(&buffer.words,self.reply.0,true)?;
        if packet.id!=self.id{return Err(Error::Packet);}
        self.connection.verify_message(packet.audit).map_err(|_|Error::Peer(PeerError::Changed))?;
        fresh_io(self.deadline)?;let grant=detach(&mut buffer,packet.right);
        Ok(Decision{id:self.id,grant,connection:self.connection,display:self.display,deadline:self.deadline})
    }
}
/// The native UI must retain this exact object with one private rendered window.
/// Its button callback consumes it. No IPC/frame creates a person's approval.
pub(in crate::proxy) struct Decision{id:u32,grant:SendOnceRight,connection:AgentConnection,display:Display,deadline:IoDeadline}
impl Decision{
    pub(in crate::proxy) fn deadline(&self)->IoDeadline{self.deadline}
    pub(in crate::proxy) fn remaining(&self)->Option<Duration>{
        self.connection.pending(self.deadline).ok()
    }
    pub(in crate::proxy) fn display(&self)->&Display{&self.display}
    pub(in crate::proxy) fn respond(mut self,choice:crate::proxy::mach::Choice)->Result<(),Error>{
        fresh_io(self.deadline)?;self.connection.recheck().map_err(|_|Error::Closed)?;
        self.grant.respond(choice,self.deadline.monotonic())?;
        if choice==crate::proxy::mach::Choice::Approve{
            // Keep this process alive while the service validates its Mach audit
            // token. After queuing Approve, a lost receipt is not cancellation
            // and MUST NOT cause another decision or claim provider delivery.
            let result=(||{let bytes=self.connection.read_receipt()?;crate::proxy::review::check_receipt(&bytes,self.id)})();
            if result.is_err(){return Err(Error::ReceiptUnconfirmed);}
        }
        match fresh_io(self.deadline){Err(Error::Expired)=>Err(Error::QueuedAfterDeadline),other=>other}
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    use std::time::Duration;
    #[test]
    fn macos_mach_handoff_moves_both_rights_and_preserves_kernel_sender(){
        let(inbox,destination)=Inbox::private().unwrap();
        let(reply,once)=ReceiveRight::new().unwrap();
        let deadline=IoDeadline::from_instant(Instant::now()+Duration::from_secs(2)).unwrap();
        // A bare hello exercises actual kernel translation, not signature auth.
        let mut destination=destination;let mut once=once;
        let mut header=Header{bits:17|(SEND_ONCE<<8),size:HEADER_BYTES as u32,remote:destination.0,local:once.0,voucher:0,id:73};
        let mut owned=[destination.0,once.0];let result=moved_send(&mut header,&mut owned,deadline);
        destination.0=owned[0];once.0=owned[1];result.unwrap();
        let hello=inbox.receive(deadline).unwrap();assert_eq!(hello.id(),73);
        let(uid,pid)=crate::proxy::macos::kernel_audit_identity(hello.audit).unwrap();
        assert_eq!(uid,unsafe{libc::geteuid()});assert_eq!(pid,std::process::id());
        let(decision,grant)=ReceiveRight::new().unwrap();deliver(hello.reply,grant,73,deadline).unwrap();
        let mut buffer=reply.receive_buffer_bounded(deadline).unwrap();
        let packet=super::super::super::decode_right(&buffer.words,reply.0,true).unwrap();assert_eq!(packet.id,73);
        let grant=detach(&mut buffer,packet.right);drop(buffer);
        grant.respond(crate::proxy::mach::Choice::Approve,deadline.monotonic()).unwrap();
        assert_eq!(decision.receive(deadline.monotonic()).unwrap().choice,crate::proxy::mach::Choice::Approve);
    }
}
