//! Header-only, one-use Mach decisions. Decoding is not sender authentication.
//! Only the native receive path can turn a kernel trailer into review evidence.

#[cfg(target_os = "macos")]
pub mod native;
#[cfg(any(target_os="macos",test))]
mod bootstrap;
#[cfg(any(target_os="macos",test))]
mod flow;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Choice { Approve, Decline }
// Only native descendants can construct this from a validated receive trailer.
#[cfg(target_os="macos")]
pub(super) struct KernelSender{audit:[u32;8]}
#[cfg(target_os="macos")]
impl KernelSender{pub(super) fn audit(&self)->[u32;8]{self.audit}}
#[derive(Debug, PartialEq, Eq)]
pub enum Error { Capacity, Expired, QueuedAfterDeadline, ReceiptUnconfirmed, Closed, OwnershipAmbiguous(i32), Kernel(i32), Packet, Descriptor, Declined, Peer(super::peer::PeerError), Confirmation,
    Authority(crate::proxy::custody::Failure), Session(crate::proxy::transport::SessionError) }

// A poll slice bounds kernel waiting only. A successfully removed message is
// accepted against the ORIGINAL deadline, never a synthetic pulse deadline.
pub(super) fn receive_wait(deadline:super::transport::IoDeadline,wait:std::time::Duration)->Result<u32,Error>{
    if wait.is_zero()||wait>std::time::Duration::from_secs(30){return Err(Error::Packet);}
    let left=deadline.remaining().map_err(|_|Error::Expired)?;
    Ok(left.min(wait).as_millis().max(1) as u32)
}
pub(super) fn poll_result<T>(deadline:super::transport::IoDeadline,value:Option<T>)->Result<Option<T>,Error>{
    deadline.remaining().map_err(|_|Error::Expired)?;Ok(value)
}

pub(super) const HEADER_BYTES: usize = 24;
pub(super) const AUDIT_BYTES: usize = 52;
pub(super) const RECEIVE_WORDS: usize = (HEADER_BYTES + AUDIT_BYTES) / 4;
pub(super) const SEND_ONCE: u32 = 18;
const APPROVE: u32 = 0x4d560101;
const DECLINE: u32 = 0x4d560102;

// libsyscall only treats these exact send failures as recoverable. Other
// failures may destroy moved rights without copying new names back to userspace.
// A stale name must never be deallocated: another thread may already reuse it.
pub(super) struct SendState{faulted:std::sync::atomic::AtomicBool}
impl SendState{
    pub(super) const fn new()->Self{Self{faulted:std::sync::atomic::AtomicBool::new(false)}}
    pub(super) fn available(&self)->bool{!self.faulted.load(std::sync::atomic::Ordering::Acquire)}
    pub(super) fn finish<const N:usize>(&self,result:i32,returned:[u32;N],owned:&mut[u32;N])->Result<(),Error>{
        match result{
            0=>{*owned=[0;N];Ok(())},
            0x10000003|0x10000004|0x10000007=>{*owned=returned;Err(Error::Kernel(result))},
            _=>{
                // Intentionally relinquish uncertain names without deallocating.
                // This terminal latch prevents further port work until exec.
                *owned=[0;N];self.faulted.store(true,std::sync::atomic::Ordering::Release);
                Err(Error::OwnershipAmbiguous(result))
            },
        }
    }
}

impl Choice {
    pub(super) fn id(self) -> u32 { match self { Self::Approve => APPROVE, Self::Decline => DECLINE } }
}

pub(super) struct Packet { pub choice: Choice, pub audit: [u32;8] }

// One process-wide sequence is used by the native adapter. A failed/cancelled
// offer burns its ID too; exhaustion closes new offers instead of wrapping.
pub(super) struct IdSequence(std::sync::atomic::AtomicU32);

/// Any observed terminal error retires all owned review resources. A later
/// wall-clock reversal or ignored error cannot reopen this same pending offer.
pub(super) struct Terminal<T>(Option<T>);
impl<T> Terminal<T>{
    pub(super) fn new(value:T)->Self{Self(Some(value))}
    pub(super) fn get(&self)->Option<&T>{self.0.as_ref()}
    pub(super) fn run<R>(&mut self,operation:impl FnOnce(&mut T)->Result<R,Error>)->Result<R,Error>{
        let result=match self.0.as_mut(){Some(value)=>operation(value),None=>Err(Error::Closed)};
        if result.is_err(){self.0.take();}result
    }
}
impl IdSequence{
    pub(super) const fn new()->Self{Self(std::sync::atomic::AtomicU32::new(0))}
    pub(super) fn next(&self)->Result<u32,Error>{
        self.0.fetch_update(std::sync::atomic::Ordering::AcqRel,std::sync::atomic::Ordering::Acquire,
            |last|(last<i32::MAX as u32).then(||last+1)).map(|last|last+1).map_err(|_|Error::Capacity)
    }
}
pub(super) struct RightPacket{pub right:u32,pub id:u32,pub audit:[u32;8]}
/// Header-only rendezvous or grant. The returned names are meaningful only in
/// the receiving task; portable decoding neither owns rights nor proves origin.
pub(super) fn decode_right(words:&[u32],receive_port:u32,grant:bool)->Result<RightPacket,Error>{
    let local=if grant{SEND_ONCE}else{17};
    if words.len()!=RECEIVE_WORDS||receive_port==0||receive_port==u32::MAX
        ||words[0]!=(SEND_ONCE|(local<<8))||words[1] as usize!=HEADER_BYTES
        ||words[2]==0||words[2]==u32::MAX||words[3]!=receive_port||words[4]!=0
        ||!(1..=i32::MAX as u32).contains(&words[5])||words[6]!=0||words[7] as usize!=AUDIT_BYTES{
        return Err(Error::Packet);
    }
    let mut audit=[0;8];audit.copy_from_slice(&words[11..19]);
    Ok(RightPacket{right:words[2],id:words[5],audit})
}


pub(super) fn account(context: &crate::proxy::custody::Context, uid: u32) -> Result<(), Error> {
    if uid == u32::MAX || context.principal() != format!("uid:{uid}") {
        return Err(Error::Peer(super::peer::PeerError::Account));
    }
    Ok(())
}

/// These bytes must come directly from a successful, exactly sized mach_msg
/// receive with AUDIT trailers enabled. This parser cannot establish provenance.
pub(super) fn decode(words: &[u32], receive_port: u32) -> Result<Packet, Error> {
    if words.len() != RECEIVE_WORDS || receive_port == 0 || receive_port == u32::MAX
        || words[0] != SEND_ONCE << 8 || words[1] as usize != HEADER_BYTES
        || words[2] != 0 || words[3] != receive_port || words[4] != 0
        || words[6] != 0 || words[7] as usize != AUDIT_BYTES
    { return Err(Error::Packet); }
    let choice = match words[5] { APPROVE => Choice::Approve, DECLINE => Choice::Decline, _ => return Err(Error::Packet) };
    let mut audit = [0;8]; audit.copy_from_slice(&words[11..19]);
    Ok(Packet { choice, audit })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn proxy_mach_poll_accepts_a_successful_receive_after_its_wait_slice_elapsed(){
        use std::time::{Duration,Instant};use crate::proxy::transport::IoDeadline;
        let original=IoDeadline::from_instant(Instant::now()+Duration::from_secs(2)).unwrap();let wait=Duration::from_millis(20);
        assert!(receive_wait(original,wait).unwrap()<=20);let slice=Instant::now()+wait;std::thread::sleep(Duration::from_millis(30));assert!(Instant::now()>slice);
        assert_eq!(poll_result(original,Some(73)),Ok(Some(73)));assert_eq!(poll_result::<u32>(original,None),Ok(None));
    }
    #[test]
    fn proxy_mach_poll_original_expiry_drops_late_owned_results(){
        use std::{sync::{Arc,atomic::{AtomicUsize,Ordering}},time::{Duration,Instant,SystemTime}};use crate::proxy::transport::IoDeadline;
        struct Owned(Arc<AtomicUsize>);impl Drop for Owned{fn drop(&mut self){self.0.fetch_add(1,Ordering::SeqCst);}}
        let original=IoDeadline::new(Instant::now()+Duration::from_secs(5),SystemTime::now()+Duration::from_millis(20)).unwrap();let count=Arc::new(AtomicUsize::new(0));std::thread::sleep(Duration::from_millis(30));
        assert!(matches!(poll_result(original,Some(Owned(count.clone()))),Err(Error::Expired)));assert_eq!(count.load(Ordering::SeqCst),1);assert!(original.monotonic()>Instant::now());
        assert_eq!(receive_wait(original,Duration::from_millis(50)),Err(Error::Expired));
    }
    #[test]
    fn proxy_mach_terminal_error_drops_every_resource_and_refuses_a_later_valid_operation(){
        use std::sync::{Arc,atomic::{AtomicUsize,Ordering}};
        struct Owned(Arc<AtomicUsize>);impl Drop for Owned{fn drop(&mut self){self.0.fetch_add(1,Ordering::SeqCst);}}
        let errors:[fn()->Error;2]=[||Error::Expired,||Error::Peer(super::super::peer::PeerError::Changed)];
        for error in errors{
            let count=Arc::new(AtomicUsize::new(0));let mut held=Terminal::new((Owned(count.clone()),Owned(count.clone()),Owned(count.clone())));
            assert_eq!(held.run(|_|Err::<(),_>(error())),Err(error()));assert_eq!(count.load(Ordering::SeqCst),3);
            let mut called=false;assert_eq!(held.run(|_|{called=true;Ok(())}),Err(Error::Closed));assert!(!called);assert!(held.get().is_none());
        }
    }
    #[test]
    fn proxy_mach_foreign_dispatch_keeps_all_owned_resources_until_the_offer_is_dropped(){
        use std::sync::{Arc,atomic::{AtomicUsize,Ordering}};
        struct Owned(Arc<AtomicUsize>);impl Drop for Owned{fn drop(&mut self){self.0.fetch_add(1,Ordering::SeqCst);}}
        let count=Arc::new(AtomicUsize::new(0));let mut held=Terminal::new(Owned(count.clone()));
        for _ in 0..4{assert_eq!(held.run(|_|Ok::<Option<u32>,_>(None)),Ok(None));assert!(held.get().is_some());assert_eq!(count.load(Ordering::SeqCst),0);}
        drop(held);assert_eq!(count.load(Ordering::SeqCst),1);
    }
    fn packet(choice: Choice) -> [u32;RECEIVE_WORDS] {
        let mut words = [0;RECEIVE_WORDS];
        words[0] = SEND_ONCE << 8; words[1] = HEADER_BYTES as u32;
        words[3] = 123; words[5] = choice.id(); words[7] = AUDIT_BYTES as u32;
        for (index, value) in words[11..19].iter_mut().enumerate() { *value = index as u32 + 100; }
        words
    }

    fn right_packet(grant:bool)->[u32;RECEIVE_WORDS]{
        let mut words=packet(Choice::Approve);words[0]=SEND_ONCE|((if grant{SEND_ONCE}else{17})<<8);words[2]=234;words[5]=73;words
    }
    #[test]
    fn proxy_mach_handoff_decodes_only_exact_header_right_envelopes(){
        for grant in [false,true]{let packet=decode_right(&right_packet(grant),123,grant).unwrap();
            assert_eq!(packet.id,73);assert_eq!(packet.right,234);assert_eq!(packet.audit,[100,101,102,103,104,105,106,107]);}
    }
    #[test]
    fn proxy_mach_handoff_refuses_other_dispositions_bodies_and_vouchers(){
        for grant in [false,true]{for(index,value)in [(0,0x80000000),(0,SEND_ONCE<<8),(0,17|(SEND_ONCE<<8)),(1,28),(2,0),(2,u32::MAX),(4,234)]{
            let mut words=right_packet(grant);words[index]=value;assert!(decode_right(&words,123,grant).is_err());
        }}
        assert!(decode_right(&right_packet(true),123,false).is_err());assert!(decode_right(&right_packet(false),123,true).is_err());
    }
    #[test]
    fn proxy_mach_handoff_refuses_other_ports_ids_and_incomplete_trailers(){
        for grant in [false,true]{let words=right_packet(grant);
            for port in [0,124,u32::MAX]{assert!(decode_right(&words,port,grant).is_err());}
            for(index,value)in [(3,124),(5,0),(5,u32::MAX),(5,i32::MAX as u32+1),(6,1),(7,0),(7,48),(7,56)]{
                let mut words=words;words[index]=value;assert!(decode_right(&words,123,grant).is_err());
            }
            for length in 0..RECEIVE_WORDS{assert!(decode_right(&words[..length],123,grant).is_err());}
            let mut extended=words.to_vec();extended.push(0);assert!(decode_right(&extended,123,grant).is_err());
            let mut words=words;words[5]=i32::MAX as u32;assert_eq!(decode_right(&words,123,grant).unwrap().id,i32::MAX as u32);
        }
    }
    #[test]
    fn proxy_mach_handoff_offer_ids_never_repeat_or_wrap_on_exhaustion(){
        let ids=IdSequence::new();assert_eq!(ids.next(),Ok(1));assert_eq!(ids.next(),Ok(2));
        let ids=IdSequence(std::sync::atomic::AtomicU32::new(i32::MAX as u32-1));assert_eq!(ids.next(),Ok(i32::MAX as u32));
        for _ in 0..3{assert_eq!(ids.next(),Err(Error::Capacity));}
    }
    #[test]
    fn proxy_mach_handoff_concurrent_offer_ids_are_distinct(){
        let ids=std::sync::Arc::new(IdSequence::new());
        let workers:Vec<_>=(0..8).map(|_|{let ids=ids.clone();std::thread::spawn(move||(0..32).map(|_|ids.next().unwrap()).collect::<Vec<_>>())}).collect();
        let mut values:Vec<_>=workers.into_iter().flat_map(|worker|worker.join().unwrap()).collect();values.sort_unstable();
        assert_eq!(values,(1..=256).collect::<Vec<_>>());assert_eq!(ids.next(),Ok(257));
    }
    #[test]
    fn proxy_mach_success_consumes_both_moved_names(){
        let state=SendState::new();let mut names=[101,102];
        assert_eq!(state.finish(0,[201,202],&mut names),Ok(()));assert_eq!(names,[0,0]);assert!(state.available());
        let mut triple=[101,102,103];assert_eq!(state.finish(0,[201,202,203],&mut triple),Ok(()));assert_eq!(triple,[0;3]);assert!(state.available());
    }
    #[test]
    fn proxy_mach_only_documented_failures_reclaim_returned_names(){
        for result in [0x10000003,0x10000004,0x10000007]{
            let state=SendState::new();let mut names=[101,102];
            assert_eq!(state.finish(result,[201,202],&mut names),Err(Error::Kernel(result)));
            assert_eq!(names,[201,202]);assert!(state.available());
            let mut triple=[101,102,103];assert_eq!(state.finish(result,[201,202,203],&mut triple),Err(Error::Kernel(result)));assert_eq!(triple,[201,202,203]);
        }
    }
    #[test]
    fn proxy_mach_ambiguous_failures_never_reclaim_stale_names(){
        for result in [-1,1,0x10000001,0x10000002,0x1000000a,0x10000010,i32::MAX]{
            let state=SendState::new();let mut names=[101,102];
            assert_eq!(state.finish(result,[101,102],&mut names),Err(Error::OwnershipAmbiguous(result)));
            assert_eq!(names,[0,0]);assert!(!state.available());
            let mut triple=[101,102,103];assert_eq!(state.finish(result,[201,202,203],&mut triple),Err(Error::OwnershipAmbiguous(result)));assert_eq!(triple,[0;3]);
        }
    }
    #[test]
    fn proxy_mach_resource_error_bits_do_not_turn_partial_failure_into_recovery(){
        for base in [0x10000003,0x10000004,0x10000007]{for modifier in [0x400,0x800,0x1000,0x2000]{
            let state=SendState::new();let mut names=[101,102];let result=base|modifier;
            assert_eq!(state.finish(result,[301,302],&mut names),Err(Error::OwnershipAmbiguous(result)));
            assert_eq!(names,[0,0]);assert!(!state.available());
            let mut triple=[101,102,103];assert_eq!(state.finish(result,[201,202,203],&mut triple),Err(Error::OwnershipAmbiguous(result)));assert_eq!(triple,[0;3]);
        }}
    }
    #[test]
    fn proxy_mach_a_later_inflight_send_never_clears_the_terminal_fault(){
        let state=SendState::new();let mut names=[101,102];
        assert!(state.finish(0x1000000a,[101,102],&mut names).is_err());
        assert!(state.finish(0,[0,0],&mut names).is_ok());assert_eq!(names,[0,0]);assert!(!state.available());
        assert!(state.finish(0x10000004,[201,202],&mut names).is_err());assert_eq!(names,[201,202]);assert!(!state.available());
    }
    #[test]
    fn proxy_mach_decodes_only_the_two_header_only_actions() {
        for choice in [Choice::Approve, Choice::Decline] {
            let value = decode(&packet(choice), 123).unwrap();
            assert_eq!(value.choice, choice); assert_eq!(value.audit, [100,101,102,103,104,105,106,107]);
        }
    }

    #[test]
    fn proxy_mach_rejects_complex_bodies_reply_rights_and_vouchers() {
        for (index, value) in [(0, 0x80000000 | SEND_ONCE << 8), (0, SEND_ONCE << 8 | SEND_ONCE),
            (0, SEND_ONCE << 8 | 17 << 16), (0, 17 << 8), (1, 28), (1, u32::MAX), (2, 99), (4, 99)] {
            let mut words = packet(Choice::Approve); words[index] = value;
            assert!(matches!(decode(&words,123), Err(Error::Packet)));
        }
    }

    #[test]
    fn proxy_mach_rejects_wrong_or_unset_destination_and_action() {
        for port in [0, 124, u32::MAX] { assert!(matches!(decode(&packet(Choice::Approve),port), Err(Error::Packet))); }
        for id in [0, 71, u32::MAX, APPROVE + 2] {
            let mut words = packet(Choice::Approve); words[5] = id;
            assert!(matches!(decode(&words,123), Err(Error::Packet)));
        }
    }

    #[test]
    fn proxy_mach_rejects_missing_malformed_and_extended_trailers() {
        let words = packet(Choice::Approve);
        for size in 0..RECEIVE_WORDS { assert!(matches!(decode(&words[..size],123), Err(Error::Packet))); }
        let mut extra = words.to_vec(); extra.push(0); assert!(matches!(decode(&extra,123), Err(Error::Packet)));
        for (index,value) in [(6,1),(7,0),(7,8),(7,48),(7,56),(7,u32::MAX)] {
            let mut words = packet(Choice::Approve); words[index] = value;
            assert!(matches!(decode(&words,123), Err(Error::Packet)));
        }
    }

    #[test]
    fn proxy_mach_never_decodes_a_claimed_audit_token_in_a_body() {
        let mut words = packet(Choice::Approve);
        words[1] = (HEADER_BYTES + 32) as u32;
        assert!(matches!(decode(&words,123), Err(Error::Packet)));
        // Changing kernel audit words only changes decoded data; no public
        // proof or confirmation can be constructed by this portable parser.
        let mut words = packet(Choice::Approve); words[11..19].fill(u32::MAX);
        assert_eq!(decode(&words,123).unwrap().audit, [u32::MAX;8]);
    }

    #[test]
    fn proxy_mach_review_account_requires_the_exact_request_principal() {
        use crate::proxy::custody::Context;
        let context = |principal: &str| Context::new([1;32],[2;32],[3;32],principal.into(),[4;32],[5;32],1,1).unwrap();
        assert!(account(&context("uid:501"),501).is_ok());
        for principal in ["uid:502", "uid:0501", "501", "S-1-5-18", "uid:0", "uid:4294967295"] {
            assert!(account(&context(principal),501).is_err());
        }
        assert!(account(&context("uid:4294967295"),u32::MAX).is_err());
    }
}
