//! Closed flow-channel envelopes. These words are data, not owned rights or OS
//! evidence. Only a successful native receive can acquire a kernel sender/right.
use super::{Error,AUDIT_BYTES,HEADER_BYTES,SEND_ONCE};
use crate::proxy::transport::IoDeadline;
use std::time::{Duration,Instant,SystemTime};

pub(super) const HELLO_WORDS:usize=HEADER_BYTES/4;
pub(super) const FILEPORT_WORDS:usize=21;
pub(super) const HELLO_RECEIVE_WORDS:usize=HELLO_WORDS+AUDIT_BYTES/4;
pub(super) const FILEPORT_RECEIVE_WORDS:usize=FILEPORT_WORDS+AUDIT_BYTES/4;
pub(super) const COMPLEX:u32=0x80000000;
const MOVE_SEND:u32=17;

/// XNU copies a partially translated body to userspace on BODY_ERROR. Those
/// rights remain ours to destroy even though the message must never be parsed.
pub(super) fn receive_owns_message(status:i32)->bool{
    status==0||(status as u32&!0x3e00)==0x1000400c
}

/// Source-generated absolute clocks, echoed unchanged. Decoding does not make
/// them trustworthy. A receiver always caps them to its own original deadline.
#[derive(Clone,Copy,PartialEq,Eq)]
pub(super) struct Stamp{pub wall_ms:u64,pub raw_ns:u64}
impl Stamp{
    fn valid(self)->bool{self.wall_ms!=0&&self.raw_ns!=0}
    pub(super) fn capped(self,other:Self)->Self{Self{wall_ms:self.wall_ms.min(other.wall_ms),raw_ns:self.raw_ns.min(other.raw_ns)}}
    pub(super) fn check_raw(self,now:u64)->Result<(),Error>{
        if now==0||!self.valid(){return Err(Error::Packet);}
        if now>=self.raw_ns{return Err(Error::Expired);}Ok(())
    }
    pub(super) fn cap_at(self,original:IoDeadline,captured:Instant,raw_now:u64)->Result<IoDeadline,Error>{
        if !self.valid()||raw_now==0{return Err(Error::Packet);}
        original.remaining().map_err(|_|Error::Expired)?;
        let limit=original.monotonic().checked_duration_since(captured).filter(|left|!left.is_zero()).ok_or(Error::Expired)?;
        let left=self.raw_ns.checked_sub(raw_now).filter(|left|*left!=0).ok_or(Error::Expired)?;
        // Capture Rust Instant BEFORE reading the shared raw clock. Any delay
        // between those captures shortens this mapping instead of renewing it.
        let mono=captured.checked_add(Duration::from_nanos(left).min(limit)).ok_or(Error::Expired)?;
        let ceiling=original.wall().duration_since(SystemTime::UNIX_EPOCH).map_err(|_|Error::Expired)?.as_millis();
        let wall_ms=self.wall_ms.min(u64::try_from(ceiling).map_err(|_|Error::Expired)?);
        let wall=SystemTime::UNIX_EPOCH.checked_add(Duration::from_millis(wall_ms)).ok_or(Error::Expired)?;
        IoDeadline::new(mono.min(original.monotonic()),wall).map_err(|_|Error::Expired)
    }
}

/// Authenticated XPC carries this nonprivate token. Its first word selects the
/// header-only Mach HELLO; the two clocks keep the source's original window.
/// Random salt is correlation only, never a bearer authorization credential.
#[derive(Clone,Copy,PartialEq,Eq)]
pub(super) struct ControlToken([u8;32]);
impl ControlToken{
    pub(super) fn new(id:u32,stamp:Stamp,salt:[u8;12])->Result<Self,Error>{
        if !(1..=i32::MAX as u32).contains(&id)||!stamp.valid(){return Err(Error::Packet);}
        let mut bytes=[0;32];bytes[..4].copy_from_slice(&id.to_le_bytes());
        bytes[4..12].copy_from_slice(&stamp.wall_ms.to_le_bytes());bytes[12..20].copy_from_slice(&stamp.raw_ns.to_le_bytes());
        bytes[20..].copy_from_slice(&salt);Ok(Self(bytes))
    }
    pub(super) fn decode(bytes:[u8;32])->Result<Self,Error>{
        let token=Self(bytes);
        if !(1..=i32::MAX as u32).contains(&token.id())||!token.stamp().valid(){return Err(Error::Packet);}Ok(token)
    }
    pub(super) fn bytes(self)->[u8;32]{self.0}
    pub(super) fn id(self)->u32{u32::from_le_bytes(self.0[..4].try_into().unwrap())}
    pub(super) fn stamp(self)->Stamp{Stamp{wall_ms:u64::from_le_bytes(self.0[4..12].try_into().unwrap()),raw_ns:u64::from_le_bytes(self.0[12..20].try_into().unwrap())}}
}
pub(super) struct HelloPacket{pub reply:u32,pub id:u32,pub audit:[u32;8]}
pub(super) struct FileportPacket{pub names:[u32;2],pub token:ControlToken,pub audit:[u32;8]}
fn name(value:u32)->bool{value!=0&&value!=u32::MAX}
fn trailer(words:&[u32],message_words:usize)->Result<[u32;8],Error>{
    if words[message_words]!=0||words[message_words+1] as usize!=AUDIT_BYTES{return Err(Error::Packet);}
    let mut audit=[0;8];audit.copy_from_slice(&words[message_words+5..message_words+13]);Ok(audit)
}
pub(super) fn hello(destination:u32,reply:u32,id:u32)->Result<[u32;HELLO_WORDS],Error>{
    if !name(destination)||!name(reply)||!(1..=i32::MAX as u32).contains(&id){return Err(Error::Packet);}
    // Public inbox is EXACTLY a header: no OOL descriptor fits before the audit
    // trailer. Put all routing clocks/token bytes in authenticated XPC instead.
    Ok([MOVE_SEND|(SEND_ONCE<<8),HEADER_BYTES as u32,destination,reply,0,id])
}
pub(super) fn fileport(reply:u32,ports:[u32;2],token:ControlToken)->Result<[u32;FILEPORT_WORDS],Error>{
    if !name(reply)||ports.iter().any(|port|!name(*port)){return Err(Error::Packet);}
    let mut words=[0;FILEPORT_WORDS];
    words[..13].copy_from_slice(&[COMPLEX|SEND_ONCE,(FILEPORT_WORDS*4) as u32,reply,0,0,token.id(),2,ports[0],0,MOVE_SEND<<16,ports[1],0,MOVE_SEND<<16]);
    for(index,part) in token.bytes().chunks_exact(4).enumerate(){words[13+index]=u32::from_le_bytes(part.try_into().map_err(|_|Error::Packet)?);}
    Ok(words)
}
pub(super) fn decode_hello(words:&[u32],receive:u32)->Result<HelloPacket,Error>{
    if words.len()!=HELLO_RECEIVE_WORDS||!name(receive)||words[0]!=(SEND_ONCE|(MOVE_SEND<<8))
        ||words[1] as usize!=HEADER_BYTES||!name(words[2])||words[3]!=receive||words[4]!=0
        ||!(1..=i32::MAX as u32).contains(&words[5]){return Err(Error::Packet);}
    Ok(HelloPacket{reply:words[2],id:words[5],audit:trailer(words,HELLO_WORDS)?})
}
pub(super) fn decode_fileport(words:&[u32],receive:u32)->Result<FileportPacket,Error>{
    if words.len()!=FILEPORT_RECEIVE_WORDS||!name(receive)||words[0]!=(COMPLEX|(SEND_ONCE<<8))
        ||words[1] as usize!=FILEPORT_WORDS*4||words[2]!=0||words[3]!=receive||words[4]!=0
        ||words[6]!=2||!name(words[7])||words[8]!=0||words[9]!=MOVE_SEND<<16||!name(words[10])||words[11]!=0||words[12]!=MOVE_SEND<<16{return Err(Error::Packet);}
    let mut bytes=[0;32];for(index,word) in words[13..21].iter().enumerate(){bytes[index*4..index*4+4].copy_from_slice(&word.to_le_bytes());}
    let token=ControlToken::decode(bytes)?;
    if words[5]!=token.id(){return Err(Error::Packet);}
    Ok(FileportPacket{names:[words[7],words[10]],token,audit:trailer(words,FILEPORT_WORDS)?})
}
const _:()=assert!(HEADER_BYTES==24&&AUDIT_BYTES==52);

#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn proxy_flow_local_policy_cap_cannot_be_renewed_by_a_later_source_cap_or_change_its_echo(){
        let local=Stamp{wall_ms:500,raw_ns:100};let source=Stamp{wall_ms:700,raw_ns:200};
        let token=ControlToken::new(1,source,[7;12]).unwrap();let echo=token.bytes();let guard=local.capped(token.stamp());
        assert_eq!(guard.wall_ms,500);assert_eq!(guard.check_raw(101),Err(Error::Expired));assert!(token.stamp().check_raw(101).is_ok());
        assert_eq!(token.bytes(),echo);assert_eq!(guard.raw_ns,100);
        let source=Stamp{wall_ms:300,raw_ns:50};let guard=local.capped(source);
        assert_eq!(guard.wall_ms,300);assert_eq!(guard.check_raw(51),Err(Error::Expired));
    }
    fn stamp()->Stamp{Stamp{wall_ms:0x123456789a,raw_ns:0x9876543210}}
    fn token()->ControlToken{ControlToken::new(41,stamp(),[7;12]).unwrap()}
    fn received(reply:bool)->Vec<u32>{
        let message=if reply{fileport(73,[81,82],token()).unwrap().to_vec()}else{hello(73,81,41).unwrap().to_vec()};
        let n=message.len();let mut words=message;words.resize(n+AUDIT_BYTES/4,0);
        words[0]=if reply{COMPLEX|(SEND_ONCE<<8)}else{SEND_ONCE|(MOVE_SEND<<8)};
        words[2]=if reply{0}else{81};words[3]=73;words[n+1]=AUDIT_BYTES as u32;
        words[n+5..n+13].copy_from_slice(&[1,2,3,4,5,6,7,8]);words
    }
    #[test]fn proxy_flow_partial_receive_errors_retain_cleanup_ownership_only(){
        assert!(receive_owns_message(0));
        for modifier in [0,0x200,0x400,0x800,0x1000,0x2000,0x3e00]{assert!(receive_owns_message(0x1000400c|modifier));}
        for status in [0x10004003,0x10004004,0x1000400b,0x1000400e,0x10000003,-1]{assert!(!receive_owns_message(status));}
    }
    #[test]fn proxy_flow_public_hello_is_only_a_header_with_kernel_trailer(){
        assert_eq!(hello(73,81,41).unwrap().len()*4,HEADER_BYTES);
        let packet=decode_hello(&received(false),73).unwrap();assert_eq!(packet.reply,81);assert_eq!(packet.id,41);assert_eq!(packet.audit,[1,2,3,4,5,6,7,8]);
    }
    #[test]fn proxy_flow_control_token_preserves_correlation_clocks_and_salt(){
        let decoded=ControlToken::decode(token().bytes()).unwrap();assert_eq!(decoded.id(),41);assert!(decoded.stamp()==stamp());assert_eq!(&decoded.bytes()[20..],&[7;12]);
    }
    #[test]fn proxy_flow_fileport_preserves_two_descriptors_and_unchanged_token(){
        let packet=decode_fileport(&received(true),73).unwrap();assert_eq!(packet.names,[81,82]);assert!(packet.token==token());assert_eq!(packet.audit,[1,2,3,4,5,6,7,8]);
    }
    #[test]fn proxy_flow_rejects_wrong_header_roles_ids_ports_and_vouchers(){
        for reply in [false,true]{for(index,value) in [(0,0),(0,u32::MAX),(1,25),(3,74),(4,1),(5,0),(5,u32::MAX)]{
            let mut words=received(reply);words[index]=value;
            assert!(if reply{decode_fileport(&words,73).is_err()}else{decode_hello(&words,73).is_err()});
        }}
        let mut words=received(false);words[2]=0;assert!(decode_hello(&words,73).is_err());
        let mut words=received(true);words[2]=99;assert!(decode_fileport(&words,73).is_err());
    }
    #[test]fn proxy_flow_rejects_extra_missing_or_different_port_descriptors(){
        for(index,value) in [(6,0),(6,3),(7,0),(7,u32::MAX),(8,1),(9,18<<16),(9,(17<<16)|1),(9,1<<24),(10,0),(10,u32::MAX),(11,1),(12,18<<16)]{
            let mut words=received(true);words[index]=value;assert!(decode_fileport(&words,73).is_err());
        }
    }
    #[test]fn proxy_flow_rejects_truncated_extended_and_malformed_trailers(){
        for reply in [false,true]{let original=received(reply);let size=if reply{FILEPORT_WORDS}else{HELLO_WORDS};
            for length in 0..original.len(){assert!(if reply{decode_fileport(&original[..length],73).is_err()}else{decode_hello(&original[..length],73).is_err()});}
            let mut extended=original.clone();extended.push(0);assert!(if reply{decode_fileport(&extended,73).is_err()}else{decode_hello(&extended,73).is_err()});
            for(index,value) in [(size,1),(size+1,0),(size+1,40),(size+1,56)]{let mut bad=original.clone();bad[index]=value;
                assert!(if reply{decode_fileport(&bad,73).is_err()}else{decode_hello(&bad,73).is_err()});}
        }
    }
    #[test]fn proxy_flow_rejects_invalid_token_ids_missing_clocks_and_header_mismatch(){
        for range in [0..4,4..12,12..20]{let mut bytes=token().bytes();bytes[range].fill(0);assert!(ControlToken::decode(bytes).is_err());}
        let mut bytes=token().bytes();bytes[..4].copy_from_slice(&u32::MAX.to_le_bytes());assert!(ControlToken::decode(bytes).is_err());
        let mut words=received(true);words[5]+=1;assert!(decode_fileport(&words,73).is_err());
        for invalid in [0,u32::MAX]{assert!(hello(invalid,81,41).is_err());assert!(fileport(73,[81,invalid],token()).is_err());}
    }
    fn original()->IoDeadline{let wall=SystemTime::now()+Duration::from_secs(5);IoDeadline::new(Instant::now()+Duration::from_secs(5),wall).unwrap()}
    #[test]fn proxy_flow_clock_mapping_uses_the_capture_before_reading_raw_time(){
        let original=original();let captured=Instant::now()-Duration::from_millis(100);
        let stamp=Stamp{wall_ms:u64::MAX,raw_ns:2_000_000_000};let capped=stamp.cap_at(original,captured,1_000_000_000).unwrap();
        assert_eq!(capped.monotonic(),captured+Duration::from_secs(1));assert!(capped.wall()<=original.wall());
    }
    #[test]fn proxy_flow_untrusted_distant_clocks_cannot_extend_the_local_deadline(){
        let original=original();let captured=Instant::now();
        let capped=Stamp{wall_ms:u64::MAX,raw_ns:u64::MAX}.cap_at(original,captured,1).unwrap();
        assert!(capped.monotonic()<=original.monotonic());assert!(capped.wall()<=original.wall());
    }
    #[test]fn proxy_flow_expired_raw_clock_rejects_even_with_future_utc(){
        for raw in [1,2]{assert!(Stamp{wall_ms:u64::MAX,raw_ns:raw}.cap_at(original(),Instant::now(),2).is_err());}
    }
    #[test]fn proxy_flow_continuous_cap_is_rechecked_after_mapping_or_suspension(){
        let stamp=Stamp{wall_ms:u64::MAX,raw_ns:100};assert!(stamp.check_raw(99).is_ok());
        assert_eq!(stamp.check_raw(100),Err(Error::Expired));assert_eq!(stamp.check_raw(101),Err(Error::Expired));
    }
    #[test]fn proxy_flow_expired_utc_rejects_even_with_future_raw_clock(){
        assert!(Stamp{wall_ms:1,raw_ns:u64::MAX}.cap_at(original(),Instant::now(),1).is_err());
    }
}
