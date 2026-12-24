//! Private channel control only. Decoding never creates application/OS proof.
//! Each connection carries one request, bound to its original authenticated token.
use std::{io::{self,Read,Write},time::Duration};
const MAGIC:&[u8;8]=b"MLVFLOW1";
const REPLY:&[u8;8]=b"MLVFREP1";
const HEAD:usize=44;
const MAX_PAYLOAD:usize=325;
const MAX_ROUTING_PAYLOAD:usize=16*1024;
#[derive(Debug,PartialEq,Eq)]
pub(super) enum Request{Scope,Flow(Metadata),Tcp(Metadata)}
#[derive(Debug,PartialEq,Eq)]
pub(super) struct Metadata{audit:[u32;8],cdhash:[u8;20],destination:Destination}
#[derive(Debug,PartialEq,Eq)]
enum Destination{Named(String),Ip{address:std::net::IpAddr,hostname:Option<String>}}
pub(super) struct RoutingEntry{pub(super) hash:[u8;20],pub(super) host:String}
pub(super) enum RoutingReply{Unavailable,DenyOnly(Vec<RoutingEntry>)}
// Root retains the original native interface and applies it to its NWConnection.
// A binding without an observable interface can only request a no-body denial.
pub(super) fn tcp_entry(transport:u32)->Option<bool>{
    let kind=transport&0xff;
    if !matches!(kind,1|2)||transport&!0x303!=0{return None;}
    Some(kind==1&&(transport&0x100==0||transport&0x200!=0))
}
fn invalid()->io::Error{io::ErrorKind::InvalidData.into()}
// Native callback ABI: zero means an authenticated empty scope. Errors and
// shutdown must never become a successful withdrawal of interception rules.
pub(super) fn native_routing_count(stopped:bool,count:Option<usize>)->u32{
    if stopped{return u32::MAX;}
    count.filter(|count|*count<=super::routing_scope::MAX_BINDINGS).map(|count|count as u32).unwrap_or(u32::MAX)
}

fn host(bytes:&[u8])->bool{
    !bytes.is_empty()&&bytes.len()<=253&&bytes.split(|b|*b==b'.').all(|label|
        !label.is_empty()&&label.len()<=63&&label.first().is_some_and(u8::is_ascii_alphanumeric)
        &&label.last().is_some_and(u8::is_ascii_alphanumeric)
        &&label.iter().all(|b|b.is_ascii_lowercase()||b.is_ascii_digit()||*b==b'-'))
}
fn metadata(bytes:&[u8])->io::Result<Metadata>{
    if bytes.len()<72{return Err(invalid());}
    let mut audit=[0;8];for(index,value)in audit.iter_mut().enumerate(){*value=u32::from_le_bytes(bytes[index*4..index*4+4].try_into().map_err(|_|invalid())?);}
    // Token words remain untrusted data here; native authentication must use
    // a distinct app signature contract, never the strict Milvago helper policy.
    let cdhash=bytes[32..52].try_into().map_err(|_|invalid())?;
    if u16::from_be_bytes(bytes[69..71].try_into().map_err(|_|invalid())?)!=443
        ||bytes[71] as usize!=bytes.len()-72{return Err(invalid());}
    let hostname=if bytes.len()==72{None}else{
        if !host(&bytes[72..]){return Err(invalid());}
        Some(std::str::from_utf8(&bytes[72..]).map_err(|_|invalid())?.to_owned())
    };
    // A connect-by-name flow need not expose a resolved IP. Preserve the
    // distinction instead of manufacturing an address or DNS observation.
    let destination=match bytes[52]{
        0 if bytes[53..69]==[0;16]=>Destination::Named(hostname.ok_or_else(invalid)?),
        4 if bytes[57..69]==[0;12]=>Destination::Ip{address:std::net::IpAddr::V4(std::net::Ipv4Addr::new(bytes[53],bytes[54],bytes[55],bytes[56])),hostname},
        6=>Destination::Ip{address:std::net::IpAddr::V6(std::net::Ipv6Addr::from(<[u8;16]>::try_from(&bytes[53..69]).map_err(|_|invalid())?)),hostname},
        _=>return Err(invalid()),
    };
    Ok(Metadata{audit,cdhash,destination})
}
impl Metadata{
    pub(super) fn from_native_bytes(bytes:&[u8])->io::Result<Self>{metadata(bytes)}
    pub(super) fn audit(&self)->[u32;8]{self.audit}
    pub(super) fn cdhash(&self)->[u8;20]{self.cdhash}
    pub(super) fn supports_tls_destination(&self)->bool{self.hostname().is_some()&&self.address().is_some_and(crate::proxy::custody::is_public_destination)}
    pub(super) fn address(&self)->Option<std::net::IpAddr>{match self.destination{Destination::Ip{address,..}=>Some(address),Destination::Named(_)=>None}}
    pub(super) fn hostname(&self)->Option<&str>{match &self.destination{Destination::Named(name)=>Some(name),Destination::Ip{hostname,..}=>hostname.as_deref()}}
    pub(super) fn encode(&self)->io::Result<Vec<u8>>{
        let mut out=vec![0;72];for(i,word)in self.audit.iter().enumerate(){out[i*4..i*4+4].copy_from_slice(&word.to_le_bytes());}
        out[32..52].copy_from_slice(&self.cdhash);
        match &self.destination{
            Destination::Named(_)=>{},
            Destination::Ip{address:std::net::IpAddr::V4(ip),..}=>{out[52]=4;out[53..57].copy_from_slice(&ip.octets());},
            Destination::Ip{address:std::net::IpAddr::V6(ip),..}=>{out[52]=6;out[53..69].copy_from_slice(&ip.octets());},
        }
        out[69..71].copy_from_slice(&443u16.to_be_bytes());
        if let Some(name)=self.hostname(){if !host(name.as_bytes()){return Err(invalid());}out[71]=name.len()as u8;out.extend_from_slice(name.as_bytes());}
        metadata(&out)?;Ok(out)
    }
}
pub(super) fn read(reader:&mut impl Read,token:&[u8;32])->io::Result<Request>{
    let mut header=[0;HEAD];reader.read_exact(&mut header)?;
    if &header[..8]!=MAGIC||header[9]!=0||&header[12..]!=token{return Err(invalid());}
    let length=u16::from_le_bytes([header[10],header[11]]) as usize;
    match(header[8],length){
        (1,0)=>Ok(Request::Scope),
        (2|3,72..=MAX_PAYLOAD)=>{let mut payload=[0;MAX_PAYLOAD];reader.read_exact(&mut payload[..length])?;let metadata=metadata(&payload[..length])?;Ok(if header[8]==3{Request::Tcp(metadata)}else{Request::Flow(metadata)})},
        _=>Err(invalid()),
    }
}
pub(super) fn scope_query(writer:&mut impl Write,token:&[u8;32])->io::Result<()>{
    let mut header=[0;HEAD];header[..8].copy_from_slice(MAGIC);header[8]=1;header[12..].copy_from_slice(token);writer.write_all(&header)?;writer.flush()
}
pub(super) fn flow_query(writer:&mut impl Write,token:&[u8;32],metadata:&Metadata)->io::Result<()>{
    let payload=metadata.encode()?;let mut header=[0;HEAD];header[..8].copy_from_slice(MAGIC);header[8]=2;
    header[10..12].copy_from_slice(&(payload.len()as u16).to_le_bytes());header[12..].copy_from_slice(token);
    writer.write_all(&header)?;writer.write_all(&payload)?;writer.flush()
}
pub(super) fn tcp_query(writer:&mut impl Write,token:&[u8;32],metadata:&Metadata)->io::Result<()>{
    let payload=metadata.encode()?;let mut header=[0;HEAD];header[..8].copy_from_slice(MAGIC);header[8]=3;
    header[10..12].copy_from_slice(&(payload.len()as u16).to_le_bytes());header[12..].copy_from_slice(token);
    writer.write_all(&header)?;writer.write_all(&payload)?;writer.flush()
}
pub(super) fn stream_binding(token:&[u8;32],metadata:&Metadata)->io::Result<[u8;32]>{
    Ok(super::policy::digest(b"milvago.proxy.tcp-carrier.v1",&[token,&metadata.encode()?]))
}
pub(super) fn tls_ready(writer:&mut impl Write,token:&[u8;32],metadata:&Metadata,codec:&[u8;32])->io::Result<()>{
    if *codec==[0;32]{return Err(invalid());}
    writer.write_all(&reply_header(4,64,token)?)?;writer.write_all(&stream_binding(token,metadata)?)?;writer.write_all(codec)?;writer.flush()
}
// Only the authenticated Agent may select this route into TLS. It says nothing
// about the eventual DLP verdict or permission to send upstream application bytes.
pub(super) enum FlowReply{Blocked,Tls([u8;32])}
pub(super) fn read_flow_reply(reader:&mut impl Read,token:&[u8;32],metadata:&Metadata)->io::Result<FlowReply>{
    let mut header=[0;HEAD];reader.read_exact(&mut header)?;
    if header==reply_header(3,0,token)?{return Ok(FlowReply::Blocked);}
    if header!=reply_header(4,64,token)?{return Err(invalid());}
    let mut binding=[0;32];let mut codec=[0;32];reader.read_exact(&mut binding)?;reader.read_exact(&mut codec)?;
    if binding!=stream_binding(token,metadata)?||codec==[0;32]{return Err(invalid());}Ok(FlowReply::Tls(codec))
}
// A routing cache authorizes neither TLS nor plaintext. The deny-only response
// is useful only with the original policy and a separately verified real flow.
pub(super) fn qualification_required(writer:&mut impl Write,token:&[u8;32])->io::Result<()>{
    let mut reply=[0;HEAD];reply[..8].copy_from_slice(REPLY);reply[8]=1;reply[12..].copy_from_slice(token);writer.write_all(&reply)?;writer.flush()
}
pub(super) fn read_qualification_required(reader:&mut impl Read,token:&[u8;32])->io::Result<()>{
    let mut reply=[0;HEAD];reader.read_exact(&mut reply)?;
    if &reply[..8]!=REPLY||reply[8..12]!=[1,0,0,0]||&reply[12..]!=token{return Err(invalid());}Ok(())
}
fn reply_header(kind:u8,length:usize,token:&[u8;32])->io::Result<[u8;HEAD]>{
    let length=u16::try_from(length).map_err(|_|invalid())?;let mut header=[0;HEAD];header[..8].copy_from_slice(REPLY);header[8]=kind;
    header[10..12].copy_from_slice(&length.to_le_bytes());header[12..].copy_from_slice(token);Ok(header)
}
pub(super) fn deny_scope<'a>(writer:&mut impl Write,token:&[u8;32],entries:impl Iterator<Item=([u8;20],&'a str)>)->io::Result<()>{
    let mut payload=vec![0];let mut seen=std::collections::BTreeSet::new();
    for(hash,host)in entries{
        if hash==[0;20]||payload[0]as usize==super::routing_scope::MAX_BINDINGS
            ||crate::proxy::custody::Scope::new([host.to_owned()]).is_err()||!seen.insert((hash,host.to_owned())){return Err(invalid());}
        payload[0]+=1;payload.extend_from_slice(&hash);payload.push(host.len()as u8);payload.extend_from_slice(host.as_bytes());
        if payload.len()>MAX_ROUTING_PAYLOAD{return Err(invalid());}
    }
    writer.write_all(&reply_header(2,payload.len(),token)?)?;writer.write_all(&payload)?;writer.flush()
}
pub(super) fn read_routing(reader:&mut impl Read,token:&[u8;32])->io::Result<RoutingReply>{
    let mut header=[0;HEAD];reader.read_exact(&mut header)?;
    if &header[..8]!=REPLY||header[9]!=0||&header[12..]!=token{return Err(invalid());}
    let length=u16::from_le_bytes([header[10],header[11]])as usize;
    if header[8]==1&&length==0{return Ok(RoutingReply::Unavailable);}
    if header[8]!=2||!(1..=MAX_ROUTING_PAYLOAD).contains(&length){return Err(invalid());}
    let mut payload=vec![0;length];reader.read_exact(&mut payload)?;let count=payload[0]as usize;
    if count>super::routing_scope::MAX_BINDINGS{return Err(invalid());}
    let mut offset=1usize;let mut entries=Vec::with_capacity(count);let mut seen=std::collections::BTreeSet::new();
    for _ in 0..count{
        let prefix=payload.get(offset..offset+21).ok_or_else(invalid)?;
        let hash:[u8;20]=prefix[..20].try_into().map_err(|_|invalid())?;let size=prefix[20]as usize;offset+=21;
        let name=payload.get(offset..offset+size).ok_or_else(invalid)?;offset+=size;
        let host=std::str::from_utf8(name).map_err(|_|invalid())?.to_owned();
        if hash==[0;20]||crate::proxy::custody::Scope::new([host.clone()]).is_err()||!seen.insert((hash,host.clone())){return Err(invalid());}
        entries.push(RoutingEntry{hash,host});
    }
    if offset!=payload.len(){return Err(invalid());}Ok(RoutingReply::DenyOnly(entries))
}
pub(super) fn blocked(writer:&mut impl Write,token:&[u8;32])->io::Result<()>{writer.write_all(&reply_header(3,0,token)?)?;writer.flush()}
pub(super) fn read_blocked(reader:&mut impl Read,token:&[u8;32])->io::Result<()>{
    let mut header=[0;HEAD];reader.read_exact(&mut header)?;
    if header!=reply_header(3,0,token)?{return Err(invalid());}Ok(())
}

/// The caller configures a bounded socket timeout before construction. Pulse
/// retries keep the original guard; an expired/failed check is terminal.
pub(super) struct ControlIo<S,G>{stream:S,guard:G,closed:bool}
impl<S,G:Fn()->io::Result<Duration>> ControlIo<S,G>{
    pub(super) fn new(stream:S,guard:G)->Self{Self{stream,guard,closed:false}}
    fn check(&mut self)->io::Result<()>{
        if self.closed{return Err(io::ErrorKind::PermissionDenied.into());}
        match(self.guard)(){Ok(left)if !left.is_zero()=>Ok(()),_=>{self.closed=true;Err(io::ErrorKind::PermissionDenied.into())}}
    }
}
fn pulse(error:&io::Error)->bool{matches!(error.kind(),io::ErrorKind::WouldBlock|io::ErrorKind::TimedOut|io::ErrorKind::Interrupted)}
impl<S:Read,G:Fn()->io::Result<Duration>> Read for ControlIo<S,G>{
    fn read(&mut self,bytes:&mut[u8])->io::Result<usize>{
        self.check()?;if bytes.is_empty(){return Ok(0);}
        let mut private=[0;512];let limit=bytes.len().min(private.len());
        loop{self.check()?;match self.stream.read(&mut private[..limit]){
            Err(error)if pulse(&error)=>continue,
            Err(error)=>{self.closed=true;return Err(error)},
            Ok(count)=>{self.check()?;if count>limit{self.closed=true;return Err(invalid());}bytes[..count].copy_from_slice(&private[..count]);return Ok(count)},
        }}
    }
}
impl<S:Write,G:Fn()->io::Result<Duration>> Write for ControlIo<S,G>{
    fn write(&mut self,bytes:&[u8])->io::Result<usize>{
        self.check()?;if bytes.is_empty(){return Ok(0);}
        loop{self.check()?;match self.stream.write(bytes){
            Err(error)if pulse(&error)=>continue,
            Err(error)=>{self.closed=true;return Err(error)},
            // Preserve the accepted count; a late postcheck closes the next IO.
            Ok(count)=>{let _=self.check();if count>bytes.len(){self.closed=true;return Err(invalid());}return Ok(count)},
        }}
    }
    fn flush(&mut self)->io::Result<()>{loop{self.check()?;match self.stream.flush(){
        Err(error)if pulse(&error)=>continue,
        Err(error)=>{self.closed=true;return Err(error)},Ok(())=>return self.check(),
    }}}
}

#[cfg(test)]
mod tests{
    #[test]fn proxy_tls_control_native_carrier_requires_an_observable_bound_interface(){
        for flags in [1,0x201,0x301]{assert_eq!(tcp_entry(flags),Some(true),"{flags:#x}");}
        for flags in [2,0x101,0x102,0x202,0x302]{assert_eq!(tcp_entry(flags),Some(false),"{flags:#x}");}
        for flags in 0..=0x3ff{
            if [1,2,0x101,0x102,0x201,0x202,0x301,0x302].contains(&flags){continue;}
            assert_eq!(tcp_entry(flags),None,"{flags:#x}");
        }
        for bit in 10..32{assert_eq!(tcp_entry(1|(1<<bit)),None);}
        assert_eq!(tcp_entry(u32::MAX),None);
    }
    #[test]fn proxy_tls_control_destination_is_public_and_observed_before_any_tls_entry(){
        let Request::Flow(metadata)=read(&mut Cursor::new(flow()),&[7;32]).unwrap()else{panic!()};
        assert!(!metadata.supports_tls_destination());
        for ip in ["127.0.0.1","10.1.2.3","169.254.169.254","192.0.2.1","::1","::ffff:8.8.8.8","fc00::1","2002::1","2001:db8::1","8.8.8.8","2606:4700::1111"]{
            let ip:std::net::IpAddr=ip.parse().unwrap();let expected=matches!(ip.to_string().as_str(),"8.8.8.8"|"2606:4700::1111");
            let sample=Metadata{audit:metadata.audit,cdhash:metadata.cdhash,destination:Destination::Ip{address:ip,hostname:Some("api.example.test".into())}};
            assert_eq!(sample.supports_tls_destination(),expected,"{ip}");
        }
        let named=Metadata{audit:metadata.audit,cdhash:metadata.cdhash,destination:Destination::Named("api.example.test".into())};assert!(!named.supports_tls_destination());
    }
    #[test]fn proxy_tls_control_tcp_query_is_distinct_and_never_consumes_following_tls(){
        let original=flow();let Request::Flow(metadata)=read(&mut Cursor::new(original),&[7;32]).unwrap()else{panic!()};
        let mut bytes=Vec::new();tcp_query(&mut bytes,&[7;32],&metadata).unwrap();assert_eq!(bytes[8],3);let end=bytes.len();bytes.extend_from_slice(b"TLS");
        let mut cursor=Cursor::new(bytes);assert_eq!(read(&mut cursor,&[7;32]).unwrap(),Request::Tcp(metadata));assert_eq!(cursor.position(),end as u64);
    }
    #[test]fn proxy_tls_control_entry_receipt_requires_exact_token_metadata_and_nonzero_codec(){
        let Request::Flow(metadata)=read(&mut Cursor::new(flow()),&[7;32]).unwrap()else{panic!()};
        let mut bytes=Vec::new();tls_ready(&mut bytes,&[7;32],&metadata,&[9;32]).unwrap();
        assert!(matches!(read_flow_reply(&mut Cursor::new(&bytes),&[7;32],&metadata).unwrap(),FlowReply::Tls(codec) if codec==[9;32]));
        for end in 0..bytes.len(){assert!(read_flow_reply(&mut Cursor::new(&bytes[..end]),&[7;32],&metadata).is_err());}
        for(index,value)in[(8,3),(9,1),(10,63),(11,1),(12,8),(HEAD,1)]{let mut bad=bytes.clone();bad[index]=value;assert!(read_flow_reply(&mut Cursor::new(bad),&[7;32],&metadata).is_err());}
        let mut bad=bytes.clone();bad[HEAD+32..].fill(0);assert!(read_flow_reply(&mut Cursor::new(bad),&[7;32],&metadata).is_err());
        assert!(read_flow_reply(&mut Cursor::new(&bytes),&[8;32],&metadata).is_err());
        let mut changed=metadata.encode().unwrap();changed[32]^=1;let changed=Metadata::from_native_bytes(&changed).unwrap();assert!(read_flow_reply(&mut Cursor::new(&bytes),&[7;32],&changed).is_err());
        assert!(tls_ready(&mut Vec::new(),&[7;32],&metadata,&[0;32]).is_err());
    }
    #[test]fn proxy_tls_control_block_routing_refusal_and_tls_entry_are_not_interchangeable(){
        let Request::Flow(metadata)=read(&mut Cursor::new(flow()),&[7;32]).unwrap()else{panic!()};
        let mut ready=Vec::new();tls_ready(&mut ready,&[7;32],&metadata,&[9;32]).unwrap();
        assert!(read_blocked(&mut Cursor::new(&ready),&[7;32]).is_err());assert!(read_routing(&mut Cursor::new(&ready),&[7;32]).is_err());
        let mut block=Vec::new();blocked(&mut block,&[7;32]).unwrap();assert!(matches!(read_flow_reply(&mut Cursor::new(block),&[7;32],&metadata).unwrap(),FlowReply::Blocked));
        for kind in [1,2]{let mut bytes=Vec::new();if kind==1{qualification_required(&mut bytes,&[7;32]).unwrap();}else{deny_scope(&mut bytes,&[7;32],std::iter::empty()).unwrap();}assert!(read_flow_reply(&mut Cursor::new(bytes),&[7;32],&metadata).is_err());}
    }
    #[test]fn proxy_tls_control_fragmented_grant_leaves_the_first_tls_byte_in_custody(){
        struct Fragmented(Cursor<Vec<u8>>);impl Read for Fragmented{fn read(&mut self,bytes:&mut[u8])->io::Result<usize>{let limit=bytes.len().min(1);self.0.read(&mut bytes[..limit])}}
        let Request::Flow(metadata)=read(&mut Cursor::new(flow()),&[7;32]).unwrap()else{panic!()};
        let mut bytes=Vec::new();tls_ready(&mut bytes,&[7;32],&metadata,&[9;32]).unwrap();let end=bytes.len();bytes.extend_from_slice(b"TLS");
        let mut reader=Fragmented(Cursor::new(bytes));assert!(matches!(read_flow_reply(&mut reader,&[7;32],&metadata).unwrap(),FlowReply::Tls(_)));assert_eq!(reader.0.position(),end as u64);
        let mut next=[0];reader.read_exact(&mut next).unwrap();assert_eq!(next,[b'T']);
    }
    #[test]fn proxy_routing_native_count_distinguishes_withdrawal_from_missing_poisoned_stopped_or_invalid_cache(){
        assert_eq!(super::native_routing_count(false,Some(0)),0);
        assert_eq!(super::native_routing_count(false,Some(32)),32);
        for count in [None,Some(0),Some(1),Some(32)]{assert_eq!(super::native_routing_count(true,count),u32::MAX);}
        for count in [None,Some(33),Some(usize::MAX)]{assert_eq!(super::native_routing_count(false,count),u32::MAX);}
    }

    use super::*;
    use std::{cell::Cell,io::Cursor};
    fn query()->Vec<u8>{let mut bytes=Vec::new();scope_query(&mut bytes,&[7;32]).unwrap();bytes}
    fn flow()->Vec<u8>{
        let mut bytes=query();bytes[8]=2;let mut payload=vec![0;72];payload[52]=4;payload[53..57].copy_from_slice(&[192,0,2,1]);
        payload[69..71].copy_from_slice(&443u16.to_be_bytes());payload[71]=16;payload.extend_from_slice(b"api.example.test");
        bytes[10..12].copy_from_slice(&(payload.len() as u16).to_le_bytes());bytes.extend(payload);bytes
    }
    #[test]fn proxy_flow_control_scope_is_token_bound_and_does_not_consume_trailing_tls(){
        let mut bytes=query();bytes.extend_from_slice(b"TLS");let mut cursor=Cursor::new(bytes);
        assert_eq!(read(&mut cursor,&[7;32]).unwrap(),Request::Scope);assert_eq!(cursor.position(),44);
        assert!(read(&mut Cursor::new(query()),&[8;32]).is_err());
    }
    #[test]fn proxy_flow_control_rejects_every_truncated_frame_and_unknown_header(){
        for bytes in[query(),flow()]{for end in 0..bytes.len(){assert!(read(&mut Cursor::new(&bytes[..end]),&[7;32]).is_err());}}
        for(index,value)in[(0,0),(7,b'2'),(8,0),(8,3),(9,1),(10,1),(11,255),(12,8)]{let mut bytes=query();bytes[index]=value;assert!(read(&mut Cursor::new(bytes),&[7;32]).is_err());}
    }
    #[test]fn proxy_flow_control_flow_data_remains_closed_metadata(){
        let bytes=flow();let Request::Flow(meta)=read(&mut Cursor::new(&bytes),&[7;32]).unwrap()else{panic!()};
        assert_eq!(meta.destination,Destination::Ip{address:"192.0.2.1".parse().unwrap(),hostname:Some("api.example.test".into())});
        for(index,value)in[(52,5),(57,1),(69,0),(70,80),(71,255),(72,b'A'),(75,b'/')]{let mut bad=bytes.clone();bad[HEAD+index]=value;assert!(read(&mut Cursor::new(bad),&[7;32]).is_err());}
        for bad in[b"".as_slice(),b"-a.test",b"a-.test",b"a..test",b"a.test.",b"a_test",b"a\0test",b"A.test",b"a/test",b"a\n.test"]{assert!(!host(bad));}
        assert!(!host(&vec![b'a';64]));assert!(!host(&vec![b'a';254]));
    }
    #[test]fn proxy_flow_control_refusal_has_no_success_or_renewal_variant(){
        let mut bytes=Vec::new();qualification_required(&mut bytes,&[7;32]).unwrap();read_qualification_required(&mut Cursor::new(&bytes),&[7;32]).unwrap();
        for(index,value)in[(0,0),(8,0),(8,2),(9,1),(10,1),(11,1),(12,8)]{let mut bad=bytes.clone();bad[index]=value;assert!(read_qualification_required(&mut Cursor::new(bad),&[7;32]).is_err());}
        assert!(read_qualification_required(&mut Cursor::new(bytes),&[8;32]).is_err());
    }
    #[test]fn proxy_flow_control_oversize_and_unknown_kinds_stop_at_the_header(){
        for(kind,length)in[(0,0),(1,1),(2,71),(2,326),(2,u16::MAX),(255,u16::MAX)]{
            let mut bytes=query();bytes[8]=kind;bytes[10..12].copy_from_slice(&length.to_le_bytes());bytes.extend_from_slice(b"private payload");
            let mut cursor=Cursor::new(bytes);assert!(read(&mut cursor,&[7;32]).is_err());assert_eq!(cursor.position(),44);
        }
    }
    #[test]fn proxy_flow_control_ipv6_and_maximum_canonical_hostname_are_bounded(){
        let name=["a".repeat(63),"b".repeat(63),"c".repeat(63),"d".repeat(61)].join(".");assert_eq!(name.len(),253);
        let mut bytes=flow();bytes.truncate(HEAD+72);bytes[HEAD+52]=6;bytes[HEAD+53..HEAD+69].copy_from_slice(&[0x20;16]);
        bytes[HEAD+71]=253;bytes.extend_from_slice(name.as_bytes());bytes[10..12].copy_from_slice(&325u16.to_le_bytes());
        let Request::Flow(meta)=read(&mut Cursor::new(bytes),&[7;32]).unwrap()else{panic!()};
        let Destination::Ip{address,hostname}=meta.destination else{panic!()};assert_eq!(hostname,Some(name));assert!(address.is_ipv6());
    }
    #[test]fn proxy_flow_control_name_endpoints_never_invent_an_ip_or_optional_hostname(){
        let mut bytes=flow();bytes[HEAD+52]=0;bytes[HEAD+53..HEAD+69].fill(0);
        let Request::Flow(meta)=read(&mut Cursor::new(&bytes),&[7;32]).unwrap()else{panic!()};assert_eq!(meta.destination,Destination::Named("api.example.test".into()));
        let mut bad=bytes.clone();bad[HEAD+53]=1;assert!(read(&mut Cursor::new(bad),&[7;32]).is_err());
        bytes.truncate(HEAD+72);bytes[HEAD+71]=0;bytes[10..12].copy_from_slice(&72u16.to_le_bytes());
        assert!(read(&mut Cursor::new(&bytes),&[7;32]).is_err());
        bytes[HEAD+52]=4;bytes[HEAD+53..HEAD+57].copy_from_slice(&[192,0,2,1]);
        let Request::Flow(meta)=read(&mut Cursor::new(bytes),&[7;32]).unwrap()else{panic!()};assert_eq!(meta.destination,Destination::Ip{address:"192.0.2.1".parse().unwrap(),hostname:None});
    }
    #[test]fn proxy_flow_control_fragmented_unix_query_gets_only_a_refusal_then_eof(){
        use std::os::unix::net::UnixStream;
        let(mut client,mut server)=UnixStream::pair().unwrap();
        for stream in[&client,&server]{stream.set_read_timeout(Some(Duration::from_millis(50))).unwrap();stream.set_write_timeout(Some(Duration::from_millis(50))).unwrap();}
        let until=std::time::Instant::now()+Duration::from_secs(2);
        let peer=std::thread::spawn(move||{
            let mut io=ControlIo::new(&mut client,||until.checked_duration_since(std::time::Instant::now()).ok_or_else(invalid));
            for byte in query(){io.write_all(&[byte]).unwrap();}
            read_qualification_required(&mut io,&[7;32]).unwrap();assert_eq!(io.read(&mut[0]).unwrap(),0);
        });
        let mut io=ControlIo::new(&mut server,||until.checked_duration_since(std::time::Instant::now()).ok_or_else(invalid));
        assert_eq!(read(&mut io,&[7;32]).unwrap(),Request::Scope);qualification_required(&mut io,&[7;32]).unwrap();
        drop(io);drop(server);peer.join().unwrap();
    }
    struct Delayed<'a>{live:&'a Cell<bool>,written:Vec<u8>}
    impl Read for Delayed<'_>{fn read(&mut self,bytes:&mut[u8])->io::Result<usize>{bytes[0]=b'x';self.live.set(false);Ok(1)}}
    impl Write for Delayed<'_>{fn write(&mut self,bytes:&[u8])->io::Result<usize>{self.written.extend_from_slice(bytes);self.live.set(false);Ok(bytes.len())}fn flush(&mut self)->io::Result<()>{Ok(())}}
    #[test]fn proxy_flow_control_hides_late_reads_and_cannot_reopen_after_expiry(){
        let live=Cell::new(true);let mut io=ControlIo::new(Delayed{live:&live,written:Vec::new()},||if live.get(){Ok(Duration::from_secs(1))}else{Err(invalid())});
        let mut bytes=[9;4];assert!(io.read(&mut bytes).is_err());assert_eq!(bytes,[9;4]);live.set(true);assert!(io.read(&mut bytes).is_err());
    }
    #[test]fn proxy_flow_control_preserves_late_accepted_write_and_closes_flush(){
        let live=Cell::new(true);let mut io=ControlIo::new(Delayed{live:&live,written:Vec::new()},||if live.get(){Ok(Duration::from_secs(1))}else{Err(invalid())});
        assert_eq!(io.write(b"synthetic").unwrap(),9);live.set(true);assert!(io.flush().is_err());assert_eq!(io.stream.written,b"synthetic");
    }
    struct Pulsed{attempts:usize}
    impl Read for Pulsed{fn read(&mut self,bytes:&mut[u8])->io::Result<usize>{self.attempts+=1;if self.attempts<=3{Err(io::ErrorKind::TimedOut.into())}else{bytes[0]=42;Ok(1)}}}
    #[test]fn proxy_flow_control_retries_healthy_pulses_without_replacing_guard(){
        let calls=Cell::new(0);let mut io=ControlIo::new(Pulsed{attempts:0},||{calls.set(calls.get()+1);Ok(Duration::from_secs(1))});
        let mut bytes=[0];assert_eq!(io.read(&mut bytes).unwrap(),1);assert_eq!(bytes,[42]);assert_eq!(io.stream.attempts,4);assert!(calls.get()>=6);
    }
    #[test]fn proxy_flow_control_zero_or_failed_guard_prevents_any_io(){
        for fail in[false,true]{let mut io=ControlIo::new(Pulsed{attempts:0},||if fail{Err(invalid())}else{Ok(Duration::ZERO)});
            assert!(io.read(&mut[0]).is_err());assert_eq!(io.stream.attempts,0);assert!(io.read(&mut[]).is_err());}
    }
}

#[cfg(test)]
mod routing_tests{
    use super::*;
    use std::io::Cursor;
    #[test]fn proxy_routing_wire_scope_and_block_are_distinct_and_bound_to_the_original_token(){
        let mut bytes=Vec::new();deny_scope(&mut bytes,&[7;32],std::iter::once(([8;20],"chatgpt.com"))).unwrap();
        let RoutingReply::DenyOnly(rows)=read_routing(&mut Cursor::new(&bytes),&[7;32]).unwrap()else{panic!("deny-only scope missing")};
        assert!(rows.len()==1&&rows[0].hash==[8;20]&&rows[0].host=="chatgpt.com");
        assert!(read_routing(&mut Cursor::new(&bytes),&[6;32]).is_err());assert!(read_blocked(&mut Cursor::new(&bytes),&[7;32]).is_err());
        assert!(read_qualification_required(&mut Cursor::new(&bytes),&[7;32]).is_err());
        bytes.clear();blocked(&mut bytes,&[7;32]).unwrap();read_blocked(&mut Cursor::new(&bytes),&[7;32]).unwrap();
        assert!(read_routing(&mut Cursor::new(&bytes),&[7;32]).is_err());assert!(read_blocked(&mut Cursor::new(bytes),&[6;32]).is_err());
    }
    #[test]fn proxy_routing_wire_scope_refuses_excess_duplicate_zero_hash_and_non_dns_routes(){
        for host in ["", "127.0.0.1", "2001:db8::1", "api.example.123", "api.example.0xFF", "*.example.test", "UPPER.example.test"]{
            assert!(deny_scope(&mut Vec::new(),&[7;32],std::iter::once(([8;20],host))).is_err(),"{host}");
        }
        let mut empty=Vec::new();deny_scope(&mut empty,&[7;32],std::iter::empty()).unwrap();
        assert!(matches!(read_routing(&mut Cursor::new(empty),&[7;32]),Ok(RoutingReply::DenyOnly(rows))if rows.is_empty()));
        assert!(deny_scope(&mut Vec::new(),&[7;32],std::iter::once(([0;20],"chatgpt.com"))).is_err());
        assert!(deny_scope(&mut Vec::new(),&[7;32],vec![([8;20],"chatgpt.com"),([8;20],"chatgpt.com")].into_iter()).is_err());
        let entries:Vec<_>=(1..=33).map(|id|([id;20],"chatgpt.com")).collect();
        assert!(deny_scope(&mut Vec::new(),&[7;32],entries.into_iter()).is_err());
        let entries:Vec<_>=(1..=32).map(|id|([id;20],"chatgpt.com")).collect();let mut good=Vec::new();deny_scope(&mut good,&[7;32],entries.into_iter()).unwrap();
        let RoutingReply::DenyOnly(rows)=read_routing(&mut Cursor::new(good),&[7;32]).unwrap()else{panic!()};assert!(rows.len()==32);
    }
    #[test]fn proxy_routing_wire_scope_rejects_truncation_unknown_kind_and_surplus_payload(){
        let mut good=Vec::new();deny_scope(&mut good,&[7;32],std::iter::once(([8;20],"chatgpt.com"))).unwrap();
        for length in 0..good.len(){assert!(read_routing(&mut Cursor::new(&good[..length]),&[7;32]).is_err());}
        for(index,value)in[(0,0),(8,0),(8,4),(9,1),(44,33),(45,0)]{
            let mut bad=good.clone();if index==45{bad[45..65].fill(0);}else{bad[index]=value;}
            assert!(read_routing(&mut Cursor::new(bad),&[7;32]).is_err(),"index{index}");
        }
        let mut bad=good;let length=u16::from_le_bytes([bad[10],bad[11]])+1;bad[10..12].copy_from_slice(&length.to_le_bytes());bad.push(0);
        assert!(read_routing(&mut Cursor::new(bad),&[7;32]).is_err());
    }
    #[test]fn proxy_routing_wire_flow_preserves_kernel_data_without_inventing_names_or_addresses(){
        for destination in [Destination::Named("chatgpt.com".into()),Destination::Ip{address:"192.0.2.1".parse().unwrap(),hostname:Some("chatgpt.com".into())},Destination::Ip{address:"2001:db8::1".parse().unwrap(),hostname:None}]{
            let metadata=Metadata{audit:[1,2,3,4,5,6,7,8],cdhash:[8;20],destination};
            let mut wire=Vec::new();flow_query(&mut wire,&[7;32],&metadata).unwrap();
            assert!(read(&mut Cursor::new(wire),&[7;32]).unwrap()==Request::Flow(metadata));
        }
    }
}
