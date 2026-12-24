//! One synchronous ciphertext operation at a time over delegated private custody.
//! ACKs refer to network completions. Frames are not DLP/application authority.
use super::{flow_protocol::ControlIo,transport::{MediatedStream,ConnectBudget}};
use std::{io::{self,Read,Write},net::{IpAddr,SocketAddr,Shutdown},os::unix::net::UnixStream,time::Duration};
pub(super) const CHUNK:usize=16*1024;
fn invalid()->io::Error{io::ErrorKind::InvalidData.into()}
fn header(kind:u8,sequence:u32,length:usize)->io::Result<[u8;16]>{
    if sequence==0||length>CHUNK{return Err(invalid());}
    let mut bytes=[0;16];bytes[..4].copy_from_slice(b"MUV1");bytes[4]=kind;bytes[8..12].copy_from_slice(&sequence.to_be_bytes());bytes[12..].copy_from_slice(&(length as u32).to_be_bytes());Ok(bytes)
}
fn decode(bytes:[u8;16],kind:u8,sequence:u32)->io::Result<usize>{
    let length=u32::from_be_bytes(bytes[12..].try_into().map_err(|_|invalid())?)as usize;
    if bytes!=header(kind,sequence,length)?{return Err(invalid());}Ok(length)
}
fn address(ip:IpAddr)->[u8;17]{let mut bytes=[0;17];match ip{IpAddr::V4(ip)=>{bytes[0]=4;bytes[1..5].copy_from_slice(&ip.octets());},IpAddr::V6(ip)=>{bytes[0]=6;bytes[1..].copy_from_slice(&ip.octets());}}bytes}
fn configure(stream:&UnixStream)->io::Result<()>{stream.set_read_timeout(Some(Duration::from_millis(50)))?;stream.set_write_timeout(Some(Duration::from_millis(50)))}

#[derive(Clone,Copy,PartialEq,Eq)]
enum Phase{Request,Prepared,Active}
pub(super) struct Client{stream:UnixStream,sequence:u32,closed:bool,phase:Phase}
impl Client{
    pub(super) fn connect(stream:UnixStream,destination:SocketAddr,budget:&ConnectBudget)->io::Result<Self>{
        if destination.port()!=443{return Err(invalid());}configure(&stream)?;
        let mut client=Self{stream,sequence:1,closed:false,phase:Phase::Request};client.exchange(1,&address(destination.ip()),0,&||budget.remaining())?;Ok(client)
    }
    fn prepare_at(&mut self,end:u64,remaining:&dyn Fn()->io::Result<Duration>)->io::Result<()>{
        if self.phase!=Phase::Request||end==0{self.shutdown();return Err(invalid());}
        self.exchange(5,&end.to_be_bytes(),0,remaining)?;self.phase=Phase::Prepared;Ok(())
    }
    fn exchange(&mut self,kind:u8,payload:&[u8],maximum:usize,remaining:&dyn Fn()->io::Result<Duration>)->io::Result<Vec<u8>>{
        if self.closed{return Err(io::ErrorKind::BrokenPipe.into());}
        let result=(||{
            remaining()?;let mut io=ControlIo::new(&mut self.stream,remaining);
            io.write_all(&header(kind,self.sequence,payload.len())?)?;io.write_all(payload)?;
            let mut ack=[0;16];io.read_exact(&mut ack)?;let count=decode(ack,kind|0x80,self.sequence)?;
            if count>maximum{return Err(invalid());}let mut bytes=vec![0;count];io.read_exact(&mut bytes)?;
            remaining()?;self.sequence=self.sequence.checked_add(1).ok_or_else(invalid)?;Ok(bytes)
        })();
        if result.is_err(){self.closed=true;let _=self.stream.shutdown(Shutdown::Both);}result
    }
}
impl MediatedStream for Client{
    fn prepare_response(&mut self,request:&dyn Fn()->io::Result<Duration>,response:&dyn Fn()->io::Result<Duration>)->io::Result<()>{
        let result=(||{
            let captured=super::clock::now().map_err(|_|invalid())?;
            let left=response()?.min(Duration::from_secs(180));if left.is_zero(){return Err(invalid());}
            let end=captured.checked_add(u64::try_from(left.as_nanos()).map_err(|_|invalid())?).ok_or_else(invalid)?;
            self.prepare_at(end,request)?;response()?;Ok(())
        })();if result.is_err(){self.shutdown();}result
    }
    fn activate_response(&mut self,request:&dyn Fn()->io::Result<Duration>,response:&dyn Fn()->io::Result<Duration>)->io::Result<()>{
        let result=(||{
            if self.phase!=Phase::Prepared{return Err(invalid());}response()?;self.exchange(6,&[],0,request)?;response()?;self.phase=Phase::Active;Ok(())
        })();if result.is_err(){self.shutdown();}result
    }
    fn read(&mut self,bytes:&mut[u8],remaining:&dyn Fn()->io::Result<Duration>)->io::Result<usize>{
        if bytes.is_empty(){return Ok(0);}let size=bytes.len().min(CHUNK);let result=self.exchange(3,&(size as u32).to_be_bytes(),size,remaining)?;bytes[..result.len()].copy_from_slice(&result);Ok(result.len())
    }
    fn write(&mut self,bytes:&[u8],remaining:&dyn Fn()->io::Result<Duration>)->io::Result<usize>{if bytes.is_empty(){return Ok(0);}let size=bytes.len().min(CHUNK);self.exchange(2,&bytes[..size],0,remaining)?;Ok(size)}
    fn flush(&mut self,remaining:&dyn Fn()->io::Result<Duration>)->io::Result<()>{self.exchange(4,&[],0,remaining).map(|_|())}
    fn shutdown(&mut self){self.closed=true;let _=self.stream.shutdown(Shutdown::Both);}
}
impl Drop for Client{fn drop(&mut self){self.shutdown();}}

pub(super) struct Server{stream:UnixStream,sequence:u32,pending:Option<(u8,usize)>,connected:bool,expected:[u8;17],phase:Phase,last:u8,active:std::sync::Arc<std::sync::atomic::AtomicBool>,closed:bool}
impl Server{
    pub(super) fn pending_kind(&self)->Option<u8>{self.pending.map(|(kind,_)|kind)}
    pub(super) fn response_active(&self)->bool{self.active.load(std::sync::atomic::Ordering::Acquire)}
    pub(super) fn new(stream:UnixStream,expected:IpAddr)->io::Result<Self>{Self::with_response_flag(stream,expected,std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)))}
    pub(super) fn with_response_flag(stream:UnixStream,expected:IpAddr,active:std::sync::Arc<std::sync::atomic::AtomicBool>)->io::Result<Self>{
        if active.load(std::sync::atomic::Ordering::Acquire){return Err(invalid());}configure(&stream)?;Ok(Self{stream,sequence:1,pending:None,connected:false,expected:address(expected),phase:Phase::Request,last:0,active,closed:false})
    }
    pub(super) fn next(&mut self,buffer:&mut[u8],remaining:&dyn Fn()->io::Result<Duration>)->io::Result<Option<(u8,usize)>>{
        if self.closed||buffer.len()!=CHUNK||self.pending.is_some(){return Err(invalid());}
        let mut io=ControlIo::new(&mut self.stream,remaining);let mut bytes=[0;16];
        if io.read(&mut bytes[..1])?==0{return Ok(None);}io.read_exact(&mut bytes[1..])?;
        let kind=bytes[4];let count=decode(bytes,kind,self.sequence)?;
        match kind{1 if !self.connected&&count==17&&self.phase==Phase::Request=>{},2 if self.connected&&(1..=CHUNK).contains(&count)=>{},3 if self.connected&&count==4=>{},4 if self.connected&&count==0=>{},
            5 if self.connected&&self.phase==Phase::Request&&count==8=>{},6 if self.connected&&self.phase==Phase::Prepared&&self.last==4&&count==0=>{},_=>return Err(invalid())}
        io.read_exact(&mut buffer[..count])?;remaining()?;
        let maximum=if kind==1{if buffer[..count]!=self.expected{return Err(invalid());}0}else if kind==3{let size=u32::from_be_bytes(buffer[..4].try_into().map_err(|_|invalid())?)as usize;if !(1..=CHUNK).contains(&size){return Err(invalid());}size}else{if kind==5&&buffer[..8]==[0;8]{return Err(invalid());}0};
        self.pending=Some((kind,maximum));Ok(Some((kind,if kind==3{maximum}else{count})))
    }
    pub(super) fn complete(&mut self,bytes:&[u8],remaining:&dyn Fn()->io::Result<Duration>)->io::Result<()>{
        let result=(||{
            if self.closed{return Err(invalid());}
            let(kind,maximum)=self.pending.take().ok_or_else(invalid)?;if bytes.len()>maximum{return Err(invalid());}
            remaining()?;
            if kind==6{
                // The cap must be visible to every Root reader before the ACK
                // can wake Agent. This narrows IO; it issues no new permit.
                self.phase=Phase::Active;self.active.store(true,std::sync::atomic::Ordering::Release);
            }
            let mut io=ControlIo::new(&mut self.stream,remaining);io.write_all(&header(kind|0x80,self.sequence,bytes.len())?)?;io.write_all(bytes)?;remaining()?;
            self.sequence=self.sequence.checked_add(1).ok_or_else(invalid)?;if kind==1{self.connected=true;}if kind==5{self.phase=Phase::Prepared;}self.last=kind;Ok(())
        })();if result.is_err(){self.closed=true;let _=self.stream.shutdown(Shutdown::Both);}result
    }
}
impl Drop for Server{fn drop(&mut self){let _=self.stream.shutdown(Shutdown::Both);}}

#[cfg(test)]mod tests{
    use super::*;
    fn check()->io::Result<Duration>{Ok(Duration::from_secs(2))}
    #[test]fn proxy_upstream_wire_rejects_sequence_reserved_size_and_kind_confusion(){
        let expected=header(2,7,3).unwrap();assert_eq!(decode(expected,2,7).unwrap(),3);
        for index in [0,4,5,7,8,11,12]{let mut bad=expected;bad[index]^=1;assert!(decode(bad,2,7).is_err());}
        assert!(header(1,0,0).is_err());assert!(header(2,1,CHUNK+1).is_err());
    }
    #[test]fn proxy_upstream_wire_binds_concrete_original_destination_before_connect_ack(){
        let(mut client,root)=UnixStream::pair().unwrap();let mut root=Server::new(root,"8.8.8.8".parse().unwrap()).unwrap();
        client.write_all(&header(1,1,17).unwrap()).unwrap();client.write_all(&address("1.1.1.1".parse().unwrap())).unwrap();let mut bytes=[0;CHUNK];assert!(root.next(&mut bytes,&check).is_err());assert!(!root.connected);
    }
    #[test]fn proxy_upstream_wire_requires_ordered_network_ack_and_bounds_read_reply(){
        let(mut client,root)=UnixStream::pair().unwrap();let mut root=Server::new(root,"8.8.8.8".parse().unwrap()).unwrap();let mut bytes=[0;CHUNK];
        client.write_all(&header(1,1,17).unwrap()).unwrap();client.write_all(&address("8.8.8.8".parse().unwrap())).unwrap();assert_eq!(root.next(&mut bytes,&check).unwrap(),Some((1,17)));assert!(root.next(&mut bytes,&check).is_err());root.complete(&[],&check).unwrap();let mut ack=[0;16];client.read_exact(&mut ack).unwrap();assert_eq!(decode(ack,0x81,1).unwrap(),0);
        client.write_all(&header(3,2,4).unwrap()).unwrap();client.write_all(&3u32.to_be_bytes()).unwrap();assert_eq!(root.next(&mut bytes,&check).unwrap(),Some((3,3)));assert!(root.complete(b"four",&check).is_err());
    }
    #[test]fn proxy_upstream_wire_clean_eof_never_becomes_a_network_completion(){let(client,root)=UnixStream::pair().unwrap();let mut root=Server::new(root,"8.8.8.8".parse().unwrap()).unwrap();drop(client);assert_eq!(root.next(&mut[0;CHUNK],&check).unwrap(),None);assert!(root.complete(&[],&check).is_err());}
    #[test]fn proxy_upstream_wire_lost_or_late_write_ack_is_terminal_without_retry(){
        use std::sync::{Arc,atomic::{AtomicBool,Ordering}};
        let(agent,root)=UnixStream::pair().unwrap();configure(&agent).unwrap();let mut client=Client{stream:agent,sequence:1,closed:false,phase:Phase::Request};
        let closed=Arc::new(AtomicBool::new(false));let revoke=closed.clone();
        let task=std::thread::spawn(move||{
            let mut server=Server::new(root,"8.8.8.8".parse().unwrap()).unwrap();server.connected=true;let mut bytes=[0;CHUNK];
            assert_eq!(server.next(&mut bytes,&check).unwrap(),Some((2,4)));assert_eq!(&bytes[..4],b"held");revoke.store(true,Ordering::Release);
            let _=server.complete(&[],&check);assert!(!matches!(server.next(&mut bytes,&check),Ok(Some(_))));
        });
        let remaining=||if closed.load(Ordering::Acquire){Err(io::ErrorKind::PermissionDenied.into())}else{check()};
        assert!(client.write(b"held",&remaining).is_err());assert!(client.write(b"retry",&check).is_err());task.join().unwrap();
    }
    #[test]fn proxy_upstream_wire_late_read_never_exposes_bytes_or_reopens_the_channel(){
        use std::sync::{Arc,atomic::{AtomicBool,Ordering}};
        let(agent,root)=UnixStream::pair().unwrap();configure(&agent).unwrap();let mut client=Client{stream:agent,sequence:1,closed:false,phase:Phase::Request};
        let closed=Arc::new(AtomicBool::new(false));let revoke=closed.clone();
        let task=std::thread::spawn(move||{
            let mut server=Server::new(root,"8.8.8.8".parse().unwrap()).unwrap();server.connected=true;
            assert_eq!(server.next(&mut[0;CHUNK],&check).unwrap(),Some((3,8)));revoke.store(true,Ordering::Release);let _=server.complete(b"secret",&check);
        });
        let remaining=||if closed.load(Ordering::Acquire){Err(io::ErrorKind::PermissionDenied.into())}else{check()};
        let mut bytes=[0x42;8];assert!(client.read(&mut bytes,&remaining).is_err());assert_eq!(bytes,[0x42;8]);assert!(client.read(&mut bytes,&check).is_err());task.join().unwrap();
    }
    #[test]fn proxy_reply_wire_activation_requires_preparation_and_a_later_flush(){
        for prepared in [false,true]{
            let(mut agent,root)=UnixStream::pair().unwrap();let mut server=Server::new(root,"8.8.8.8".parse().unwrap()).unwrap();server.connected=true;let mut bytes=[0;CHUNK];
            if prepared{
                agent.write_all(&header(5,1,8).unwrap()).unwrap();agent.write_all(&100u64.to_be_bytes()).unwrap();assert_eq!(server.next(&mut bytes,&check).unwrap(),Some((5,8)));server.complete(&[],&check).unwrap();agent.read_exact(&mut[0;16]).unwrap();
            }
            agent.write_all(&header(6,if prepared{2}else{1},0).unwrap()).unwrap();assert!(server.next(&mut bytes,&check).is_err());assert!(!server.response_active());
        }
    }
    #[test]fn proxy_reply_wire_phase_is_single_use_and_allows_bounded_tls_control_io(){
        let(agent,root)=UnixStream::pair().unwrap();configure(&agent).unwrap();let mut client=Client{stream:agent,sequence:1,closed:false,phase:Phase::Request};
        let task=std::thread::spawn(move||{
            let mut server=Server::new(root,"8.8.8.8".parse().unwrap()).unwrap();server.connected=true;let mut bytes=[0;CHUNK];
            for kind in [5,2,4,6,2,4,3]{
                let actual=server.next(&mut bytes,&check).unwrap().unwrap();assert_eq!(actual.0,kind);
                if kind==5{assert!(!server.response_active());assert_eq!(&bytes[..8],&100u64.to_be_bytes());}
                if kind==3{assert!(server.response_active());server.complete(b"done",&check).unwrap();}else{server.complete(&[],&check).unwrap();}
            }
            assert!(server.response_active());let result=server.next(&mut bytes,&check);assert!(result.is_err());assert!(server.response_active());
        });
        client.prepare_at(100,&check).unwrap();client.write(b"body",&check).unwrap();client.flush(&check).unwrap();client.activate_response(&check,&check).unwrap();
        // Only the consumed transfer's read-only TLS owner uses this phase.
        client.write(b"tls-control",&check).unwrap();client.flush(&check).unwrap();let mut bytes=[0;4];client.read(&mut bytes,&check).unwrap();assert_eq!(&bytes,b"done");
        let mut invalid_frame=header(5,client.sequence,8).unwrap().to_vec();invalid_frame.extend_from_slice(&100u64.to_be_bytes());(&client.stream).write_all(&invalid_frame).unwrap();task.join().unwrap();
    }
    #[test]fn proxy_reply_wire_failed_flush_does_not_activate_or_retry_the_response_phase(){
        let(agent,root)=UnixStream::pair().unwrap();configure(&agent).unwrap();let mut client=Client{stream:agent,sequence:1,closed:false,phase:Phase::Request};
        let task=std::thread::spawn(move||{
            let mut server=Server::new(root,"8.8.8.8".parse().unwrap()).unwrap();server.connected=true;let mut bytes=[0;CHUNK];
            assert_eq!(server.next(&mut bytes,&check).unwrap(),Some((5,8)));server.complete(&[],&check).unwrap();assert_eq!(server.next(&mut bytes,&check).unwrap(),Some((4,0)));
            assert!(server.complete(&[],&||Err(io::ErrorKind::PermissionDenied.into())).is_err());assert!(!server.response_active());
        });
        client.prepare_at(100,&check).unwrap();assert!(client.flush(&check).is_err());assert!(client.activate_response(&check,&check).is_err());assert!(client.write(b"retry",&check).is_err());task.join().unwrap();
    }
    #[test]fn proxy_reply_wire_late_activation_ack_cannot_reopen_client_io(){
        use std::sync::{Arc,atomic::{AtomicBool,Ordering}};
        let(agent,root)=UnixStream::pair().unwrap();configure(&agent).unwrap();let mut client=Client{stream:agent,sequence:1,closed:false,phase:Phase::Request};let closed=Arc::new(AtomicBool::new(false));let revoke=closed.clone();
        let task=std::thread::spawn(move||{
            let mut server=Server::new(root,"8.8.8.8".parse().unwrap()).unwrap();server.connected=true;let mut bytes=[0;CHUNK];
            for kind in [5,4,6]{assert_eq!(server.next(&mut bytes,&check).unwrap().unwrap().0,kind);if kind==6{revoke.store(true,Ordering::Release);}let _=server.complete(&[],&check);}
            assert!(!matches!(server.next(&mut bytes,&check),Ok(Some(_))));
        });
        client.prepare_at(100,&check).unwrap();client.flush(&check).unwrap();let request=||if closed.load(Ordering::Acquire){Err(io::ErrorKind::TimedOut.into())}else{check()};
        assert!(client.activate_response(&request,&check).is_err());assert!(client.read(&mut[0;4],&check).is_err());task.join().unwrap();
    }
    #[test]fn proxy_reply_wire_root_ceiling_is_visible_while_the_ack_handler_is_suspended(){
        use std::sync::{Arc,atomic::{AtomicBool,AtomicUsize,Ordering},mpsc};
        let(mut agent,root)=UnixStream::pair().unwrap();configure(&agent).unwrap();agent.set_read_timeout(Some(Duration::from_secs(2))).unwrap();let active=Arc::new(AtomicBool::new(false));let observer=active.clone();
        let(release,held)=mpsc::channel();let(paused,wait)=mpsc::channel();
        let task=std::thread::spawn(move||{
            let mut server=Server::with_response_flag(root,"8.8.8.8".parse().unwrap(),active).unwrap();server.connected=true;server.phase=Phase::Prepared;server.last=4;
            assert_eq!(server.next(&mut[0;CHUNK],&check).unwrap(),Some((6,0)));let calls=AtomicUsize::new(0);
            server.complete(&[],&||{
                // complete precheck, write precheck, syscall precheck, then
                // post-write: the ACK is readable while this callback waits.
                if calls.fetch_add(1,Ordering::AcqRel)==3{paused.send(()).unwrap();held.recv_timeout(Duration::from_secs(2)).unwrap();}check()
            }).unwrap();assert!(server.response_active());
        });
        agent.write_all(&header(6,1,0).unwrap()).unwrap();let mut ack=[0;16];agent.read_exact(&mut ack).unwrap();assert_eq!(decode(ack,0x86,1).unwrap(),0);
        wait.recv_timeout(Duration::from_secs(2)).unwrap();let visible_before_return=observer.load(Ordering::Acquire);release.send(()).unwrap();task.join().unwrap();assert!(visible_before_return);
    }
}
