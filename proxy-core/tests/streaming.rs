use milvago_proxy_core::{relay_decoded_body, write_stream_chunk, flush_stream, StreamError as E, StreamReport, ResponseObserver, ResponseMetadata, ResponseTo, relay_response_observed, MAX_STREAM_SCRATCH_BYTES, MAX_RESPONSE_BODY_BYTES};
use std::{cell::Cell, io::{self, Read, Write}, time::{Duration, Instant}};
fn end() -> Instant { Instant::now()+Duration::from_secs(5) }
#[derive(Default)]
struct Seen { bytes: Vec<u8>, discarded: usize }
impl ResponseObserver for Seen {
    fn begin(&mut self, _: ResponseMetadata) {}
    fn body(&mut self, bytes: &[u8]) { self.bytes.extend_from_slice(bytes); }
    fn discard(&mut self) { self.bytes.clear(); self.discarded+=1; }
}

#[test]
fn decoded_body_binary_short_stream_is_complete_only_after_eof_and_flush() {
    struct Sink(Vec<u8>,bool);impl Write for Sink { fn write(&mut self,b:&[u8])->io::Result<usize>{self.0.push(b[0]);Ok(1)}fn flush(&mut self)->io::Result<()>{self.1=true;Ok(())} }
    let mut sink=Sink(vec![],false);let mut seen=Seen::default();
    assert_eq!(relay_decoded_body(&mut b"\0\xff\r\nbody".as_slice(),&mut sink,&mut[0;3],end(),None,||true,&mut seen),Ok(StreamReport{read:8,written:8}));
    assert_eq!(sink.0,b"\0\xff\r\nbody");assert_eq!(seen.bytes,sink.0);assert!(sink.1);assert_eq!(seen.discarded,0);
}

#[test]
fn decoded_body_none_keeps_legacy_profile_above_raw_core_byte_cap() {
    struct Source(usize);impl Read for Source {fn read(&mut self,out:&mut[u8])->io::Result<usize>{let n=self.0.min(out.len());out[..n].fill(b'x');self.0-=n;Ok(n)}}
    struct Sink(usize);impl Write for Sink {fn write(&mut self,b:&[u8])->io::Result<usize>{self.0+=b.len();Ok(b.len())}fn flush(&mut self)->io::Result<()>{Ok(())}}
    let size=MAX_RESPONSE_BODY_BYTES+1;let mut sink=Sink(0);
    let report=relay_decoded_body(&mut Source(size),&mut sink,&mut[0;16384],end(),None,||true,&mut()).unwrap();
    assert_eq!(report,StreamReport{read:size as u64,written:size as u64});assert_eq!(sink.0,size);
}

#[test]
fn decoded_body_limit_is_not_eof_and_excess_is_never_forwarded() {
    for (body,limit,allowed,written,read) in [(b"".as_slice(),0,true,0,0),(b"x".as_slice(),0,false,0,1),(b"abcdefgh".as_slice(),8,true,8,8),(b"abcdefghi".as_slice(),8,false,8,9)] {
        let mut out=Vec::new();let mut seen=Seen::default();let result=relay_decoded_body(&mut &body[..],&mut out,&mut[0;4],end(),Some(limit),||true,&mut seen);
        if allowed {assert_eq!(result.unwrap(),StreamReport{read:read as u64,written:written as u64});assert_eq!(seen.discarded,0);}
        else {let error=result.unwrap_err();assert_eq!(error.kind,E::TooLarge);assert_eq!((error.read,error.written),(read as u64,written as u64));assert_eq!(seen.discarded,1);assert!(seen.bytes.is_empty());}
        assert_eq!(out,&body[..written]);
    }
}

#[test]
fn decoded_body_failure_side_and_partial_write_counts_are_exact() {
    struct BrokenRead;impl Read for BrokenRead{fn read(&mut self,_:&mut[u8])->io::Result<usize>{Err(io::ErrorKind::UnexpectedEof.into())}}
    let mut seen=Seen::default();let error=relay_decoded_body(&mut BrokenRead,&mut Vec::new(),&mut[0;4],end(),None,||true,&mut seen).unwrap_err();assert_eq!(error.kind,E::Read(io::ErrorKind::UnexpectedEof));assert_eq!((error.read,error.written),(0,0));assert_eq!(seen.discarded,1);
    struct Sink(usize,bool);impl Write for Sink{fn write(&mut self,b:&[u8])->io::Result<usize>{if self.1{self.0+=b.len();Ok(b.len())}else if self.0==0{self.0=1;Ok(1)}else{Err(io::ErrorKind::BrokenPipe.into())}}fn flush(&mut self)->io::Result<()>{Err(io::ErrorKind::PermissionDenied.into())}}
    for flush in [false,true] {let mut seen=Seen::default();let mut sink=Sink(0,flush);let error=relay_decoded_body(&mut b"abcd".as_slice(),&mut sink,&mut[0;4],end(),None,||true,&mut seen).unwrap_err();assert_eq!(error.kind,if flush{E::Flush(io::ErrorKind::PermissionDenied)}else{E::Write(io::ErrorKind::BrokenPipe)});assert_eq!((error.read,error.written),(4,sink.0 as u64));assert_eq!(seen.discarded,1);assert!(seen.bytes.is_empty());}
}

#[test]
fn decoded_body_interruptions_retry_reset_and_stop_at_the_bound() {
    struct Source(usize,usize);impl Read for Source{fn read(&mut self,out:&mut[u8])->io::Result<usize>{self.1+=1;if self.0>0{self.0-=1;Err(io::ErrorKind::Interrupted.into())}else{b"".as_slice().read(out)}}}
    for (errors,allowed) in [(1023,true),(1024,false)] {let mut source=Source(errors,0);let mut seen=Seen::default();let result=relay_decoded_body(&mut source,&mut Vec::new(),&mut[0;4],end(),None,||true,&mut seen);assert_eq!(source.1,1024);if allowed{result.unwrap();}else{assert_eq!(result.unwrap_err().kind,E::Expired);assert_eq!(seen.discarded,1);}}
    struct Sink{errors:usize,calls:usize,flushes:usize,flush_errors:usize}
    impl Write for Sink{fn write(&mut self,_:&[u8])->io::Result<usize>{self.calls+=1;if self.errors>0{self.errors-=1;Err(io::ErrorKind::Interrupted.into())}else{self.errors=1023;Ok(1)}}fn flush(&mut self)->io::Result<()>{self.flushes+=1;if self.flush_errors>0{self.flush_errors-=1;Err(io::ErrorKind::Interrupted.into())}else{Ok(())}}}
    let mut sink=Sink{errors:1023,calls:0,flushes:0,flush_errors:1023};assert_eq!(write_stream_chunk(&mut sink,b"xy",end()).unwrap(),2);assert_eq!(sink.calls,2048);flush_stream(&mut sink,end()).unwrap();assert_eq!(sink.flushes,1024);
    sink.errors=1024;sink.calls=0;assert_eq!(write_stream_chunk(&mut sink,b"x",end()).unwrap_err().kind,E::Expired);assert_eq!(sink.calls,1024);
    sink.flush_errors=1024;sink.flushes=0;assert_eq!(flush_stream(&mut sink,end()),Err(E::Expired));assert_eq!(sink.flushes,1024);
}

#[test]
fn decoded_body_refuses_overclaims_and_write_zero_without_inventing_progress() {
    struct Source;impl Read for Source{fn read(&mut self,out:&mut[u8])->io::Result<usize>{Ok(out.len()+1)}}
    let error=relay_decoded_body(&mut Source,&mut Vec::new(),&mut[0;4],end(),None,||true,&mut()).unwrap_err();assert_eq!(error.kind,E::Read(io::ErrorKind::InvalidData));assert_eq!((error.read,error.written),(0,0));
    struct Sink(bool);impl Write for Sink{fn write(&mut self,b:&[u8])->io::Result<usize>{Ok(if self.0{b.len()+1}else{0})}fn flush(&mut self)->io::Result<()>{panic!("unexpected flush")}}
    for overclaim in [true,false]{let error=relay_decoded_body(&mut b"x".as_slice(),&mut Sink(overclaim),&mut[0;4],end(),None,||true,&mut()).unwrap_err();assert_eq!(error.kind,E::Write(if overclaim{io::ErrorKind::InvalidData}else{io::ErrorKind::WriteZero}));assert_eq!((error.read,error.written),(1,0));}
}

#[test]
fn decoded_body_guard_is_required_at_empty_eof_and_after_flush() {
    let mut seen=Seen::default();let error=relay_decoded_body(&mut b"".as_slice(),&mut Vec::new(),&mut[0;1],end(),None,||false,&mut seen).unwrap_err();assert_eq!(error.kind,E::Stopped);assert_eq!(seen.discarded,1);
    struct Sink<'a>(&'a Cell<bool>,Vec<u8>);impl Write for Sink<'_>{fn write(&mut self,b:&[u8])->io::Result<usize>{self.1.extend_from_slice(b);Ok(b.len())}fn flush(&mut self)->io::Result<()>{self.0.set(false);Ok(())}}
    let current=Cell::new(true);let mut sink=Sink(&current,vec![]);let mut seen=Seen::default();let error=relay_decoded_body(&mut b"body".as_slice(),&mut sink,&mut[0;4],end(),None,||current.get(),&mut seen).unwrap_err();assert_eq!(error.kind,E::Stopped);assert_eq!((error.read,error.written),(4,4));assert_eq!(sink.1,b"body");assert!(seen.bytes.is_empty());assert_eq!(seen.discarded,1);
}

#[test]
fn decoded_body_late_read_write_and_flush_keep_observed_counts() {
    struct LateRead(Instant);impl Read for LateRead{fn read(&mut self,out:&mut[u8])->io::Result<usize>{out[0]=b'x';std::thread::sleep(self.0.saturating_duration_since(Instant::now()));Ok(1)}}
    let deadline=Instant::now()+Duration::from_millis(100);let error=relay_decoded_body(&mut LateRead(deadline),&mut Vec::new(),&mut[0;1],deadline,None,||true,&mut()).unwrap_err();assert_eq!(error.kind,E::Expired);assert_eq!((error.read,error.written),(1,0));
    struct LateWrite(Instant,bool);impl Write for LateWrite{fn write(&mut self,b:&[u8])->io::Result<usize>{if !self.1{std::thread::sleep(self.0.saturating_duration_since(Instant::now()));}Ok(b.len())}fn flush(&mut self)->io::Result<()>{std::thread::sleep(self.0.saturating_duration_since(Instant::now()));Ok(())}}
    for flush in [false,true]{let deadline=Instant::now()+Duration::from_millis(100);let error=relay_decoded_body(&mut b"x".as_slice(),&mut LateWrite(deadline,flush),&mut[0;1],deadline,None,||true,&mut()).unwrap_err();assert_eq!(error.kind,E::Expired);assert_eq!((error.read,error.written),(1,1));}
}

#[test]
fn decoded_body_invalid_scratch_and_initial_expiry_perform_no_io() {
    struct NoRead;impl Read for NoRead{fn read(&mut self,_:&mut[u8])->io::Result<usize>{panic!("unexpected read")}}
    for size in [0,MAX_STREAM_SCRATCH_BYTES+1]{let mut seen=Seen::default();let error=relay_decoded_body(&mut NoRead,&mut Vec::new(),&mut vec![0;size],end(),None,||true,&mut seen).unwrap_err();assert_eq!(error.kind,E::Scratch);assert_eq!(seen.discarded,1);}
    let error=relay_decoded_body(&mut NoRead,&mut Vec::new(),&mut[0;1],Instant::now(),None,||true,&mut()).unwrap_err();assert_eq!(error.kind,E::Expired);
}

#[test]
fn raw_core_shared_writer_keeps_global_counts_after_partial_body_error() {
    struct Sink{bytes:Vec<u8>,head:bool,partial:bool}
    impl Write for Sink{fn write(&mut self,b:&[u8])->io::Result<usize>{if !self.head{self.head=true;self.bytes.extend_from_slice(b);Ok(b.len())}else if !self.partial{self.partial=true;self.bytes.extend_from_slice(&b[..2]);Ok(2)}else{Err(io::ErrorKind::BrokenPipe.into())}}fn flush(&mut self)->io::Result<()>{panic!("unexpected flush")}}
    let mut sink=Sink{bytes:vec![],head:false,partial:false};let mut seen=Seen::default();let error=relay_response_observed(&mut b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nabcd".as_slice(),&mut sink,ResponseTo::Other,end(),&mut seen).unwrap_err();assert_eq!(error.written,sink.bytes.len());assert!(sink.bytes.ends_with(b"\r\n\r\nab"));assert_eq!(seen.discarded,1);assert!(seen.bytes.is_empty());
}
