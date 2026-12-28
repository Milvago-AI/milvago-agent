//! Bounded candidate transport. Header hashes are not signing authority;
//! native admission of the completed private tree remains mandatory.
use super::*;
use files::release_store::{Part,Parts,FILES};
use std::io::Read;
use std::os::fd::{AsRawFd,FromRawFd};
use sha2::{Digest,Sha256};
pub(super) const MAGIC:&[u8;8]=b"MLVRLS02";
pub(super) const HEADER_BYTES:usize=32+FILES*40;
pub(super) trait Reader{
    fn read(&mut self,bytes:&mut[u8])->Result<usize>;
    fn retained_installer_payload(&self)->bool { false }
    fn close(self)->Result<()>;
}
pub(super) struct Fd{file:File,deadline:Instant}
impl Fd{
    pub(super) fn new(fd:libc::c_int,deadline:Instant)->Result<Self>{
        if fd<0||Instant::now()>=deadline||unsafe{libc::isatty(fd)}==1{return Err(refused());}
        let raw=unsafe{libc::fcntl(fd,libc::F_DUPFD_CLOEXEC,0)};
        if raw<0{return Err(std::io::Error::last_os_error().into());}Ok(Self{file:unsafe{File::from_raw_fd(raw)},deadline})
    }
}
impl Reader for Fd{
    fn read(&mut self,bytes:&mut[u8])->Result<usize>{
        if bytes.is_empty()||bytes.len()>65536{return Err(refused());}
        loop{
            let remaining=self.deadline.checked_duration_since(Instant::now()).ok_or_else(refused)?;
            let ms=remaining.as_millis().min(30000)as i32;if ms==0{return Err(refused());}
            let mut poll=libc::pollfd{fd:self.file.as_raw_fd(),events:libc::POLLIN,revents:0};
            let ready=unsafe{libc::poll(&mut poll,1,ms)};
            if ready<0{if std::io::Error::last_os_error().kind()==std::io::ErrorKind::Interrupted{continue;}return Err(refused());}
            if ready==0||poll.revents&(libc::POLLERR|libc::POLLNVAL)!=0||poll.revents&(libc::POLLIN|libc::POLLHUP)==0{return Err(refused());}
            match self.file.read(bytes){
                Ok(size)=>{if Instant::now()>=self.deadline{return Err(refused());}return Ok(size);},
                Err(e)if matches!(e.kind(),std::io::ErrorKind::Interrupted|std::io::ErrorKind::WouldBlock)=>continue,
                Err(e)=>return Err(e.into()),
            }
        }
    }
    fn close(self)->Result<()>{files::close(self.file)}
}
fn exact(reader:&mut impl Reader,bytes:&mut[u8],lease:&impl Fn()->Result<()>)->Result<()>{
    let mut offset=0;while offset<bytes.len(){lease()?;let got=reader.read(&mut bytes[offset..])?;lease()?;if got==0||got>bytes.len()-offset{return Err(refused());}offset+=got;}Ok(())
}
pub(super) struct Packet<R:Reader>{reader:R,operation:uuid::Uuid,parts:Parts,next:usize,offset:u64,finished:bool}
impl<R:Reader> Packet<R>{
    pub(super) fn open(mut reader:R,operation:uuid::Uuid,lease:&impl Fn()->Result<()>)->Result<Self>{
        let mut bytes=[0u8;HEADER_BYTES];exact(&mut reader,&mut bytes,lease)?;
        if &bytes[..8]!=MAGIC||&bytes[8..24]!=operation.as_bytes()||operation.is_nil()||operation==uuid::Uuid::max()
            ||u32::from_be_bytes(bytes[24..28].try_into()?)!=FILES as u32||bytes[28..32]!=[0;4]{return Err(refused());}
        let mut parts=[Part{bytes:0,sha256:[0;32]};FILES];let mut total=0u64;
        for (i,part)in parts.iter_mut().enumerate(){let start=32+i*40;part.bytes=u64::from_be_bytes(bytes[start..start+8].try_into()?);part.sha256.copy_from_slice(&bytes[start+8..start+40]);
            if part.bytes==0||part.bytes>128*1024*1024||part.sha256==[0;32]{return Err(refused());}total=total.checked_add(part.bytes).ok_or_else(refused)?;}
        if total>5*128*1024*1024+4*1024*1024+65536{return Err(refused());}lease()?;
        Ok(Self{reader,operation,parts,next:0,offset:0,finished:false})
    }
    pub(super) fn retained_installer_payload(&self)->bool{self.reader.retained_installer_payload()}
    pub(super) fn operation(&self)->uuid::Uuid{self.operation}
    pub(super) fn parts(&self)->Parts{self.parts}
    pub(super) fn read_part(&mut self,index:usize,offset:u64,bytes:&mut[u8],lease:&impl Fn()->Result<()>)->Result<usize>{
        lease()?;if self.finished||index!=self.next||index>=FILES||offset!=self.offset||bytes.is_empty()||bytes.len()>65536{return Err(refused());}
        if offset==self.parts[index].bytes{self.next+=1;self.offset=0;return Ok(0);}
        let count=bytes.len().min((self.parts[index].bytes-offset)as usize);exact(&mut self.reader,&mut bytes[..count],lease)?;
        self.offset=self.offset.checked_add(count as u64).ok_or_else(refused)?;lease()?;Ok(count)
    }
    pub(super) fn finish(&mut self,lease:&impl Fn()->Result<()>)->Result<()>{
        lease()?;if self.finished||self.next!=FILES||self.offset!=0{return Err(refused());}
        let mut extra=[0];let count=self.reader.read(&mut extra)?;lease()?;if count!=0{return Err(refused());}self.finished=true;Ok(())
    }
    pub(super) fn verify_payload(&mut self,lease:&impl Fn()->Result<()>)->Result<()>{
        if self.next!=0||self.offset!=0||self.finished{return Err(refused());}
        let mut bytes=[0u8;65536];
        for i in 0..FILES{let mut hash=Sha256::new();let mut offset=0;loop{let got=self.read_part(i,offset,&mut bytes,lease)?;if got==0{break;}hash.update(&bytes[..got]);offset+=got as u64;}
            let digest:[u8;32]=hash.finalize().into();if digest!=self.parts[i].sha256{return Err(refused());}}
        self.finish(lease)
    }
    pub(super) fn close(self)->Result<()>{self.reader.close()}
}
