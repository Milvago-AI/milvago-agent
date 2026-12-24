//! Whole-generation replacement and bounded cleanup in a fixed Root namespace.
//! Retained data witnesses authorize no trust installation or flow admission.
use super::*;
use crate::proxy::tls_material::{VerifiedImport,renewal_data::{Data,PublicView,LIMIT as DATA_LIMIT},generation::{Node,Receipt}};
pub(in crate::proxy::policy::installation) const CURRENT:&str="tls-renewal-data.json";
pub(in crate::proxy::policy::installation) const PENDING:&str=".tls-renewal-data.pending.json";
pub(in crate::proxy::policy::installation) const WRITING:&str=".tls-renewal-data.writing.json";
pub(in crate::proxy::policy::installation) const STAGE:&str=".proxy-tls-renewal.pending";
const RECEIPT_WRITING:&str=".generation.writing.json";
fn node(file:&File)->Result<Node>{Ok(Node::of_file(file)?)}
pub(in crate::proxy::policy::installation) fn record(parent:&RootDirectory,name:&'static str)->Result<Record>{
    if !parent.private||!matches!(name,CURRENT|PENDING|WRITING){return Err(refused());}
    let value=parent.record(name,DATA_LIMIT,true)?;
    if value.metadata.gid()!=0||value.metadata.mode()&0o7777!=0o600{return Err(refused());}Ok(value)
}
pub(in crate::proxy::policy::installation) fn create(parent:&RootDirectory,bytes:&[u8])->Result<Record>{
    parent.check()?;if !parent.private||bytes.is_empty()||bytes.len()>DATA_LIMIT||parent.has_entry(PENDING)?||parent.has_entry(WRITING)?{return Err(refused());}
    let raw=unsafe{libc::openat(parent.file.as_raw_fd(),c".tls-renewal-data.writing.json".as_ptr(),libc::O_WRONLY|libc::O_CREAT|libc::O_EXCL|libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC,0o600)};
    if raw<0{return Err(std::io::Error::last_os_error().into());}let mut file=unsafe{File::from_raw_fd(raw)};let metadata=file.metadata()?;
    if !metadata.is_file()||metadata.uid()!=0||metadata.gid()!=0||metadata.nlink()!=1||metadata.mode()&0o7777!=0o600{return Err(refused());}
    #[cfg(test)]fault(Fault::RenewWritingCreate)?;
    file.write_all(bytes)?;sync(&file)?;sync(&parent.file)?;close(file)?;
    let writing=record(parent,WRITING)?;if writing.bytes()!=bytes{return Err(refused());}writing.durable(parent)?;
    #[cfg(target_os="macos")]
    let result=unsafe{libc::renameatx_np(parent.file.as_raw_fd(),c".tls-renewal-data.writing.json".as_ptr(),parent.file.as_raw_fd(),c".tls-renewal-data.pending.json".as_ptr(),libc::RENAME_EXCL)};
    #[cfg(all(test,target_os="linux"))]
    let result=unsafe{libc::renameat2(parent.file.as_raw_fd(),c".tls-renewal-data.writing.json".as_ptr(),parent.file.as_raw_fd(),c".tls-renewal-data.pending.json".as_ptr(),libc::RENAME_NOREPLACE)};
    #[cfg(not(any(target_os="macos",all(test,target_os="linux"))))]let result=-1;
    if result!=0{return Err(std::io::Error::last_os_error().into());}sync(&parent.file)?;writing.close()?;
    let value=record(parent,PENDING)?;if value.bytes()!=bytes{return Err(refused());}value.durable(parent)?;Ok(value)
}
pub(in crate::proxy::policy::installation) fn abandon_writing(parent:&RootDirectory)->Result<()>{
    if parent.has_entry(PENDING)?{return Err(refused());}
    let value=record(parent,WRITING)?;value.check(parent)?;
    if unsafe{libc::unlinkat(parent.file.as_raw_fd(),c".tls-renewal-data.writing.json".as_ptr(),0)}!=0{return Err(std::io::Error::last_os_error().into());}
    value.close()?;sync(&parent.file)
}
pub(in crate::proxy::policy::installation) fn promote(parent:&RootDirectory,pending:Record,old:Option<&Record>)->Result<Record>{
    pending.check(parent)?;
    if pending.name!=PENDING{return Err(refused());}
    match old{Some(value)=>{if value.name!=CURRENT{return Err(refused());}value.check(parent)?;},None=>{if parent.has_entry(CURRENT)?{return Err(refused());}}}
    #[cfg(target_os="macos")]
    let result=unsafe{if old.is_some(){libc::renameat(parent.file.as_raw_fd(),c".tls-renewal-data.pending.json".as_ptr(),parent.file.as_raw_fd(),c"tls-renewal-data.json".as_ptr())}else{libc::renameatx_np(parent.file.as_raw_fd(),c".tls-renewal-data.pending.json".as_ptr(),parent.file.as_raw_fd(),c"tls-renewal-data.json".as_ptr(),libc::RENAME_EXCL)}};
    #[cfg(all(test,target_os="linux"))]
    let result=unsafe{if old.is_some(){libc::renameat(parent.file.as_raw_fd(),c".tls-renewal-data.pending.json".as_ptr(),parent.file.as_raw_fd(),c"tls-renewal-data.json".as_ptr())}else{libc::renameat2(parent.file.as_raw_fd(),c".tls-renewal-data.pending.json".as_ptr(),parent.file.as_raw_fd(),c"tls-renewal-data.json".as_ptr(),libc::RENAME_NOREPLACE)}};
    #[cfg(not(any(target_os="macos",all(test,target_os="linux"))))]let result=-1;
    if result!=0{return Err(std::io::Error::last_os_error().into());}
    // Rename changes ctime. Preserve the retained inode and exact bytes, then
    // capture fresh named metadata instead of reusing the pre-rename snapshot.
    let current=record(parent,CURRENT)?;let retained=pending.file.metadata()?;
    if current.metadata.dev()!=retained.dev()||current.metadata.ino()!=retained.ino()||current.bytes()!=pending.bytes(){return Err(refused());}
    pending.close()?;current.durable(parent)?;Ok(current)
}
pub(in crate::proxy::policy::installation) fn discard_pending(parent:&RootDirectory,pending:Record)->Result<()>{
    if pending.name!=PENDING{return Err(refused());}pending.check(parent)?;
    if unsafe{libc::unlinkat(parent.file.as_raw_fd(),c".tls-renewal-data.pending.json".as_ptr(),0)}!=0{return Err(std::io::Error::last_os_error().into());}
    close(pending.file)?;sync(&parent.file)
}
pub(in crate::proxy::policy::installation) struct View{generation:RootDirectory,certificates:RootDirectory,receipt:Record,data:PublicView}
impl View{
    pub(in crate::proxy::policy::installation) fn open(public:&RootDirectory,name:&'static str,data:PublicView)->Result<Self>{
        if !matches!(name,"proxy-tls"|STAGE){return Err(refused());}
        let generation=tls::child(public,name,false)?;let certificates=tls::child(&generation,"certificates",false)?;
        let receipt=generation.record("generation.json",4096,false)?;
        if receipt.metadata.gid()!=0||receipt.metadata.mode()&0o7777!=0o644||serde_json::to_vec(data.receipt())?.as_slice()!=receipt.bytes(){return Err(refused());}
        let value=Self{generation,certificates,receipt,data};value.check(public,name)?;Ok(value)
    }
    pub(in crate::proxy::policy::installation) fn check(&self,public:&RootDirectory,name:&'static str)->Result<()>{
        let expected=self.data.receipt();self.generation.check()?;self.certificates.check()?;self.receipt.check(&self.generation)?;
        if public.private||tls::directory_node(public,name,0,0,0o755)?!=expected.generation||node(&self.generation.file)?!=expected.generation
            ||tls::directory_node(&self.generation,"certificates",0,0,0o755)?!=expected.public||node(&self.certificates.file)?!=expected.public
            ||tls::directory_node(&self.generation,"keys",expected.uid,expected.gid,0o700)?!=expected.keys{return Err(refused());}
        for(name,bytes)in self.data.files(){if self.certificates.directory.read(name,bytes.len(),false)?.as_slice()!=bytes{return Err(refused());}}
        self.receipt.check(&self.generation)?;tls::named(public,name,&self.generation.file,0,0,0o755)
    }
    pub(in crate::proxy::policy::installation) fn data(&self)->&PublicView{&self.data}
    pub(in crate::proxy::policy::installation) fn durable(&self,public:&RootDirectory,name:&'static str)->Result<()>{self.check(public,name)?;self.receipt.durable(&self.generation)?;sync(&self.certificates.file)?;sync(&public.file)?;self.check(public,name)}
    pub(in crate::proxy::policy::installation) fn close(self)->Result<()>{let a=self.receipt.close();let b=self.certificates.close();let c=self.generation.close();a.and(b).and(c)}
    fn rebind(&mut self,public:&RootDirectory,name:&'static str){self.generation.path=public.path.join(name);self.certificates.path=self.generation.path.join("certificates");}
}
pub(in crate::proxy::policy::installation) fn receipt(public:&RootDirectory,name:&'static str,uid:u32)->Result<Receipt>{
    let directory=tls::child(public,name,false)?;let record=directory.record("generation.json",4096,false)?;
    if record.metadata.gid()!=0||record.metadata.mode()&0o7777!=0o644{return Err(refused());}
    let value=Receipt::parse(record.bytes(),uid).map_err(|_|refused())?;let a=record.close();let b=directory.close();a.and(b)?;Ok(value)
}
pub(in crate::proxy::policy::installation) fn stage(public:&RootDirectory,data:&Data,material:&VerifiedImport,uid:u32,gid:u32,mut guard:impl FnMut()->Result<()>,mut lease:impl FnMut()->Result<()>)->Result<View>{
    guard()?;if public.private||public.has_entry(STAGE)?||!data.matches(material,uid,gid){return Err(refused());}
    let generation=tls::stage(public,STAGE,false)?;let certificates=tls::stage(&generation,"certificates",false)?;let keys=tls::stage(&generation,"keys",true)?;
    #[cfg(test)]fault(Fault::RenewStage)?;
    let mut public_entries=Vec::new();let mut private_entries=Vec::new();
    for(name,bytes)in material.public_files(){
        // Root-only public staging grants no service access or activation.
        // Keep the original lease here; recapture the full source before the
        // key handoffs and publication instead of rereading every old root N².
        lease()?;let entry=tls::write(&certificates,name,bytes,false)?;entry.check(0,0,0o644)?;
        public_entries.push((name,bytes,entry.close_snapshot()?));
    }
    for(name,bytes)in material.private_files(){guard()?;private_entries.push(tls::write(&keys,name,bytes,true)?);}
    #[cfg(test)]fault(Fault::RenewLeaves)?;
    guard()?;for(index,entry)in private_entries.iter().enumerate(){lease()?;entry.delegate(uid,gid)?;#[cfg(test)]if index==0{fault(Fault::RenewFirstDelegate)?;}#[cfg(not(test))]let _=index;}
    sync(&keys.file)?;let RootDirectory{directory:extra,file:key_directory,..}=keys;extra.close()?;
    // Files remain inaccessible under the Root700 parent until this handoff.
    // Re-observe the complete source and native account immediately before it.
    guard()?;tls::named(&generation,"keys",&key_directory,0,0,0o700)?;lease()?;
    if unsafe{libc::fchown(key_directory.as_raw_fd(),uid,gid)}!=0{return Err(std::io::Error::last_os_error().into());}
    sync(&key_directory)?;tls::named(&generation,"keys",&key_directory,uid,gid,0o700)?;
    #[cfg(test)]fault(Fault::RenewDelegated)?;
    let receipt=Receipt{schema:3,intent_sha256:data.digest().map_err(|_|refused())?,configuration_sha256:crate::sha256_hex(material.public_files().find(|(name,_)|*name=="tls.json").ok_or_else(refused)?.1),
        material:material.commitment(),uid,gid,generation:node(&generation.file)?,public:node(&certificates.file)?,keys:node(&key_directory)?};
    let bytes=serde_json::to_vec(&receipt)?;Receipt::parse(&bytes,uid).map_err(|_|refused())?;
    let writing=generation.create(RECEIPT_WRITING,&bytes,0o644)?;writing.durable(&generation)?;guard()?;
    #[cfg(target_os="macos")]
    let changed=unsafe{libc::renameatx_np(generation.file.as_raw_fd(),c".generation.writing.json".as_ptr(),generation.file.as_raw_fd(),c"generation.json".as_ptr(),libc::RENAME_EXCL)};
    #[cfg(all(test,target_os="linux"))]
    let changed=unsafe{libc::renameat2(generation.file.as_raw_fd(),c".generation.writing.json".as_ptr(),generation.file.as_raw_fd(),c"generation.json".as_ptr(),libc::RENAME_NOREPLACE)};
    #[cfg(not(any(target_os="macos",all(test,target_os="linux"))))]let changed=-1;
    if changed!=0{return Err(std::io::Error::last_os_error().into());}sync(&generation.file)?;
    let record=generation.record("generation.json",4096,false)?;
    if record.metadata.dev()!=writing.metadata.dev()||record.metadata.ino()!=writing.metadata.ino()||record.bytes()!=bytes{return Err(refused());}
    writing.close()?;record.durable(&generation)?;guard()?;
    #[cfg(test)]fault(Fault::RenewReceiptReady)?;
    for(name,expected,metadata)in &public_entries{
        let file=certificates.directory.open_regular(name,expected.len(),false)?;
        if identity(&file.metadata()?)!=identity(metadata)||certificates.directory.read(name,expected.len(),false)?.as_slice()!=*expected{return Err(refused());}close(file)?;
    }
    for entry in &private_entries{entry.check(uid,gid,0o600)?;}
    let mut closed=Ok(());for entry in private_entries{closed=closed.and(entry.close());}closed?;
    sync(&certificates.file)?;sync(&generation.file)?;close(key_directory)?;record.close()?;certificates.close()?;generation.close()?;
    View::open(public,STAGE,data.view(receipt).map_err(|_|refused())?)
}
pub(in crate::proxy::policy::installation) fn exchange(public:&RootDirectory,data:&Data,old:&mut View,new:&mut View,mut guard:impl FnMut()->Result<()>,mut lease:impl FnMut()->Result<()>)->Result<()>{
    guard()?;old.check(public,"proxy-tls")?;new.check(public,STAGE)?;
    if serde_json::to_vec(old.data.receipt())?!=serde_json::to_vec(data.previous().map_err(|_|refused())?.receipt())?
        ||old.data.receipt().generation==new.data.receipt().generation{return Err(refused());}
    data.view(new.data.receipt().clone()).map_err(|_|refused())?;
    // Check current validity after all external observations and immediately
    // before the syscall. A blocked OS call can still outlast validity; the
    // caller carries its monotonic/UTC budget through final acknowledgement.
    data.live().map_err(|_|refused())?;guard()?;old.check(public,"proxy-tls")?;new.check(public,STAGE)?;let material=data.live().map_err(|_|refused())?;
    #[cfg(test)]wait_expiry_for_test(Fault::RenewBeforeSwapExpiryDelay,material.expires_at().map_err(|_|refused())?)?;
    #[cfg(not(test))]drop(material);
    // This callback must not observe external state or change the stage. It
    // checks only the retained lease after the final filesystem/DER work.
    lease()?;
    #[cfg(target_os="macos")]
    let result=unsafe{libc::renameatx_np(public.file.as_raw_fd(),c".proxy-tls-renewal.pending".as_ptr(),public.file.as_raw_fd(),c"proxy-tls".as_ptr(),libc::RENAME_SWAP)};
    #[cfg(all(test,target_os="linux"))]
    let result=unsafe{libc::renameat2(public.file.as_raw_fd(),c".proxy-tls-renewal.pending".as_ptr(),public.file.as_raw_fd(),c"proxy-tls".as_ptr(),libc::RENAME_EXCHANGE)};
    #[cfg(not(any(target_os="macos",all(test,target_os="linux"))))]let result=-1;
    if result!=0{return Err(std::io::Error::last_os_error().into());}
    old.rebind(public,STAGE);new.rebind(public,"proxy-tls");
    #[cfg(test)]fault(Fault::RenewAfterSwap)?;
    sync(&public.file)?;old.check(public,STAGE)?;new.durable(public,"proxy-tls")?;guard()
}
fn names(directory:&RootDirectory)->Result<Vec<String>>{
    directory.check()?;
    let raw=unsafe{libc::openat(directory.file.as_raw_fd(),c".".as_ptr(),libc::O_RDONLY|libc::O_DIRECTORY|libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC)};
    if raw<0{return Err(std::io::Error::last_os_error().into());}
    let stream=unsafe{libc::fdopendir(raw)};
    if stream.is_null(){unsafe{libc::close(raw);};return Err(std::io::Error::last_os_error().into());}
    struct Stream(*mut libc::DIR);impl Drop for Stream{fn drop(&mut self){unsafe{libc::closedir(self.0);}}}
    let stream=Stream(stream);let mut result=Vec::new();
    loop{
        #[cfg(target_os="macos")]unsafe{*libc::__error()=0;}
        #[cfg(target_os="linux")]unsafe{*libc::__errno_location()=0;}
        let entry=unsafe{libc::readdir(stream.0)};
        if entry.is_null(){if std::io::Error::last_os_error().raw_os_error().unwrap_or(0)!=0{return Err(std::io::Error::last_os_error().into());}break;}
        let bytes=unsafe{std::ffi::CStr::from_ptr((*entry).d_name.as_ptr())}.to_bytes();
        if matches!(bytes,b"."|b".."){continue;}
        if bytes.len()>32||result.len()>=600{return Err(refused());}
        let name=std::str::from_utf8(bytes).map_err(|_|refused())?;
        if name.is_empty()||name.bytes().any(|byte|!byte.is_ascii_alphanumeric()&&!b".-".contains(&byte)){return Err(refused());}result.push(name.into());
    }
    result.sort();if result.windows(2).any(|pair|pair[0]==pair[1]){return Err(refused());}directory.check()?;Ok(result)
}
fn unlink(parent:&RootDirectory,name:&str,directory:bool)->Result<()>{
    parent.check()?;if name.is_empty()||name=="."||name==".."||name.len()>32||name.bytes().any(|byte|!byte.is_ascii_alphanumeric()&&!b".-".contains(&byte)){return Err(refused());}
    let name=std::ffi::CString::new(name)?;
    if unsafe{libc::unlinkat(parent.file.as_raw_fd(),name.as_ptr(),if directory{libc::AT_REMOVEDIR}else{0})}!=0{return Err(std::io::Error::last_os_error().into());}sync(&parent.file)
}
fn file_shape(parent:&RootDirectory,name:&str,uid:u32,gid:u32,mode:u32)->Result<()>{
    parent.check()?;let name=std::ffi::CString::new(name)?;let mut metadata=std::mem::MaybeUninit::<libc::stat>::uninit();
    if unsafe{libc::fstatat(parent.file.as_raw_fd(),name.as_ptr(),metadata.as_mut_ptr(),libc::AT_SYMLINK_NOFOLLOW)}!=0{return Err(std::io::Error::last_os_error().into());}
    let metadata=unsafe{metadata.assume_init()};
    if metadata.st_mode as u32&libc::S_IFMT as u32!=libc::S_IFREG as u32||metadata.st_uid!=uid||metadata.st_gid!=gid||metadata.st_nlink!=1||metadata.st_mode as u32&0o7777!=mode{return Err(refused());}Ok(())
}
struct Cleanup{public:std::collections::BTreeMap<String,Vec<u8>>,keys:Vec<String>,receipt:Option<Receipt>}
impl Cleanup{
    fn from_view(view:&PublicView,installation:&str,uid:u32)->Result<Self>{Ok(Self{public:view.files().map(|(name,bytes)|(name.into(),bytes.to_vec())).collect(),keys:view.key_names(installation,uid).map_err(|_|refused())?,receipt:Some(view.receipt().clone())})}
    fn from_data(data:&Data)->Result<Self>{let archive=data.archive().map_err(|_|refused())?;Ok(Self{public:archive.public_files().map(|(name,bytes)|(name.into(),bytes.to_vec())).collect(),keys:archive.key_names().collect(),receipt:None})}
    fn files(&self)->impl Iterator<Item=(&str,&[u8])>{self.public.iter().map(|(name,bytes)|(name.as_str(),bytes.as_slice()))}
}
fn public_shape(directory:&RootDirectory,name:&str,expected:&[u8],partial:bool)->Result<()>{
    let mode=if file_shape(directory,name,0,0,0o644).is_ok(){0o644}else if partial{file_shape(directory,name,0,0,0o600)?;0o600}else{return Err(refused());};
    let actual=directory.directory.read(name,expected.len(),mode==0o600)?;
    if actual.as_slice()!=expected&&(!partial||!expected.starts_with(&actual)){return Err(refused());}Ok(())
}
fn clear_public(directory:&RootDirectory,view:&Cleanup,partial:bool,mut guard:impl FnMut()->Result<()>,mut lease:impl FnMut()->Result<()>)->Result<()>{
    let entries=names(directory)?;
    for name in &entries{
        let expected=view.files().find(|(key,_)|*key==name).ok_or_else(refused)?.1;
        public_shape(directory,name,expected,partial)?;
    }
    guard()?;
    for name in entries{
        lease()?;let expected=view.files().find(|(key,_)|*key==name).ok_or_else(refused)?.1;public_shape(directory,&name,expected,partial)?;unlink(directory,&name,false)?;
        #[cfg(test)]fault(Fault::RenewGcFile)?;
    }
    if !names(directory)?.is_empty(){return Err(refused());}Ok(())
}
fn clear_keys(generation:&RootDirectory,expected:Option<&Node>,view:&Cleanup,uid:u32,gid:u32,mut guard:impl FnMut()->Result<()>)->Result<()>{
    let service=tls::directory_node(generation,"keys",uid,gid,0o700);
    let found=match service{Ok(value)=>value,Err(_)=>tls::directory_node(generation,"keys",0,0,0o700)?};
    if expected.is_some_and(|value|*value!=found){return Err(refused());}
    guard()?;
    // The enclosing name is Root-controlled. Claim only this exact retired or
    // independently verified unpublished key directory, never the CA issuer.
    let before=match tls::directory_node(generation,"keys",uid,gid,0o700){Ok(value)=>value,Err(_)=>tls::directory_node(generation,"keys",0,0,0o700)?};
    if before!=found{return Err(refused());}
    if unsafe{libc::fchownat(generation.file.as_raw_fd(),c"keys".as_ptr(),0,0,libc::AT_SYMLINK_NOFOLLOW)}!=0{return Err(std::io::Error::last_os_error().into());}
    if tls::directory_node(generation,"keys",0,0,0o700)?!=found{return Err(refused());}
    #[cfg(test)]fault(Fault::RenewGcKeysClaimed)?;
    let keys=tls::child(generation,"keys",true)?;let entries=names(&keys)?;
    let shape=|name:&str|->Result<()>{if file_shape(&keys,name,uid,gid,0o600).is_ok(){Ok(())}else if expected.is_none(){file_shape(&keys,name,0,0,0o600)}else{Err(refused())}};
    for name in &entries{if !view.keys.contains(name){return Err(refused());}shape(name)?;}
    guard()?;
    for name in entries{guard()?;shape(&name)?;unlink(&keys,&name,false)?;}
    if !names(&keys)?.is_empty(){return Err(refused());}
    tls::named(generation,"keys",&keys.file,0,0,0o700)?;unlink(generation,"keys",true)?;keys.close()
}
fn cleanup(public:&RootDirectory,expected:Option<&Receipt>,view:&Cleanup,uid:u32,gid:u32,mut guard:impl FnMut()->Result<()>,mut lease:impl FnMut()->Result<()>)->Result<()>{
    guard()?;if !public.has_entry(STAGE)?{return Ok(());}
    let generation=tls::child(public,STAGE,false)?;
    let actual=node(&generation.file)?;if expected.is_some_and(|value|value.generation!=actual){return Err(refused());}
    let entries=names(&generation)?;
    if entries.iter().any(|name|!matches!(name.as_str(),"certificates"|"keys"|"generation.json")&&(expected.is_some()||name!=RECEIPT_WRITING)){return Err(refused());}
    if generation.has_entry("generation.json")?{
        let receipt=generation.record("generation.json",4096,false)?;
        if receipt.metadata.gid()!=0||receipt.metadata.mode()&0o7777!=0o644||serde_json::to_vec(view.receipt.as_ref().ok_or_else(refused)?)?.as_slice()!=receipt.bytes(){return Err(refused());}receipt.close()?;
    }else if expected.is_some()&&(generation.has_entry("certificates")?||generation.has_entry("keys")?){return Err(refused());}
    if generation.has_entry(RECEIPT_WRITING)?{
        if expected.is_some(){return Err(refused());}
        // This fixed scratch leaf is never a ready receipt. It may be partial
        // after interruption, but no other entry or file kind is disposable.
        let writing=generation.record(RECEIPT_WRITING,4096,false)?;
        if writing.metadata.gid()!=0||!matches!(writing.metadata.mode()&0o7777,0o600|0o644){return Err(refused());}
        writing.close()?;guard()?;unlink(&generation,RECEIPT_WRITING,false)?;
    }
    if generation.has_entry("certificates")?{
        let certificates=tls::child(&generation,"certificates",false)?;
        let actual=node(&certificates.file)?;if expected.is_some_and(|value|value.public!=actual){return Err(refused());}
        clear_public(&certificates,view,expected.is_none(),&mut guard,&mut lease)?;tls::named(&generation,"certificates",&certificates.file,0,0,0o755)?;unlink(&generation,"certificates",true)?;certificates.close()?;
    }
    if generation.has_entry("keys")?{clear_keys(&generation,expected.map(|value|&value.keys),view,uid,gid,&mut guard)?;}
    guard()?;
    if generation.has_entry("generation.json")?{
        let receipt=generation.record("generation.json",4096,false)?;
        if receipt.bytes()!=serde_json::to_vec(view.receipt.as_ref().ok_or_else(refused)?)?.as_slice(){return Err(refused());}receipt.close()?;unlink(&generation,"generation.json",false)?;
        #[cfg(test)]fault(Fault::RenewGcReceipt)?;
    }
    if !names(&generation)?.is_empty(){return Err(refused());}guard()?;
    tls::named(public,STAGE,&generation.file,0,0,0o755)?;unlink(public,STAGE,true)?;generation.close()?;guard()
}
pub(in crate::proxy::policy::installation) fn retire(public:&RootDirectory,view:&PublicView,installation:&str,uid:u32,gid:u32,guard:impl FnMut()->Result<()>,lease:impl FnMut()->Result<()>)->Result<()>{
    cleanup(public,Some(view.receipt()),&Cleanup::from_view(view,installation,uid)?,uid,gid,guard,lease)
}
pub(in crate::proxy::policy::installation) fn discard_unpublished(public:&RootDirectory,data:&Data,installation:&str,uid:u32,gid:u32,mut guard:impl FnMut()->Result<()>,lease:impl FnMut()->Result<()>)->Result<()>{
    guard()?;if !public.has_entry(STAGE)?{return Ok(());}
    let generation=tls::child(public,STAGE,false)?;let complete=generation.has_entry("generation.json")?;generation.close()?;
    if complete{let receipt=receipt(public,STAGE,uid)?;let view=data.view(receipt).map_err(|_|refused())?;cleanup(public,Some(view.receipt()),&Cleanup::from_view(&view,installation,uid)?,uid,gid,guard,lease)}else{
        // There is no ready receipt yet. Restrict data reconciliation to the
        // declared bytes of the authenticated private pending request. Root
        // cooperative namespace custody is required; unknown data is preserved.
        cleanup(public,None,&Cleanup::from_data(data)?,uid,gid,guard,lease)
    }
}
