//! Fresh TLS publication. An interrupted delegation is observed, never retried.
use super::*;
use crate::proxy::tls_material::VerifiedImport;
use serde::{Serialize,Deserialize};
const INTENT:&str="tls-import.intent.json";
const COMPLETE:&str="tls-import.complete.json";
const PUBLIC_STAGE:&str=".proxy-tls.pending";
const KEY_STAGE:&str=".proxy-tls-keys.pending";
use crate::proxy::tls_material::generation::{Node,Receipt as Complete};
pub(in crate::proxy::policy::installation) struct Initial{intent:Record,complete:Record,view:crate::proxy::tls_material::renewal_data::PublicView}
impl Initial{
    pub(in crate::proxy::policy::installation) fn check(&self,parent:&RootDirectory)->Result<()>{self.intent.check(parent)?;self.complete.check(parent)}
    pub(in crate::proxy::policy::installation) fn view(&self)->&crate::proxy::tls_material::renewal_data::PublicView{&self.view}
    pub(in crate::proxy::policy::installation) fn durable(&self,parent:&RootDirectory)->Result<()>{self.check(parent)?;self.intent.durable(parent)?;self.complete.durable(parent)}
    pub(in crate::proxy::policy::installation) fn close(self)->Result<()>{let a=self.intent.close();let b=self.complete.close();a.and(b)}
}
pub(super) fn initial(parent:&RootDirectory,source:[u8;32],archive:&crate::proxy::tls_material::archive::Archive,uid:u32,gid:u32)->Result<Initial>{
    if !parent.private{return Err(refused());}let intent=parent.record(INTENT,LIMIT,true)?;let complete=parent.record(COMPLETE,LIMIT,true)?;
    for value in [&intent,&complete]{if value.metadata.gid()!=0||value.metadata.mode()&0o7777!=0o600{return Err(refused());}}
    let value:Intent=serde_json::from_slice(intent.bytes())?;let receipt=Complete::parse(complete.bytes(),uid).map_err(|_|refused())?;
    if value.schema!=1||value.source!=source||value.uid!=uid||value.gid!=gid||value.material!=archive.commitment()||serde_json::to_vec(&value)?.as_slice()!=intent.bytes()
        ||receipt.intent_sha256!=crate::sha256_hex(intent.bytes()){return Err(refused());}
    let view=crate::proxy::tls_material::renewal_data::PublicView::from_archive(receipt,archive,uid,gid).map_err(|_|refused())?;
    let initial=Initial{intent,complete,view};initial.check(parent)?;Ok(initial)
}
fn node(file:&File)->Result<Node>{Ok(Node::of_file(file)?)}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Intent{schema:u32,source:[u8;32],material:[u8;32],uid:u32,gid:u32}
#[cfg(test)]
pub(in crate::proxy::policy::installation) fn canonical_import_intent_for_test(value:serde_json::Value)->Result<Vec<u8>>{Ok(serde_json::to_vec(&serde_json::from_value::<Intent>(value)?)?)}
// Filesystem consistency only. The delegated key bytes are not re-read here.
pub(in crate::proxy::policy::installation) struct PublishedImport<'a>{intent:Record,complete:Record,receipt:Record,generation:RootDirectory,certificates:Directory,root:Node,public:Node,keys:Node,uid:u32,gid:u32,material:&'a VerifiedImport}
pub(super) fn directory_node(parent:&RootDirectory,name:&str,uid:u32,gid:u32,mode:u32)->Result<Node>{
    parent.check()?;let name=std::ffi::CString::new(name)?;let mut value=std::mem::MaybeUninit::<libc::stat>::uninit();
    if unsafe{libc::fstatat(parent.file.as_raw_fd(),name.as_ptr(),value.as_mut_ptr(),libc::AT_SYMLINK_NOFOLLOW)}!=0{return Err(std::io::Error::last_os_error().into());}
    let value=unsafe{value.assume_init()};
    if value.st_mode as u32&libc::S_IFMT as u32!=libc::S_IFDIR as u32||value.st_nlink==0||value.st_uid!=uid||value.st_gid!=gid||value.st_mode as u32&0o7777!=mode{return Err(refused());}
    let result=Node::on_same_volume(&parent.file,value.st_dev as u64,value.st_ino as u64)?;parent.check()?;Ok(result)
}
impl PublishedImport<'_>{
    pub(in crate::proxy::policy::installation) fn witnesses(&self) -> [[u8; 32]; 3] {
        [&self.intent, &self.complete, &self.receipt].map(Record::witness)
    }
    pub(in crate::proxy::policy::installation) fn check(&self,public:&RootDirectory,installation:&RootDirectory)->Result<()>{
        self.intent.check(installation)?;self.complete.check(installation)?;self.receipt.check(&self.generation)?;
        if public.private||!installation.private||self.receipt.bytes()!=self.complete.bytes(){return Err(refused());}
        for name in [PUBLIC_STAGE,KEY_STAGE,"proxy-tls-keys"]{if public.has_entry(name)?{return Err(refused());}}
        if directory_node(public,"proxy-tls",0,0,0o755)?!=self.root||self.generation.directory.persistent_identity()?!=self.root
            ||directory_node(&self.generation,"certificates",0,0,0o755)?!=self.public||directory_node(&self.generation,"keys",self.uid,self.gid,0o700)?!=self.keys
            ||self.certificates.persistent_identity()?!=self.public{return Err(refused());}
        for(name,expected)in self.material.public_files(){
            let actual=self.certificates.read(name,expected.len(),false)?;if actual!=expected{return Err(refused());}
        }
        if self.certificates.persistent_identity()?!=self.public||directory_node(&self.generation,"certificates",0,0,0o755)?!=self.public
            ||directory_node(&self.generation,"keys",self.uid,self.gid,0o700)?!=self.keys||directory_node(public,"proxy-tls",0,0,0o755)?!=self.root{return Err(refused());}
        self.intent.check_bytes(installation)?;self.complete.check_bytes(installation)?;self.receipt.check_bytes(&self.generation)
    }
    pub(in crate::proxy::policy::installation) fn close(self)->Result<()>{
        let a=self.certificates.close().map_err(Into::into);let b=self.intent.close();let c=self.complete.close();let d=self.receipt.close();let e=self.generation.close();a.and(b).and(c).and(d).and(e)
    }
}
pub(super) fn published<'a>(public:&RootDirectory,installation:&RootDirectory,source:[u8;32],material:&'a VerifiedImport,uid:u32,gid:u32)->Result<PublishedImport<'a>>{
    public.check()?;installation.check()?;
    if public.private||!installation.private||uid==0||gid==0||uid>i32::MAX as u32||gid>i32::MAX as u32{return Err(refused());}
    let intent=installation.record(INTENT,LIMIT,true)?;let complete=installation.record(COMPLETE,LIMIT,true)?;
    for record in [&intent,&complete]{if record.metadata.mode()&0o7777!=0o600||record.metadata.gid()!=0{return Err(refused());}}
    let value:Intent=serde_json::from_slice(intent.bytes())?;
    let done=Complete::parse(complete.bytes(),uid).map_err(|_|refused())?;
    let configuration=material.public_files().find(|(name,_)|*name=="tls.json").ok_or_else(refused)?.1;
    if value.schema!=1||serde_json::to_vec(&value)?!=intent.bytes()||value.source!=source||value.uid!=uid||value.gid!=gid
        ||value.material!=material.commitment()||done.material!=material.commitment()||done.gid!=gid||done.configuration_sha256!=crate::sha256_hex(configuration)
        ||done.intent_sha256!=crate::sha256_hex(intent.bytes()){return Err(refused());}
    let generation=child(public,"proxy-tls",false)?;
    let receipt=generation.record("generation.json",4096,false)?;
    let certificates=generation.directory.directory("certificates",0,false)?;
    let checked=PublishedImport{intent,complete,receipt,generation,certificates,root:done.generation,public:done.public,keys:done.keys,uid,gid,material};checked.check(public,installation)?;Ok(checked)
}
// Reopen only fixed Root-owned children and compare the retained directory ID.
pub(in crate::proxy::policy::installation) fn child(parent:&RootDirectory,name:&'static str,private:bool)->Result<RootDirectory>{
    if !matches!((name,private),("bin",false)|("proxy-tls",false)|(".proxy-tls-renewal.pending",false)|("certificates",false)|("keys",true))
        && !(parent.private && (name,private)==("tls-upstream",true))
        && !(!parent.private && (name,private)==(".release-bin.next",false)){return Err(refused());}
    parent.check()?;let c=std::ffi::CString::new(name)?;
    let fd=unsafe{libc::openat(parent.file.as_raw_fd(),c.as_ptr(),libc::O_RDONLY|libc::O_DIRECTORY|libc::O_NOFOLLOW|libc::O_CLOEXEC|libc::O_NONBLOCK)};
    if fd<0{return Err(std::io::Error::last_os_error().into());}let file=unsafe{File::from_raw_fd(fd)};
    let m=file.metadata()?;let mode=if private{0o700}else{0o755};named(parent,name,&file,0,0,mode)?;
    let path=parent.path.join(name);
    #[cfg(all(test,target_os="linux"))]{let result=parent.fixture_child(&path,private)?;if result.directory.object_identity()?!=(m.dev(),m.ino()){return Err(refused());}close(file)?;return Ok(result);}
    #[cfg(all(test,not(target_os="linux")))]if parent.fixture{let result=RootDirectory::fixture(&path,private)?;if result.directory.object_identity()?!=(m.dev(),m.ino()){return Err(refused());}close(file)?;return Ok(result);}
    #[cfg(target_os="macos")]{let result=RootDirectory::open(&path,private)?;if result.directory.object_identity()?!=(m.dev(),m.ino()){return Err(refused());}close(file)?;Ok(result)}
    #[cfg(not(any(target_os="macos",all(test,target_os="linux"))))]{close(file)?;Err(refused())}
}
pub(super) fn stage(parent:&RootDirectory,name:&'static str,private:bool)->Result<RootDirectory>{
    stage_leased(parent, name, private, &|| Ok(()))
}
pub(super) fn stage_leased(parent:&RootDirectory,name:&'static str,private:bool,lease:&impl Fn()->Result<()>)->Result<RootDirectory>{
    parent.check()?;
    let allowed=match name{PUBLIC_STAGE|".proxy-tls-renewal.pending"=>!parent.private&&!private,KEY_STAGE=>!parent.private&&private,
        "certificates"=>!parent.private&&!private&&parent.path.file_name().is_some_and(|v|v==PUBLIC_STAGE||v==".proxy-tls-renewal.pending"),
        "keys"=>!parent.private&&private&&parent.path.file_name().is_some_and(|v|v==PUBLIC_STAGE||v==".proxy-tls-renewal.pending"),
        ".tls-source.pending"|".tls-issuer.pending"|".tls-upstream.pending"=>parent.private&&private,
        ".bin.pending"|".review-app.pending"=>!parent.private&&private,
        ".proxy-trust.pending"|".service-jobs.pending"=>!parent.private&&!private,_=>false};
    if !allowed{return Err(refused());}
    let c_name=std::ffi::CString::new(name)?;
    lease()?;
    if unsafe{libc::mkdirat(parent.file.as_raw_fd(),c_name.as_ptr(),0o700)}!=0{return Err(std::io::Error::last_os_error().into());}
    let raw=unsafe{libc::openat(parent.file.as_raw_fd(),c_name.as_ptr(),libc::O_RDONLY|libc::O_DIRECTORY|libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC)};
    if raw<0{return Err(std::io::Error::last_os_error().into());}
    let file=unsafe{File::from_raw_fd(raw)};let before=file.metadata()?;
    if !before.is_dir()||before.uid()!=0||before.gid()!=0||before.mode()&0o7777!=0o700{return Err(refused());}
    if !private {
        lease()?;
        if unsafe{libc::fchmod(file.as_raw_fd(),0o755)}!=0{return Err(std::io::Error::last_os_error().into());}
    }
    sync(&file)?;sync(&parent.file)?;
    let path=parent.path.join(name);
    #[cfg(all(test,target_os="linux"))]{let value=parent.fixture_child(&path,private)?;if value.directory.object_identity()?!=(before.dev(),before.ino()){return Err(refused());}close(file)?;return Ok(value);}
    #[cfg(all(test,not(target_os="linux")))]
    if parent.fixture{let value=RootDirectory::fixture(&path,private)?;if value.directory.object_identity()?!=(before.dev(),before.ino()){return Err(refused());}close(file)?;return Ok(value);}
    #[cfg(target_os="macos")]
    {let value=RootDirectory::open(&path,private)?;if value.directory.object_identity()?!=(before.dev(),before.ino()){return Err(refused());}close(file)?;return Ok(value);}
    #[cfg(not(any(target_os="macos",all(test,target_os="linux"))))]
    {close(file)?;Err(refused())}
}
pub(super) struct Entry{file:File,metadata:Metadata}
impl Entry{
    fn check_named(&self, parent: &RootDirectory, name: &str, uid: u32, gid: u32, mode: u32) -> Result<()> {
        self.check(uid, gid, mode)?;
        let name = std::ffi::CString::new(name)?;
        let mut value = std::mem::MaybeUninit::<libc::stat>::uninit();
        if unsafe { libc::fstatat(parent.file.as_raw_fd(), name.as_ptr(), value.as_mut_ptr(), libc::AT_SYMLINK_NOFOLLOW) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        let value = unsafe { value.assume_init() };
        if value.st_dev as u64 != self.metadata.dev() || value.st_ino as u64 != self.metadata.ino() {
            return Err(refused());
        }
        Ok(())
    }
    pub(super) fn close_snapshot(self)->Result<Metadata>{let value=self.metadata;close(self.file)?;Ok(value)}
    pub(super) fn delegate(&self,uid:u32,gid:u32)->Result<()>{
        self.check(0,0,0o600)?;
        if uid==0||gid==0||unsafe{libc::fchown(self.file.as_raw_fd(),uid,gid)}!=0{return Err(refused());}
        sync(&self.file)?;self.check(uid,gid,0o600)
    }
    pub(super) fn close(self)->Result<()>{close(self.file)}
    pub(super) fn check(&self,uid:u32,gid:u32,mode:u32)->Result<()>{
        let m=self.file.metadata()?;
        if !m.is_file()||m.dev()!=self.metadata.dev()||m.ino()!=self.metadata.ino()||m.nlink()!=1||m.len()!=self.metadata.len()
            ||m.uid()!=uid||m.gid()!=gid||m.mode()&0o7777!=mode{return Err(refused());}Ok(())
    }
}
pub(super) fn write(parent:&RootDirectory,name:&str,bytes:&[u8],private:bool)->Result<Entry>{
    write_leased(parent, name, bytes, private, &|| Ok(()))
}
pub(super) fn write_leased(parent:&RootDirectory,name:&str,bytes:&[u8],private:bool,lease:&impl Fn()->Result<()>)->Result<Entry>{
    // Names come exclusively from the validated fixed import layout.
    let job=matches!(name,"agent.plist"|"tls-maintenance.plist");
    if job&&(private||parent.private||!parent.path.file_name().is_some_and(|v|v==".service-jobs.pending")||bytes.len()>crate::proxy::service_jobs::LIMIT){return Err(refused());}
    if name.len()>32||!name.bytes().all(|byte|byte.is_ascii_lowercase()||byte.is_ascii_digit()||b".-".contains(&byte))
        ||!job&&!name.starts_with("leaf-")&&!name.starts_with("upstream-")&&!matches!(name,"tls.json"|"local-ca.der"|"issuer-ca.pk8"|"upstream.json"|"ca.mobileconfig"|"mdm-install.plist"|"mdm-remove.plist"|"trust.json")
        ||matches!(name,"ca.mobileconfig"|"mdm-install.plist"|"mdm-remove.plist"|"trust.json")&&(private||parent.private)
        ||name=="upstream.json"&&(!private||!parent.private)
        ||name.ends_with(".pk8")&&(!private||!parent.private)
        ||bytes.is_empty()||bytes.len()>64*1024{return Err(refused());}
    parent.check()?;let c_name=std::ffi::CString::new(name)?;
    lease()?;
    let raw=unsafe{libc::openat(parent.file.as_raw_fd(),c_name.as_ptr(),libc::O_RDWR|libc::O_CREAT|libc::O_EXCL|libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC,0o600)};
    if raw<0{return Err(std::io::Error::last_os_error().into());}
    let mut file=unsafe{File::from_raw_fd(raw)};let initial=file.metadata()?;
    if !initial.is_file()||initial.uid()!=0||initial.gid()!=0||initial.nlink()!=1||initial.mode()&0o7777!=0o600{return Err(refused());}
    #[cfg(test)]
    if name=="local-ca.der"&&parent.path.file_name().is_some_and(|value|value=="certificates")&&parent.path.parent().and_then(|value|value.file_name()).is_some_and(|value|value==".proxy-tls-renewal.pending")
        &&FAULT.with(|value|value.get()==Some(Fault::RenewPublicPrefix)){
        file.write_all(&bytes[..bytes.len()/2])?;sync(&file)?;fault(Fault::RenewPublicPrefix)?;
    }
    lease()?;file.write_all(bytes)?;let mode:u32=if private{0o600}else{0o644};
    lease()?;
    if unsafe{libc::fchmod(file.as_raw_fd(),mode as libc::mode_t)}!=0{return Err(std::io::Error::last_os_error().into());}
    sync(&file)?;sync(&parent.file)?;
    // The bounded descriptor reader also checks inherited ACLs and name identity.
    let observed=Zeroizing::new(parent.directory.read(name,bytes.len(),private)?);
    let metadata=file.metadata()?;
    if observed.as_slice()!=bytes||metadata.dev()!=initial.dev()||metadata.ino()!=initial.ino(){return Err(refused());}
    let result=Entry{file,metadata};result.check(0,0,mode)?;parent.check()?;Ok(result)
}
pub(super) fn named(parent:&RootDirectory,name:&str,file:&File,uid:u32,gid:u32,mode:u32)->Result<()>{
    parent.check()?;let c_name=std::ffi::CString::new(name)?;let mut value=std::mem::MaybeUninit::<libc::stat>::uninit();
    if unsafe{libc::fstatat(parent.file.as_raw_fd(),c_name.as_ptr(),value.as_mut_ptr(),libc::AT_SYMLINK_NOFOLLOW)}!=0{return Err(std::io::Error::last_os_error().into());}
    let value=unsafe{value.assume_init()};let retained=file.metadata()?;
    if !retained.is_dir()||retained.nlink()==0||retained.uid()!=uid||retained.gid()!=gid||retained.mode()&0o7777!=mode
        ||value.st_dev as u64!=retained.dev()||value.st_ino as u64!=retained.ino()||value.st_uid!=uid||value.st_gid!=gid
        ||value.st_mode as u32!=retained.mode()||value.st_nlink==0{return Err(refused());}parent.check()
}
pub(super) fn rename(parent:&RootDirectory,stage:&str,final_name:&str,file:&File,uid:u32,gid:u32,mode:u32)->Result<()>{
    rename_leased(parent, stage, final_name, file, uid, gid, mode, &|| Ok(()))
}
pub(super) fn rename_leased(parent:&RootDirectory,stage:&str,final_name:&str,file:&File,uid:u32,gid:u32,mode:u32,lease:&impl Fn()->Result<()>)->Result<()>{
    let allowed=match(stage,final_name){
        (PUBLIC_STAGE,"proxy-tls")|(KEY_STAGE,"proxy-tls-keys")=>!parent.private,
        (".proxy-trust.pending","proxy-trust")=>!parent.private&&uid==0&&gid==0&&mode==0o755,
        (".service-jobs.pending","service-jobs")|(".service-jobs.pending",".release-service-jobs.next")=>!parent.private&&uid==0&&gid==0&&mode==0o755,
        (".tls-source.pending","tls-source")|(".tls-issuer.pending","tls-issuer")|(".tls-upstream.pending","tls-upstream")=>parent.private&&uid==0&&gid==0&&mode==0o700,
        _=>false,
    };
    if !allowed{return Err(refused());}
    named(parent,stage,file,uid,gid,mode)?;let stage=std::ffi::CString::new(stage)?;let final_c=std::ffi::CString::new(final_name)?;
    lease()?;
    #[cfg(target_os="macos")]
    let changed=unsafe{libc::renameatx_np(parent.file.as_raw_fd(),stage.as_ptr(),parent.file.as_raw_fd(),final_c.as_ptr(),libc::RENAME_EXCL)};
    #[cfg(all(test,target_os="linux"))]
    let changed=unsafe{libc::renameat2(parent.file.as_raw_fd(),stage.as_ptr(),parent.file.as_raw_fd(),final_c.as_ptr(),libc::RENAME_NOREPLACE)};
    #[cfg(not(any(target_os="macos",all(test,target_os="linux"))))]
    let changed=-1;
    if changed!=0{return Err(std::io::Error::last_os_error().into());}
    sync(file)?;sync(&parent.file)?;named(parent,final_name,file,uid,gid,mode)
}
pub(super) fn publish(public:&RootDirectory,installation:&RootDirectory,source:[u8;32],material:&VerifiedImport,uid:u32,gid:u32,guard:impl FnMut()->Result<()>)->Result<()>{
    publish_retained(public, installation, source, material, uid, gid, guard, &|| Ok(()))?.close()
}
pub(in crate::proxy::policy::installation) fn publish_retained<'a>(public:&RootDirectory,installation:&RootDirectory,source:[u8;32],material:&'a VerifiedImport,uid:u32,gid:u32,mut guard:impl FnMut()->Result<()>,lease:&impl Fn()->Result<()>)->Result<PublishedImport<'a>>{
    if public.private||!installation.private||uid==0||gid==0||uid>i32::MAX as u32||gid>i32::MAX as u32{return Err(refused());}
    guard()?;public.check()?;installation.check()?;
    for name in [INTENT,COMPLETE]{if installation.has_entry(name)?{return Err(refused());}}
    for name in [PUBLIC_STAGE,KEY_STAGE,"proxy-tls","proxy-tls-keys"]{if public.has_entry(name)?{return Err(refused());}}
    let intent=installation.create_leased(INTENT,&serde_json::to_vec(&Intent{schema:1,source,material:material.commitment(),uid,gid})?,0o600,lease)?;intent.durable(installation)?;
    #[cfg(test)]fault(Fault::TlsIntent)?;
    guard()?;let mut generation=stage_leased(public,PUBLIC_STAGE,false,lease)?;
    let mut certificates=stage_leased(&generation,"certificates",false,lease)?;let keys=stage_leased(&generation,"keys",true,lease)?;
    let mut public_entries=Vec::new();let mut private_entries=Vec::new();
    for(name,bytes)in material.public_files(){guard()?;public_entries.push((name,bytes,write_leased(&certificates,name,bytes,false,lease)?));}
    for(name,bytes)in material.private_files(){guard()?;private_entries.push((name,bytes,write_leased(&keys,name,bytes,true,lease)?));}
    #[cfg(test)]fault(Fault::TlsStaged)?;
    guard()?;intent.check(installation)?;certificates.check()?;keys.check()?;
    for(_,_,entry)in &public_entries{entry.check(0,0,0o644)?;}
    for(name,expected,entry)in &private_entries{
        guard()?;keys.check()?;entry.check_named(&keys,name,0,0,0o600)?;
        let actual = Zeroizing::new(keys.directory.read(name, expected.len(), true)?);
        if actual.as_slice() != *expected { return Err(refused()); }
        lease()?;
        if unsafe{libc::fchown(entry.file.as_raw_fd(),uid,gid)}!=0{return Err(std::io::Error::last_os_error().into());}
        entry.check(uid,gid,0o600)?;sync(&entry.file)?;
    }
    sync(&keys.file)?;
    #[cfg(test)]fault(Fault::TlsLeaves)?;
    guard()?;intent.check_bytes(installation)?;keys.check()?;
    for (name, _, entry) in &private_entries { entry.check_named(&keys, name, uid, gid, 0o600)?; }
    let RootDirectory{directory:extra,file:key_directory,..}=keys;extra.close()?;
    named(&generation,"keys",&key_directory,0,0,0o700)?;
    lease()?;
    if unsafe{libc::fchown(key_directory.as_raw_fd(),uid,gid)}!=0{return Err(std::io::Error::last_os_error().into());}
    sync(&key_directory)?;named(&generation,"keys",&key_directory,uid,gid,0o700)?;
    #[cfg(test)]fault(Fault::TlsDelegated)?;
    let configuration=material.public_files().find(|(name,_)|*name=="tls.json").ok_or_else(refused)?.1;
    let done=Complete{schema:3,intent_sha256:crate::sha256_hex(intent.bytes()),configuration_sha256:crate::sha256_hex(configuration),material:material.commitment(),uid,gid,
        generation:node(&generation.file)?,public:node(&certificates.file)?,keys:node(&key_directory)?};
    let bytes=serde_json::to_vec(&done)?;Complete::parse(&bytes,uid).map_err(|_|refused())?;
    let receipt=generation.create_leased("generation.json",&bytes,0o644,lease)?;receipt.durable(&generation)?;
    #[cfg(test)]fault(Fault::TlsGenerationPrepared)?;
    guard()?;intent.check(installation)?;receipt.check(&generation)?;generation.check()?;certificates.check()?;
    // Re-read after the last source observation, before the single publication.
    for(name,expected,entry)in &public_entries{
        entry.check(0,0,0o644)?;if certificates.directory.read(name,expected.len(),false)?.as_slice()!=*expected{return Err(refused());}
    }
    for(_,_,entry)in &private_entries{entry.check(uid,gid,0o600)?;}
    named(&generation,"certificates",&certificates.file,0,0,0o755)?;named(&generation,"keys",&key_directory,uid,gid,0o700)?;
    let mut closed=Ok(());for(_,_,entry)in public_entries.into_iter().chain(private_entries){closed=closed.and(entry.close());}closed?;
    sync(&certificates.file)?;sync(&generation.file)?;intent.check(installation)?;receipt.check(&generation)?;
    rename_leased(public,PUBLIC_STAGE,"proxy-tls",&generation.file,0,0,0o755,lease)?;
    generation.path=public.path.join("proxy-tls");certificates.path=generation.path.join("certificates");
    #[cfg(test)]fault(Fault::TlsPublicPublished)?;
    named(&generation,"certificates",&certificates.file,0,0,0o755)?;named(&generation,"keys",&key_directory,uid,gid,0o700)?;intent.check(installation)?;receipt.check(&generation)?;guard()?;
    intent.check_bytes(installation)?;receipt.check_bytes(&generation)?;
    let complete=installation.create_leased(COMPLETE,&bytes,0o600,lease)?;complete.durable(installation)?;guard()?;
    #[cfg(test)]fault(Fault::TlsComplete)?;
    guard()?;
    named(&generation,"keys",&key_directory,uid,gid,0o700)?;
    certificates.check()?;
    let RootDirectory { directory: certificates, file: certificate_file, .. } = certificates;
    let a = close(certificate_file);
    let b = close(key_directory);
    a.and(b)?;
    let published = PublishedImport { intent, complete, receipt, generation, certificates, root: done.generation,
        public: done.public, keys: done.keys, uid, gid, material };
    published.check(public, installation)?;
    lease()?;
    Ok(published)
}
