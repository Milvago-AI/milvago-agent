//! Fixed five-file tree, private until exclusive publication and final lease.
use super::*;
use super::super::review_bundle::{Input,Part,Boundary};
use milvago_macos_artifact_identity::ReviewFile;
use serde::Serialize;
use sha2::{Digest,Sha256};
use std::os::unix::fs::FileExt;
const INTENT:&str="review-bundle.intent.json";
const COMPLETE:&str="review-bundle.complete.json";
const STAGE:&str=".review-app.pending";
const APP:&str="Milvago Review.app";
const NEXT:&str=".release-review.next";
const NEXT_INTENT:&str=".release-review-intent.next";
const NEXT_COMPLETE:&str=".release-review-complete.next";
#[derive(Clone,Copy)]enum Destination{Initial,Release}
impl Destination{
    fn app(self)->&'static str{match self{Self::Initial=>APP,Self::Release=>NEXT}}
    fn intent(self)->&'static str{match self{Self::Initial=>INTENT,Self::Release=>NEXT_INTENT}}
    fn complete(self)->&'static str{match self{Self::Initial=>COMPLETE,Self::Release=>NEXT_COMPLETE}}
    fn present(self,public:&RootDirectory)->Result<bool>{match self{Self::Initial=>public.review_bundle_present(),Self::Release=>public.has_entry(NEXT)}}
}
#[path="install_macos_release_review_files.rs"]
mod replacement;
pub(in crate::proxy::policy::installation) use replacement::Replacement;
const NAMES:[&std::ffi::CStr;8]=[c"Contents",c"MacOS",c"_CodeSignature",c"Info.plist",c"milvago-macos-review",c"milvago-code-verifier",c"CodeResources",c"CodeResources"];
const PARENTS:[i32;8]=[-1,0,0,0,1,1,2,0];
unsafe extern "C"{fn mlv_review_staged_tree_valid(root:i32,fds:*const i32)->i32;fn mlv_review_installed_tree_valid(root:i32,fds:*const i32)->i32;}
#[derive(Serialize)]struct Intent{schema:u32,operation:uuid::Uuid,source:[u8;32]}
type Node=crate::macos_file_identity::PersistentIdentity;
#[derive(Serialize)]struct Completion{schema:u32,intent_sha256:String,directory:Node,nodes:[Node;8]}
fn time(started:super::super::BootstrapBudget)->Result<()>{started.check()}
fn hash(file:&File,part:Part,started:super::super::BootstrapBudget)->Result<()>{
    time(started)?;let before=protected_unix::acl_metadata(file)?;if before.len()!=part.bytes{return Err(refused());}
    let mut hash=Sha256::new();let mut bytes=[0u8;65536];let mut offset=0;
    while offset<part.bytes{time(started)?;let size=(part.bytes-offset).min(bytes.len()as u64)as usize;let got=file.read_at(&mut bytes[..size],offset)?;if got==0{return Err(refused());}hash.update(&bytes[..got]);offset+=got as u64;}
    let mut extra=[0];let digest:[u8;32]=hash.finalize().into();if file.read_at(&mut extra,offset)?!=0||digest!=part.sha256||identity(&before)!=identity(&protected_unix::acl_metadata(file)?){return Err(refused());}time(started)
}
fn descriptor(parent:&File,index:usize)->Result<File>{
    let raw=unsafe{libc::openat(parent.as_raw_fd(),NAMES[index].as_ptr(),libc::O_RDONLY|libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC|if index<3{libc::O_DIRECTORY}else{0})};
    if raw<0{return Err(std::io::Error::last_os_error().into());}Ok(unsafe{File::from_raw_fd(raw)})
}
struct Tree{root:RootDirectory,files:Vec<File>,nodes:Vec<Metadata>,directory:Metadata,private:bool,started:super::super::BootstrapBudget}
impl Tree{
    fn open(root:RootDirectory,private:bool,parts:&[Part;5],started:super::super::BootstrapBudget)->Result<Self>{
        let mut files:Vec<File>=Vec::new();let mut nodes=Vec::new();
        for i in 0..8{let parent=if PARENTS[i]<0{&root.file}else{&files[PARENTS[i]as usize]};let file=descriptor(parent,i)?;nodes.push(protected_unix::acl_metadata(&file)?);files.push(file);}
        let directory=protected_unix::acl_metadata(&root.file)?;let tree=Self{root,files,nodes,directory,private,started};tree.check(parts)?;Ok(tree)
    }
    fn check(&self,parts:&[Part;5])->Result<()>{
        time(self.started)?;self.root.check()?;
        if identity(&protected_unix::acl_metadata(&self.root.file)?)!=identity(&self.directory){return Err(refused());}
        let fds:[i32;8]=std::array::from_fn(|i|self.files[i].as_raw_fd());let valid=unsafe{if self.private{mlv_review_staged_tree_valid(self.root.file.as_raw_fd(),fds.as_ptr())}else{mlv_review_installed_tree_valid(self.root.file.as_raw_fd(),fds.as_ptr())}};
        if valid!=1{return Err(refused());}
        for(i,file)in self.files.iter().enumerate(){let m=protected_unix::acl_metadata(file)?;if identity(&m)!=identity(&self.nodes[i])||m.dev()!=self.directory.dev(){return Err(refused());}}
        for(i,part)in parts.iter().enumerate(){hash(&self.files[i+3],*part,self.started)?;}time(self.started)
    }
    fn close(self)->Result<()>{let mut result=Ok(());for file in self.files{result=result.and(close(file));}result.and(self.root.close())}
}
fn mkdir(parent:&File,index:usize)->Result<File>{
    if index>2||unsafe{libc::mkdirat(parent.as_raw_fd(),NAMES[index].as_ptr(),0o700)}!=0{return Err(refused());}
    let file=descriptor(parent,index)?;let before=protected_unix::acl_metadata(&file)?;
    if !before.is_dir()||before.uid()!=0||before.mode()&0o7777&!0o700!=0{return Err(refused());}
    directories::fresh_group(&file)?;if unsafe{libc::fchmod(file.as_raw_fd(),0o755)}!=0{return Err(std::io::Error::last_os_error().into());}sync(&file)?;sync(parent)?;Ok(file)
}
fn copy(parent:&File,index:usize,part:Part,input:&impl Input,started:super::super::BootstrapBudget,lease:&mut impl FnMut(Boundary)->Result<()>)->Result<()>{
    time(started)?;if !(3..8).contains(&index){return Err(refused());}
    let raw=unsafe{libc::openat(parent.as_raw_fd(),NAMES[index].as_ptr(),libc::O_RDWR|libc::O_CREAT|libc::O_EXCL|libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC,0o600)};
    if raw<0{return Err(std::io::Error::last_os_error().into());}let mut file=unsafe{File::from_raw_fd(raw)};let before=protected_unix::acl_metadata(&file)?;
    if !before.is_file()||before.uid()!=0||before.nlink()!=1||before.mode()&0o7777!=0o600||before.len()!=0{return Err(refused());}directories::fresh_group(&file)?;
    let kind=ReviewFile::ALL[index-3];let mut hash_value=Sha256::new();let mut bytes=[0u8;65536];let mut offset=0;
    while offset<part.bytes{time(started)?;lease(Boundary::Progress)?;input.check()?;let count=(part.bytes-offset).min(bytes.len()as u64)as usize;let got=input.read(kind,offset,&mut bytes[..count])?;
        if got==0||got>count{return Err(refused());}file.write_all(&bytes[..got])?;hash_value.update(&bytes[..got]);offset+=got as u64;}
    let mut extra=[0];let digest:[u8;32]=hash_value.finalize().into();if input.read(kind,offset,&mut extra)?!=0||digest!=part.sha256{return Err(refused());}
    #[cfg(test)]fault(Fault::ReviewBundleCopied)?;
    let mode=if index==4||index==5{0o755}else{0o644};
    if unsafe{libc::fchmod(file.as_raw_fd(),mode)}!=0{return Err(std::io::Error::last_os_error().into());}sync(&file)?;sync(parent)?;hash(&file,part,started)?;
    let after=protected_unix::acl_metadata(&file)?;if after.dev()!=before.dev()||after.ino()!=before.ino()||after.uid()!=0||after.gid()!=0||after.nlink()!=1||after.mode()&0o7777!=mode as u32{return Err(refused());}
    let readonly=descriptor(parent,index)?;if identity(&protected_unix::acl_metadata(&readonly)?)!=identity(&after){return Err(refused());}close(file)?;hash(&readonly,part,started)?;close(readonly)?;time(started)
}
pub(in crate::proxy::policy::installation) struct Published{tree:Tree,intent:Record,completion:std::sync::OnceLock<Record>,destination:Destination,name:&'static str}
impl Published{
    fn check_completion(&self,installation:&RootDirectory)->Result<()>{if let Some(record)=self.completion.get(){record.check_bytes(installation)?;}Ok(())}
    pub(in crate::proxy::policy::installation) fn check(&self,public:&RootDirectory,installation:&RootDirectory,parts:&[Part;5])->Result<()>{
        public.check()?;installation.check()?;self.intent.check(installation)?;self.check_completion(installation)?;tls::named(public,self.name,&self.tree.root.file,0,0,0o755)?;self.tree.check(parts)
    }
    pub(in crate::proxy::policy::installation) fn complete(&self,public:&RootDirectory,installation:&RootDirectory,parts:&[Part;5],mut guard:impl FnMut()->Result<()>)->Result<()>{
        guard()?;self.check(public,installation,parts)?;
        let record=installation.create(self.destination.complete(),&serde_json::to_vec(&Completion{schema:2,intent_sha256:crate::sha256_hex(self.intent.bytes()),directory:Node::of_file(&self.tree.root.file)?,nodes:self.tree.files.iter().map(Node::of_file).collect::<std::io::Result<Vec<_>>>()?.try_into().map_err(|_|refused())?})?,0o600)?;record.durable(installation)?;self.completion.set(record).map_err(|_|refused())?;
        #[cfg(test)]fault(Fault::ReviewBundleComplete)?;
        guard()?;self.check(public,installation,parts)?;self.check_completion(installation)?;guard()?;self.check(public,installation,parts)
    }
    pub(in crate::proxy::policy::installation) fn close(self)->Result<()>{let a=self.tree.close();let b=self.intent.close();let c=self.completion.into_inner().map(Record::close).transpose().map(|_|());a.and(b).and(c)}
}
pub(in crate::proxy::policy::installation) fn publish(public:&RootDirectory,installation:&RootDirectory,source:[u8;32],input:&mut impl Input,parts:&[Part;5],started:impl Into<super::super::BootstrapBudget>,guard:impl FnMut()->Result<()>,lease:impl FnMut(Boundary)->Result<()>)->Result<Published>{
    publish_into(public,installation,source,input,parts,started.into(),guard,lease,Destination::Initial)
}
fn publish_into(public:&RootDirectory,installation:&RootDirectory,source:[u8;32],input:&mut impl Input,parts:&[Part;5],started:super::super::BootstrapBudget,mut guard:impl FnMut()->Result<()>,mut lease:impl FnMut(Boundary)->Result<()>,destination:Destination)->Result<Published>{
    started.check()?;
    guard()?;public.check()?;installation.check()?;input.check()?;
    if public.private||!installation.private||source==[0;32]||installation.has_entry(destination.intent())?||installation.has_entry(destination.complete())?||public.has_entry(STAGE)?||destination.present(public)?{return Err(refused());}
    lease(Boundary::Progress)?;let intent=installation.create(destination.intent(),&serde_json::to_vec(&Intent{schema:1,operation:uuid::Uuid::new_v4(),source})?,0o600)?;intent.durable(installation)?;
    #[cfg(test)]fault(Fault::ReviewBundleIntent)?;
    guard()?;input.check()?;let stage=tls::stage(public,STAGE,true)?;let mut dirs:Vec<File>=Vec::new();
    for i in 0..3{guard()?;input.check()?;dirs.push(mkdir(if i==0{&stage.file}else{&dirs[0]},i)?);}
    for (index,part)in parts.iter().enumerate(){guard()?;input.check()?;intent.check(installation)?;copy(&dirs[PARENTS[index+3]as usize],index+3,*part,input,started,&mut lease)?;}
    for directory in dirs{close(directory)?;}let mut tree=Tree::open(stage,true,parts,started)?;
    #[cfg(test)]fault(Fault::ReviewBundleStaged)?;
    input.revalidate()?;guard()?;input.check()?;intent.check(installation)?;tree.check(parts)?;
    guard()?;input.check()?;intent.check(installation)?;tree.check(parts)?;tls::named(public,STAGE,&tree.root.file,0,0,0o700)?;
    #[cfg(test)]fault(Fault::ReviewBundleBeforePublish)?;
    let destination_c=std::ffi::CString::new(destination.app())?;
    // No slow observation or IO may intervene after this pure signed lease.
    lease(Boundary::Publish)?;
    #[cfg(target_os="macos")]
    let renamed=unsafe{libc::renameatx_np(public.file.as_raw_fd(),c".review-app.pending".as_ptr(),public.file.as_raw_fd(),destination_c.as_ptr(),libc::RENAME_EXCL)};
    #[cfg(all(test,target_os="linux"))]
    let renamed=unsafe{libc::renameat2(public.file.as_raw_fd(),c".review-app.pending".as_ptr(),public.file.as_raw_fd(),destination_c.as_ptr(),libc::RENAME_NOREPLACE)};
    #[cfg(not(any(target_os="macos",all(test,target_os="linux"))))]
    let renamed=-1;
    if renamed!=0{return Err(std::io::Error::last_os_error().into());}sync(&tree.root.file)?;sync(&public.file)?;
    #[cfg(test)]fault(Fault::ReviewBundlePrivatePublished)?;
    lease(Boundary::Visibility)?;if unsafe{libc::fchmod(tree.root.file.as_raw_fd(),0o755)}!=0{return Err(std::io::Error::last_os_error().into());}sync(&tree.root.file)?;sync(&public.file)?;
    #[cfg(test)]fault(Fault::ReviewBundlePublished)?;
    let current=protected_unix::acl_metadata(&tree.root.file)?;
    if current.dev()!=tree.directory.dev()||current.ino()!=tree.directory.ino()||current.uid()!=0||current.gid()!=0||current.mode()&0o7777!=0o755||current.nlink()!=tree.directory.nlink(){return Err(refused());}
    tls::named(public,destination.app(),&tree.root.file,0,0,0o755)?;
    #[cfg(target_os="macos")]let installed=RootDirectory::open(&public.path.join(destination.app()),false)?;
    #[cfg(all(test,not(target_os="macos")))]let installed=RootDirectory::strict_fixture(&public.path.join(destination.app()),false)?;
    #[cfg(not(any(target_os="macos",all(test,unix))))]return Err(refused());
    let old=std::mem::replace(&mut tree.root,installed);old.close()?;tree.private=false;tree.directory=current;tree.check(parts)?;guard()?;input.check()?;
    let published=Published{tree,intent,completion:std::sync::OnceLock::new(),destination,name:destination.app()};published.check(public,installation,parts)?;Ok(published)
}
