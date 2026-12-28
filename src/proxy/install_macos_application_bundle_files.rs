//! Fresh fixed composite tree. Interrupted or uncertain state is never adopted.
use super::*;
use super::super::application_bundle::{Input,Part,Boundary};
use milvago_macos_artifact_identity::{APPLICATION_FILES,APPLICATION_NODES,ExpectedInstalledApplication,ApplicationNode,ApplicationsParentObservation,inspect_applications_parent};
use serde::Serialize;
use sha2::{Digest,Sha256};
use std::os::unix::fs::FileExt;
const INTENT:&str="application-bundle.intent.json";
const COMPLETE:&str="application-bundle.complete.json";
const EXPECTED:&str="application-runtime.expected";
const EXPECTED_PENDING:&str=".application-runtime.pending";
const NEXT_INTENT:&str=".release-application-intent.next";
const NEXT_COMPLETE:&str=".release-application-complete.next";
const NEXT_EXPECTED:&str=".release-application-runtime.next";
fn next_app()->&'static str{if crate::extension_update::EDITION=="community"{".milvago-community-application.next"}else{".milvago-commercial-application.next"}}
#[derive(Clone,Copy)]enum Destination{Initial,Release}
impl Destination{
    fn intent(self)->&'static str{match self{Self::Initial=>INTENT,Self::Release=>NEXT_INTENT}}
    fn complete(self)->&'static str{match self{Self::Initial=>COMPLETE,Self::Release=>NEXT_COMPLETE}}
    fn expected(self)->&'static str{match self{Self::Initial=>EXPECTED,Self::Release=>NEXT_EXPECTED}}
}
#[path="install_macos_release_application_files.rs"]
mod replacement;
pub(in crate::proxy::policy::installation) use replacement::Replacement;
unsafe extern "C"{fn mlv_application_staged_tree_valid(root:i32,edition:u32,fds:*const i32)->i32;fn mlv_application_installed_tree_valid(root:i32,edition:u32,fds:*const i32)->i32;fn mlv_application_moving_tree_valid(root:i32,edition:u32,fds:*const i32)->i32;}
#[derive(Serialize)]struct Intent{schema:u32,operation:uuid::Uuid,source:[u8;32],parts_sha256:String}
type Node=crate::macos_file_identity::PersistentIdentity;
#[derive(Serialize)]struct Completion{schema:u32,intent_sha256:String,directory:Node,nodes:Vec<Node>}
fn time(started:super::super::BootstrapBudget)->Result<()>{started.check()}
fn hash(file:&File,part:Part,started:super::super::BootstrapBudget)->Result<()>{
    time(started)?;let before=protected_unix::acl_metadata(file)?;if before.len()!=part.bytes{return Err(refused());}
    let mut h=Sha256::new();let mut buf=[0;65536];let mut offset=0;
    while offset<part.bytes{time(started)?;let n=(part.bytes-offset).min(buf.len()as u64)as usize;let got=file.read_at(&mut buf[..n],offset)?;if got==0{return Err(refused());}h.update(&buf[..got]);offset+=got as u64;}
    let mut extra=[0];let digest:[u8;32]=h.finalize().into();if file.read_at(&mut extra,offset)?!=0||digest!=part.sha256||identity(&before)!=identity(&protected_unix::acl_metadata(file)?){return Err(refused());}time(started)
}
fn open(parent:&File,name:&str,directory:bool)->Result<File>{
    let name=std::ffi::CString::new(name)?;let raw=unsafe{libc::openat(parent.as_raw_fd(),name.as_ptr(),libc::O_RDONLY|libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC|if directory{libc::O_DIRECTORY}else{0})};
    if raw<0{return Err(std::io::Error::last_os_error().into());}Ok(unsafe{File::from_raw_fd(raw)})
}
fn named(parent:&File,name:&str,file:&File)->Result<()>{
    let other=open(parent,name,true)?;let result=(||{if identity(&protected_unix::acl_metadata(&other)?)!=identity(&protected_unix::acl_metadata(file)?){return Err(refused());}Ok(())})();let closed=close(other);result.and(closed)
}
fn flag(file:&File,value:u32)->Result<()>{
    #[cfg(target_os="macos")]{let mut st=std::mem::MaybeUninit::<libc::stat>::uninit();if unsafe{libc::fstat(file.as_raw_fd(),st.as_mut_ptr())}!=0||unsafe{st.assume_init()}.st_flags!=value{return Err(refused());}Ok(())}
    // The portable Root fixture substitutes native flag operations explicitly.
    #[cfg(all(test,not(target_os="macos")))]{let _=(file,value);Ok(())}
    #[cfg(not(any(target_os="macos",test)))]{let _=(file,value);Err(refused())}
}
pub(in crate::proxy::policy::installation) struct Applications{file:File,native:Option<ApplicationsParentObservation>,metadata:Metadata,#[cfg(test)]path:PathBuf}
impl Applications{
    pub(super) fn descriptor(&self) -> Result<&File> { self.check()?; Ok(&self.file) }
    pub(in crate::proxy::policy::installation) fn installed()->Result<Self>{
        let native=inspect_applications_parent().map_err(|_|refused())?;let raw=unsafe{libc::fcntl(native.directory().map_err(|_|refused())?.as_raw_fd(),libc::F_DUPFD_CLOEXEC,0)};
        if raw<0{let result=Err(std::io::Error::last_os_error().into());let _=native.close();return result;}
        let file=unsafe{File::from_raw_fd(raw)};let metadata=protected_unix::acl_metadata(&file)?;
        let value=Self{file,native:Some(native),metadata,#[cfg(test)]path:PathBuf::from("/Applications")};value.check()?;Ok(value)
    }
    pub(in crate::proxy::policy::installation) fn check(&self)->Result<()>{
        root()?;if let Some(native)=&self.native{native.check().map_err(|_|refused())?;}
        let m=protected_unix::acl_metadata(&self.file)?;let b=&self.metadata;
        if !m.is_dir()||m.uid()!=0||m.mode()&0o6002!=0||m.dev()!=b.dev()||m.ino()!=b.ino()||m.uid()!=b.uid()||m.gid()!=b.gid()||m.mode()!=b.mode(){return Err(refused());}
        #[cfg(test)]if self.native.is_none(){let n=std::fs::symlink_metadata(&self.path)?;if !n.is_dir()||n.dev()!=m.dev()||n.ino()!=m.ino(){return Err(refused());}}
        Ok(())
    }
    fn present(&self,name:&str)->Result<bool>{
        self.check()?;let name=std::ffi::CString::new(name)?;let mut m=std::mem::MaybeUninit::<libc::stat>::uninit();
        if unsafe{libc::fstatat(self.file.as_raw_fd(),name.as_ptr(),m.as_mut_ptr(),libc::AT_SYMLINK_NOFOLLOW)}==0{return Ok(true);}
        if std::io::Error::last_os_error().kind()!=std::io::ErrorKind::NotFound{return Err(refused());}self.check()?;Ok(false)
    }
    pub(in crate::proxy::policy::installation) fn absent(&self,expected:&ExpectedInstalledApplication)->Result<()>{
        self.check()?;for path in [expected.path(),expected.staging_path()]{let name=path.file_name().and_then(|v|v.to_str()).ok_or_else(refused)?;if self.present(name)?{return Err(refused());}}Ok(())
    }
    pub(in crate::proxy::policy::installation) fn close(self)->Result<()>{let a=close(self.file);let b=self.native.map(ApplicationsParentObservation::close).transpose().map(|_|()).map_err(|_|refused());a.and(b)}
    #[cfg(test)]pub(in crate::proxy::policy::installation) fn fixture(path:&Path)->Result<Self>{let file=File::open(path)?;let metadata=protected_unix::acl_metadata(&file)?;let value=Self{file,native:None,metadata,path:path.into()};value.check()?;Ok(value)}
}
#[derive(Clone,Copy,PartialEq,Eq)]enum Phase{Pending,Private,Sealed,Moving}
struct Tree{root:File,files:Vec<File>,nodes:Vec<Metadata>,directory:Metadata,layout:Vec<ApplicationNode>,edition:u32,stage:String,app:String,phase:Phase,started:super::super::BootstrapBudget}
impl Tree{
    fn name(&self)->&str{if self.phase==Phase::Pending{&self.stage}else{&self.app}}
    fn check(&self,parent:&Applications,parts:&[Part;APPLICATION_FILES])->Result<()>{
        time(self.started)?;parent.check()?;named(&parent.file,self.name(),&self.root)?;
        if identity(&self.directory)!=identity(&protected_unix::acl_metadata(&self.root)?){return Err(refused());}flag(&self.root,if self.phase==Phase::Sealed{2}else{0})?;
        let fds:Vec<_>=self.files.iter().map(AsRawFd::as_raw_fd).collect();if fds.len()!=APPLICATION_NODES{return Err(refused());}
        let valid=unsafe{match self.phase{Phase::Sealed=>mlv_application_installed_tree_valid(self.root.as_raw_fd(),self.edition,fds.as_ptr()),Phase::Moving=>mlv_application_moving_tree_valid(self.root.as_raw_fd(),self.edition,fds.as_ptr()),_=>mlv_application_staged_tree_valid(self.root.as_raw_fd(),self.edition,fds.as_ptr())}};
        if valid!=1{return Err(refused());}
        for(i,file)in self.files.iter().enumerate(){let m=protected_unix::acl_metadata(file)?;if identity(&m)!=identity(&self.nodes[i])||m.dev()!=self.directory.dev(){return Err(refused());}flag(file,0)?;
            if let Some(part)=self.layout[i].file(){hash(file,parts[part.index()],self.started)?;}}
        time(self.started)
    }
    fn transition(&mut self,parent:&Applications,mode:u32,flags:u32)->Result<()>{
        parent.check()?;let m=protected_unix::acl_metadata(&self.root)?;let old=&self.directory;
        if !m.is_dir()||m.dev()!=old.dev()||m.ino()!=old.ino()||m.nlink()!=old.nlink()||m.len()!=old.len()||m.uid()!=0||m.gid()!=0||m.mode()&0o7777!=mode{return Err(refused());}
        flag(&self.root,flags)?;self.directory=m;named(&parent.file,self.name(),&self.root)?;time(self.started)
    }
    fn close(self)->Result<()>{let mut result=Ok(());for file in self.files{result=result.and(close(file));}result.and(close(self.root))}
}
fn mkdir(parent:&File,name:&str)->Result<File>{
    let c=std::ffi::CString::new(name)?;if unsafe{libc::mkdirat(parent.as_raw_fd(),c.as_ptr(),0o700)}!=0{return Err(std::io::Error::last_os_error().into());}
    let file=open(parent,name,true)?;let m=protected_unix::acl_metadata(&file)?;if !m.is_dir()||m.uid()!=0||m.mode()&0o7777&!0o700!=0{return Err(refused());}
    directories::fresh_group(&file)?;if unsafe{libc::fchmod(file.as_raw_fd(),0o700)}!=0{return Err(refused());}sync(&file)?;sync(parent)?;Ok(file)
}
fn copy(parent:&File,node:&ApplicationNode,part:Part,input:&impl Input,started:super::super::BootstrapBudget,lease:&mut impl FnMut(Boundary)->Result<()>)->Result<File>{
    let name=std::ffi::CString::new(node.name())?;let raw=unsafe{libc::openat(parent.as_raw_fd(),name.as_ptr(),libc::O_RDWR|libc::O_CREAT|libc::O_EXCL|libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC,0o600)};
    if raw<0{return Err(std::io::Error::last_os_error().into());}let mut file=unsafe{File::from_raw_fd(raw)};let before=protected_unix::acl_metadata(&file)?;
    if !before.is_file()||before.uid()!=0||before.nlink()!=1||before.len()!=0||before.mode()&0o7777!=0o600{return Err(refused());}directories::fresh_group(&file)?;
    let kind=node.file().ok_or_else(refused)?;let mut digest=Sha256::new();let mut buf=[0;65536];let mut offset=0;
    while offset<part.bytes{time(started)?;lease(Boundary::Progress)?;input.check()?;let n=(part.bytes-offset).min(buf.len()as u64)as usize;let got=input.read(kind,offset,&mut buf[..n])?;
        if got==0||got>n{return Err(refused());}file.write_all(&buf[..got])?;digest.update(&buf[..got]);offset+=got as u64;}
    let mut extra=[0];let actual:[u8;32]=digest.finalize().into();if input.read(kind,offset,&mut extra)?!=0||actual!=part.sha256{return Err(refused());}
    #[cfg(test)]fault(Fault::ApplicationCopied)?;
    if unsafe{libc::fchmod(file.as_raw_fd(),node.installed_mode()as libc::mode_t)}!=0{return Err(refused());}sync(&file)?;sync(parent)?;hash(&file,part,started)?;
    let after=protected_unix::acl_metadata(&file)?;if after.dev()!=before.dev()||after.ino()!=before.ino()||after.uid()!=0||after.gid()!=0||after.nlink()!=1||after.mode()&0o7777!=node.installed_mode(){return Err(refused());}
    let readonly=open(parent,node.name(),false)?;if identity(&protected_unix::acl_metadata(&readonly)?)!=identity(&after){return Err(refused());}close(file)?;hash(&readonly,part,started)?;Ok(readonly)
}
pub(in crate::proxy::policy::installation) struct Published{tree:Tree,intent:Record,completion:std::sync::OnceLock<Record>,destination:Destination}
impl Published{
    fn check_completion(&self,installation:&RootDirectory)->Result<()>{if let Some(record)=self.completion.get(){record.check_bytes(installation)?;}Ok(())}
    pub(in crate::proxy::policy::installation) fn check(&self,parent:&Applications,installation:&RootDirectory,parts:&[Part;APPLICATION_FILES])->Result<()>{installation.check()?;self.intent.check(installation)?;self.check_completion(installation)?;self.tree.check(parent,parts)}
    pub(in crate::proxy::policy::installation) fn complete(&self,parent:&Applications,installation:&RootDirectory,parts:&[Part;APPLICATION_FILES],mut guard:impl FnMut()->Result<()>)->Result<()>{
        guard()?;self.check(parent,installation,parts)?;let complete=installation.create(self.destination.complete(),&serde_json::to_vec(&Completion{schema:2,intent_sha256:crate::sha256_hex(self.intent.bytes()),directory:Node::of_file(&self.tree.root)?,nodes:self.tree.files.iter().map(Node::of_file).collect::<std::io::Result<Vec<_>>>()?})?,0o600)?;complete.durable(installation)?;self.completion.set(complete).map_err(|_|refused())?;
        #[cfg(test)]fault(Fault::ApplicationComplete)?;
        guard()?;self.check(parent,installation,parts)?;self.check_completion(installation)?;guard()?;self.check(parent,installation,parts)
    }
    pub(in crate::proxy::policy::installation) fn close(self)->Result<()>{let a=self.tree.close();let b=self.intent.close();let c=self.completion.into_inner().map(Record::close).transpose().map(|_|());a.and(b).and(c)}
}
#[allow(clippy::too_many_arguments)]
pub(in crate::proxy::policy::installation) fn publish(parent:&Applications,installation:&RootDirectory,source:[u8;32],expected:&ExpectedInstalledApplication,input:&mut impl Input,parts:&[Part;APPLICATION_FILES],started:impl Into<super::super::BootstrapBudget>,
    guard:impl FnMut()->Result<()>,lease:impl FnMut(Boundary)->Result<()>,staged:impl FnMut()->Result<()>)->Result<Published>{
    publish_into(parent,installation,Publication{source,expected,parts,started:started.into(),destination:Destination::Initial},input,guard,lease,staged)
}
struct Publication<'a>{source:[u8;32],expected:&'a ExpectedInstalledApplication,parts:&'a[Part;APPLICATION_FILES],started:super::super::BootstrapBudget,destination:Destination}
fn publish_into(parent:&Applications,installation:&RootDirectory,publication:Publication,input:&mut impl Input,
    mut guard:impl FnMut()->Result<()>,mut lease:impl FnMut(Boundary)->Result<()>,mut staged:impl FnMut()->Result<()>)->Result<Published>{
    let Publication{source,expected,parts,started,destination}=publication;
    started.check()?;
    let stage=expected.staging_path().file_name().ok_or_else(refused)?.to_str().ok_or_else(refused)?.to_owned();
    let app=match destination{Destination::Initial=>expected.path().file_name().ok_or_else(refused)?.to_str().ok_or_else(refused)?.to_owned(),Destination::Release=>next_app().into()};
    guard()?;parent.check()?;installation.check()?;input.check()?;
    if source==[0;32]||!installation.private||installation.has_entry(destination.intent())?||installation.has_entry(destination.complete())?||parent.present(&stage)?||parent.present(&app)?{return Err(refused());}
    lease(Boundary::Progress)?;let intent=installation.create(destination.intent(),&serde_json::to_vec(&Intent{schema:1,operation:uuid::Uuid::new_v4(),source,parts_sha256:crate::sha256_hex(&serde_json::to_vec(&parts.to_vec())?)})?,0o600)?;intent.durable(installation)?;
    #[cfg(test)]fault(Fault::ApplicationIntent)?;
    guard()?;input.check()?;let root=mkdir(&parent.file,&stage)?;let layout=expected.nodes().map_err(|_|refused())?;let mut files:Vec<File>=Vec::with_capacity(APPLICATION_NODES);
    for node in &layout{guard()?;input.check()?;intent.check(installation)?;named(&parent.file,&stage,&root)?;let directory=node.parent().map_or(&root,|p|&files[p]);
        files.push(if let Some(file)=node.file(){copy(directory,node,parts[file.index()],input,started,&mut lease)?}else{mkdir(directory,node.name())?});}
    // All content writers are already closed. Directory permission changes
    // remain hidden under the private containing root.
    for(i,node)in layout.iter().enumerate(){if node.file().is_none(){if unsafe{libc::fchmod(files[i].as_raw_fd(),0o755)}!=0{return Err(refused());}sync(&files[i])?;}}
    sync(&root)?;sync(&parent.file)?;
    let nodes=files.iter().map(protected_unix::acl_metadata).collect::<std::io::Result<Vec<_>>>()?;let directory=protected_unix::acl_metadata(&root)?;
    let edition=if crate::extension_update::EDITION=="community"{0}else{1};let mut tree=Tree{root,files,nodes,directory,layout,edition,stage,app,phase:Phase::Pending,started};tree.check(parent,parts)?;
    #[cfg(test)]fault(Fault::ApplicationStaged)?;
    input.revalidate()?;guard()?;tree.check(parent,parts)?;staged()?;guard()?;input.check()?;intent.check(installation)?;tree.check(parent,parts)?;
    #[cfg(test)]fault(Fault::ApplicationBeforePublish)?;
    let from=std::ffi::CString::new(tree.stage.as_str())?;let to=std::ffi::CString::new(tree.app.as_str())?;
    lease(Boundary::Publish)?;
    #[cfg(target_os="macos")]let renamed=unsafe{libc::renameatx_np(parent.file.as_raw_fd(),from.as_ptr(),parent.file.as_raw_fd(),to.as_ptr(),libc::RENAME_EXCL)};
    #[cfg(all(test,target_os="linux"))]let renamed=unsafe{libc::renameat2(parent.file.as_raw_fd(),from.as_ptr(),parent.file.as_raw_fd(),to.as_ptr(),libc::RENAME_NOREPLACE)};
    #[cfg(not(any(target_os="macos",all(test,target_os="linux"))))]let renamed={let _=(from,to);-1};
    if renamed!=0{return Err(std::io::Error::last_os_error().into());}tree.phase=Phase::Private;tree.transition(parent,0o700,0)?;sync(&tree.root)?;sync(&parent.file)?;
    #[cfg(test)]fault(Fault::ApplicationPrivatePublished)?;
    lease(Boundary::Visibility)?;if unsafe{libc::fchmod(tree.root.as_raw_fd(),0o755)}!=0{return Err(refused());}sync(&tree.root)?;sync(&parent.file)?;
    // The app's installed guard refuses until this flag is present. A changed
    // parent/name during this interval is detected; these syscalls are not atomic.
    lease(Boundary::Seal)?;
    #[cfg(target_os="macos")]if unsafe{libc::fchflags(tree.root.as_raw_fd(),libc::UF_IMMUTABLE)}!=0{return Err(refused());}
    #[cfg(test)]fault(Fault::ApplicationSealed)?;
    tree.phase=Phase::Sealed;tree.transition(parent,0o755,2)?;sync(&tree.root)?;sync(&parent.file)?;
    #[cfg(test)]fault(Fault::ApplicationPublished)?;
    guard()?;input.check()?;intent.check(installation)?;tree.check(parent,parts)?;Ok(Published{tree,intent,completion:std::sync::OnceLock::new(),destination})
}

pub(in crate::proxy::policy::installation) fn runtime_compatible(public:&RootDirectory,runtime:&Record,started:impl Into<super::super::BootstrapBudget>)->Result<()>{
    let started=started.into();started.check()?;
    public.check()?;runtime.check(public)?;
    // The retained generic reader intentionally accepts historical runtime
    // permissions. This operation must satisfy the actual activation reader.
    let directory=protected_unix::acl_metadata(&public.file)?;let leaf=protected_unix::acl_metadata(&runtime.file)?;
    if public.private||directory.uid()!=0||directory.gid()!=0||directory.mode()&0o7777!=0o755
        ||!leaf.is_file()||leaf.uid()!=0||leaf.gid()!=0||leaf.nlink()!=1||leaf.mode()&0o7777!=0o644||leaf.len()<1||leaf.len()>16384{return Err(refused());}
    #[cfg(target_os="macos")]{
        unsafe extern "C"{fn mlv_application_operational_context_valid(parent:i32,runtime:i32,edition:u32)->i32;}
        if unsafe{mlv_application_operational_context_valid(public.file.as_raw_fd(),runtime.file.as_raw_fd(),u32::from(crate::extension_update::EDITION!="community"))}!=1{return Err(refused());}
    }
    hash(&runtime.file,Part{bytes:runtime.bytes().len()as u64,sha256:Sha256::digest(runtime.bytes()).into()},started)?;runtime.check(public)
}
pub(in crate::proxy::policy::installation) fn expectations_absent(public:&RootDirectory)->Result<()>{
    public.check()?;if public.private||public.has_entry(EXPECTED)?||public.has_entry(EXPECTED_PENDING)?{return Err(refused());}Ok(())
}
pub(in crate::proxy::policy::installation) struct ExpectedPublished{record:Record,started:super::super::BootstrapBudget,destination:Destination}
fn check_expected_record(record:&Record,public:&RootDirectory,input:&milvago_macos_artifact_identity::ApplicationOperationalInput,started:super::super::BootstrapBudget)->Result<()>{
        let bytes=input.bytes();
        if record.bytes()!=bytes||bytes.len()!=milvago_macos_artifact_identity::APPLICATION_EXPECTED_BYTES{return Err(refused());}
        record.check(public)?;
        #[cfg(target_os="macos")]{
            unsafe extern "C"{fn mlv_application_operational_leaf_valid(fd:i32,index:u32)->i32;}
            if unsafe{mlv_application_operational_leaf_valid(record.file.as_raw_fd(),0)}!=1{return Err(refused());}
        }
        hash(&record.file,Part{bytes:bytes.len()as u64,sha256:Sha256::digest(bytes).into()},started)
}
impl ExpectedPublished{
    pub(in crate::proxy::policy::installation) fn check(&self,public:&RootDirectory,input:&milvago_macos_artifact_identity::ApplicationOperationalInput)->Result<()>{
        check_expected_record(&self.record,public,input,self.started)?;
        // Release preparation is administrative data behind the mutation
        // fence. The ordinary native active reader must continue to refuse it.
        #[cfg(target_os="macos")]if matches!(self.destination,Destination::Initial){input.check_published().map_err(|_|refused())?;}
        self.record.check(public)
    }
    pub(in crate::proxy::policy::installation) fn close(self)->Result<()>{let result=self.record.close();#[cfg(test)]let fault=fault(Fault::ApplicationExpectedClose);#[cfg(not(test))]let fault=Ok(());result.and(fault)}
}
// Administrative observation of the actual current expectation leaf. This
// never invokes or weakens the ordinary active application reader.
pub(in crate::proxy::policy::installation) struct ObservedExpected{record:Record,started:super::super::BootstrapBudget}
impl ObservedExpected{
    fn namespace(public:&RootDirectory)->Result<()>{
        public.check()?;if public.private{return Err(refused());}
        for name in [EXPECTED_PENDING,NEXT_EXPECTED]{if public.has_entry(name)?{return Err(refused());}}Ok(())
    }
    pub(in crate::proxy::policy::installation) fn open(public:&RootDirectory,input:&milvago_macos_artifact_identity::ApplicationOperationalInput,started:super::super::BootstrapBudget,guard:&impl Fn()->Result<()>)->Result<Self>{
        guard()?;started.check()?;Self::namespace(public)?;
        let value=Self{record:public.record_exact(EXPECTED,milvago_macos_artifact_identity::APPLICATION_EXPECTED_BYTES,0o644)?,started};
        let checked=value.check(public,input).and_then(|_|{guard()?;value.check(public,input)});
        match checked{Ok(())=>Ok(value),Err(error)=>Err::<(),_>(error).and(value.close()).and_then(|_|Err(refused()))}
    }
    pub(in crate::proxy::policy::installation) fn check(&self,public:&RootDirectory,input:&milvago_macos_artifact_identity::ApplicationOperationalInput)->Result<()>{
        self.started.check()?;Self::namespace(public)?;if self.record.name!=EXPECTED{return Err(refused());}
        check_expected_record(&self.record,public,input,self.started)?;self.record.check_bytes(public)?;Self::namespace(public)?;self.started.check()
    }
    pub(in crate::proxy::policy::installation) fn witness(&self,public:&RootDirectory,input:&milvago_macos_artifact_identity::ApplicationOperationalInput)->Result<[u8;32]>{self.check(public,input)?;Ok(self.record.witness())}
    pub(in crate::proxy::policy::installation) fn close(self)->Result<()>{self.record.close()}
}
pub(in crate::proxy::policy::installation) fn publish_expectations(public:&RootDirectory,input:&milvago_macos_artifact_identity::ApplicationOperationalInput,started:impl Into<super::super::BootstrapBudget>,guard:impl FnMut()->Result<()>,lease:impl FnMut()->Result<()>)->Result<ExpectedPublished>{
    publish_expectations_into(public,input,started.into(),guard,lease,Destination::Initial)
}
fn publish_expectations_into(public:&RootDirectory,input:&milvago_macos_artifact_identity::ApplicationOperationalInput,started:super::super::BootstrapBudget,mut guard:impl FnMut()->Result<()>,mut lease:impl FnMut()->Result<()>,destination:Destination)->Result<ExpectedPublished>{
    started.check()?;
    guard()?;time(started)?;public.check()?;
    if public.private||public.has_entry(destination.expected())?||public.has_entry(EXPECTED_PENDING)?{return Err(refused());}
    let mut pending=public.create(EXPECTED_PENDING,input.bytes(),0o600)?;pending.durable(public)?;
    // create() consumed the content writer. The fixed final name does not
    // exist while metadata is promoted on the retained read-only descriptor.
    #[cfg(test)]fault(Fault::ApplicationExpectedPrepared)?;
    guard()?;pending.check(public)?;
    let before=protected_unix::acl_metadata(&pending.file)?;
    if before.uid()!=0||before.gid()!=0||before.nlink()!=1||before.len()!=input.bytes().len()as u64||before.mode()&0o7777!=0o600{return Err(refused());}
    if unsafe{libc::fchmod(pending.file.as_raw_fd(),0o644)}!=0{return Err(refused());}sync(&pending.file)?;sync(&public.file)?;
    let after=protected_unix::acl_metadata(&pending.file)?;
    if after.dev()!=before.dev()||after.ino()!=before.ino()||after.uid()!=0||after.gid()!=0||after.nlink()!=1||after.len()!=before.len()||after.mode()&0o7777!=0o644{return Err(refused());}
    pending.metadata=after;pending.private=false;pending.check(public)?;
    let part=Part{bytes:input.bytes().len()as u64,sha256:Sha256::digest(input.bytes()).into()};guard()?;pending.check(public)?;hash(&pending.file,part,started)?;
    #[cfg(test)]fault(Fault::ApplicationExpectedBeforePublish)?;
    let target=std::ffi::CString::new(destination.expected())?;
    lease()?;
    #[cfg(target_os="macos")]let renamed=unsafe{libc::renameatx_np(public.file.as_raw_fd(),c".application-runtime.pending".as_ptr(),public.file.as_raw_fd(),target.as_ptr(),libc::RENAME_EXCL)};
    #[cfg(all(test,target_os="linux"))]let renamed=unsafe{libc::renameat2(public.file.as_raw_fd(),c".application-runtime.pending".as_ptr(),public.file.as_raw_fd(),target.as_ptr(),libc::RENAME_NOREPLACE)};
    #[cfg(not(any(target_os="macos",all(test,target_os="linux"))))]let renamed=-1;
    if renamed!=0{return Err(std::io::Error::last_os_error().into());}
    let current=protected_unix::acl_metadata(&pending.file)?;
    if current.dev()!=pending.metadata.dev()||current.ino()!=pending.metadata.ino()||current.uid()!=0||current.gid()!=0||current.nlink()!=1||current.len()!=part.bytes||current.mode()&0o7777!=0o644{return Err(refused());}
    pending.name=destination.expected();pending.metadata=current;sync(&pending.file)?;sync(&public.file)?;
    #[cfg(test)]fault(Fault::ApplicationExpectedPublished)?;
    let published=ExpectedPublished{record:pending,started,destination};guard()?;published.check(public,input)?;time(started)?;Ok(published)
}
