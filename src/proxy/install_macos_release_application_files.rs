//! Fenced replacement of the retained containing App, receipts and expectations.
//! Moving metadata is never an installed/active admission or a cold loader.
use super::*;
use milvago_macos_artifact_identity::ApplicationOperationalInput;
const ORIGINAL_INTENT:&str=".release-application-intent.original";
const ORIGINAL_COMPLETE:&str=".release-application-complete.original";
const ORIGINAL_EXPECTED:&str=".release-application-runtime.original";
fn app_name()->&'static str{if crate::extension_update::EDITION=="community"{"Milvago Community.app"}else{"Milvago Enterprise.app"}}
fn original_app()->&'static str{if crate::extension_update::EDITION=="community"{".milvago-community-application.original"}else{".milvago-commercial-application.original"}}
#[derive(Clone,Copy,PartialEq,Eq)]enum State{Prepared,Applied,Restored,Failed}
struct Original{tree:Tree,parts:[Part;APPLICATION_FILES]}
impl Original{
    fn open(parent:&Applications,expected:&ExpectedInstalledApplication,started:super::super::super::BootstrapBudget)->Result<Self>{
        parent.check()?;if expected.path().file_name().and_then(|v|v.to_str())!=Some(app_name()){return Err(refused());}
        let root=open(&parent.file,app_name(),true)?;flag(&root,2)?;let layout=expected.nodes().map_err(|_|refused())?;let mut files:Vec<File>=Vec::with_capacity(APPLICATION_NODES);
        for node in &layout{files.push(open(node.parent().map_or(&root,|i|&files[i]),node.name(),node.file().is_none())?);}
        let fds:Vec<_>=files.iter().map(AsRawFd::as_raw_fd).collect();let edition=u32::from(crate::extension_update::EDITION!="community");
        if fds.len()!=APPLICATION_NODES||unsafe{mlv_application_installed_tree_valid(root.as_raw_fd(),edition,fds.as_ptr())}!=1{return Err(refused());}
        let mut parts=[Part{bytes:0,sha256:[0;32]};APPLICATION_FILES];
        for(i,node)in layout.iter().enumerate(){if let Some(part)=node.file(){let before=protected_unix::acl_metadata(&files[i])?;let mut h=Sha256::new();let mut offset=0;let mut buffer=[0;65536];
            while offset<before.len(){started.check()?;let count=(before.len()-offset).min(buffer.len()as u64)as usize;let got=files[i].read_at(&mut buffer[..count],offset)?;if got==0{return Err(refused());}h.update(&buffer[..got]);offset+=got as u64;}
            let mut extra=[0];if files[i].read_at(&mut extra,offset)?!=0||identity(&before)!=identity(&protected_unix::acl_metadata(&files[i])?){return Err(refused());}parts[part.index()]=Part{bytes:before.len(),sha256:h.finalize().into()};
        }}
        for(i,index)in milvago_macos_artifact_identity::APPLICATION_EXECUTABLES.into_iter().enumerate(){if parts[index]!=(Part{bytes:expected.executable_sizes()[i],sha256:expected.executable_sha256()[i]}){return Err(refused());}}
        let nodes=files.iter().map(protected_unix::acl_metadata).collect::<std::io::Result<Vec<_>>>()?;let directory=protected_unix::acl_metadata(&root)?;
        let tree=Tree{root,files,nodes,directory,layout,edition,stage:String::new(),app:app_name().into(),phase:Phase::Sealed,started};tree.check(parent,&parts)?;Ok(Self{tree,parts})
    }
}
fn record_check(public:&RootDirectory,record:&Record,input:&ApplicationOperationalInput,started:super::super::super::BootstrapBudget)->Result<()>{
    record.check_bytes(public)?;if record.bytes()!=input.bytes()||record.bytes().len()!=milvago_macos_artifact_identity::APPLICATION_EXPECTED_BYTES{return Err(refused());}
    #[cfg(target_os="macos")]{unsafe extern "C"{fn mlv_application_operational_leaf_valid(fd:i32,index:u32)->i32;}if unsafe{mlv_application_operational_leaf_valid(record.file.as_raw_fd(),0)}!=1{return Err(refused());}}
    hash(&record.file,Part{bytes:input.bytes().len()as u64,sha256:Sha256::digest(input.bytes()).into()},started)
}
fn move_record(parent:&RootDirectory,record:&mut Record,to:&'static str,lease:&impl Fn()->Result<()>)->Result<()>{
    let allowed=if parent.private{matches!((record.name,to),(INTENT,ORIGINAL_INTENT)|(ORIGINAL_INTENT,INTENT)|(NEXT_INTENT,INTENT)|(INTENT,NEXT_INTENT)|
        (COMPLETE,ORIGINAL_COMPLETE)|(ORIGINAL_COMPLETE,COMPLETE)|(NEXT_COMPLETE,COMPLETE)|(COMPLETE,NEXT_COMPLETE))}
        else{matches!((record.name,to),(EXPECTED,ORIGINAL_EXPECTED)|(ORIGINAL_EXPECTED,EXPECTED)|(NEXT_EXPECTED,EXPECTED)|(EXPECTED,NEXT_EXPECTED))};
    if !allowed{return Err(refused());}record.check_bytes(parent)?;let m=protected_unix::acl_metadata(&record.file)?;let mode=if parent.private{0o600}else{0o644};
    if m.uid()!=0||m.gid()!=0||m.mode()&0o7777!=mode||m.nlink()!=1||parent.has_entry(to)?{return Err(refused());}
    let from=std::ffi::CString::new(record.name)?;let target=std::ffi::CString::new(to)?;lease()?;
    #[cfg(target_os="macos")]let moved=unsafe{libc::renameatx_np(parent.file.as_raw_fd(),from.as_ptr(),parent.file.as_raw_fd(),target.as_ptr(),libc::RENAME_EXCL)};
    #[cfg(all(test,target_os="linux"))]let moved=unsafe{libc::renameat2(parent.file.as_raw_fd(),from.as_ptr(),parent.file.as_raw_fd(),target.as_ptr(),libc::RENAME_NOREPLACE)};
    #[cfg(not(any(target_os="macos",all(test,target_os="linux"))))]let moved=-1;
    if moved!=0{return Err(std::io::Error::last_os_error().into());}record.name=to;record.metadata=protected_unix::acl_metadata(&record.file)?;record.check_bytes(parent)?;record.durable(parent)?;lease()
}
fn flags(parent:&Applications,tree:&mut Tree,parts:&[Part;APPLICATION_FILES],sealed:bool,lease:&impl Fn()->Result<()>)->Result<()>{
    tree.check(parent,parts)?;lease()?;
    #[cfg(target_os="macos")]if unsafe{libc::fchflags(tree.root.as_raw_fd(),if sealed{libc::UF_IMMUTABLE}else{0})}!=0{return Err(std::io::Error::last_os_error().into());}
    tree.phase=if sealed{Phase::Sealed}else{Phase::Moving};tree.transition(parent,0o755,if sealed{2}else{0})?;
    #[cfg(test)]fault(if sealed{Fault::ReleaseApplicationResealed}else{Fault::ReleaseApplicationUnsealed})?;
    tree.check(parent,parts)?;sync(&tree.root)?;sync(&parent.file)?;lease()
}
fn move_tree(parent:&Applications,tree:&mut Tree,parts:&[Part;APPLICATION_FILES],to:&'static str,lease:&impl Fn()->Result<()>)->Result<()>{
    if ![(app_name(),original_app()),(original_app(),app_name()),(next_app(),app_name()),(app_name(),next_app())].contains(&(tree.name(),to)){return Err(refused());}
    tree.check(parent,parts)?;if parent.present(to)?{return Err(refused());}
    if tree.phase==Phase::Sealed{flags(parent,tree,parts,false,lease)?;}if tree.phase!=Phase::Moving{return Err(refused());}
    tree.check(parent,parts)?;let from=std::ffi::CString::new(tree.name())?;let target=std::ffi::CString::new(to)?;lease()?;
    #[cfg(target_os="macos")]let moved=unsafe{libc::renameatx_np(parent.file.as_raw_fd(),from.as_ptr(),parent.file.as_raw_fd(),target.as_ptr(),libc::RENAME_EXCL)};
    #[cfg(all(test,target_os="linux"))]let moved=unsafe{libc::renameat2(parent.file.as_raw_fd(),from.as_ptr(),parent.file.as_raw_fd(),target.as_ptr(),libc::RENAME_NOREPLACE)};
    #[cfg(not(any(target_os="macos",all(test,target_os="linux"))))]let moved=-1;
    if moved!=0{return Err(std::io::Error::last_os_error().into());}tree.app=to.into();tree.transition(parent,0o755,0)?;tree.check(parent,parts)?;
    tree.check(parent,parts)?;flags(parent,tree,parts,true,lease)
}
pub(in crate::proxy::policy::installation) struct Replacement{
    parent:Applications,original:Original,receipts:[Record;2],original_expected:Record,old_context:ApplicationOperationalInput,
    next:Published,next_expected:ExpectedPublished,context:ApplicationOperationalInput,parts:[Part;APPLICATION_FILES],started:super::super::super::BootstrapBudget,state:State,
}
impl Replacement{
    pub(in crate::proxy::policy::installation) fn applied(&self)->bool{self.state==State::Applied}
    pub(in crate::proxy::policy::installation) fn prepare(parent:Applications,public:&RootDirectory,installation:&RootDirectory,stamp:[u8;32],old:&ExpectedInstalledApplication,expected:&ExpectedInstalledApplication,
        old_context:ApplicationOperationalInput,context:ApplicationOperationalInput,input:&mut impl Input,parts:[Part;APPLICATION_FILES],started:super::super::super::BootstrapBudget,
        guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>,staged:&impl Fn()->Result<()>)->Result<Self>{
        guard()?;parent.check()?;lease()?;
        let staging=expected.staging_path();let staging_name=staging.file_name().and_then(|v|v.to_str()).ok_or_else(refused)?;
        for name in [original_app(),next_app(),staging_name]{if parent.present(name)?{return Err(refused());}}
        for(root,names)in [(public,vec![ORIGINAL_EXPECTED,NEXT_EXPECTED,EXPECTED_PENDING]),(installation,vec![ORIGINAL_INTENT,ORIGINAL_COMPLETE,NEXT_INTENT,NEXT_COMPLETE])]{for name in names{if root.has_entry(name)?{return Err(refused());}}}
        let original=Original::open(&parent,old,started)?;let receipts=[installation.record_exact(INTENT,16384,0o600)?,installation.record_exact(COMPLETE,16384,0o600)?];
        let original_expected=public.record_exact(EXPECTED,milvago_macos_artifact_identity::APPLICATION_EXPECTED_BYTES,0o644)?;record_check(public,&original_expected,&old_context,started)?;
        if input.parts()!=parts{return Err(refused());}
        let checked=||{guard()?;parent.check()?;original.tree.check(&parent,&original.parts)?;for r in &receipts{r.check_bytes(installation)?;}record_check(public,&original_expected,&old_context,started)?;lease()};
        let next=publish_into(&parent,installation,Publication{source:stamp,expected,parts:&parts,started,destination:Destination::Release},input,&checked,|_|lease(),staged)?;checked()?;input.check()?;
        next.complete(&parent,installation,&parts,&checked)?;checked()?;input.revalidate()?;checked()?;
        let next_expected=publish_expectations_into(public,&context,started,||{checked()?;next.check(&parent,installation,&parts)},lease,Destination::Release)?;
        let value=Self{parent,original,receipts,original_expected,old_context,next,next_expected,context,parts,started,state:State::Prepared};value.check(public,installation)?;lease()?;Ok(value)
    }
    pub(in crate::proxy::policy::installation) fn check(&self,public:&RootDirectory,installation:&RootDirectory)->Result<()>{
        self.started.check()?;self.parent.check()?;self.original.tree.check(&self.parent,&self.original.parts)?;for r in &self.receipts{r.check_bytes(installation)?;}
        record_check(public,&self.original_expected,&self.old_context,self.started)?;self.next.check(&self.parent,installation,&self.parts)?;self.next_expected.check(public,&self.context)?;self.started.check()
    }
    fn guarded(&self,public:&RootDirectory,installation:&RootDirectory,guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>)->Result<()>{self.check(public,installation)?;guard()?;self.check(public,installation)?;lease()}
    pub(in crate::proxy::policy::installation) fn apply(&mut self,public:&RootDirectory,installation:&RootDirectory,guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>,inspect:&impl Fn()->Result<()>)->Result<()>{
        if self.state!=State::Prepared{return Err(refused());}self.state=State::Failed;self.guarded(public,installation,guard,lease)?;
        for(i,name)in [ORIGINAL_INTENT,ORIGINAL_COMPLETE].into_iter().enumerate(){move_record(installation,&mut self.receipts[i],name,lease)?;self.guarded(public,installation,guard,lease)?;}
        move_record(public,&mut self.original_expected,ORIGINAL_EXPECTED,lease)?;self.guarded(public,installation,guard,lease)?;
        move_tree(&self.parent,&mut self.original.tree,&self.original.parts,original_app(),lease)?;self.guarded(public,installation,guard,lease)?;
        move_tree(&self.parent,&mut self.next.tree,&self.parts,app_name(),lease)?;self.guarded(public,installation,guard,lease)?;
        move_record(public,&mut self.next_expected.record,EXPECTED,lease)?;self.guarded(public,installation,guard,lease)?;
        move_record(installation,&mut self.next.intent,INTENT,lease)?;self.guarded(public,installation,guard,lease)?;
        move_record(installation,self.next.completion.get_mut().ok_or_else(refused)?,COMPLETE,lease)?;self.guarded(public,installation,guard,lease)?;
        inspect()?;self.guarded(public,installation,guard,lease)?;self.state=State::Applied;Ok(())
    }
    pub(in crate::proxy::policy::installation) fn rollback(&mut self,public:&RootDirectory,installation:&RootDirectory,guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>)->Result<()>{
        if self.state==State::Restored{return self.guarded(public,installation,guard,lease);}self.state=State::Failed;self.guarded(public,installation,guard,lease)?;
        if self.next.completion.get().ok_or_else(refused)?.name==COMPLETE{move_record(installation,self.next.completion.get_mut().ok_or_else(refused)?,NEXT_COMPLETE,lease)?;self.guarded(public,installation,guard,lease)?;}
        if self.next.intent.name==INTENT{move_record(installation,&mut self.next.intent,NEXT_INTENT,lease)?;self.guarded(public,installation,guard,lease)?;}
        if self.next_expected.record.name==EXPECTED{move_record(public,&mut self.next_expected.record,NEXT_EXPECTED,lease)?;self.guarded(public,installation,guard,lease)?;}
        if self.next.tree.name()==app_name(){move_tree(&self.parent,&mut self.next.tree,&self.parts,next_app(),lease)?;}else if self.next.tree.phase==Phase::Moving{flags(&self.parent,&mut self.next.tree,&self.parts,true,lease)?;}self.guarded(public,installation,guard,lease)?;
        if self.original.tree.name()==original_app(){move_tree(&self.parent,&mut self.original.tree,&self.original.parts,app_name(),lease)?;}else if self.original.tree.phase==Phase::Moving{flags(&self.parent,&mut self.original.tree,&self.original.parts,true,lease)?;}self.guarded(public,installation,guard,lease)?;
        if self.original_expected.name==ORIGINAL_EXPECTED{move_record(public,&mut self.original_expected,EXPECTED,lease)?;self.guarded(public,installation,guard,lease)?;}
        for(i,name)in [INTENT,COMPLETE].into_iter().enumerate(){if self.receipts[i].name!=name{move_record(installation,&mut self.receipts[i],name,lease)?;self.guarded(public,installation,guard,lease)?;}}
        self.state=State::Restored;Ok(())
    }
    pub(in crate::proxy::policy::installation) fn close(self,public:&RootDirectory,installation:&RootDirectory)->Result<()>{
        let checked=self.check(public,installation);let[a,b]=self.receipts;
        checked.and(self.original.tree.close()).and(a.close()).and(b.close()).and(self.original_expected.close()).and(self.next.close()).and(self.next_expected.close()).and(self.parent.close()).and(self.started.check())
    }
}
