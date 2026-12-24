//! One Root-private staging parent hides every delegated resource until a
//! single exclusive directory publication. Unknown leftovers are preserved.
use super::*;
use crate::proxy::service_layout::{self as layout,Node,Receipt,Kind};
use serde::{Deserialize,Serialize};
const INTENT:&str="service-layout.intent.json";
const PREPARED:&str="service-layout.prepared.json";
const COMPLETE:&str="service-layout.complete.json";
const DELEGATED:&str="service-layout.delegated.json";
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Intent{schema:u32,edition:String,release:String,source:[u8;32],runtime:[u8;32],uid:u32,gid:u32,#[serde(skip_serializing_if="Option::is_none")]identity:Option<[u8;32]>}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Prepared{schema:u32,intent:[u8;32],stage:Node,receipt:Receipt}
#[path="install_macos_release_layout_files.rs"]
mod replacement;
pub(in crate::proxy::policy::installation) use replacement::Replacement;
#[path="install_macos_release_parent_layout_files.rs"]
mod parent;
pub(in crate::proxy::policy::installation) use parent::Captured as ParentLayout;
fn c(name:&str)->Result<std::ffi::CString>{Ok(std::ffi::CString::new(name)?)}
fn stat(parent:&File,name:&str)->Result<libc::stat>{
    let name=c(name)?;let mut value=std::mem::MaybeUninit::<libc::stat>::uninit();
    if unsafe{libc::fstatat(parent.as_raw_fd(),name.as_ptr(),value.as_mut_ptr(),libc::AT_SYMLINK_NOFOLLOW)}!=0{return Err(std::io::Error::last_os_error().into());}Ok(unsafe{value.assume_init()})
}
fn node(parent:&File,s:&libc::stat)->Result<Node>{Ok(Node::on_same_volume(parent,s.st_dev as u64,s.st_ino as u64)?)}
fn open(parent:&File,name:&str,directory:bool)->Result<File>{
    let name=c(name)?;let raw=unsafe{libc::openat(parent.as_raw_fd(),name.as_ptr(),libc::O_RDONLY|libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC|if directory{libc::O_DIRECTORY}else{0})};
    if raw<0{return Err(std::io::Error::last_os_error().into());}Ok(unsafe{File::from_raw_fd(raw)})
}
pub(super) fn sub(parent:&RootDirectory,name:&str,private:bool)->Result<RootDirectory>{
    parent.check()?;let file=open(&parent.file,name,true)?;let directory=parent.directory.directory(name,0,private)?;
    let result=RootDirectory{directory,file,path:parent.path.join(name),private,path_guard:std::sync::Mutex::new(None),#[cfg(test)]fixture:parent.fixture};result.check()?;
    if result.file.metadata()?.gid()!=0{return Err(refused());}Ok(result)
}
fn create(parent:&File,name:&str,directory:bool,mode:u32,lease:&impl Fn()->Result<()>)->Result<File>{
    let name_c=c(name)?;
    lease()?;
    let file=if directory{
        if unsafe{libc::mkdirat(parent.as_raw_fd(),name_c.as_ptr(),0o700)}!=0{return Err(std::io::Error::last_os_error().into());}open(parent,name,true)?
    }else{
        let raw=unsafe{libc::openat(parent.as_raw_fd(),name_c.as_ptr(),libc::O_RDWR|libc::O_CREAT|libc::O_EXCL|libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC,0o600)};
        if raw<0{return Err(std::io::Error::last_os_error().into());}unsafe{File::from_raw_fd(raw)}
    };
    lease()?;
    if unsafe{libc::fchown(file.as_raw_fd(),0,0)}!=0{return Err(std::io::Error::last_os_error().into());}
    lease()?;
    if unsafe{libc::fchmod(file.as_raw_fd(),mode as libc::mode_t)}!=0{return Err(std::io::Error::last_os_error().into());}
    let m=protected_unix::acl_metadata(&file)?;
    if m.uid()!=0||m.gid()!=0||m.mode()&0o7777!=mode||m.is_dir()!=directory||!directory&&(!m.is_file()||m.nlink()!=1||m.len()!=0)||{let s=stat(parent,name)?;(m.dev(),m.ino())!=(s.st_dev as u64,s.st_ino as u64)}{return Err(refused());}
    sync(&file)?;sync(parent)?;Ok(file)
}
fn private(parent:&RootDirectory,name:&'static str)->Result<Record>{
    if !parent.private||!matches!(name,INTENT|PREPARED|DELEGATED|COMPLETE|"review-layout.intent.json"|"review-layout.prepared.json"|"review-layout.delegated.json"|"review-layout.complete.json"){return Err(refused());}
    let record=parent.record(name,layout::LIMIT,true)?;
    if record.metadata.mode()&0o7777!=0o600||record.metadata.gid()!=0{return Err(refused());}Ok(record)
}
fn receipt(parent:&RootDirectory,expected:&[u8])->Result<Record>{
    let record=parent.record(layout::RECEIPT,layout::LIMIT,false)?;
    if record.metadata.uid()!=0||record.metadata.gid()!=0||record.metadata.mode()&0o7777!=0o644||record.bytes()!=expected{return Err(refused());}Ok(record)
}
pub(in crate::proxy::policy::installation) fn binary_inventory(root:&RootDirectory,expected:&[milvago_macos_artifact_identity::ExpectedInstalledBinary;2])->Result<()>{
    root.check()?;if root.private{return Err(refused());}
    inventory(&root.file,&expected.each_ref().map(|e|e.name()))?;root.check()
}
pub(super) fn inventory(file:&File,names:&[&str])->Result<()>{
    let fd=unsafe{libc::fcntl(file.as_raw_fd(),libc::F_DUPFD_CLOEXEC,0)};if fd<0{return Err(std::io::Error::last_os_error().into());}
    let dir=unsafe{libc::fdopendir(fd)};if dir.is_null(){close(unsafe{File::from_raw_fd(fd)})?;return Err(refused());}
    unsafe{libc::rewinddir(dir)};let mut found=std::collections::BTreeSet::new();let mut ended=false;let mut valid=true;
    for _ in 0..names.len()+3{
        #[cfg(target_os="macos")]unsafe{*libc::__error()=0;}
        #[cfg(target_os="linux")]unsafe{*libc::__errno_location()=0;}
        let e=unsafe{libc::readdir(dir)};
        if e.is_null(){ended=true;
            #[cfg(target_os="macos")]{valid=unsafe{*libc::__error()==0};}
            #[cfg(target_os="linux")]{valid=unsafe{*libc::__errno_location()==0};}
            break;
        }
        let name=unsafe{std::ffi::CStr::from_ptr((*e).d_name.as_ptr())}.to_bytes();if matches!(name,b"."|b".."){continue;}
        match names.iter().position(|n|n.as_bytes()==name){Some(index)if found.insert(index)=>{},_=>{valid=false;break;}}
    }
    let closed=unsafe{libc::closedir(dir)}==0;if !valid||!ended||!closed||found.len()!=names.len(){return Err(refused());}Ok(())
}
struct Tree{root:RootDirectory,handles:Vec<Option<File>>,kind:Kind}
impl Tree{
    fn scan(root:RootDirectory,value:&Receipt,initial:bool,kind:Kind)->Result<Self>{
        root.check()?;let plan=layout::entries_for(kind,value.uid);let mut result=Self{handles:vec![Some(root.file.try_clone()?)],root,kind};
        if Node::of_file(&result.root.file)?!=value.nodes[0]{return Err(refused());}
        for(index,entry)in plan.iter().enumerate().skip(1){
            let parent=result.handles[entry.parent].as_ref().ok_or_else(refused)?;let s=stat(parent,&entry.name)?;
            let delegated=s.st_uid==value.uid&&s.st_gid==value.gid;
            let root=s.st_uid==0&&s.st_gid==0;
            if node(parent,&s)?!=value.nodes[index]||s.st_mode as u32&0o7777!=entry.mode||s.st_mode as u32&libc::S_IFMT as u32!=(if entry.directory{libc::S_IFDIR}else{libc::S_IFREG})as u32
                ||!entry.directory&&(s.st_nlink!=1||s.st_size!=0)||if entry.delegated{!delegated&&!(initial&&root)}else{!root}{return Err(refused());}
            // Root with CHOWN alone cannot reopen a delegated 0700 directory
            // or 0600 leaf. Observe its named metadata; never reclaim it. The
            // real service repeats ACL checks using its own identity at start.
            let file=if root||entry.directory&&entry.mode==0o755{
                let file=open(parent,&entry.name,entry.directory)?;let m=protected_unix::acl_metadata(&file)?;
                if (m.dev(),m.ino())!=(s.st_dev as u64,s.st_ino as u64)||m.uid()!=s.st_uid||m.gid()!=s.st_gid||m.mode()&0o7777!=entry.mode{return Err(refused());}Some(file)
            }else{None};result.handles.push(file);
        }Ok(result)
    }
    fn create(stage:&RootDirectory,runtime:[u8;32],uid:u32,gid:u32,kind:Kind,identity:Option<[u8;32]>,lease:&impl Fn()->Result<()>)->Result<(Self,Receipt)>{
        let name=kind.name(uid);let first=create(&stage.file,&name,true,0o755,lease)?;close(first)?;let root=sub(stage,&name,false)?;
        let plan=layout::entries_for(kind,uid);let mut handles=vec![Some(root.file.try_clone()?)];let mut nodes=vec![Node::of_file(&root.file)?];
        for entry in plan.iter().skip(1){let parent=handles[entry.parent].as_ref().ok_or_else(refused)?;let file=create(parent,&entry.name,entry.directory,entry.mode,lease)?;nodes.push(Node::of_file(&file)?);handles.push(Some(file));}
        for(index,entry)in plan.iter().enumerate().filter(|(_,e)|e.directory){
            let names:Vec<_>=plan.iter().enumerate().skip(1).filter(|(_,e)|e.parent==index).map(|(_,e)|e.name.as_str()).collect();inventory(handles[index].as_ref().ok_or_else(refused)?,&names)?;
            if !entry.directory{return Err(refused());}
        }
        let value=Receipt{schema:2,edition:crate::extension_update::EDITION.into(),release:env!("CARGO_PKG_VERSION").into(),runtime,uid,gid,nodes,identity};
        Receipt::parse_for(&serde_json::to_vec(&value)?,runtime,uid,gid,kind,identity)?;Ok((Self{root,handles,kind},value))
    }
    fn delegate(&mut self,value:&Receipt,mut guard:impl FnMut()->Result<()>,lease:&impl Fn()->Result<()>)->Result<()>{
        for(index,entry)in layout::entries_for(self.kind,value.uid).iter().enumerate().skip(1).filter(|(_,e)|e.delegated){
            guard()?;let parent=self.handles[entry.parent].as_ref().ok_or_else(refused)?;let s=stat(parent,&entry.name)?;
            if node(parent,&s)?!=value.nodes[index]||s.st_mode as u32&0o7777!=entry.mode||!entry.directory&&(s.st_nlink!=1||s.st_size!=0){return Err(refused());}
            if s.st_uid==value.uid&&s.st_gid==value.gid{continue;}
            if s.st_uid!=0||s.st_gid!=0{return Err(refused());}
            let file=self.handles[index].as_ref().ok_or_else(refused)?;
            if Node::of_file(file)?!=value.nodes[index]{return Err(refused());}
            // Both IDs change in one syscall, only while this exact node is
            // hidden under the retained Root0700 staging parent.
            lease()?;
            if unsafe{libc::fchown(file.as_raw_fd(),value.uid,value.gid)}!=0{return Err(std::io::Error::last_os_error().into());}sync(file)?;sync(parent)?;
            #[cfg(test)]fault(Fault::LayoutFirstDelegate)?;
        }Ok(())
    }
    fn close(self)->Result<()>{let mut result=Ok(());for file in self.handles.into_iter().flatten(){result=result.and(close(file));}result.and(self.root.close())}
}
pub(in crate::proxy::policy::installation) fn prepare(public:&RootDirectory,installation:&RootDirectory,source:[u8;32],runtime:[u8;32],uid:u32,gid:u32,guard:impl FnMut()->Result<()>,lease:&impl Fn()->Result<()>)->Result<()>{
    prepare_kind(public,installation,source,runtime,uid,gid,Kind::Service,None,guard,lease)
}
/// Root must reuse its metadata-only view of delegated private nodes. The
/// service's own startup reader repeats their ACL checks with its actual UID.
pub(in crate::proxy::policy::installation) fn verify_complete(public:&RootDirectory,installation:&RootDirectory,source:[u8;32],runtime:[u8;32],uid:u32,gid:u32)->Result<()>{
    let expected = Intent { schema: 1, edition: crate::extension_update::EDITION.into(), release: env!("CARGO_PKG_VERSION").into(), source, runtime, uid, gid, identity: None };
    verify_records(public, installation, expected, |bytes| Receipt::parse(bytes, runtime, uid, gid))
}

pub(in crate::proxy::policy::installation) fn verify_enrolled(source: &super::super::Source) -> Result<()> {
    source.check()?;
    let bytes = source.runtime_record.bytes();
    let binding = source.runtime_binding.retained();
    let uid = source.account.uid;
    let gid = source.account.gid;
    let expected = Intent {
        schema: 1,
        edition: crate::extension_update::EDITION.into(),
        release: binding.version_for(bytes)?.into(),
        source: super::super::service_layout::stamp(source),
        runtime: crate::proxy::runtime::bound_client_bytes(bytes, &binding)?.digest(),
        uid, gid, identity: None,
    };
    verify_records(&source.public, &source.installation, expected, |receipt| {
        Receipt::parse_retained(receipt, bytes, &binding, uid, gid, Kind::Service, None)
    })?;
    source.check()
}

fn verify_records(public: &RootDirectory, installation: &RootDirectory, expected: Intent,
    parse: impl FnOnce(&[u8]) -> std::io::Result<Receipt>) -> Result<()> {
    public.check()?;installation.check()?;if public.private||!installation.private||public.has_entry(".service-layout.pending")?{return Err(refused());}
    let intent=private(installation,INTENT)?;let prepared=private(installation,PREPARED)?;let delegated=private(installation,DELEGATED)?;let complete=private(installation,COMPLETE)?;
    if expected.source==[0;32]||intent.bytes()!=serde_json::to_vec(&expected)?||delegated.bytes()!=prepared.bytes()||complete.bytes()!=prepared.bytes(){return Err(refused());}
    let value:Prepared=serde_json::from_slice(prepared.bytes())?;
    if value.schema!=2||value.intent!=super::super::super::digest(b"milvago.macos.service-layout-intent.v1",&[intent.bytes()])||value.stage.inode==0
        ||value.receipt.nodes.contains(&value.stage)||serde_json::to_vec(&value)?.as_slice()!=prepared.bytes(){return Err(refused());}
    let bytes=serde_json::to_vec(&value.receipt)?;parse(&bytes)?;
    let tree=Tree::scan(sub(public,layout::NAME,false)?,&value.receipt,false,Kind::Service)?;let record=receipt(&tree.root,&bytes)?;
    intent.check(installation)?;prepared.check(installation)?;delegated.check(installation)?;complete.check(installation)?;
    let a=record.close();let b=tree.close();let c=intent.close();let d=prepared.close();let e=delegated.close();let f=complete.close();a.and(b).and(c).and(d).and(e).and(f)
}
pub(in crate::proxy::policy::installation) fn prepare_review(public:&RootDirectory,installation:&RootDirectory,source:[u8;32],runtime:[u8;32],uid:u32,gid:u32,identity:[u8;32],mut guard:impl FnMut()->Result<()>)->Result<()>{
    guard()?;public.check()?;installation.check()?;
    if source==[0;32]||runtime==[0;32]||identity==[0;32]||uid==0||uid>i32::MAX as u32||gid==0||gid>i32::MAX as u32{return Err(refused());}
    let name=Kind::Review.name(uid);let stage=Kind::Review.stage(uid);
    let journal=if installation.has_entry(&name)?{
        let journal=sub(installation,&name,true)?;if !journal.has_entry("review-layout.intent.json")?{return Err(refused());}journal
    }else{
        if public.has_entry(&name)?||public.has_entry(&stage)?{return Err(refused());}
        guard()?;let file=create(&installation.file,&name,true,0o700,&|| Ok(()))?;close(file)?;
        #[cfg(test)]fault(Fault::ReviewJournal)?;
        sub(installation,&name,true)?
    };
    let result=prepare_kind(public,&journal,source,runtime,uid,gid,Kind::Review,Some(identity),&mut guard,&|| Ok(()));
    let closed=journal.close();result.and(closed).and(guard())
}
fn prepare_kind(public:&RootDirectory,installation:&RootDirectory,source:[u8;32],runtime:[u8;32],uid:u32,gid:u32,kind:Kind,identity:Option<[u8;32]>,mut guard:impl FnMut()->Result<()>,lease:&impl Fn()->Result<()>)->Result<()>{
    let [intent_name,prepared_name,delegated_name,complete_name]=kind.records();let name=kind.name(uid);let stage_name=kind.stage(uid);

    guard()?;public.check()?;installation.check()?;
    if source==[0;32]||runtime==[0;32]||uid==0||uid>i32::MAX as u32||gid==0||gid>i32::MAX as u32||(kind==Kind::Review)!=identity.is_some()||identity==Some([0;32]){return Err(refused());}
    let expected=serde_json::to_vec(&Intent{schema:1,edition:crate::extension_update::EDITION.into(),release:env!("CARGO_PKG_VERSION").into(),source,runtime,uid,gid,identity})?;
    let intent=if installation.has_entry(intent_name)?{private(installation,intent_name)?}else{
        if installation.has_entry(prepared_name)?||installation.has_entry(delegated_name)?||installation.has_entry(complete_name)?||public.has_entry(&stage_name)?||public.has_entry(&name)?{return Err(refused());}
        installation.create_leased(intent_name,&expected,0o600,lease)?
    };
    if intent.bytes()!=expected{return Err(refused());}intent.durable(installation)?;guard()?;
    #[cfg(test)]fault(Fault::LayoutIntent)?;
    let prepared=if installation.has_entry(prepared_name)?{private(installation,prepared_name)?}else{
        if installation.has_entry(delegated_name)?||installation.has_entry(complete_name)?||public.has_entry(&stage_name)?||public.has_entry(&name)?{return Err(refused());}
        let file=create(&public.file,&stage_name,true,0o700,lease)?;let stage_node=Node::of_file(&file)?;close(file)?;let stage=sub(public,&stage_name,true)?;
        let(tree,receipt)=Tree::create(&stage,runtime,uid,gid,kind,identity,lease)?;
        #[cfg(test)]fault(Fault::LayoutStage)?;
        guard()?;intent.check(installation)?;stage.check()?;tree.root.check()?;
        let bytes=serde_json::to_vec(&Prepared{schema:2,intent:super::super::super::digest(b"milvago.macos.service-layout-intent.v1",&[intent.bytes()]),stage:stage_node,receipt})?;
        let prepared=installation.create_leased(prepared_name,&bytes,0o600,lease)?;prepared.durable(installation)?;tree.close()?;stage.close()?;prepared
    };
    let value:Prepared=serde_json::from_slice(prepared.bytes())?;
    if value.schema!=2||value.intent!=super::super::super::digest(b"milvago.macos.service-layout-intent.v1",&[intent.bytes()])||value.stage.inode==0||serde_json::to_vec(&value)?.as_slice()!=prepared.bytes(){return Err(refused());}
    let receipt=serde_json::to_vec(&value.receipt)?;Receipt::parse_for(&receipt,runtime,uid,gid,kind,identity)?;prepared.durable(installation)?;guard()?;
    if value.receipt.nodes.contains(&value.stage){return Err(refused());}
    let complete = if installation.has_entry(complete_name)? {
        let record = private(installation, complete_name)?;
        if record.bytes() != prepared.bytes() || public.has_entry(&stage_name)? { return Err(refused()); }
        Some(record)
    } else { None };
    let mut delegated=if installation.has_entry(delegated_name)?{
        let record=private(installation,delegated_name)?;if record.bytes()!=prepared.bytes(){return Err(refused());}record.durable(installation)?;Some(record)
    }else{None};
    #[cfg(test)]fault(Fault::LayoutPrepared)?;
    let layout_receipt = if public.has_entry(&name)?{
        if delegated.is_none(){return Err(refused());}
        let tree=Tree::scan(sub(public,&name,false)?,&value.receipt,false,kind)?;
        let record=self::receipt(&tree.root,&receipt)?;record.durable(&tree.root)?;tree.close()?;
        record
    }else{
        if installation.has_entry(complete_name)?{return Err(refused());}
        let stage=sub(public,&stage_name,true)?;if Node::of_file(&stage.file)?!=value.stage{return Err(refused());}inventory(&stage.file,&[&name])?;
        let mut tree=Tree::scan(sub(&stage,&name,false)?,&value.receipt,true,kind)?;
        if delegated.is_none(){
            // A lost descriptor cannot replay fsync on service0600/0700 under
            // CHOWN alone. Without the durable post-sync witness, any observed
            // transfer is ambiguous and requires operator reconciliation.
            for entry in layout::entries_for(kind,uid).iter().skip(1).filter(|e|e.delegated){let s=stat(tree.handles[entry.parent].as_ref().ok_or_else(refused)?,&entry.name)?;if s.st_uid!=0||s.st_gid!=0{return Err(refused());}}
            tree.delegate(&value.receipt,||{guard()?;intent.check(installation)?;prepared.check(installation)?;stage.check()},lease)?;
            sync(&tree.root.file)?;sync(&stage.file)?;guard()?;prepared.check(installation)?;
            let record=installation.create_leased(delegated_name,prepared.bytes(),0o600,lease)?;
            record.durable(installation)?;
            delegated = Some(record);
        }
        tree.close()?;
        #[cfg(test)]fault(Fault::LayoutDelegated)?;
        let tree=Tree::scan(sub(&stage,&name,false)?,&value.receipt,false,kind)?;
        let record = if tree.root.has_entry(layout::RECEIPT)? {
            self::receipt(&tree.root, &receipt)?
        } else {
            tree.root.create_leased(layout::RECEIPT, &receipt, 0o644, lease)?
        };
        record.durable(&tree.root)?;
        #[cfg(test)]fault(Fault::LayoutReceipt)?;
        guard()?;intent.check(installation)?;prepared.check(installation)?;stage.check()?;tree.root.check()?;
        delegated.as_ref().ok_or_else(refused)?.check_bytes(installation)?;
        record.check_bytes(&tree.root)?;
        if node(&stage.file,&stat(&stage.file,&name)?)?!=value.receipt.nodes[0]{return Err(refused());}
        #[cfg(test)]fault(Fault::LayoutBeforePublish)?;
        lease()?;
        #[cfg(target_os="macos")]
        let changed=unsafe{libc::renameatx_np(stage.file.as_raw_fd(),c(&name)?.as_ptr(),public.file.as_raw_fd(),c(&name)?.as_ptr(),libc::RENAME_EXCL)};
        #[cfg(all(test,target_os="linux"))]
        let changed=unsafe{libc::renameat2(stage.file.as_raw_fd(),c(&name)?.as_ptr(),public.file.as_raw_fd(),c(&name)?.as_ptr(),libc::RENAME_NOREPLACE)};
        #[cfg(not(any(target_os="macos",all(test,target_os="linux"))))]let changed=-1;
        if changed!=0{return Err(std::io::Error::last_os_error().into());}sync(&public.file)?;sync(&stage.file)?;
        // This held wrapper still names the old path; close without using that
        // path after the single publication.
        tree.close()?;stage.close()?;
        record
    };
    #[cfg(test)]fault(Fault::LayoutPublished)?;
    guard()?;intent.check(installation)?;prepared.check(installation)?;
    if public.has_entry(&stage_name)?{
        let stage=sub(public,&stage_name,true)?;if Node::of_file(&stage.file)?!=value.stage{return Err(refused());}inventory(&stage.file,&[])?;stage.check()?;
        if node(&public.file,&stat(&public.file,&stage_name)?)?!=value.stage{return Err(refused());}
        lease()?;
        if unsafe{libc::unlinkat(public.file.as_raw_fd(),c(&stage_name)?.as_ptr(),libc::AT_REMOVEDIR)}!=0{return Err(std::io::Error::last_os_error().into());}sync(&public.file)?;stage.close()?;
    }
    // A previous unlink/rename may have succeeded before its barrier failed.
    // The absent stage is not evidence that the parent's mutation is durable.
    guard()?;public.check()?;sync(&public.file)?;public.check()?;guard()?;
    let complete = match complete {
        Some(record) => record,
        None => installation.create_leased(complete_name, prepared.bytes(), 0o600, lease)?,
    };
    if complete.bytes()!=prepared.bytes(){return Err(refused());}complete.durable(installation)?;
    #[cfg(test)]fault(Fault::LayoutComplete)?;
    // The last observer runs while the original journals remain retained.
    guard()?;guard()?;let tree=Tree::scan(sub(public,&name,false)?,&value.receipt,false,kind)?;
    layout_receipt.check_bytes(&tree.root)?;
    intent.check_bytes(installation)?;prepared.check_bytes(installation)?;complete.check_bytes(installation)?;
    if let Some(record)=&delegated{record.check_bytes(installation)?;}
    let a=layout_receipt.close();let b=tree.close();let c=intent.close();let d=prepared.close();let e=complete.close();let f=delegated.map(Record::close).transpose().map(|_|());a.and(b).and(c).and(d).and(e).and(f).and_then(|_|lease())
}
