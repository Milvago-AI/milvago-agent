//! Fixed service resources, published together under one edition-specific Root
//! directory. This receipt checks filesystem consistency, never code authority.
use crate::protected_unix::Directory;
use serde::{Deserialize,Serialize};
use std::{fs::Metadata,io::{self,Read},os::unix::fs::MetadataExt};
pub(super) const NAME:&str="service";
pub(super) const RECEIPT:&str="layout.json";
pub(super) const LIMIT:usize=16384;
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(super) enum Kind{Service,Review}
impl Kind{
    pub(super) fn name(self,uid:u32)->String{match self{Self::Service=>NAME.into(),Self::Review=>format!("review-{uid}")}}
    pub(super) fn stage(self,uid:u32)->String{match self{Self::Service=>".service-layout.pending".into(),Self::Review=>format!(".review-{uid}.pending")}}
    pub(super) fn records(self)->[&'static str;4]{match self{
        Self::Service=>["service-layout.intent.json","service-layout.prepared.json","service-layout.delegated.json","service-layout.complete.json"],
        Self::Review=>["review-layout.intent.json","review-layout.prepared.json","review-layout.delegated.json","review-layout.complete.json"],
    }}
}
pub(super) type Node=crate::macos_file_identity::PersistentIdentity;
pub(super) struct Entry{pub parent:usize,pub name:String,pub directory:bool,pub delegated:bool,pub mode:u32}
pub(super) fn entries()->Vec<Entry>{
    let mut out=vec![Entry{parent:0,name:NAME.into(),directory:true,delegated:false,mode:0o755}];
    for name in ["agent","run","flow-service"]{out.push(Entry{parent:0,name:name.into(),directory:true,delegated:name!="flow-service",mode:0o755});}
    out.push(Entry{parent:2,name:"review.lock".into(),directory:false,delegated:true,mode:0o600});
    for slot in 0..16{
        let parent=out.len();out.push(Entry{parent:3,name:format!("slot-{slot}"),directory:true,delegated:false,mode:0o755});
        out.push(Entry{parent,name:"scratch".into(),directory:true,delegated:true,mode:0o700});
        out.push(Entry{parent,name:"service.lock".into(),directory:false,delegated:true,mode:0o600});
    }out
}
pub(super) fn entries_for(kind:Kind,uid:u32)->Vec<Entry>{
    if kind==Kind::Service{return entries();}
    let mut out=vec![Entry{parent:0,name:kind.name(uid),directory:true,delegated:false,mode:0o755}];
    for name in ["launcher.lock","ui.lock"]{out.push(Entry{parent:0,name:name.into(),directory:false,delegated:true,mode:0o600});}
    for slot in 0..16{
        let parent=out.len();out.push(Entry{parent:0,name:format!("slot-{slot}"),directory:true,delegated:false,mode:0o755});
        out.push(Entry{parent,name:"scratch".into(),directory:true,delegated:true,mode:0o700});
        out.push(Entry{parent,name:"review.lock".into(),directory:false,delegated:true,mode:0o600});
    }out
}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Receipt{pub schema:u32,pub edition:String,pub release:String,pub runtime:[u8;32],pub uid:u32,pub gid:u32,pub nodes:Vec<Node>,#[serde(skip_serializing_if="Option::is_none")]pub identity:Option<[u8;32]>}
fn refused()->io::Error{io::Error::other("installed service layout requires reconciliation")}
fn stamp(m:&Metadata)->(u64,u64,u32,u32,u32,u64,u64,i64,i64,i64,i64){
    (m.dev(),m.ino(),m.uid(),m.gid(),m.mode(),m.nlink(),m.len(),m.mtime(),m.mtime_nsec(),m.ctime(),m.ctime_nsec())
}
fn receipt(tree:&Directory)->io::Result<Vec<u8>>{
    let mut file=tree.open_regular(RECEIPT,LIMIT,false)?;let before=crate::protected_unix::acl_metadata(&file)?;
    if before.uid()!=0||before.gid()!=0||before.mode()&0o7777!=0o644{return Err(refused());}
    let mut bytes=Vec::new();Read::by_ref(&mut file).take(LIMIT as u64+1).read_to_end(&mut bytes)?;
    if bytes.len()>LIMIT||bytes.len()as u64!=before.len()||stamp(&before)!=stamp(&crate::protected_unix::acl_metadata(&file)?){return Err(refused());}Ok(bytes)
}
impl Receipt{
    pub(super) fn parse(bytes:&[u8],runtime:[u8;32],uid:u32,gid:u32)->io::Result<Self>{
        Self::parse_for(bytes,runtime,uid,gid,Kind::Service,None)
    }
    pub(super) fn parse_for(bytes:&[u8],runtime:[u8;32],uid:u32,gid:u32,kind:Kind,identity:Option<[u8;32]>)->io::Result<Self>{
        Self::parse_release(bytes,runtime,uid,gid,kind,identity,env!("CARGO_PKG_VERSION"))
    }
    #[cfg(any(target_os="macos",all(test,target_os="linux")))]
    pub(super) fn parse_retained(bytes:&[u8],runtime_bytes:&[u8],binding:&super::policy::installation::RetainedRuntime<'_>,uid:u32,gid:u32,kind:Kind,identity:Option<[u8;32]>)->io::Result<Self>{
        let release=binding.version_for(runtime_bytes).map_err(|_|refused())?;
        let runtime=super::runtime::bound_client_bytes(runtime_bytes,binding).map_err(|_|refused())?.digest();
        Self::parse_release(bytes,runtime,uid,gid,kind,identity,release)
    }
    #[cfg(any(target_os="macos",all(test,target_os="linux")))]
    pub(super) fn parse_prospective(bytes:&[u8],expected:&super::policy::installation::ProspectiveRuntime<'_>,uid:u32,gid:u32,kind:Kind,identity:Option<[u8;32]>)->io::Result<Self>{
        let release=expected.version_for(expected.bytes()).map_err(|_|refused())?;
        let runtime=super::runtime::prospective_client_bytes(expected.bytes(),expected).map_err(|_|refused())?.digest();
        let value=Self::parse_release(bytes,runtime,uid,gid,kind,identity,release)?;
        expected.version_for(expected.bytes()).map_err(|_|refused())?;Ok(value)
    }
    fn parse_release(bytes:&[u8],runtime:[u8;32],uid:u32,gid:u32,kind:Kind,identity:Option<[u8;32]>,release:&str)->io::Result<Self>{
        if bytes.is_empty()||bytes.len()>LIMIT{return Err(refused());}
        let value:Self=serde_json::from_slice(bytes).map_err(|_|refused())?;
        if value.schema!=2||value.edition!=crate::extension_update::EDITION||value.release!=release
            ||runtime==[0;32]||value.runtime!=runtime||uid==0||uid>i32::MAX as u32||gid==0||gid>i32::MAX as u32||value.uid!=uid||value.gid!=gid
            ||value.identity!=identity||(kind==Kind::Review)!=identity.is_some()||identity==Some([0;32])
            ||value.nodes.len()!=entries_for(kind,uid).len()||value.nodes.iter().any(|n|n.inode==0)
            ||value.nodes.iter().map(|n|(n.volume,n.inode)).collect::<std::collections::BTreeSet<_>>().len()!=value.nodes.len()
            ||serde_json::to_vec(&value).map_err(|_|refused())?!=bytes{return Err(refused());}Ok(value)
    }
}
pub(super) fn verify(public:&Directory,runtime:[u8;32],uid:u32,gid:u32)->io::Result<()>{
    verify_for(public,runtime,uid,gid,Kind::Service,None)
}
pub(super) fn verify_for(public:&Directory,runtime:[u8;32],uid:u32,gid:u32,kind:Kind,identity:Option<[u8;32]>)->io::Result<()>{
    let name=kind.name(uid);let tree=public.directory(&name,0,false)?;let bytes=receipt(&tree)?;let value=Receipt::parse_for(&bytes,runtime,uid,gid,kind,identity)?;
    let plan=entries_for(kind,uid);let mut directories=vec![Some(tree)];
    for(index,entry)in plan.iter().enumerate(){
        let owner=if entry.delegated{uid}else{0};let group=if entry.delegated{gid}else{0};
        if index!=0{
            let parent=directories[entry.parent].as_ref().ok_or_else(refused)?;
            if entry.directory{directories.push(Some(parent.directory(&entry.name,owner,entry.mode==0o700)?));}
            else{
                let file=if kind==Kind::Review{parent.review_slot_lock(&entry.name,uid,gid)?}else if entry.name=="service.lock"{parent.service_slot_lock(uid,gid)?}else{parent.socket_lock("review.lock")?};
                let m=file.metadata()?;if Node::of_file(&file)?!=value.nodes[index]||m.uid()!=owner||m.gid()!=group||m.mode()&0o7777!=entry.mode||m.len()!=0{return Err(refused());}
                directories.push(None);continue;
            }
        }
        let directory=directories[index].as_ref().ok_or_else(refused)?;let m=directory.metadata()?;
        if directory.persistent_identity()?!=value.nodes[index]||m.uid()!=owner||m.gid()!=group||m.mode()&0o7777!=entry.mode{return Err(refused());}
    }
    // Reopen every named directory through its retained parent. A delegated
    // directory may change its contents; it may not replace a pinned node.
    for(index,entry)in plan.iter().enumerate().skip(1).filter(|(_,e)|e.directory){
        let parent=directories[entry.parent].as_ref().ok_or_else(refused)?;
        let current=parent.directory(&entry.name,if entry.delegated{uid}else{0},entry.mode==0o700)?;
        let m=current.metadata()?;
        if current.persistent_identity()?!=value.nodes[index]||m.uid()!=if entry.delegated{uid}else{0}||m.gid()!=if entry.delegated{gid}else{0}||m.mode()&0o7777!=entry.mode{return Err(refused());}
    }
    let named=public.directory(&name,0,false)?;
    let m=named.metadata()?;
    if !named.same_directory(directories[0].as_ref().ok_or_else(refused)?)?||m.uid()!=0||m.gid()!=0||m.mode()&0o7777!=0o755||receipt(&named)?!=bytes{return Err(refused());}Ok(())
}
