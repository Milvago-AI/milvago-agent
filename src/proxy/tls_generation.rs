//! One retained parent selects both certificate and key directories. The public
//! receipt describes data consistency, not trust installation or activation.
use super::*;
const RECEIPT_LIMIT:usize=4096;
pub(in crate::proxy) type Node=crate::macos_file_identity::PersistentIdentity;
fn directory_node(directory:&Directory)->Result<Node,Error>{directory.persistent_identity().map_err(|_|Error::Source)}
#[derive(Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::proxy) struct Receipt{
    pub schema:u32,pub intent_sha256:String,pub configuration_sha256:String,pub material:[u8;32],pub uid:u32,pub gid:u32,
    pub generation:Node,pub public:Node,pub keys:Node,
}
impl Receipt{
    pub(in crate::proxy) fn parse(bytes:&[u8],uid:u32)->Result<Self,Error>{
        if bytes.is_empty()||bytes.len()>RECEIPT_LIMIT{return Err(Error::Document);}
        let value:Self=serde_json::from_slice(bytes).map_err(|_|Error::Document)?;
        if value.schema!=3||value.uid!=uid||uid==0||uid>i32::MAX as u32||value.gid==0||value.gid>i32::MAX as u32
            ||!hex(&value.intent_sha256)||!hex(&value.configuration_sha256)||value.material==[0;32]
            ||value.generation.inode==0||value.public.inode==0||value.keys.inode==0
            ||value.generation==value.public||value.generation==value.keys||value.public==value.keys
            ||serde_json::to_vec(&value).map_err(|_|Error::Document)?!=bytes{return Err(Error::Binding);}Ok(value)
    }
}

struct Snapshot{generation:Directory,certificates:Directory,keys:Directory,receipt:Vec<u8>,value:Receipt,root_uid:u32}
impl Snapshot{
    fn read(base:&Directory,uid:u32,root_uid:u32)->Result<Self,Error>{
        Self::read_after_open(base,uid,root_uid,||{})
    }
    fn read_after_open(base:&Directory,uid:u32,root_uid:u32,after_open:impl FnOnce())->Result<Self,Error>{
        let generation=base.directory("proxy-tls",root_uid,false).map_err(|_|Error::Source)?;
        after_open();
        let receipt=generation.read("generation.json",RECEIPT_LIMIT,false).map_err(|_|Error::Source)?;
        let value=Receipt::parse(&receipt,uid)?;
        let certificates=generation.directory("certificates",root_uid,false).map_err(|_|Error::Source)?;
        let keys=generation.directory("keys",uid,true).map_err(|_|Error::Source)?;
        let snapshot=Self{generation,certificates,keys,receipt,value,root_uid};snapshot.check()?;Ok(snapshot)
    }
    fn check(&self)->Result<(),Error>{
        if directory_node(&self.generation)?!=self.value.generation||directory_node(&self.certificates)?!=self.value.public||directory_node(&self.keys)?!=self.value.keys
            ||self.keys.group_id().map_err(|_|Error::Source)?!=self.value.gid
            ||directory_node(&self.generation.directory("certificates",self.root_uid,false).map_err(|_|Error::Source)?)?!=self.value.public
            ||directory_node(&self.generation.directory("keys",self.value.uid,true).map_err(|_|Error::Source)?)?!=self.value.keys
            ||self.generation.read("generation.json",RECEIPT_LIMIT,false).map_err(|_|Error::Source)?!=self.receipt{return Err(Error::Source);}Ok(())
    }
    fn load(&self,host:&str,installation:&str,uid:u32)->Result<Material,Error>{
        self.check()?;
        let bytes=self.certificates.read("tls.json",DOCUMENT_LIMIT,false).map_err(|_|Error::Source)?;
        if digest_hex(&bytes)!=self.value.configuration_sha256{return Err(Error::Binding);}
        let material=load_from(&bytes,&|name,limit|self.certificates.read(name,limit,false).map_err(|_|Error::Source),
            &|name,limit|self.keys.read(name,limit,true).map_err(|_|Error::Source),host,installation,uid)?;
        self.check()?;Ok(material)
    }
}
pub(super) fn installed(base:&Directory,host:&str,installation:&str,uid:u32)->Result<Material,Error>{
    // No fallback to a split layout, pending path, caller path or symlink.
    Snapshot::read(base,uid,0)?.load(host,installation,uid)
}

/// Check every required native host against one current generation. No browser
/// identity or name supplied by a caller can expand the signed routing scope.
pub(in crate::proxy) fn preflight(base:&Directory,hosts:&[String],installation:&str,uid:u32,guard:impl FnMut()->Result<(),Error>)->Result<(),Error>{
    preflight_current(base,hosts,installation,uid,guard).map(|_|())
}
fn preflight_at(base:&Directory,hosts:&[String],installation:&str,uid:u32,root_uid:u32,mut guard:impl FnMut()->Result<(),Error>)->Result<(),Error>{
    observe_at(base,hosts,installation,uid,root_uid,&mut guard).map(|_|())
}
pub(in crate::proxy) fn preflight_current(base:&Directory,hosts:&[String],installation:&str,uid:u32,mut guard:impl FnMut()->Result<(),Error>)->Result<Option<[u8;32]>,Error>{
    observe_at(base,hosts,installation,uid,0,&mut guard)
}
fn observe_at(base:&Directory,hosts:&[String],installation:&str,uid:u32,root_uid:u32,guard:&mut impl FnMut()->Result<(),Error>)->Result<Option<[u8;32]>,Error>{
    guard()?;
    if hosts.len()>32||hosts.windows(2).any(|pair|pair[0]>=pair[1]){return Err(Error::Binding);}
    if hosts.is_empty(){return guard().map(|_|None);}
    let snapshot=Snapshot::read(base,uid,root_uid)?;
    for host in hosts{guard()?;snapshot.load(host,installation,uid)?;guard()?;}
    // The guard may consume time while the service owns mutable key leaves.
    // Re-admit every required identity after the final callback, with no new
    // callback between that read and the final namespace/receipt checks.
    guard()?;
    for host in hosts{snapshot.load(host,installation,uid)?;}
    snapshot.check()?;
    if directory_node(&base.directory("proxy-tls",root_uid,false).map_err(|_|Error::Source)?)?!=snapshot.value.generation{return Err(Error::Source);}
    let receipt=super::super::service_check::public_digest(&snapshot.receipt);
    let Snapshot{generation,certificates,keys,..}=snapshot;
    let a=keys.close();let b=certificates.close();let c=generation.close();
    a.and(b).and(c).map(|_|Some(receipt)).map_err(|_|Error::Source)
}

#[cfg(test)]
#[path="tls_generation_tests.rs"]
mod tests;
