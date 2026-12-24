//! A receipt identifies a real bound endpoint, never a process or activation
//! permit. Unknown or incompletely recorded sockets require reconciliation.
use super::*;
use super::super::{Identity,release_transition};
use crate::protected_unix::SocketIdentity;
use serde::{Deserialize,Serialize};
pub(in crate::proxy::policy::installation) const NAME:&str="retirement-endpoint.owner.json";
const LIMIT:usize=4096;

#[derive(Clone,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Stamp{inode:u64,uid:u32,gid:u32,mode:u32,links:u64,bytes:u64,modified:[i64;2],changed:[i64;2]}
#[derive(Clone,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt{schema:u32,edition:String,operation:uuid::Uuid,source:[u8;32],boot:uuid::Uuid,socket:Stamp}
fn valid_uuid(value:uuid::Uuid)->bool{!value.is_nil()&&value!=uuid::Uuid::max()}
fn stamp(root:&RootDirectory,node:SocketIdentity)->Result<Stamp>{
    root.check()?;if !root.private||root.directory.socket_identity(retirement_relay::NAME)?!=node{return Err(refused());}
    let path=root.path.join(retirement_relay::NAME);protected_unix::verify_socket(&path,0,0o600)?;
    let m=std::fs::symlink_metadata(path)?;
    if m.uid()!=0||m.gid()!=0||m.nlink()!=1||m.mode()&0o7777!=0o600||m.ino()!=node.observed()[1]{return Err(refused());}
    let value=Stamp{inode:m.ino(),uid:m.uid(),gid:m.gid(),mode:m.mode(),links:m.nlink(),bytes:m.len(),modified:[m.mtime(),m.mtime_nsec()],changed:[m.ctime(),m.ctime_nsec()]};
    if root.directory.socket_identity(retirement_relay::NAME)?!=node{return Err(refused());}root.check()?;Ok(value)
}
pub(in crate::proxy::policy::installation) fn scope(identity:&Identity)->Result<(uuid::Uuid,[u8;32])>{
    let request=release_transition::RetainedRequest::open(&identity.installation)?;
    let result=request.recovery_scope(identity);let closed=request.close();closed?;result
}
pub(in crate::proxy::policy::installation) struct Owned{record:Record,receipt:Receipt}
impl Owned{
    pub(in crate::proxy::policy::installation) fn create(root:&RootDirectory,scope:(uuid::Uuid,[u8;32]),boot:uuid::Uuid,node:SocketIdentity,lease:&dyn Fn()->Result<()>)->Result<Self>{
        lease()?;if !valid_uuid(scope.0)||!valid_uuid(boot)||scope.1==[0;32]||scope.1==[u8::MAX;32]{return Err(refused());}
        let receipt=Receipt{schema:1,edition:crate::extension_update::EDITION.into(),operation:scope.0,source:scope.1,boot,socket:stamp(root,node)?};
        let bytes=serde_json::to_vec(&receipt)?;
        let record=root.create_leased(NAME,&bytes,0o600,&||lease())?;let value=Self{record,receipt};
        let result=value.check(root,node).and_then(|_|{lease()?;value.record.durable(root)?;value.check(root,node)?;lease()});
        match result{Ok(())=>Ok(value),Err(error)=>Err::<(),_>(error).and(value.close()).and_then(|_|Err(refused()))}
    }
    fn record(&self,root:&RootDirectory)->Result<()>{
        root.check()?;self.record.check_bytes(root)?;
        if !root.private||self.record.name!=NAME||self.record.metadata.mode()&0o7777!=0o600
            ||self.record.bytes()!=serde_json::to_vec(&self.receipt)?{return Err(refused());}Ok(())
    }
    pub(in crate::proxy::policy::installation) fn check(&self,root:&RootDirectory,node:SocketIdentity)->Result<()>{
        self.record(root)?;if stamp(root,node)?!=self.receipt.socket{return Err(refused());}self.record(root)
    }
    pub(in crate::proxy::policy::installation) fn remove(self,root:&RootDirectory,lease:&dyn Fn()->Result<()>)->Result<()>{
        let result=(||{
            lease()?;self.record(root)?;if root.has_entry(retirement_relay::NAME)?{return Err(refused());}
            lease()?;self.record(root)?;
            // The final guard may have observed a different endpoint namespace.
            if root.has_entry(retirement_relay::NAME)?{return Err(refused());}
            if unsafe{libc::unlinkat(root.file.as_raw_fd(),c"retirement-endpoint.owner.json".as_ptr(),0)}!=0{return Err(std::io::Error::last_os_error().into());}
            sync(&root.file)?;root.check()?;lease()
        })();result.and(self.close())
    }
    pub(super) fn close(self)->Result<()>{self.record.close()}
}

fn require_cleanup_complete(root: &RootDirectory) -> Result<()> {
    if root.has_entry(NAME)? || root.has_entry(retirement_relay::NAME)? {
        return Err(refused());
    }
    Ok(())
}

// Only fresh exclusive existing lock descriptions can select this operation.
// The receipt's boot is historical data; the caller observes the current boot.
pub(in crate::proxy::policy::installation) fn recover(identity:&Identity,boot:uuid::Uuid,external:&dyn Fn()->Result<()>)->Result<bool>{
    let check=||{external()?;identity.operation().check()?;identity.check()};check()?;
    if !identity.recovery||!valid_uuid(boot)||unsafe{libc::getuid()}!=0||unsafe{libc::geteuid()}!=0{return Err(refused());}
    let root=&identity.installation;let expected=scope(identity)?;check()?;
    if !root.has_entry(NAME)?{
        check()?;require_cleanup_complete(root)?;return Ok(false);
    }
    let record=root.record_exact(NAME,LIMIT,0o600)?;
    let parsed=(||{
        let receipt:Receipt=serde_json::from_slice(record.bytes())?;
        if receipt.schema!=1||receipt.edition!=crate::extension_update::EDITION||!valid_uuid(receipt.boot)
            ||(receipt.operation,receipt.source)!=expected||serde_json::to_vec(&receipt)?!=record.bytes(){return Err(refused());}Ok(receipt)
    })();
    let receipt=match parsed{Ok(value)=>value,Err(error)=>return Err::<(),_>(error).and(record.close()).and_then(|_|Err(refused()))};
    let owned=Owned{record,receipt};
    let result=(||{
        check()?;owned.record(root)?;
        if root.has_entry(retirement_relay::NAME)?{
            let node=root.directory.socket_identity(retirement_relay::NAME)?;owned.check(root,node)?;check()?;
            let deadline=crate::proxy::transport::IoDeadline::from_instant(identity.operation().deadline).map_err(|_|refused())?;
            match crate::ipc::private_unix_connect_bounded(&root.path.join(retirement_relay::NAME),deadline){
                Ok(stream)=>{close(unsafe{File::from_raw_fd(stream.into_raw_fd())})?;return Err(refused());},
                Err(error)if error.raw_os_error()==Some(libc::ECONNREFUSED)=>{},
                Err(error)=>return Err(error.into()),
            }
            check()?;deadline.remaining().map_err(|_|refused())?;owned.check(root,node)?;check()?;
            root.directory.remove_socket(retirement_relay::NAME,node)?;sync(&root.file)?;check()?;
        }
        owned.record(root)?;check()
    })();
    match result{Ok(())=>{owned.remove(root,&check)?;check()?;require_cleanup_complete(root)?;Ok(true)},Err(error)=>Err::<(),_>(error).and(owned.close()).and_then(|_|Err(refused()))}
}
