//! Retain actual completed issuer/archive objects. No journal grants execution.
use super::*;
use crate::proxy::tls_material::{archive::Archive,issuer::{self,renewal::Renewed}};
pub(in crate::proxy::policy::installation) struct ManagedIssuer{
    generated:GeneratedSource,input:Directory,upstream:Directory,archive:Archive,upstreams:issuer::Upstreams,installation:String,uid:u32,
}
impl ManagedIssuer{
    pub(in crate::proxy::policy::installation) fn check(&self,parent:&RootDirectory)->Result<()>{
        self.generated.check(parent,&self.input)?;
        let archive=Archive::read(&self.input,&self.installation,self.uid,self.archive.commitment()).map_err(|_|refused())?;
        if archive.ca()!=self.archive.ca()||archive.hosts()!=self.archive.hosts()||archive.configuration_hash()!=self.archive.configuration_hash(){return Err(refused());}
        let upstream=parent.directory.directory("tls-upstream",0,true)?;
        let same=upstream.object_identity()?==self.upstream.object_identity()?;upstream.close()?;if !same{return Err(refused());}
        let current=issuer::Upstreams::read(&self.upstream,&self.installation).map_err(|_|refused())?;
        if current.commitment()!=self.upstreams.commitment(){return Err(refused());}
        self.generated.check(parent,&self.input)
    }
    pub(in crate::proxy::policy::installation) fn prepare(&self,parent:&RootDirectory,hosts:&[String],now:milvago_browser_agent::Timestamp)->Result<Renewed>{
        self.check(parent)?;
        let key=Zeroizing::new(self.generated.issuer.read("issuer-ca.pk8",16*1024,true)?);
        if crate::sha256_hex(&key)!=self.generated.key_sha256{return Err(refused());}
        let prepared=issuer::renewal::prepare(&self.archive,&key,hosts,&self.upstreams,&self.installation,self.uid,now).map_err(|_|refused())?;
        self.check(parent)?;Ok(prepared)
    }
    pub(in crate::proxy::policy::installation) fn archive(&self)->&Archive{&self.archive}
    pub(in crate::proxy::policy::installation) fn validate(&self,parent:&RootDirectory,hosts:&[String],now:milvago_browser_agent::Timestamp)->Result<milvago_browser_agent::Timestamp>{
        self.check(parent)?;let key=Zeroizing::new(self.generated.issuer.read("issuer-ca.pk8",16*1024,true)?);
        if crate::sha256_hex(&key)!=self.generated.key_sha256{return Err(refused());}
        let after=issuer::renewal::validate(&self.archive,&key,hosts,&self.upstreams,&self.installation,self.uid,now).map_err(|_|refused())?;
        self.check(parent)?;Ok(after)
    }
    pub(in crate::proxy::policy::installation) fn live(&self,parent:&RootDirectory)->Result<crate::proxy::tls_material::VerifiedImport>{
        self.check(parent)?;let material=crate::proxy::tls_material::VerifiedImport::read(&self.input,&self.installation,self.uid).map_err(|_|refused())?;self.check(parent)?;Ok(material)
    }
    pub(in crate::proxy::policy::installation) fn close(self)->Result<()>{let a=self.generated.close();let b=self.input.close().map_err(Into::into);let c=self.upstream.close().map_err(Into::into);a.and(b).and(c)}
}
pub(super) fn load(parent:&RootDirectory,installation:&str,source:[u8;32],uid:u32,gid:u32)->Result<ManagedIssuer>{
    parent.check()?;
    if !parent.private||uid==0||gid==0||uid>i32::MAX as u32||gid>i32::MAX as u32{return Err(refused());}
    for name in [".tls-issuer.pending",".tls-source.pending"]{if parent.has_entry(name)?{return Err(refused());}}
    let intent=parent.record(INTENT,LIMIT,true)?;let complete=parent.record(COMPLETE,LIMIT,true)?;
    for record in [&intent,&complete]{if record.metadata.mode()&0o7777!=0o600||record.metadata.gid()!=0{return Err(refused());}}
    let value:Intent=serde_json::from_slice(intent.bytes())?;let done:Complete=serde_json::from_slice(complete.bytes())?;
    if value.schema!=1||done.schema!=2||serde_json::to_vec(&value)?!=intent.bytes()||serde_json::to_vec(&done)?!=complete.bytes()
        ||value.source!=source||value.uid!=uid||value.gid!=gid||done.intent_sha256!=crate::sha256_hex(intent.bytes())
        ||done.issuer==done.source||done.issuer.inode==0||done.source.inode==0{return Err(refused());}
    let issuer=parent.directory.directory("tls-issuer",0,true)?;let input=parent.directory.directory("tls-source",0,true)?;
    let archive=Archive::read(&input,installation,uid,value.material).map_err(|_|refused())?;
    if crate::sha256_hex(archive.ca())!=value.ca_sha256{return Err(refused());}
    let upstream=parent.directory.directory("tls-upstream",0,true)?;
    let upstreams=issuer::Upstreams::read(&upstream,installation).map_err(|_|refused())?;
    if upstreams.commitment()!=value.upstreams||issuer::context(archive.hosts(),&upstreams,installation,uid).map_err(|_|refused())?!=value.context{return Err(refused());}
    let generated=GeneratedSource{intent,complete,issuer,issuer_node:done.issuer,input_node:done.source,ca_sha256:value.ca_sha256,key_sha256:value.key_sha256};
    let managed=ManagedIssuer{generated,input,upstream,archive,upstreams,installation:installation.into(),uid};managed.check(parent)?;Ok(managed)
}
