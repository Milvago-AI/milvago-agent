//! Root-private issuer and import-source publication, without trust changes.
use super::*;
use crate::proxy::tls_material::issuer::Prepared;
use serde::{Serialize,Deserialize};
const INTENT:&str="tls-issuance.intent.json";
const COMPLETE:&str="tls-issuance.complete.json";
#[path="install_macos_tls_archive.rs"]
mod archive;
pub(in crate::proxy::policy::installation) use archive::ManagedIssuer;
pub(super) fn managed(parent:&RootDirectory,installation:&str,source:[u8;32],uid:u32,gid:u32)->Result<ManagedIssuer>{archive::load(parent,installation,source,uid,gid)}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Intent{schema:u32,source:[u8;32],context:[u8;32],scope:[u8;32],upstreams:[u8;32],material:[u8;32],ca_sha256:String,key_sha256:String,uid:u32,gid:u32}
type Node=crate::macos_file_identity::PersistentIdentity;
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Complete{schema:u32,intent_sha256:String,issuer:Node,source:Node}
#[cfg(test)]
pub(in crate::proxy::policy::installation) fn canonical_intent_for_test(value:serde_json::Value)->Result<Vec<u8>>{Ok(serde_json::to_vec(&serde_json::from_value::<Intent>(value)?)?)}
#[cfg(test)]
pub(in crate::proxy::policy::installation) fn canonical_complete_for_test(value:serde_json::Value)->Result<Vec<u8>>{Ok(serde_json::to_vec(&serde_json::from_value::<Complete>(value)?)?)}
/// Point-in-time source consistency, not an execution or signing capability.
pub(in crate::proxy::policy::installation) struct GeneratedSource{intent:Record,complete:Record,issuer:Directory,issuer_node:Node,input_node:Node,ca_sha256:String,key_sha256:String}
impl GeneratedSource{
    pub(in crate::proxy::policy::installation) fn check(&self,parent:&RootDirectory,input:&Directory)->Result<()>{
        if !parent.private{return Err(refused());}
        self.intent.check(parent)?;self.complete.check(parent)?;
        for name in [".tls-issuer.pending",".tls-source.pending"]{if parent.has_entry(name)?{return Err(refused());}}
        let ids=|directory:&Directory|->Result<Node>{Ok(directory.persistent_identity()?)};
        if ids(input)?!=self.input_node||ids(&self.issuer)?!=self.issuer_node{return Err(refused());}
        for(name,expected)in [("tls-issuer",&self.issuer_node),("tls-source",&self.input_node)]{
            let named=parent.directory.directory(name,0,true)?;let result=ids(&named)?==*expected;named.close()?;if !result{return Err(refused());}
        }
        let ca=self.issuer.read("local-ca.der",16*1024,true)?;
        let key=Zeroizing::new(self.issuer.read("issuer-ca.pk8",16*1024,true)?);
        if crate::sha256_hex(&ca)!=self.ca_sha256||crate::sha256_hex(&key)!=self.key_sha256{return Err(refused());}
        self.intent.check(parent)?;self.complete.check(parent)
    }
    pub(in crate::proxy::policy::installation) fn close(self)->Result<()>{let a=self.intent.close();let b=self.complete.close();let c=self.issuer.close().map_err(Into::into);a.and(b).and(c)}
}
pub(super) fn generated(parent:&RootDirectory,input:&Directory,material:&crate::proxy::tls_material::VerifiedImport,source:[u8;32],uid:u32,gid:u32)->Result<Option<GeneratedSource>>{
    parent.check()?;if !parent.private{return Err(refused());}let mut managed=false;
    for name in [INTENT,COMPLETE,"tls-issuer",".tls-issuer.pending",".tls-source.pending"]{managed|=parent.has_entry(name)?;}
    if !managed{return Ok(None);}
    for name in [INTENT,COMPLETE,"tls-issuer","tls-source"]{if !parent.has_entry(name)?{return Err(refused());}}
    let intent=parent.record(INTENT,LIMIT,true)?;let complete=parent.record(COMPLETE,LIMIT,true)?;
    for record in [&intent,&complete]{if record.metadata.mode()&0o7777!=0o600||record.metadata.gid()!=0{return Err(refused());}}
    let value:Intent=serde_json::from_slice(intent.bytes())?;let done:Complete=serde_json::from_slice(complete.bytes())?;
    if value.schema!=1||done.schema!=2||serde_json::to_vec(&value)?!=intent.bytes()||serde_json::to_vec(&done)?!=complete.bytes()
        ||value.source!=source||value.uid!=uid||value.gid!=gid||value.material!=material.commitment()||done.intent_sha256!=crate::sha256_hex(intent.bytes()){
        return Err(refused());
    }
    let material_ca=material.public_files().find(|(name,_)|*name=="local-ca.der").ok_or_else(refused)?.1;
    if crate::sha256_hex(material_ca)!=value.ca_sha256{return Err(refused());}
    let issuer=parent.directory.directory("tls-issuer",0,true)?;
    let checked=GeneratedSource{intent,complete,issuer,issuer_node:done.issuer,input_node:done.source,ca_sha256:value.ca_sha256,key_sha256:value.key_sha256};
    checked.check(parent,input)?;Ok(Some(checked))
}
pub(super) fn publish(public:&RootDirectory,installation:&RootDirectory,source:[u8;32],context:[u8;32],scope:[u8;32],upstreams:[u8;32],uid:u32,gid:u32,
    prepare:impl FnOnce()->Result<Prepared>,guard:impl FnMut()->Result<()>)->Result<()>{
    publish_retained(public, installation, source, context, scope, upstreams, uid, gid, prepare, guard, &|| Ok(()))?.close()
}

pub(in crate::proxy::policy::installation) struct Issued {
    intent: Record,
    complete: Record,
    issuer: RootDirectory,
    input: RootDirectory,
    material: Prepared,
}
impl Issued {
    pub(in crate::proxy::policy::installation) fn material(&self) -> &crate::proxy::tls_material::VerifiedImport {
        self.material.material()
    }
    pub(in crate::proxy::policy::installation) fn check(&self, root: &RootDirectory) -> Result<()> {
        self.intent.check_bytes(root)?;
        self.complete.check_bytes(root)?;
        for name in [".tls-issuer.pending", ".tls-source.pending"] {
            if root.has_entry(name)? { return Err(refused()); }
        }
        tls::named(root, "tls-issuer", &self.issuer.file, 0, 0, 0o700)?;
        tls::named(root, "tls-source", &self.input.file, 0, 0, 0o700)?;
        check_material(&self.issuer, &self.input, &self.material)
    }
    pub(in crate::proxy::policy::installation) fn witnesses(&self) -> [[u8; 32]; 2] {
        [&self.intent, &self.complete].map(Record::witness)
    }
    pub(in crate::proxy::policy::installation) fn close(self) -> Result<()> {
        let a = self.intent.close();
        let b = self.complete.close();
        let c = self.issuer.close();
        let d = self.input.close();
        a.and(b).and(c).and(d)
    }
}

fn check_material(issuer: &RootDirectory, input: &RootDirectory, material: &Prepared) -> Result<()> {
    for (name, expected) in [("local-ca.der", material.ca()), ("issuer-ca.pk8", material.ca_private())] {
        let actual = Zeroizing::new(issuer.directory.read(name, expected.len(), true)?);
        if actual.as_slice() != expected { return Err(refused()); }
    }
    for (name, expected) in material.material().public_files().chain(material.material().private_files()) {
        let actual = Zeroizing::new(input.directory.read(name, expected.len(), true)?);
        if actual.as_slice() != expected { return Err(refused()); }
    }
    issuer.check()?;
    input.check()
}

pub(in crate::proxy::policy::installation) fn publish_retained(public:&RootDirectory,installation:&RootDirectory,source:[u8;32],context:[u8;32],scope:[u8;32],upstreams:[u8;32],uid:u32,gid:u32,
    prepare:impl FnOnce()->Result<Prepared>,mut guard:impl FnMut()->Result<()>,lease:&impl Fn()->Result<()>)->Result<Issued>{
    guard()?;public.check()?;installation.check()?;
    if public.private||!installation.private||uid==0||gid==0||uid>i32::MAX as u32||gid>i32::MAX as u32{return Err(refused());}
    for name in [INTENT,COMPLETE,"tls-import.intent.json","tls-import.complete.json","tls-issuer","tls-source",".tls-issuer.pending",".tls-source.pending"]{
        if installation.has_entry(name)?{return Err(refused());}
    }
    for name in ["proxy-tls","proxy-tls-keys",".proxy-tls.pending",".proxy-tls-keys.pending"]{if public.has_entry(name)?{return Err(refused());}}
    // RNG never runs on a replay. The exact generated bytes pass the real
    // importer before the first durable file or key is persisted.
    guard()?;let prepared=prepare()?;guard()?;
    if prepared.context()!=context{return Err(refused());}
    let intent=installation.create_leased(INTENT,&serde_json::to_vec(&Intent{schema:1,source,context,scope,upstreams,material:prepared.material().commitment(),
        ca_sha256:crate::sha256_hex(prepared.ca()),key_sha256:crate::sha256_hex(prepared.ca_private()),uid,gid})?,0o600,lease)?;
    intent.durable(installation)?;
    #[cfg(test)]
    fault(Fault::TlsIssueIntent)?;
    guard()?;let mut issuer=tls::stage_leased(installation,".tls-issuer.pending",true,lease)?;
    let mut input=tls::stage_leased(installation,".tls-source.pending",true,lease)?;let mut entries=Vec::new();
    entries.push(tls::write_leased(&issuer,"issuer-ca.pk8",prepared.ca_private(),true,lease)?);guard()?;
    entries.push(tls::write_leased(&issuer,"local-ca.der",prepared.ca(),true,lease)?);
    #[cfg(test)]
    fault(Fault::TlsIssueIssuer)?;
    for(name,bytes)in prepared.material().public_files().chain(prepared.material().private_files()){
        guard()?;entries.push(tls::write_leased(&input,name,bytes,true,lease)?);
    }
    #[cfg(test)]
    fault(Fault::TlsIssueSource)?;
    guard()?;issuer.check()?;input.check()?;intent.check(installation)?;
    let mut closed=Ok(());for entry in entries{entry.check(0,0,0o600)?;closed=closed.and(entry.close());}closed?;
    sync(&issuer.file)?;sync(&input.file)?;sync(&installation.file)?;guard()?;
    intent.check_bytes(installation)?;
    check_material(&issuer, &input, &prepared)?;
    tls::rename_leased(installation,".tls-issuer.pending","tls-issuer",&issuer.file,0,0,0o700,lease)?;
    issuer.path = installation.path.join("tls-issuer");
    #[cfg(test)]
    fault(Fault::TlsIssueIssuerPublished)?;
    guard()?;input.check()?;intent.check(installation)?;
    issuer.check()?;
    check_material(&issuer, &input, &prepared)?;
    tls::rename_leased(installation,".tls-source.pending","tls-source",&input.file,0,0,0o700,lease)?;
    input.path = installation.path.join("tls-source");
    #[cfg(test)]
    fault(Fault::TlsIssueSourcePublished)?;
    guard()?;tls::named(installation,"tls-issuer",&issuer.file,0,0,0o700)?;tls::named(installation,"tls-source",&input.file,0,0,0o700)?;
    let node=|file:&File|->Result<Node>{Ok(Node::of_file(file)?)};
    intent.check_bytes(installation)?;
    check_material(&issuer, &input, &prepared)?;
    let complete=installation.create_leased(COMPLETE,&serde_json::to_vec(&Complete{schema:2,intent_sha256:crate::sha256_hex(intent.bytes()),issuer:node(&issuer.file)?,source:node(&input.file)?})?,0o600,lease)?;
    complete.durable(installation)?;guard()?;
    #[cfg(test)]
    fault(Fault::TlsIssueComplete)?;
    guard()?;
    let issued = Issued { intent, complete, issuer, input, material: prepared };
    public.check()?;
    issued.check(installation)?;
    lease()?;
    Ok(issued)
}
