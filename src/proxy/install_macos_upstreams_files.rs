//! One complete private directory becomes visible at a single exclusive rename.
use super::*;
use crate::proxy::tls_material::issuer::Upstreams;
use serde::Serialize;
const INTENT:&str="tls-upstream.intent.json";
const STAGE:&str=".tls-upstream.pending";
#[derive(Serialize)]
struct Intent{schema:u32,source:[u8;32],material:[u8;32]}
#[derive(Serialize)]
struct Complete{schema:u32,intent_sha256:String,source:[u8;32],material:[u8;32],node:crate::macos_file_identity::PersistentIdentity}
pub(in crate::proxy::policy::installation) struct Published<'a> {
    intent: Record,
    complete: Record,
    directory: RootDirectory,
    material: &'a Upstreams,
}
impl Published<'_> {
    pub(in crate::proxy::policy::installation) fn check(&self, root: &RootDirectory) -> Result<()> {
        self.intent.check_bytes(root)?;
        self.complete.check_bytes(&self.directory)?;
        if root.has_entry(STAGE)? { return Err(refused()); }
        tls::named(root, "tls-upstream", &self.directory.file, 0, 0, 0o700)?;
        for (name, expected) in self.material.files() {
            if self.directory.directory().read(&name, expected.len(), true)? != expected {
                return Err(refused());
            }
        }
        self.directory.check()
    }
    pub(in crate::proxy::policy::installation) fn witnesses(&self) -> [[u8; 32]; 2] {
        [&self.intent, &self.complete].map(Record::witness)
    }
    pub(in crate::proxy::policy::installation) fn close(self) -> Result<()> {
        let a = self.intent.close();
        let b = self.complete.close();
        let c = self.directory.close();
        a.and(b).and(c)
    }
}
pub(super) fn publish(public:&RootDirectory,installation:&RootDirectory,source:[u8;32],digest:&str,material:&Upstreams,guard:impl FnMut()->Result<()>)->Result<()>{
    publish_retained(public, installation, source, digest, material, guard, &|| Ok(()))?.close()
}
pub(in crate::proxy::policy::installation) fn publish_retained<'a>(public:&RootDirectory,installation:&RootDirectory,source:[u8;32],digest:&str,material:&'a Upstreams,mut guard:impl FnMut()->Result<()>,lease:&impl Fn()->Result<()>)->Result<Published<'a>>{
    guard()?;public.check()?;installation.check()?;
    if public.private||!installation.private{return Err(refused());}
    for name in [INTENT,STAGE,"tls-upstream","tls-issuer","tls-source",".tls-issuer.pending",".tls-source.pending",
        "tls-issuance.intent.json","tls-issuance.complete.json","tls-import.intent.json","tls-import.complete.json"]{
        if installation.has_entry(name)?{return Err(refused());}
    }
    for name in ["proxy-tls","proxy-tls-keys",".proxy-tls.pending",".proxy-tls-keys.pending"]{if public.has_entry(name)?{return Err(refused());}}
    guard()?;
    let intent=installation.create_leased(INTENT,&serde_json::to_vec(&Intent{schema:1,source,material:material.commitment()})?,0o600,lease)?;
    intent.durable(installation)?;
    #[cfg(test)]
    fault(Fault::UpstreamsIntent)?;
    guard()?;let mut stage=tls::stage_leased(installation,STAGE,true,lease)?;let mut entries=Vec::new();
    for(name,bytes)in material.files(){guard()?;entries.push(tls::write_leased(&stage,&name,bytes,true,lease)?);}
    #[cfg(test)]
    fault(Fault::UpstreamsStaged)?;
    guard()?;stage.check()?;intent.check(installation)?;
    for entry in &entries{entry.check(0,0,0o600)?;}
    let captured=Upstreams::read(stage.directory(),digest).map_err(|_|refused())?;
    if captured.commitment()!=material.commitment(){return Err(refused());}
    // Completion is durable inside the unpublished directory, before rename.
    // There is no interval where a partial final directory is consumable.
    let node=crate::macos_file_identity::PersistentIdentity::of_file(&stage.file)?;
    let complete=stage.create_leased("upstream-publication.json",&serde_json::to_vec(&Complete{schema:2,intent_sha256:crate::sha256_hex(intent.bytes()),source,
        material:material.commitment(),node})?,0o600,lease)?;
    complete.durable(&stage)?;guard()?;
    #[cfg(test)]
    fault(Fault::UpstreamsPrepared)?;
    let mut closed=Ok(());for entry in entries{closed=closed.and(entry.close());}closed?;
    intent.check(installation)?;complete.check(&stage)?;stage.check()?;guard()?;
    let captured=Upstreams::read(stage.directory(),digest).map_err(|_|refused())?;
    if captured.commitment()!=material.commitment(){return Err(refused());}
    intent.check(installation)?;complete.check(&stage)?;stage.check()?;
    sync(&stage.file)?;sync(&installation.file)?;
    tls::rename_leased(installation,STAGE,"tls-upstream",&stage.file,0,0,0o700,lease)?;
    stage.path = installation.path.join("tls-upstream");
    #[cfg(test)]
    fault(Fault::UpstreamsPublished)?;
    guard()?;
    #[cfg(test)]
    fault(Fault::UpstreamsComplete)?;
    guard()?;
    let published = Published { intent, complete, directory: stage, material };
    public.check()?;
    published.check(installation)?;
    lease()?;
    Ok(published)
}
