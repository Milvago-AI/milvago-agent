//! A complete public deployment bundle, never a trust-installation receipt.
use super::*;
use crate::proxy::tls_material::profile::Bundle;
use serde::Serialize;
const INTENT:&str="tls-profile.intent.json";
const STAGE:&str=".proxy-trust.pending";
#[derive(Serialize)]
struct Intent{schema:u32,source:[u8;32],context:[u8;32],bundle:[u8;32]}
#[derive(Serialize)]
struct Complete{schema:u32,intent_sha256:String,bundle:[u8;32],node:crate::macos_file_identity::PersistentIdentity}
pub(super) fn publish(public:&RootDirectory,installation:&RootDirectory,source:[u8;32],context:[u8;32],prepare:impl FnOnce()->Result<Bundle>,mut guard:impl FnMut()->Result<()>)->Result<()>{
    guard()?;public.check()?;installation.check()?;
    if public.private||!installation.private||installation.has_entry(INTENT)?{return Err(refused());}
    for name in [STAGE,"proxy-trust"]{if public.has_entry(name)?{return Err(refused());}}
    guard()?;let bundle=prepare()?;guard()?;
    if bundle.context()!=context{return Err(refused());}
    let intent=installation.create(INTENT,&serde_json::to_vec(&Intent{schema:1,source,context,bundle:bundle.commitment()})?,0o600)?;
    intent.durable(installation)?;
    #[cfg(test)]
    fault(Fault::ProfileIntent)?;
    guard()?;let stage=tls::stage(public,STAGE,false)?;let mut entries=Vec::new();
    for(name,bytes)in bundle.files(){guard()?;entries.push(tls::write(&stage,name,bytes,false)?);}
    #[cfg(test)]
    fault(Fault::ProfileStaged)?;
    guard()?;intent.check(installation)?;stage.check()?;
    for entry in &entries{entry.check(0,0,0o644)?;}
    let node=crate::macos_file_identity::PersistentIdentity::of_file(&stage.file)?;
    let complete=stage.create("publication.json",&serde_json::to_vec(&Complete{schema:2,intent_sha256:crate::sha256_hex(intent.bytes()),bundle:bundle.commitment(),node})?,0o644)?;
    complete.durable(&stage)?;guard()?;
    #[cfg(test)]
    fault(Fault::ProfilePrepared)?;
    let mut closed=Ok(());for entry in entries{closed=closed.and(entry.close());}closed?;
    intent.check(installation)?;complete.check(&stage)?;stage.check()?;guard()?;
    for(name,expected)in bundle.files(){if stage.directory.read(name,expected.len(),false)?!=expected{return Err(refused());}}
    intent.check(installation)?;complete.check(&stage)?;stage.check()?;sync(&stage.file)?;sync(&public.file)?;
    tls::rename(public,STAGE,"proxy-trust",&stage.file,0,0,0o755)?;
    #[cfg(test)]
    fault(Fault::ProfilePublished)?;
    guard()?;tls::named(public,"proxy-trust",&stage.file,0,0,0o755)?;intent.check(installation)?;
    let a=stage.close();let b=intent.close();let c=complete.close();a.and(b).and(c)?;
    #[cfg(test)]
    fault(Fault::ProfileComplete)?;
    public.check()?;installation.check()?;guard()
}
