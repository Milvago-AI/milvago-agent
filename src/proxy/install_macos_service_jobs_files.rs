//! Fresh fixed two-job bundle. Interrupted output is preserved for explicit
//! reconciliation; a receipt never authorizes loading or executing its jobs.
use super::*;
use crate::proxy::service_jobs::{Bundle,Publication,NAME,RECEIPT};
use serde::Serialize;
const INTENT:&str="service-jobs.intent.json";
const STAGE:&str=".service-jobs.pending";
const NEXT:&str=".release-service-jobs.next";
const NEXT_INTENT:&str=".release-service-jobs-intent.next";
#[derive(Clone,Copy)]enum Destination{Initial,Release}
impl Destination{
    fn name(self)->&'static str{match self{Self::Initial=>NAME,Self::Release=>NEXT}}
    fn intent(self)->&'static str{match self{Self::Initial=>INTENT,Self::Release=>NEXT_INTENT}}
}
#[path="install_macos_release_jobs_files.rs"]
mod replacement;
pub(in crate::proxy::policy::installation) use replacement::{Replacement,Observed};
#[derive(Serialize)]
struct Intent{schema:u32,source:[u8;32],context:[u8;32],bundle:[u8;32]}
pub(in crate::proxy::policy::installation) struct Published{value:Publication,intent:Record,receipt:Record,stage:RootDirectory,name:&'static str}
impl Published{
    pub(in crate::proxy::policy::installation) fn value(&self)->&Publication{&self.value}
    pub(in crate::proxy::policy::installation) fn check(&self,installation:&RootDirectory)->Result<()>{self.intent.check_bytes(installation)?;self.receipt.check_bytes(&self.stage)}
    pub(in crate::proxy::policy::installation) fn close(self)->Result<()>{let a=self.intent.close();let b=self.receipt.close();let c=self.stage.close();a.and(b).and(c)}
    fn check_at(&self,public:&RootDirectory,installation:&RootDirectory,bundle:&Bundle)->Result<()>{
        self.check(installation)?;public.check()?;tls::named(public,self.name,&self.stage.file,0,0,0o755)?;
        let names=bundle.files().map(|(n,_)|n).chain(std::iter::once(RECEIPT)).collect::<Vec<_>>();super::service_layout::inventory(&self.stage.file,&names)?;
        if crate::proxy::service_jobs::verify_tree(self.stage.directory(),bundle)?!=self.value{return Err(refused());}Ok(())
    }
}
#[cfg(test)]
pub(in crate::proxy::policy::installation) fn publish(public:&RootDirectory,installation:&RootDirectory,source:[u8;32],bundle:&Bundle,guard:impl FnMut()->Result<()>)->Result<Published>{
    publish_leased(public, installation, source, bundle, guard, &|| Ok(()))
}
pub(in crate::proxy::policy::installation) fn publish_leased(public:&RootDirectory,installation:&RootDirectory,source:[u8;32],bundle:&Bundle,mut guard:impl FnMut()->Result<()>,lease:&impl Fn()->Result<()>)->Result<Published>{
    publish_into(public,installation,source,bundle,&mut guard,lease,Destination::Initial)
}
fn publish_into(public:&RootDirectory,installation:&RootDirectory,source:[u8;32],bundle:&Bundle,mut guard:impl FnMut()->Result<()>,lease:&impl Fn()->Result<()>,destination:Destination)->Result<Published>{
    guard()?;public.check()?;installation.check()?;
    if public.private||!installation.private||source==[0;32]||installation.has_entry(destination.intent())?{return Err(refused());}
    for name in [STAGE,destination.name()]{if public.has_entry(name)?{return Err(refused());}}
    guard()?;let intent=installation.create_leased(destination.intent(),&serde_json::to_vec(&Intent{schema:1,source,context:bundle.context(),bundle:bundle.commitment()})?,0o600,lease)?;
    intent.durable(installation)?;
    #[cfg(test)]fault(Fault::JobsIntent)?;
    guard()?;let mut stage=tls::stage_leased(public,STAGE,false,lease)?;let mut entries=Vec::new();
    for(name,bytes)in bundle.files(){guard()?;entries.push(tls::write_leased(&stage,name,bytes,false,lease)?);}
    #[cfg(test)]fault(Fault::JobsStaged)?;
    guard()?;intent.check(installation)?;stage.check()?;
    for entry in &entries{entry.check(0,0,0o644)?;}
    let node=stage.directory.persistent_identity()?;
    let publication=Publication{schema:2,intent_sha256:crate::sha256_hex(intent.bytes()),bundle:bundle.commitment(),node};
    let receipt=stage.create_leased(RECEIPT,&serde_json::to_vec(&publication)?,0o644,lease)?;
    receipt.durable(&stage)?;guard()?;
    #[cfg(test)]fault(Fault::JobsPrepared)?;
    let mut closed=Ok(());for entry in entries{closed=closed.and(entry.close());}closed?;
    intent.check(installation)?;receipt.check(&stage)?;stage.check()?;guard()?;
    crate::proxy::service_jobs::verify_files(stage.directory(),bundle)?;
    intent.check(installation)?;receipt.check(&stage)?;stage.check()?;sync(&stage.file)?;sync(&public.file)?;
    tls::rename_leased(public,STAGE,destination.name(),&stage.file,0,0,0o755,lease)?;stage.path=public.path.join(destination.name());
    #[cfg(test)]fault(Fault::JobsPublished)?;
    guard()?;tls::named(public,destination.name(),&stage.file,0,0,0o755)?;intent.check(installation)?;
    if crate::proxy::service_jobs::verify_tree(stage.directory(),bundle)?!=publication{return Err(refused());}
    receipt.check_bytes(&stage)?;
    #[cfg(test)]fault(Fault::JobsComplete)?;
    public.check()?;installation.check()?;guard()?;
    // The last observer may have changed otherwise readable Root metadata.
    // Apply the actual consumer's exact FD/ACL/content checks after it, and
    // bind this invocation's publication rather than accepting a replacement.
    if crate::proxy::service_jobs::verify_tree(stage.directory(),bundle)?!=publication{return Err(refused());}intent.check_bytes(installation)?;receipt.check_bytes(&stage)?;lease()?;Ok(Published{value:publication,intent,receipt,stage,name:destination.name()})
}
