//! Receive a closed candidate stream into the fixed private incoming tree.
//! Only native observations, not the transport hashes, admit its receipt.
use super::*;
#[cfg_attr(target_os = "macos", allow(unused_imports))]
use files::release_store::{Layout,Parts,Tree,WitnessFormat};
use release_packet::{Packet,Reader};
use release_staging::Observation;
use release_transition::{Admission,Artifacts};
use milvago_macos_artifact_identity as native;
use serde::{Deserialize,Serialize};
const RECEIPT:&str="release-transition.imported.json";
#[derive(Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
struct Receipt{schema:u32,operation:uuid::Uuid,admission:[u8;32],tree:[u8;32],parts:[u8;32]}
pub(super) fn historical(record: &Record, operation: uuid::Uuid, admission: [u8; 32]) -> Result<(WitnessFormat, [u8; 32], [u8; 32])> {
    let value: Receipt = release_transition::canonical(record)?;
    let format = WitnessFormat::from_schema(value.schema)?;
    if value.operation != operation || value.admission != admission { return Err(refused()); }
    Ok((format, value.tree, value.parts))
}

fn expected(source:&Source,admission:&Admission,tree:&Tree<'_>,format:WitnessFormat)->Result<Receipt>{
    Ok(Receipt{schema:format as u32,operation:admission.operation(source)?,admission:admission.witness(source)?,tree:tree.receipt_witness(format)?,
        parts:super::super::digest(b"milvago.macos.release-parts.v1",&[&serde_json::to_vec(&tree.parts().to_vec())?])})
}
pub(super) struct Imported{record:Record, pub(super) format:WitnessFormat}
impl Imported{
    pub(super) fn open(source:&Source,admission:&Admission,tree:&Tree<'_>)->Result<Self>{
        let record=source.installation.record_exact(RECEIPT,4096,0o600)?;
        let receipt: Receipt = release_transition::canonical(&record)?;
        let value=Self{record,format:WitnessFormat::from_schema(receipt.schema)?};value.check(source,admission,tree)?;Ok(value)
    }
    pub(super) fn check(&self,source:&Source,admission:&Admission,tree:&Tree<'_>)->Result<()>{
        self.record.check_bytes(&source.installation)?;let value:Receipt=serde_json::from_slice(self.record.bytes())?;
        if serde_json::to_vec(&value)?!=self.record.bytes()||value!=expected(source,admission,tree,self.format)?{return Err(refused());}Ok(())
    }
    pub(super) fn durable(&self,source:&Source,admission:&Admission,tree:&Tree<'_>,lease:&impl Fn()->Result<()>)->Result<()>{
        lease()?;self.check(source,admission,tree)?;lease()?;self.record.durable(&source.installation)?;lease()?;self.check(source,admission,tree)?;lease()
    }
    pub(super) fn witness(&self)->[u8;32]{self.record.witness()}
    pub(super) fn close(self)->Result<()>{self.record.close()}
}
fn create(source:&Source,admission:&Admission,tree:&Tree<'_>,format:WitnessFormat,lease:&impl Fn()->Result<()>)->Result<Imported>{
    let value=expected(source,admission,tree,format)?;
    let record=source.installation.create_leased(RECEIPT,&serde_json::to_vec(&value)?,0o600,lease)?;
    let value=Imported{record,format};value.durable(source,admission,tree,lease)?;Ok(value)
}
#[cfg(test)]pub(super) fn fixture_import(source:&Source,admission:&Admission,parts:Parts)->Result<()>{
    let tree=Tree::incoming(&source.installation,admission.operation(source)?,Layout::new(&admission.artifacts(source)?,parts)?,&||Ok(()))?;
    let record=create(source,admission,&tree,WitnessFormat::for_writer(source.runtime_binding.version()),&||Ok(()))?;record.close()?;tree.close()
}
#[cfg(test)]
pub(super) fn fixture_legacy_import(source: &Source, admission: &Admission, tree: &Tree<'_>) -> Result<()> {
    create(source, admission, tree, WitnessFormat::Legacy, &|| Ok(()))?.close()
}
pub(super) fn perform<R:Reader,O:Observation>(source:Source,reader:R,observe:impl Fn()->Result<(Account,String)>,
    inspect_old:impl Fn(&native::ExpectedInstalledBinary)->Result<()>,factory:impl FnMut(&Artifacts,&native::ReleaseLocation)->Result<O>)->Result<()>{
    let observation=ObservationBudget::capture(&source)?;perform_retained(source,reader,observe,inspect_old,factory,observation)
}
fn perform_retained<R:Reader,O:Observation>(source:Source,reader:R,observe:impl Fn()->Result<(Account,String)>,
    inspect_old:impl Fn(&native::ExpectedInstalledBinary)->Result<()>,factory:impl FnMut(&Artifacts,&native::ReleaseLocation)->Result<O>,observation:ObservationBudget)->Result<()>{
    observation.check()?;let time=source.operation();
    let utc=milvago_browser_agent::Timestamp::now();let monotonic=Instant::now();let admission=Admission::open(&source)?;let publication=admission.publication_budget_at(utc, monotonic, time)?;
    let result=import_admitted(&source,&admission,reader,observe,inspect_old,factory,observation,publication);
    let a=admission.close();let b=source.finish();result.and(a).and(b).and(time.check()).and(observation.check()).and(publication.check())
}

pub(super) fn import_admitted<R:Reader,O:Observation>(source:&Source,admission:&Admission,reader:R,
    observe:impl Fn()->Result<(Account,String)>,inspect_old:impl Fn(&native::ExpectedInstalledBinary)->Result<()>,
    mut factory:impl FnMut(&Artifacts,&native::ReleaseLocation)->Result<O>,observation:ObservationBudget,
    publication:runtime::PublicationBudget)->Result<()>{
    let time=source.operation();
    let result=(||->Result<()>{
        let [old_expected,_]=source.runtime_binding.installed_binaries()?;let old=service_artifacts::HeldAgent::open(source.public.directory(),old_expected,source.operation())?;
        let lease=||->Result<()>{time.check()?;observation.check()?;publication.check()};
        let guard=||->Result<()>{lease()?;source.check()?;admission.check(source)?;old.revalidate(source.public.directory(),&inspect_old)?;
            if observe()? !=(source.account,source.machine.clone()){return Err(refused());}old.check(source.public.directory())?;source.check()?;admission.check(source)?;lease()};
        let mut packet:Option<Packet<R>>=None;let mut tree:Option<Tree<'_>>=None;let mut observed:Option<O>=None;let mut imported:Option<Imported>=None;
        let operation=(||->Result<()>{
            guard()?;admission.durable(source,&guard)?;guard()?;let expected=admission.artifacts(source)?;let operation=admission.operation(source)?;
            packet=Some(Packet::open(reader,operation,&lease)?);let input=packet.as_mut().ok_or_else(refused)?;let parts=input.parts();let layout=Layout::new(&expected,parts)?;
            let mut limit=libc::rlimit{rlim_cur:0,rlim_max:0};if unsafe{libc::getrlimit(libc::RLIMIT_FSIZE,&mut limit)}!=0||parts.iter().any(|p|p.bytes>limit.rlim_cur){return Err(refused());}
            let retry=source.installation.has_entry(RECEIPT)?;
            if retry{
                tree=Some(Tree::incoming(&source.installation,operation,layout,&lease)?);let held=tree.as_ref().ok_or_else(refused)?;
                imported=Some(Imported::open(source,admission,held)?);guard()?;held.check()?;
                input.verify_payload(&lease)?;imported.as_ref().ok_or_else(refused)?.check(source,admission,held)?;
            }else{tree=Some(Tree::receive(&source.installation,operation,layout,input,&lease)?);}
            let held=tree.as_ref().ok_or_else(refused)?;guard()?;held.check()?;
            observed=Some(factory(&expected,&expected.source)?);guard()?;held.check()?;let native=observed.as_mut().ok_or_else(refused)?;
            if native.parts()!=parts{return Err(refused());}native.check()?;lease()?;native.revalidate()?;lease()?;held.revalidate(&lease)?;native.check()?;
            guard()?;held.check()?;native.check()?;if native.parts()!=parts{return Err(refused());}
            if !retry{imported=Some(create(source,admission,held,WitnessFormat::for_writer(source.runtime_binding.version()),&lease)?);}
            let imported=imported.as_ref().ok_or_else(refused)?;imported.durable(source,admission,held,&lease)?;
            #[cfg(test)]files::fault(files::Fault::ReleaseImportedReceipt)?;
            guard()?;held.check()?;native.check()?;imported.check(source,admission,held)?;
            lease()?;native.revalidate()?;lease()?;held.revalidate(&lease)?;native.check()?;guard()?;
            held.check()?;native.check()?;if native.parts()!=parts{return Err(refused());}imported.check(source,admission,held)?;lease()
        })();
        let a=packet.map(Packet::close).transpose().map(|_|());let b=observed.map(Observation::close).transpose().map(|_|());
        let c=imported.map(Imported::close).transpose().map(|_|());let d=tree.map(Tree::close).transpose().map(|_|());
        let checked=old.check(source.public.directory()).and(source.check()).and(admission.check(source)).and(lease());let closed=old.close();
        operation.and(a).and(b).and(c).and(d).and(checked).and(closed).and(lease())
    })();
    result.and(time.check()).and(observation.check()).and(publication.check())

}
#[cfg(target_os="macos")]
pub(super) fn installed()->Result<()>{
    let budget=BootstrapBudget::capture(std::time::Duration::from_secs(30))?;
    if unsafe{libc::getuid()}!=0||unsafe{libc::geteuid()}!=0{return Err(refused());}
    let path=std::path::Path::new("/Library/Application Support/Milvago").join(crate::extension_update::EDITION);
    let public=RootDirectory::open(&path,false)?;let uid=crate::proxy::runtime::read_client(public.directory())?.service_uid();
    let observe=||->Result<(Account,String)>{budget.check()?;let value=(Account::installed(uid)?,format!("macos|{}",crate::macos::platform_uuid().ok_or_else(refused)?));budget.check()?;Ok(value)};
    let(account,machine)=observe()?;let identity=Identity::load_inner(public,RootDirectory::open(&path.join("installation"),true)?,RootDirectory::open(&path.join("installation/registration"),true)?,account,machine,None,Some(budget))?;
    let source=Source::from_identity(identity)?;let observation=ObservationBudget::capture(&source)?;
    let reader=release_packet::Fd::new(libc::STDIN_FILENO,budget.deadline)?;
    perform_retained(source,reader,observe,service_artifacts::native,release_staging::Native::open,observation)
}
