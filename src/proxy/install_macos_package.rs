//! Deliver a retained first-install package after bootstrap and before finalization.
//! Package bytes confer no authority: the enrolled release and native readers do.
use super::super::{Source,Account,ComponentBudget,Instant,binary_source,service_artifacts,files,refused};
use super::{RootDirectory,Record};
use crate::{Result,protected_unix};
use std::fs::File;
use files::release_store::{Part, Parts};
use super::super::release_staging::Observation;
use milvago_macos_artifact_identity as native;
use serde::{Deserialize, Serialize};
use std::os::unix::fs::MetadataExt;
#[path="install_macos_package_tree.rs"]
pub(in crate::proxy::policy::installation) mod tree;
const INTENT:&str="package-source.intent.json";
const COMPLETE:&str="package-source.complete.json";

pub(in crate::proxy::policy::installation) struct Expected {
    binaries:[native::ExpectedInstalledBinary;2], review:native::ExpectedInstalledReview,
    application:native::ExpectedInstalledApplication,
}
impl Expected {
    pub(in crate::proxy::policy::installation) fn new(source:&Source)->Result<Self> {
        Ok(Self { binaries:source.runtime_binding.installed_binaries()?,review:source.runtime_binding.installed_review()?,
            application:source.runtime_binding.installed_application()? })
    }
}
fn helper_name()->&'static str { if crate::extension_update::EDITION=="community" { "milvago-browser-agent" } else { "milvago-commercial-bridge" } }
pub(in crate::proxy::policy::installation) struct Package { outer:RootDirectory,payload:RootDirectory,helper:File,helper_metadata:std::fs::Metadata,helper_node:crate::macos_file_identity::PersistentIdentity }
impl Package {
    #[cfg(target_os="macos")]
    pub(in crate::proxy::policy::installation) fn installed()->Result<Self> {
        Self::installed_version(env!("CARGO_PKG_VERSION"))
    }
    #[cfg(target_os="macos")]
    pub(in crate::proxy::policy::installation) fn installed_version(version:&str)->Result<Self> {
        let path=Self::installed_directory(version)?;
        Self::open(RootDirectory::open(&path,true)?,RootDirectory::open(&path.join("Payload"),true)?)
    }
    #[cfg(target_os="macos")]
    pub(in crate::proxy::policy::installation) fn running_from_package()->Result<bool> {
        let named=Self::installed_directory(env!("CARGO_PKG_VERSION"))?.join(helper_name());
        Ok(std::env::current_exe()? == named)
    }
    #[cfg(target_os="macos")]
    fn installed_directory(version:&str)->Result<std::path::PathBuf> {
        super::campaign_deposit::version(version)?;
        let target=if cfg!(target_arch="aarch64") { "aarch64-apple-darwin" }
            else if cfg!(target_arch="x86_64") { "x86_64-apple-darwin" } else { return Err(refused()); };
        Ok(std::path::Path::new("/Library/Application Support/Milvago Installer")
            .join(crate::extension_update::EDITION).join(version).join(target))
    }
    pub(in crate::proxy::policy::installation) fn open(outer:RootDirectory,payload:RootDirectory)->Result<Self> {
        let helper=files::release_store::open(&outer.file,helper_name(),false)?;
        let helper_metadata=protected_unix::acl_metadata(&helper)?;
        let helper_node=crate::macos_file_identity::PersistentIdentity::of_file(&helper)?;
        let value=Self { outer,payload,helper,helper_metadata,helper_node }; value.check()?; Ok(value)
    }
    fn check(&self)->Result<()> {
        self.outer.check()?;self.payload.check()?;
        files::release_store::object(&self.outer.file,true)?;files::release_store::object(&self.payload.file,true)?;
        files::release_store::named(&self.outer.file,"Payload",&self.payload.file,true)?;
        files::service_layout::inventory(&self.outer.file,&[helper_name(),"Payload"])?;
        let current=protected_unix::acl_metadata(&self.helper)?;
        if !current.is_file() || current.uid()!=0 || current.gid()!=0 || current.nlink()!=1 || current.mode()&0o7777!=0o755
            || !(33..=128*1024*1024).contains(&current.len()) || files::identity(&current)!=files::identity(&self.helper_metadata) { return Err(refused()); }
        let named=files::release_store::open(&self.outer.file,helper_name(),false)?;
        let result=if files::identity(&protected_unix::acl_metadata(&named)?)==files::identity(&current) { Ok(()) } else { Err(refused()) };
        result.and(files::close(named))
    }
    pub(in crate::proxy::policy::installation) fn successor_input(
        &self, artifacts:&super::super::release_transition::Artifacts, budget:super::super::BootstrapBudget,
        operation:uuid::Uuid, lease:&impl Fn()->Result<()>,
    )->Result<tree::PayloadReader<'_>> {
        self.check()?; lease()?;
        service_artifacts::hash(&self.helper,&artifacts.binaries[0],budget)?;
        let expected=Expected { binaries:artifacts.binaries.clone(),review:artifacts.review.clone(),application:artifacts.application.clone() };
        let input=tree::Tree::open(&self.payload,tree::Layout::new(&expected)?,true,lease)?;
        self.check()?; lease()?;
        tree::PayloadReader::new(self,input,operation)
    }
    #[cfg(target_os="macos")]
    pub(in crate::proxy::policy::installation) fn check_running_helper(&self)->Result<()> {
        self.check()?;
        let path=std::env::current_exe()?;
        if path != self.outer.path.join(helper_name()) { return Err(refused()); }
        let current=protected_unix::verify(&path,protected_unix::Leaf::Executable)?;
        let same=files::identity(&protected_unix::acl_metadata(&current)?)==files::identity(&self.helper_metadata);
        files::close(current)?;
        if !same {return Err(refused());}
        self.check()
    }
    #[cfg(target_os="macos")]
    pub(in crate::proxy::policy::installation) fn check_helper_hash(&self,expected:&native::ExpectedInstalledBinary,
        budget:super::super::BootstrapBudget)->Result<()> {
        self.check_running_helper()?;
        service_artifacts::hash(&self.helper,expected,budget)?;
        self.check_running_helper()
    }
    #[cfg(test)]
    pub(in crate::proxy::policy::installation) fn fixture_parts(&self,source:&Source)->Result<Parts> {
        let input=tree::Tree::open(&self.payload,tree::Layout::new(&Expected::new(source)?)?,true,&||Ok(()))?;
        let parts=input.parts();input.close()?;Ok(parts)
    }
    pub(in crate::proxy::policy::installation) fn close(self)->Result<()> {
        let a=files::close(self.helper);let b=self.payload.close();let c=self.outer.close();a.and(b).and(c)
    }
}

struct Native { binaries:[native::ExpectedInstalledBinary;2],review:native::ReviewSourceObservation,application:native::ApplicationSourceObservation }
impl Native {
    fn open(expected:&Expected)->Result<Self> {
        let review=native::inspect_review_source(&expected.review).map_err(|_|refused())?;
        if !review.matches(&expected.review) { let _=review.close();return Err(refused()); }
        let application=match native::inspect_application_source(&expected.application) { Ok(v)=>v,Err(_)=>{let _=review.close();return Err(refused());} };
        if !application.matches(&expected.application) { let _=application.close();let _=review.close();return Err(refused()); }
        let mut value=Self { binaries:expected.binaries.clone(),review,application };value.revalidate()?;Ok(value)
    }
}
impl Observation for Native {
    fn parts(&self)->Parts { std::array::from_fn(|i| {
        if i<2 { Part { bytes:self.binaries[i].bytes(),sha256:*self.binaries[i].sha256() } }
        else if i<7 { let p=&self.review.parts()[i-2];Part { bytes:p.bytes(),sha256:*p.sha256() } }
        else { let p=&self.application.parts()[i-7];Part { bytes:p.bytes(),sha256:*p.sha256() } }
    }) }
    fn check(&self)->Result<()> { self.review.check().map_err(|_|refused())?;self.application.check().map_err(|_|refused()) }
    fn revalidate(&mut self)->Result<()> {
        self.check()?;for expected in &self.binaries { binary_source::native(expected)?;self.check()?; }
        self.review.revalidate().map_err(|_|refused())?;self.application.revalidate().map_err(|_|refused())?;self.check()
    }
    fn close(self)->Result<()> { let a=self.application.close().map_err(|_|refused());let b=self.review.close().map_err(|_|refused());a.and(b) }
}
#[derive(Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
struct Intent { schema:u32,source:[u8;32],package:[u8;32],helper:[u8;32],parts:[u8;32] }
#[derive(Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
struct Completion { schema:u32,intent:[u8;32],output:[u8;32] }
fn canonical<T:serde::de::DeserializeOwned+Serialize>(record:&Record,source:&Source)->Result<T> {
    record.check_bytes(&source.installation)?;let value:T=serde_json::from_slice(record.bytes())?;
    if serde_json::to_vec(&value)?!=record.bytes() { return Err(refused()); } Ok(value)
}
fn context(source:&Source)->[u8;32] {
    crate::proxy::policy::digest(b"milvago.macos.package-source.v1",&[&source.runtime_binding.release_commitment(),
        source.runtime_record.bytes(),source.provision_record.bytes(),source.state_record.bytes(),
        source.account.user_record.as_bytes(),source.account.group_record.as_bytes(),source.machine.as_bytes()])
}
fn check_records(source:&Source,intent:&Record,complete:&Record,expected:&Intent,output:[u8;32])->Result<()> {
    if canonical::<Intent>(intent,source)?!=*expected || canonical::<Completion>(complete,source)?!=(Completion { schema:2,intent:intent.witness(),output }) { return Err(refused()); } Ok(())
}
#[derive(Clone,Copy)]
pub(in crate::proxy::policy::installation) struct Budget { started:super::super::BootstrapBudget,component:ComponentBudget }
impl Budget {
    pub(in crate::proxy::policy::installation) fn check(&self)->Result<()> {
        self.started.check()?;
        self.component.check()
    }
}
pub(in crate::proxy::policy::installation) fn installed<T>(source:&Source,package:&Package,observe:&mut dyn FnMut()->Result<(Account,String)>,finish:impl FnOnce(&mut dyn FnMut()->Result<(Account,String)>)->Result<T>)->Result<(T,Budget)> {
    with_delivery(source,package,observe,Native::open,finish)
}
pub(in crate::proxy::policy::installation) fn with_delivery<T,O:Observation>(source:&Source,package:&Package,observe:&mut dyn FnMut()->Result<(Account,String)>,native:impl FnOnce(&Expected)->Result<O>,finish:impl FnOnce(&mut dyn FnMut()->Result<(Account,String)>)->Result<T>)->Result<(T,Budget)> {
    let budget=Budget { started:source.operation(),component:ComponentBudget::capture(source)? };
    let lease=||->Result<()> { budget.check() };
    let local=||->Result<()> { lease()?;source.check()?;package.check()?;lease() };
    local()?;if observe()? !=(source.account,source.machine.clone()) { return Err(refused()); }local()?;
    let expected=Expected::new(source)?;
    service_artifacts::hash(&package.helper,&expected.binaries[0],source.operation())?;
    let input=tree::Tree::open(&package.payload,tree::Layout::new(&expected)?,true,&lease)?;
    let parts=input.parts();let mut size=libc::rlimit { rlim_cur:0,rlim_max:0 };
    if unsafe { libc::getrlimit(libc::RLIMIT_FSIZE,&mut size) }!=0 || parts.iter().any(|p|p.bytes>size.rlim_cur) { return Err(refused()); }
    let expected_intent=Intent { schema:2,source:context(source),package:input.witness()?,
        helper:crate::proxy::policy::digest(b"milvago.macos.package-helper.v2",&[&serde_json::to_vec(&package.helper_node)?]),
        parts:crate::proxy::policy::digest(b"milvago.macos.package-parts.v1",&[&serde_json::to_vec(&parts.to_vec())?]) };
    let has_intent=source.installation.has_entry(INTENT)?;let has_complete=source.installation.has_entry(COMPLETE)?;
    if has_intent!=has_complete { return Err(refused()); }
    if !has_intent { for name in ["binary-source","review-source","application-source"] { if source.installation.has_entry(name)? { return Err(refused()); } } }
    let intent=if has_intent { source.installation.record_exact(INTENT,4096,0o600)? }
        else { local()?;input.check()?;source.installation.create_leased(INTENT,&serde_json::to_vec(&expected_intent)?,0o600,&lease)? };
    if canonical::<Intent>(&intent,source)?!=expected_intent { return Err(refused()); }
    let output=if has_complete { tree::Tree::open(&source.installation,tree::Layout::new(&expected)?,false,&lease)? }
        else { input.copy_to(&source.installation,&lease)? };
    if output.parts()!=parts { return Err(refused()); }
    // This frame contains immutable captured identities and parts. Each guard
    // below still checks all live/named nodes before using the captured frame.
    let output_witness=output.witness()?;
    let mut complete=if has_complete { Some(source.installation.record_exact(COMPLETE,4096,0o600)?) } else { None };
    if let Some(record)=&complete { check_records(source,&intent,record,&expected_intent,output_witness)?; }
    local()?;input.check()?;output.check()?;
    let mut observed=native(&expected)?;
    let result=(||->Result<T> {
        local()?;input.check()?;output.check()?;observed.check()?;
        if observed.parts()!=parts { return Err(refused()); }
        lease()?;observed.revalidate()?;local()?;input.revalidate(&lease)?;output.revalidate(&lease)?;
        if complete.is_none() {
            let value=Completion { schema:2,intent:intent.witness(),output:output_witness };
            complete=Some(source.installation.create_leased(COMPLETE,&serde_json::to_vec(&value)?,0o600,&lease)?);
        }
        let complete=complete.as_ref().ok_or_else(refused)?;
        intent.durable(&source.installation)?;lease()?;complete.durable(&source.installation)?;lease()?;
        let check=||->Result<()> { local()?;input.check()?;output.check()?;observed.check()?;check_records(source,&intent,complete,&expected_intent,output_witness)?;lease() };
        check()?;
        let mut retained_observe=||->Result<(Account,String)> { check()?;let value=observe()?;check()?;Ok(value) };
        let value=finish(&mut retained_observe)?;
        // Finalization has closed its own witnesses. Invoke no external observer here.
        check()?;Ok(value)
    })();
    let a=observed.close();let b=complete.map(Record::close).transpose().map(|_|());let c=output.close();let d=intent.close();let e=input.close();
    let closed=a.and(b).and(c).and(d).and(e).and(local()).and(lease());
    match result { Ok(value)=>{closed?;Ok((value,budget))},Err(error)=>{let _=closed;Err(error)} }
}

#[test]
#[ignore="isolated expiry after local inventory precedes exclusive file creation"]
fn macos_package_install_root_expiry_during_precreate_check_has_no_file() {
    use sha2::Digest;
    use std::os::unix::fs::PermissionsExt;
    let directory=tempfile::Builder::new().prefix("package-expiry-").tempdir().unwrap();
    std::fs::set_permissions(directory.path(),std::fs::Permissions::from_mode(0o700)).unwrap();
    let source=directory.path().join("source");std::fs::write(&source,[1u8;64]).unwrap();std::fs::set_permissions(&source,std::fs::Permissions::from_mode(0o600)).unwrap();
    let input=File::open(source).unwrap();let root=RootDirectory::fixture(directory.path(),true).unwrap();let expired=std::cell::Cell::new(false);
    let part=Part{bytes:64,sha256:sha2::Sha256::digest([1u8;64]).into()};
    assert!(files::release_store::copy_file(&root.file,"expired",part,&input,&||if expired.get(){Err(refused())}else{Ok(())},&||{expired.set(true);Ok(())}).is_err());
    assert!(!directory.path().join("expired").exists(),"PACKAGE_LEASE_BEFORE_CREATE");root.close().unwrap();
}
