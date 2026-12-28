//! Root-only immutable enrollment records. No path or filename comes from IPC.
#[cfg_attr(not(target_os = "macos"), allow(unused_imports))]
use crate::{Result,protected_unix::{self,Directory,Leaf}};
use std::{fs::{File,Metadata},io::{Read,Write},os::{fd::{AsRawFd,FromRawFd,IntoRawFd},unix::fs::MetadataExt},path::{Path,PathBuf}};
#[path="install_macos_review_profiles_files.rs"]
pub(super) mod review_profiles;
use zeroize::Zeroizing;

const PRIVATE:&str="proxy-installation.json";
const PUBLIC:&str="anchor.json";
const PENDING:&str=".anchor.pending";
const LIMIT:usize=4096;
const INTENT:&str="service-state.intent.json";
const PREPARED:&str="service-state.prepared.json";
const DELEGATING:&str="service-state.delegating.json";
const COMPLETE:&str="service-state.complete.json";
const ENROLLMENT:&str="root-enrollment.intent.json";
#[path="install_macos_components_files.rs"]
pub(super) mod components;
#[path="install_macos_registration.rs"]
mod registration;
#[path="install_macos_provision_files.rs"]
mod provision;
#[path="install_macos_runtime_files.rs"]
mod runtime;
#[path="install_macos_campaign_package.rs"]
pub(super) mod campaign_package;
#[path="install_macos_campaign_deposit.rs"]
pub(super) mod campaign_deposit;
#[path="install_macos_retirement_relay_files.rs"]
pub(super) mod retirement_relay;
#[path="install_macos_retirement_ownership_files.rs"]
pub(super) mod retirement_ownership;
#[path="install_macos_release_origin_files.rs"]
pub(super) mod release_origin;
#[path="install_macos_release_runtime_files.rs"]
pub(super) mod release_runtime;
#[path="install_macos_release_preparation_files.rs"]
pub(super) mod release_preparation;
#[path="install_macos_release_start_files.rs"]
pub(super) mod release_start;
#[path="install_macos_tls_files.rs"]
pub(super) mod tls;
#[path="install_macos_tls_issue_files.rs"]
pub(super) mod tls_issue;
#[path="install_macos_tls_profile_files.rs"]
mod tls_profile;
#[path="install_macos_tls_policy_files.rs"]
mod tls_policy;
#[path="install_macos_tls_renewal_files.rs"]
pub(super) mod tls_renewal;
#[path="install_macos_tls_maintenance_files.rs"]
pub(super) mod tls_maintenance;
#[path="install_macos_service_layout_files.rs"]
pub(super) mod service_layout;
#[path="install_macos_service_jobs_files.rs"]
pub(super) mod service_jobs;
#[path="install_macos_service_launchd_files.rs"]
pub(super) mod service_launchd;
#[path="install_macos_service_unpublish_files.rs"]
pub(super) mod service_unpublish;
#[path="install_macos_provider_retirement_files.rs"]
pub(super) mod provider_retirement;
#[path="install_macos_network_lifecycle_files.rs"]
pub(super) mod network_lifecycle;
#[path="install_macos_release_lifecycle_files.rs"]
pub(super) mod release_lifecycle;
#[path="install_macos_release_commit.rs"]
pub(super) mod release_commit;
#[path="install_macos_network_job_files.rs"]
pub(super) mod network_job;
#[path="install_macos_boot_epoch_files.rs"]
pub(super) mod boot_epoch;
#[path="install_macos_network_quota_origin.rs"]
pub(super) mod network_quota;
#[path="install_macos_release_retirement_archive.rs"]
pub(super) mod release_retirement_archive;
#[path="install_macos_release_metadata_history.rs"]
pub(super) mod release_metadata_history;
#[path="install_macos_release_code_history.rs"]
pub(super) mod release_code_history;
#[path="install_macos_release_layout_history.rs"]
pub(super) mod release_layout_history;
#[path="install_macos_network_generation_files.rs"]
pub(super) mod network_generation;
#[path="install_macos_coordinator_freeze_files.rs"]
pub(super) mod coordinator_freeze;
#[path="install_macos_discovery_quota_files.rs"]
pub(super) mod discovery_quota;
#[path="install_macos_binaries_files.rs"]
pub(super) mod binaries;
#[path="install_macos_release_store.rs"]
pub(super) mod release_store;
#[path="install_macos_package.rs"]
pub(super) mod package;
#[path="install_macos_review_bundle_files.rs"]
pub(super) mod review_bundle;
#[path="install_macos_application_bundle_files.rs"]
pub(super) mod application_bundle;
pub(super) fn tls_policy_record(parent:&RootDirectory,name:&'static str)->Result<Record>{tls_policy::record(parent,name)}
pub(super) use tls_policy::renew_pending as renew_pending_tls_policy;
pub(super) fn refresh_tls_policy(parent:&RootDirectory,old:Option<&Record>,bytes:&[u8],guard:impl FnMut()->Result<()>)->Result<()>{tls_policy::publish(parent,old,bytes,guard)}
pub(super) use tls::PublishedImport;
pub(super) use tls::Initial;
#[cfg(test)]
pub(super) use tls::canonical_import_intent_for_test;
pub(super) fn initial_tls(parent:&RootDirectory,source:[u8;32],archive:&crate::proxy::tls_material::archive::Archive,uid:u32,gid:u32)->Result<Initial>{tls::initial(parent,source,archive,uid,gid)}
pub(super) fn published_tls<'a>(public:&RootDirectory,installation:&RootDirectory,source:[u8;32],material:&'a crate::proxy::tls_material::VerifiedImport,uid:u32,gid:u32)->Result<PublishedImport<'a>>{
    tls::published(public,installation,source,material,uid,gid)
}

#[cfg(test)]
mod retained_path_tests{
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    fn fixture()->(tempfile::TempDir,RootDirectory){
        let parent=tempfile::Builder::new().prefix("retained-root-").tempdir().unwrap();
        std::fs::set_permissions(parent.path(),std::fs::Permissions::from_mode(0o700)).unwrap();
        let path=parent.path().join("before");std::fs::create_dir(&path).unwrap();
        std::fs::set_permissions(&path,std::fs::Permissions::from_mode(0o700)).unwrap();
        let directory=RootDirectory::strict_fixture(&path,true).unwrap();(parent,directory)
    }
    #[test]fn retained_directory_root_publication_rebinds_only_the_original_held_directory(){
        let(parent,mut directory)=fixture();let after=parent.path().join("after");
        std::fs::rename(&directory.path,&after).unwrap();assert!(directory.check().is_err());
        directory.path=after;directory.check().unwrap();
        std::fs::write(directory.path.join("child"),b"synthetic").unwrap();directory.check().unwrap();directory.close().unwrap();
    }
    #[test]fn retained_directory_root_refuses_a_new_path_naming_a_different_directory(){
        let(parent,mut directory)=fixture();let other=parent.path().join("other");
        std::fs::create_dir(&other).unwrap();std::fs::set_permissions(&other,std::fs::Permissions::from_mode(0o700)).unwrap();
        directory.path=other;assert!(directory.check().is_err());directory.close().unwrap();
    }
}
pub(super) fn export_tls_profile(public:&RootDirectory,installation:&RootDirectory,source:[u8;32],context:[u8;32],prepare:impl FnOnce()->Result<crate::proxy::tls_material::profile::Bundle>,guard:impl FnMut()->Result<()>)->Result<()>{
    tls_profile::publish(public,installation,source,context,prepare,guard)
}
#[path="install_macos_upstreams_files.rs"]
pub(super) mod upstreams;
pub(super) fn publish_upstreams(public:&RootDirectory,installation:&RootDirectory,source:[u8;32],digest:&str,material:&crate::proxy::tls_material::issuer::Upstreams,guard:impl FnMut()->Result<()>)->Result<()>{
    upstreams::publish(public,installation,source,digest,material,guard)
}
pub(super) use tls_issue::GeneratedSource;
pub(super) use tls_issue::ManagedIssuer;
#[cfg(test)]
pub(super) use tls_issue::{canonical_intent_for_test,canonical_complete_for_test};
pub(super) fn managed_tls_issuer(installation:&RootDirectory,binding:&str,source:[u8;32],uid:u32,gid:u32)->Result<ManagedIssuer>{tls_issue::managed(installation,binding,source,uid,gid)}
pub(super) fn generated_tls(installation:&RootDirectory,input:&Directory,material:&crate::proxy::tls_material::VerifiedImport,source:[u8;32],uid:u32,gid:u32)->Result<Option<GeneratedSource>>{
    tls_issue::generated(installation,input,material,source,uid,gid)
}
pub(super) fn issue_tls(public:&RootDirectory,installation:&RootDirectory,source:[u8;32],context:[u8;32],scope:[u8;32],upstreams:[u8;32],uid:u32,gid:u32,
    prepare:impl FnOnce()->Result<crate::proxy::tls_material::issuer::Prepared>,guard:impl FnMut()->Result<()>)->Result<()>{
    tls_issue::publish(public,installation,source,context,scope,upstreams,uid,gid,prepare,guard)
}
pub(super) fn publish_tls(public:&RootDirectory,installation:&RootDirectory,source:[u8;32],material:&crate::proxy::tls_material::VerifiedImport,uid:u32,gid:u32,guard:impl FnMut()->Result<()>)->Result<()>{
    tls::publish(public,installation,source,material,uid,gid,guard)
}
#[path="install_macos_directories.rs"]
pub(super) mod directories;
#[cfg(target_os="macos")]
pub(super) fn prepare_directories()->Result<()>{directories::installed()}
#[cfg(test)]
pub(super) fn prepare_fixture_directories(path:&Path,machine:&str)->Result<()>{directories::fixture(path,machine)}
pub(super) struct Registration<'a>{parent:&'a RootDirectory,key:Record,state_record:Option<Record>,lock:File,pub(super) state:super::PrivateState}
/// Original enrollment key/state handles, sealed under the Store lock after HTTP.
pub(super) struct EnrolledStore{
    pub(super) key:Record,pub(super) record:Record,pub(super) lock:File,
    pub(super) state:super::PrivateState,
}
#[path="install_macos_handoff.rs"]
mod handoff;
pub(super) use handoff::Published as Handoff;
pub(super) use handoff::reopen_published as reopen_handoff;
#[cfg(test)]
pub(super) fn delegate_handoff_fixture(path:&Path,uid:u32,gid:u32,lease:impl Fn()->Result<()>)->Result<()>{handoff::delegate_fixture(path,uid,gid,lease)}
pub(super) fn handoff(public:&RootDirectory,installation:&RootDirectory,source:[u8;32],uid:u32,gid:u32,fresh:bool,
    prepare:impl FnOnce()->Result<(Zeroizing<Vec<u8>>,Zeroizing<Vec<u8>>)>,guard:impl FnMut()->Result<()>,lease:impl Fn()->Result<()>)->Result<Handoff>{
    handoff::publish(public,installation,source,uid,gid,fresh,prepare,guard,lease)
}
#[cfg(test)]
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(super) enum Fault{ReleaseHistoryThird,ReleaseCommitBeforeRename,ReleaseCommitAfterRename,ReleaseApplicationUnsealed,ReleaseApplicationResealed,ReleaseImportedReceipt,ReleaseStagingReceipt,ReleaseAdmissionIntent,ReleaseAdmissionComplete,GenerationHeadCreated,GenerationHeadReceipted,GenerationRepairIntent,GenerationRepairReceipt,GenerationRequested,GenerationDirectoryCreated,GenerationPlanned,GenerationQuotaAnchor,GenerationQuotaLedger,GenerationQuotaReady,GenerationJobCreated,GenerationPrepared,GenerationPromoted,GenerationPublished,GenerationRequestArchived,GenerationHeadArchived,GenerationBeforeHead,CoordinatorWithdrawn,CoordinatorStopIntended,NetworkJobIntent,NetworkJobStaged,NetworkJobPrepared,NetworkJobPromoted,NetworkJobPublished,LifecycleFenceStaged,LifecycleFenceBeforeRename,LifecycleFencePublished,PrivateBeforeCreate,PrivateAfterCreate,PrivateAfterWrite,PublicStaged,BeforeRename,AfterRename,AfterSync,
    HandoffIntent,HandoffStaged,HandoffPrepared,HandoffKey,HandoffData,HandoffLock,HandoffDelegating,HandoffDirectory,HandoffBeforeRename,HandoffAfterRename,HandoffComplete,
    EnrollIntent,EnrollPending,EnrollReply,EnrollPolicy,EnrollCatalogue,
    ProvisionCreate,ProvisionWrite,ProvisionStaged,ProvisionBeforeRename,ProvisionAfterRename,ProvisionSynced,ProvisionClose,
    RuntimeIntentCreate,RuntimeIntentWrite,RuntimeStaged,RuntimeBeforeRename,RuntimeAfterRename,RuntimeSynced,RuntimeClose,RuntimeIntentLookupExpiryDelay,RuntimeStageLookupExpiryDelay,
    DirectoryIntentCreate,DirectoryIntentWrite,DirectoryIntent,DirectoryStage,DirectoryPrepared,DirectoryBeforeRename,DirectoryAfterRename,DirectoryComplete,DirectoryClose,
    TlsIntent,TlsStaged,TlsLeaves,TlsDelegated,TlsGenerationPrepared,TlsPublicPublished,TlsComplete,
    TlsPolicyStaged,TlsPolicyBeforeRename,TlsPolicyBeforeSync,TlsPolicyPublished,TlsPolicyAck,
    RenewWritingCreate,RenewIntent,RenewStage,RenewPublicPrefix,RenewLeaves,RenewFirstDelegate,RenewDelegated,RenewReceiptCreate,RenewReceiptReady,RenewBeforeSwap,RenewAfterSwap,RenewPromoted,RenewGcFile,RenewGcKeysClaimed,RenewGcReceipt,RenewAck,RenewAckExpiryDelay,RenewBeforeSwapExpiryDelay,
    MaintenanceStage,MaintenanceIntent,MaintenancePublished,MaintenanceGroup,MaintenanceDelegated,MaintenanceComplete,MaintenanceAck,
    LayoutIntent,LayoutStage,LayoutPrepared,LayoutFirstDelegate,LayoutDelegated,LayoutReceipt,LayoutBeforePublish,LayoutPublished,LayoutComplete,LayoutAck,ReviewJournal,ReviewAck,
    JobsIntent,JobsStaged,JobsPrepared,JobsPublished,JobsComplete,JobsAck,
    LaunchdIntent,LaunchdStaged,LaunchdFirst,LaunchdPair,LaunchdReceipt,LaunchdPublished,LaunchdComplete,LaunchdAck,ServiceStartResumeBarrier,UnpublishIntent,UnpublishAfterRename,UnpublishBeforeComplete,UnpublishComplete,ProviderRequestStaged,ProviderRequestBeforeRename,ProviderRequestBeforeRenameDelay,ProviderRequestPublished,ProviderRequestAck,
    ReviewBundleIntent,ReviewBundleCopied,ReviewBundleStaged,ReviewBundleBeforePublish,ReviewBundleBeforePublishExpiryDelay,ReviewBundleBeforeVisibilityExpiryDelay,ReviewBundlePrivatePublished,ReviewBundlePublished,ReviewBundleComplete,ReviewBundleAck,
    ApplicationIntent,ApplicationCopied,ApplicationStaged,ApplicationBeforePublish,ApplicationBeforePublishExpiryDelay,ApplicationBeforeVisibilityExpiryDelay,ApplicationPrivatePublished,ApplicationSealed,ApplicationPublished,ApplicationComplete,ApplicationAck,
    ComponentsIntent,ComponentsStep,ComponentsComplete,ComponentsAck,
    ApplicationExpectedPrepared,ApplicationExpectedBeforePublish,ApplicationExpectedPublished,ApplicationExpectedClose,ApplicationExpectedBeforePublishExpiryDelay,
    BinariesIntent,BinariesCopied,BinariesStaged,BinariesBeforePublish,BinariesBeforePublishExpiryDelay,BinariesPrivatePublished,BinariesPublished,BinariesComplete,BinariesAck,
    TlsIssueIntent,TlsIssueIssuer,TlsIssueSource,TlsIssueIssuerPublished,TlsIssueSourcePublished,TlsIssueComplete,
    UpstreamsIntent,UpstreamsStaged,UpstreamsPrepared,UpstreamsPublished,UpstreamsComplete,
    ProfileIntent,ProfileStaged,ProfilePrepared,ProfilePublished,ProfileComplete}
#[cfg(test)]
std::thread_local!{static FAULT:std::cell::Cell<Option<Fault>>=const{std::cell::Cell::new(None)};}
#[cfg(test)]
std::thread_local!{static SYNC_FAULT:std::cell::Cell<Option<(u64,u64)>>=const{std::cell::Cell::new(None)};}
#[cfg(test)]
pub(super) fn inject_sync_fault(device:u64,inode:u64){SYNC_FAULT.with(|value|{assert!(value.get().is_none());value.set(Some((device,inode)));});}
#[cfg(test)]
pub(super) fn sync_fault_consumed()->bool{SYNC_FAULT.with(|value|value.get().is_none())}
#[cfg(test)]
pub(super) fn inject(point:Fault){FAULT.with(|value|{assert!(value.get().is_none());value.set(Some(point));});}
#[cfg(test)]
pub(super) fn fault_consumed()->bool{FAULT.with(|value|value.get().is_none())}
#[cfg(test)]
pub(super) fn wait_expiry_for_test(point:Fault,expires:milvago_browser_agent::Timestamp)->Result<()>{
    if FAULT.with(|value|value.get()==Some(point)){
        FAULT.with(|value|value.set(None));let deadline=std::time::Instant::now()+std::time::Duration::from_secs(5);
        while milvago_browser_agent::Timestamp::now()<expires{if std::time::Instant::now()>=deadline{return Err("fixture expiry wait exceeded".into());}std::thread::sleep(std::time::Duration::from_millis(10));}
    }Ok(())
}
#[cfg(test)]
fn provider_expiry_delay()->Result<()> {
    if FAULT.with(|value|value.get()==Some(Fault::ProviderRequestBeforeRenameDelay)) {
        FAULT.with(|value|value.set(None));std::thread::sleep(std::time::Duration::from_millis(3100));
    }Ok(())
}
#[cfg(test)]
pub(super) fn fault(point:Fault)->Result<()>{
    FAULT.with(|value|if value.get()==Some(point){value.set(None);Err("synthetic installation IO failure".into())}else{Ok(())})
}
fn refused()->Box<dyn std::error::Error+Send+Sync>{"macOS installation storage requires reconciliation".into()}
fn root()->Result<()>{
    if unsafe{libc::getuid()}!=0||unsafe{libc::geteuid()}!=0{return Err(refused());}Ok(())
}
pub(super) fn identity(value:&Metadata)->(u64,u64,u32,u32,u32,u64,u64,i64,i64,i64,i64){
    (value.dev(),value.ino(),value.mode(),value.uid(),value.gid(),value.nlink(),value.len(),value.mtime(),value.mtime_nsec(),value.ctime(),value.ctime_nsec())
}
pub(super) fn sync(file:&File)->Result<()>{
    #[cfg(test)]{
        let m=file.metadata()?;
        if SYNC_FAULT.with(|value|if value.get()==Some((m.dev(),m.ino())){value.set(None);true}else{false}){return Err("synthetic exact-inode sync failure".into());}
    }
    file.sync_all()?;
    // Keep a failed device-cache barrier visible; never silently weaken it.
    #[cfg(target_os="macos")]
    if unsafe{libc::fcntl(file.as_raw_fd(),libc::F_FULLFSYNC)}!=0{return Err(std::io::Error::last_os_error().into());}
    Ok(())
}

pub(super) struct RootDirectory{directory:Directory,file:File,path:PathBuf,private:bool,path_guard:std::sync::Mutex<Option<protected_unix::RetainedDirectoryPath>>,#[cfg(test)] fixture:bool}
/// Duplicated descriptors share this original locked open-file description.
/// Phase consumers close their duplicates; the coordinator retains this owner.
pub(super) struct EnrollmentLock{file:File}
pub(super) struct UnboundLocks{enrollment:File,state:File}
impl UnboundLocks{
    #[cfg(target_os="macos")]
    pub(super) fn take()->Result<Self>{
        if unsafe{libc::getuid()}!=0||unsafe{libc::geteuid()}!=0{return Err(refused());}
        for fd in [3,4]{if unsafe{libc::fcntl(fd,libc::F_GETFD)}<0{return Err(refused());}}
        // Claim the fixed descriptors before opening directories. A missing
        // descriptor must never be replaced by a newly opened directory FD.
        let value=Self{enrollment:unsafe{File::from_raw_fd(3)},state:unsafe{File::from_raw_fd(4)}};
        for file in [&value.enrollment,&value.state]{
            let fd=file.as_raw_fd();let flags=unsafe{libc::fcntl(fd,libc::F_GETFD)};let metadata=protected_unix::acl_metadata(file)?;
            if flags<0||unsafe{libc::fcntl(fd,libc::F_SETFD,flags|libc::FD_CLOEXEC)}!=0
                ||unsafe{libc::fcntl(fd,libc::F_GETFL)}&libc::O_ACCMODE!=libc::O_RDWR
                ||!metadata.is_file()||metadata.uid()!=0||metadata.mode()&0o7777!=0o600||metadata.nlink()!=1||metadata.len()!=0{return Err(refused());}
        }Ok(value)
    }
    pub(super) fn bind(self,installation:&RootDirectory,registration:&RootDirectory)->Result<InheritedLocks>{InheritedLocks::from_files(installation,registration,self.enrollment,self.state)}
}
pub(super) struct InheritedLocks{enrollment:File,state:File}
// Recovery claims new descriptions. It must never recreate a missing lock or
// borrow the live parent's inherited description to manufacture exclusivity.
pub(super) fn recovery_locks(installation:&RootDirectory,registration:&RootDirectory,lease:&impl Fn()->Result<()>)->Result<(File,File)>{
    fn acquire(root:&RootDirectory,name:&'static str,lease:&impl Fn()->Result<()>)->Result<File>{
        lease()?;super::files::root()?;root.check()?;
        if !root.private||!matches!(name,"enrollment.lock"|"state.lock"){return Err(refused());}
        let name_c=std::ffi::CString::new(name)?;
        let fd=unsafe{libc::openat(root.file.as_raw_fd(),name_c.as_ptr(),libc::O_RDWR|libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC)};
        if fd<0{return Err(std::io::Error::last_os_error().into());}
        let file=unsafe{File::from_raw_fd(fd)};
        let checked=(||{
            let m=protected_unix::acl_metadata(&file)?;
            if !m.is_file()||m.uid()!=0||m.mode()&0o7777!=0o600||m.nlink()!=1||m.len()!=0{return Err(refused());}
            root.check_lock(name,&file)?;lease()?;fs2::FileExt::try_lock_exclusive(&file)?;root.check_lock(name,&file)?;lease()
        })();
        match checked{Ok(())=>Ok(file),Err(error)=>Err::<(),_>(error).and(close(file)).and_then(|_|Err(refused()))}
    }
    let enrollment=acquire(installation,"enrollment.lock",lease)?;
    match acquire(registration,"state.lock",lease){Ok(state)=>Ok((enrollment,state)),Err(error)=>Err::<(),_>(error).and(close(enrollment)).and_then(|_|Err(refused()))}
}
impl InheritedLocks{
    pub(super) fn claim_existing(installation:&RootDirectory,registration:&RootDirectory,lease:&impl Fn()->Result<()>)->Result<Self>{
        let(enrollment,state)=recovery_locks(installation,registration,lease)?;
        Self::from_files(installation,registration,enrollment,state)
    }
    fn from_files(installation:&RootDirectory,registration:&RootDirectory,enrollment:File,state:File)->Result<Self>{
        let value=Self{enrollment,state};
        for file in [&value.enrollment,&value.state]{
            let fd=file.as_raw_fd();let flags=unsafe{libc::fcntl(fd,libc::F_GETFD)};
            if flags<0||unsafe{libc::fcntl(fd,libc::F_SETFD,flags|libc::FD_CLOEXEC)}!=0
                ||unsafe{libc::fcntl(fd,libc::F_GETFL)}&libc::O_ACCMODE!=libc::O_RDWR{return Err(refused());}
        }
        value.check(installation,registration)?;
        // Re-locking the same open-file description preserves the parent's
        // exclusive lock. A fresh competing description must fail busy.
        fs2::FileExt::try_lock_exclusive(&value.enrollment)?;fs2::FileExt::try_lock_exclusive(&value.state)?;
        value.check(installation,registration)?;Ok(value)
    }
    pub(super) fn check(&self,installation:&RootDirectory,registration:&RootDirectory)->Result<()>{
        installation.check_lock("enrollment.lock",&self.enrollment)?;registration.check_lock("state.lock",&self.state)
    }
    pub(super) fn parts(self)->(File,File){(self.enrollment,self.state)}
    #[cfg(test)]pub(super) fn fixture(installation:&RootDirectory,registration:&RootDirectory,enrollment:File,state:File)->Result<Self>{Self::from_files(installation,registration,enrollment,state)}
}
impl EnrollmentLock{
    pub(super) fn acquire(root:&RootDirectory,lease:&impl Fn()->Result<()>)->Result<Self>{
        Ok(Self{file:root.enrollment_lock_leased(lease)?})
    }
    pub(super) fn check(&self,root:&RootDirectory)->Result<()>{root.check_lock("enrollment.lock",&self.file)}
    pub(super) fn duplicate(&self,root:&RootDirectory)->Result<File>{
        self.check(root)?;let file=self.file.try_clone()?;self.check(root)?;Ok(file)
    }
    pub(super) fn close(self)->Result<()>{close(self.file)}
}
pub(super) struct Record{file:File,bytes:Zeroizing<Vec<u8>>,metadata:Metadata,persistent:crate::macos_file_identity::PersistentIdentity,name:&'static str,private:bool}
impl Record{
    pub(super) fn duplicate(&self)->Result<Self>{
        Ok(Self{file:self.file.try_clone()?,bytes:self.bytes.clone(),metadata:self.metadata.clone(),persistent:self.persistent,name:self.name,private:self.private})
    }
    pub(super) fn close(self)->Result<()>{close(self.file)}
    pub(super) fn bytes(&self)->&[u8]{&self.bytes}
    pub(super) fn witness(&self) -> [u8; 32] {
        super::super::digest(b"milvago.macos.preparation-record.v2", &[
            self.name.as_bytes(), &self.persistent.volume,
            &self.persistent.inode.to_be_bytes(), self.bytes(),
        ])
    }
    pub(super) fn preparation_intent_witness(&self)->Result<[u8;32]>{
        if !self.private||!matches!(self.name,"installation-preparation.intent.json"|".release-preparation-intent.next"){return Err(refused());}
        // Project only the fixed final name. The next file's real persistent
        // identity and bytes must survive the exclusive rename unchanged.
        Ok(super::super::digest(b"milvago.macos.preparation-record.v2",&[b"installation-preparation.intent.json",&self.persistent.volume,&self.persistent.inode.to_be_bytes(),self.bytes()]))
    }
    pub(super) fn check(&self,parent:&RootDirectory)->Result<()>{
        parent.check()?;
        if identity(&self.metadata)!=identity(&self.file.metadata()?){return Err(refused());}
        let named=parent.directory.open_regular(self.name,self.bytes.len().max(1),self.private)?;
        if identity(&self.metadata)!=identity(&named.metadata()?){return Err(refused());}Ok(())
    }
    pub(super) fn check_bytes(&self,parent:&RootDirectory)->Result<()>{
        use std::os::unix::fs::FileExt;self.check(parent)?;let mut bytes=[0;4096];let mut at=0usize;
        while at<self.bytes.len(){let count=(self.bytes.len()-at).min(bytes.len());let got=self.file.read_at(&mut bytes[..count],at as u64)?;
            if got==0||got>count||bytes[..got]!=self.bytes[at..at+got]{return Err(refused());}at+=got;}
        let mut extra=[0];if self.file.read_at(&mut extra,at as u64)?!=0{return Err(refused());}self.check(parent)
    }
    pub(super) fn durable(&self,parent:&RootDirectory)->Result<()>{
        self.check(parent)?;sync(&self.file)?;sync(&parent.file)?;self.check(parent)
    }
}
pub(super) fn close(file:File)->Result<()>{
    if unsafe{libc::close(file.into_raw_fd())}!=0{return Err(std::io::Error::last_os_error().into());}Ok(())
}
impl RootDirectory{
    pub(super) fn reopen(&self)->Result<Self>{
        self.check()?;
        #[cfg(target_os="macos")]
        let other=Self::open(&self.path,self.private)?;
        #[cfg(all(test,not(target_os="macos")))]
        let other=if self.fixture{Self::fixture(&self.path,self.private)?}else{Self::strict_fixture(&self.path,self.private)?};
        if self.directory.object_identity()?!=other.directory.object_identity()?{return Err(refused());}
        self.check()?;other.check()?;Ok(other)
    }
    pub(super) fn sync_directory(&self) -> Result<()> { self.check()?; sync(&self.file)?; self.check() }
    pub(super) fn is_private(&self)->bool{self.private}
    pub(super) fn close(self)->Result<()>{
        let guards=self.path_guard.into_inner().map_err(|_|refused()).and_then(|guard|guard.map(protected_unix::RetainedDirectoryPath::close).transpose().map(|_|()).map_err(Into::into));
        let directory=self.directory.close();let file=close(self.file);
        guards?;directory?;file
    }
    /// The predecessor enumerates a fixed four-file startup transaction. Keep
    /// the successor's later maintenance bootstrap in its own private directory.
    pub(super) fn maintenance_repair_store(&self, agent: &Record, create: bool,
        guard: &impl Fn() -> Result<()>, lease: &impl Fn() -> Result<()>) -> Result<Option<Self>> {
        if !self.private || agent.name != "service-start-agent.accepted.json" { return Err(refused()); }
        let check = || { guard()?; agent.check_bytes(self)?; lease() };
        check()?;
        let digest = crate::sha256_hex(agent.witness());
        let name = format!("start-repair-{}", &digest[..48]);
        let directory = if self.has_entry(&name)? { network_generation::child(self, &name)? }
            else if create { network_generation::create_child(self, &name, &check, lease)? }
            else { return Ok(None); };
        check()?;
        Ok(Some(directory))
    }
    pub(super) fn empty_registration(&self)->Result<()>{provision::empty(self)}
    pub(super) fn publish_provision(&self,bytes:&[u8],guard:impl FnMut()->Result<()>,lease:&impl Fn()->Result<()>)->Result<()>{provision::publish(self,bytes,guard,lease)}
    pub(super) fn publish_provision_retained(&self,bytes:&[u8],guard:impl FnMut()->Result<()>,lease:&impl Fn()->Result<()>)->Result<Record>{provision::publish_retained(self,bytes,guard,lease)}
    pub(super) fn publish_runtime(&self,bytes:&[u8],guard:impl FnMut()->Result<()>,lease:&impl Fn()->Result<()>)->Result<()>{runtime::publish(self,bytes,guard,lease)}
    pub(super) fn publish_runtime_retained(&self,bytes:&[u8],guard:impl FnMut()->Result<()>,lease:&impl Fn()->Result<()>)->Result<Record>{runtime::publish_retained(self,bytes,guard,lease)}
    pub(super) fn runtime_intent(&self)->Result<Option<Record>>{
        if !self.private{return Err(refused());}if !self.has_entry("runtime-bootstrap.json")?{return Ok(None);}
        let record=self.record("runtime-bootstrap.json",16384,true)?;
        if record.metadata.mode()&0o7777!=0o600{return Err(refused());}Ok(Some(record))
    }
    pub(super) fn save_runtime_intent(&self,bytes:&[u8],lease:&impl Fn()->Result<()>)->Result<Record>{if !self.private{return Err(refused());}self.create_leased("runtime-bootstrap.json",bytes,0o600,lease)}
    pub(super) fn runtime_public(&self)->Result<Option<Record>>{
        if self.private{return Err(refused());}if !self.has_entry("runtime.json")?{return Ok(None);}
        let record=self.record("runtime.json",LIMIT,false)?;
        if record.metadata.mode()&0o7777!=0o644{return Err(refused());}Ok(Some(record))
    }
    pub(super) fn http_fixture(&self)->bool{
        #[cfg(test)]
        {self.fixture}
        #[cfg(not(test))]
        {false}
    }
    #[cfg(test)]
    pub(super) fn strict_fixture(path:&Path,private:bool)->Result<Self>{
        let mut value=Self::fixture(path,private)?;value.fixture=false;value.check()?;Ok(value)
    }
    #[cfg(all(test,target_os="linux"))]
    pub(super) fn fixture_child(&self,path:&Path,private:bool)->Result<Self>{
        if self.fixture{Self::fixture(path,private)}else{Self::strict_fixture(path,private)}
    }
    pub(super) fn service_home(&self)->PathBuf{self.path.join("state")}
    pub(super) fn registration(&self,create:bool,lease:&impl Fn()->Result<()>)->Result<Registration<'_>>{registration::load(self,create,lease)}
    pub(super) fn enrollment_intent(&self)->Result<Option<Record>>{
        let record=self.optional(ENROLLMENT)?;
        if record.as_ref().is_some_and(|r|r.metadata.mode()&0o7777!=0o600){return Err(refused());}Ok(record)
    }
    pub(super) fn save_enrollment_intent(&self,bytes:&[u8],lease:&impl Fn()->Result<()>)->Result<Record>{
        if !self.private{return Err(refused());}self.create_leased(ENROLLMENT,bytes,0o600,lease)
    }
    pub(super) fn has_entry(&self,name:&str)->Result<bool>{
        self.check()?;
        if name.is_empty()||name.len()>64||matches!(name,"."|"..")||!name.bytes().all(|b|b.is_ascii_lowercase()||b.is_ascii_digit()||b"-._".contains(&b)){return Err(refused());}
        let name=std::ffi::CString::new(name)?;self.fixed_presence(&name)
    }
    // Only the fixed directory transaction needs this mixed-case sibling.
    // Variable entries retain the closed lowercase predicate above.
    pub(super) fn milvago_root_present(&self)->Result<bool>{
        if self.private{return Err(refused());}self.fixed_presence(c"Milvago")
    }
    pub(super) fn review_bundle_present(&self)->Result<bool>{
        if self.private{return Err(refused());}self.fixed_presence(c"Milvago Review.app")
    }
    fn fixed_presence(&self,name:&std::ffi::CStr)->Result<bool>{
        self.check()?;let mut metadata=std::mem::MaybeUninit::<libc::stat>::uninit();
        if unsafe{libc::fstatat(self.file.as_raw_fd(),name.as_ptr(),metadata.as_mut_ptr(),libc::AT_SYMLINK_NOFOLLOW)}==0{return Ok(true);}
        let error=std::io::Error::last_os_error();if error.kind()==std::io::ErrorKind::NotFound{self.check()?;Ok(false)}else{Err(error.into())}
    }
    pub(super) fn directory(&self)->&Directory{&self.directory}
    #[cfg(target_os="macos")]
    pub(super) fn open(path:&Path,private:bool)->Result<Self>{
        root()?;
        let file=protected_unix::verify(path,Leaf::Directory{owner:0,private})?;
        let directory=Directory::open(path,0,private)?;
        let value=Self{directory,file,path:path.to_owned(),private,path_guard:std::sync::Mutex::new(None),#[cfg(test)] fixture:false};value.check()?;Ok(value)
    }
    #[cfg(test)]
    pub(super) fn fixture(path:&Path,private:bool)->Result<Self>{
        root()?;
        let file=File::open(path)?;let directory=if private{Directory::fixture(path)?}else{Directory::fixture_public(path)?};
        let value=Self{directory,file,path:path.to_owned(),private,path_guard:std::sync::Mutex::new(None),fixture:true};value.check()?;Ok(value)
    }
    pub(super) fn check(&self)->Result<()>{
        root()?;let metadata=self.file.metadata()?;
        if !metadata.is_dir()||metadata.uid()!=0||metadata.mode()&0o7777!=(if self.private{0o700}else{0o755})
            ||self.directory.object_identity()?!=(metadata.dev(),metadata.ino()){return Err(refused());}
        #[cfg(test)]
        if self.fixture{
            let named=std::fs::symlink_metadata(&self.path)?;
            if !named.is_dir()||named.dev()!=metadata.dev()||named.ino()!=metadata.ino(){return Err(refused());}
            return Ok(());
        }
        let mut guard=self.path_guard.lock().map_err(|_|refused())?;
        if guard.as_ref().is_none_or(|value|!value.matches(&self.path,self.private)){
            // A transaction may publish this exact held directory at a new
            // path. Rebind only after the fresh ancestry names the same leaf.
            let fresh=protected_unix::RetainedDirectoryPath::open(&self.path,self.private)?;
            fresh.check(&self.file)?;
            if let Some(old)=guard.replace(fresh){old.close()?;}
        }
        guard.as_ref().ok_or_else(refused)?.check(&self.file)?;Ok(())
    }
    pub(super) fn record(&self,name:&'static str,limit:usize,private:bool)->Result<Record>{
        self.check()?;let mut file=self.directory.open_regular(name,limit,private)?;let metadata=file.metadata()?;
        let mut bytes=Zeroizing::new(Vec::new());(&mut file).take(limit as u64+1).read_to_end(&mut bytes)?;
        if bytes.len()>limit||bytes.len() as u64!=metadata.len(){return Err(refused());}
        let persistent=crate::macos_file_identity::capture(&file)?;
        if identity(&metadata)!=identity(&file.metadata()?){return Err(refused());}
        let value=Record{file,bytes,metadata,persistent,name,private};value.check(self)?;Ok(value)
    }
    pub(super) fn record_exact(&self,name:&'static str,limit:usize,mode:u32)->Result<Record>{
        let record=self.record(name,limit,mode==0o600)?;
        if record.metadata.gid()!=0 || record.metadata.mode()&0o7777!=mode{return Err(refused());}
        Ok(record)
    }
    pub(super) fn optional(&self,name:&'static str)->Result<Option<Record>>{
        match self.directory.open_regular(name,LIMIT,false){
            Ok(_)=>Ok(Some(self.record(name,LIMIT,false)?)),
            Err(error)if error.kind()==std::io::ErrorKind::NotFound=>{self.check()?;Ok(None)},
            Err(error)=>Err(error.into()),
        }
    }
    pub(super) fn enrollment_lock(&self)->Result<File>{
        self.enrollment_lock_leased(&||Ok(()))
    }
    pub(super) fn enrollment_lock_leased(&self,lease:&impl Fn()->Result<()>)->Result<File>{
        self.check()?;if !self.private{return Err(refused());}
        lease()?;
        let raw=unsafe{libc::openat(self.file.as_raw_fd(),c"enrollment.lock".as_ptr(),
            libc::O_RDWR|libc::O_CREAT|libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC,0o600)};
        if raw<0{return Err(std::io::Error::last_os_error().into());}
        let file=unsafe{File::from_raw_fd(raw)};let metadata=file.metadata()?;
        if !metadata.is_file()||metadata.uid()!=0||metadata.nlink()!=1||metadata.mode()&0o7777!=0o600||metadata.len()!=0{return Err(refused());}
        fs2::FileExt::try_lock_exclusive(&file)?;
        let named=self.directory.open_regular("enrollment.lock",1,true)?;
        if identity(&metadata)!=identity(&named.metadata()?){return Err(refused());}
        self.check()?;lease()?;Ok(file)
    }
    pub(super) fn state_lock(&self)->Result<File>{
        self.check()?;if !self.private{return Err(refused());}
        let file=self.directory.open_regular_update("state.lock",1,false)?;
        if file.metadata()?.len()!=0{return Err(refused());}
        fs2::FileExt::try_lock_exclusive(&file)?;self.check()?;Ok(file)
    }
    pub(super) fn check_lock(&self,name:&'static str,file:&File)->Result<()>{
        self.check()?;if !matches!(name,"state.lock"|"enrollment.lock"){return Err(refused());}
        let metadata=file.metadata()?;
        if metadata.len()!=0{return Err(refused());}
        let named=self.directory.open_regular(name,1,name=="enrollment.lock")?;
        if identity(&metadata)!=identity(&named.metadata()?){return Err(refused());}Ok(())
    }
    fn create(&self,name:&'static str,bytes:&[u8],mode:u32)->Result<Record>{
        self.create_leased(name,bytes,mode,&||Ok(()))
    }
    pub(super) fn create_leased(&self,name:&'static str,bytes:&[u8],mode:u32,lease:&impl Fn()->Result<()>)->Result<Record>{
        self.check()?;
        let release_global_job=if crate::extension_update::EDITION=="community"{matches!(name,".ai.milvago.community.agent.release-next"|".ai.milvago.community.tls-maintenance.release-next")}else{matches!(name,".ai.milvago.commercial.agent.release-next"|".ai.milvago.commercial.tls-maintenance.release-next")};
        let lifecycle_record=matches!(name,"network-lifecycle.json"|".network-lifecycle.pending"|".release-lifecycle.next");
        let network_job_record=matches!(name,"network-freeze.intent.json"|"network-freeze.stop.json"|"network-freeze.accepted.json"|"network-freeze.observed.json"|"network-job.intent.json"|"network-job.prepared.json"|"network-job.published.json"|"network-start.intent.json"|"network-start.accepted.json"|"network-start.ready.json"|"network-start.epoch.json"|retirement_ownership::NAME);
        let network_generation_record=matches!(name,"network-generations.store.json"|"network-generation.pending.json"|"network-generation.current.json"|".network-generation.current.pending"|"generation.intent.json"|"generation.prepared.json"|"generation.published.json"|"generation.selection.json"|"generation.selection-repair.json"|"network-quota.intent.json"|coordinator_freeze::release::PLAN);
        if network_generation_record&&(!self.private||mode!=0o600||bytes.len()>16384){return Err(refused());}
        let quota_record=matches!(name,discovery_quota::CURRENT|discovery_quota::STAGE|discovery_quota::MARKER|discovery_quota::REQUEST);
        let quota_limit=if name==discovery_quota::MARKER{4096}else if name==discovery_quota::REQUEST{discovery_quota::REQUEST_LIMIT}else{discovery_quota::LIMIT};
        if quota_record&&(!self.private||mode!=0o600||bytes.len()>quota_limit){return Err(refused());}
        if network_job_record&&(!self.private||mode!=0o600||bytes.len()>4096){return Err(refused());}
        if lifecycle_record&&(!self.private||mode!=0o600||bytes.len()>4096){return Err(refused());}
        let account_record=matches!(name,"service-account.intent.json"|"service-account.complete.json");
        let package_record=matches!(name,"package-source.intent.json"|"package-source.complete.json");
        if package_record&&(!self.private||mode!=0o600||bytes.len()>4096){return Err(refused());}
        let activation_stage=matches!(name,release_origin::ACTIVATION_STAGE|release_origin::RUNNING_STAGE|release_origin::FINALIZING_STAGE);
        let release_mutation=activation_stage||matches!(name,"release-mutation.json"|"release-mutation.intent.json"|".release-runtime.next"|".release-bootstrap.next"|release_commit::STAGE);
        let mutation_private=activation_stage||matches!(name,"release-mutation.intent.json"|".release-bootstrap.next"|release_commit::STAGE);
        let mutation_limit=if name=="release-mutation.intent.json"{49152}else if activation_stage||matches!(name,"release-mutation.json"|release_commit::STAGE){4096}else{16384};
        if release_mutation&&(self.private!=mutation_private||mode!=(if mutation_private{0o600}else{0o644})||bytes.len()>mutation_limit){return Err(refused());}
        let release_handoff=name=="release-transition.handoff.json";
        let release_origin=matches!(name,"release-origin.json"|".release-origin.pending");
        if release_origin&&(!self.private||mode!=0o600||bytes.len()>32768){return Err(refused());}
        if release_handoff&&(!self.private||mode!=0o600||bytes.len()>16384){return Err(refused());}
        let release_executable=name=="release-transition.executable.json";
        if release_executable&&(!self.private||mode!=0o600||bytes.len()>4096){return Err(refused());}
        let release_admission=matches!(name,"release-transition.intent.json"|"release-transition.admitted.json"|"release-transition.staged.json"|"release-transition.imported.json");
        if release_admission&&(!self.private||mode!=0o600||bytes.len()>49152){return Err(refused());}
        if account_record&&(!self.private||mode!=0o600){return Err(refused());}
        let component_record=matches!(name,"component-install.intent.json"|"component-install.complete.json"|"installation-preparation.intent.json"|"installation-preparation.complete.json"|".release-components-intent.next"|".release-components-complete.next"|".release-preparation-intent.next"|".release-preparation-complete.next");
        if component_record&&(!self.private||mode!=0o600){return Err(refused());}
        let application_bundle_record=matches!(name,"application-bundle.intent.json"|"application-bundle.complete.json"|".release-application-intent.next"|".release-application-complete.next");
        if application_bundle_record&&(!self.private||mode!=0o600){return Err(refused());}
        let application_expected_record=name==".application-runtime.pending";
        if application_expected_record&&(self.private||mode!=0o600||bytes.len()!=milvago_macos_artifact_identity::APPLICATION_EXPECTED_BYTES){return Err(refused());}
        let layout_record=matches!(name,"service-layout.intent.json"|"service-layout.prepared.json"|"service-layout.delegated.json"|"service-layout.complete.json"|"review-layout.intent.json"|"review-layout.prepared.json"|"review-layout.delegated.json"|"review-layout.complete.json"|"layout.json"|".release-layout-intent.next"|".release-layout-prepared.next"|".release-layout-delegated.next"|".release-layout-complete.next"|".release-layout.next");
        let layout_public=matches!(name,"layout.json"|".release-layout.next");
        if layout_record&&(self.private==layout_public||mode!=(if layout_public{0o644}else{0o600})){return Err(refused());}
        let provider_request=matches!(name,crate::proxy::service_launchd::PROVIDER_RETIREMENT|crate::proxy::service_launchd::PROVIDER_RETIREMENT_STAGE);
        if provider_request&&(self.private||mode!=0o644||bytes.len()>4096){return Err(refused());}
        let unpublish_record=matches!(name,"service-unpublish.intent.json"|"service-unpublish.complete.json");
        if unpublish_record&&(!self.private||mode!=0o600||bytes.len()>4096){return Err(refused());}
        let retirement_private=matches!(name,"service-retirement.intent.json"|"service-retirement.accepted.json"|
            "service-retire-maintenance.intent.json"|"service-retire-maintenance.accepted.json"|
            "service-retire-agent.intent.json"|"service-retire-agent.accepted.json");
        let retirement_record=retirement_private||name==crate::proxy::service_launchd::RETIREMENT;
        if retirement_record&&(self.private!=retirement_private||mode!=(if retirement_private{0o600}else{0o644})){return Err(refused());}
        let limit=if release_global_job{crate::proxy::service_jobs::LIMIT}else if release_mutation{mutation_limit}else if release_origin{32768}else if release_executable{4096}else if release_handoff{16384}else if release_admission{49152}else if network_generation_record{16384}else if quota_record{quota_limit}else if retirement_record{4096}else if name=="state.bin"{crate::STATE_LIMIT}else if layout_record||name=="runtime-bootstrap.json"||application_bundle_record||component_record{16384}else if matches!(name,"tls-policy.json"|".tls-policy.pending"){crate::proxy::policy::installation::tls_policy::INPUT_LIMIT}else{LIMIT};
        let policy_record=matches!(name,"tls-policy.json"|".tls-policy.pending");
        let maintenance_record=matches!(name,"tls-maintenance.intent.json"|"tls-maintenance.complete.json");
        if maintenance_record&&(!self.private||mode!=0o600){return Err(refused());}
        if policy_record&&(!self.private||mode!=0o600){return Err(refused());}
        let directory_record=matches!(name,".milvago-directories.intent.json"|".milvago-directories.prepared.json"|".milvago-directories.complete.json");
        let upstream_record=matches!(name,"tls-upstream.intent.json"|"upstream-publication.json");
        if upstream_record&&(!self.private||mode!=0o600){return Err(refused());}
        let profile_record=matches!(name,"tls-profile.intent.json"|"publication.json");
        let jobs_record=matches!(name,"service-jobs.intent.json"|".release-service-jobs-intent.next");
        let review_bundle_record=matches!(name,"review-bundle.intent.json"|"review-bundle.complete.json"|".release-review-intent.next"|".release-review-complete.next");
        if review_bundle_record&&(!self.private||mode!=0o600||bytes.len()>4096){return Err(refused());}
        let binaries_record=matches!(name,"service-binaries.intent.json"|"service-binaries.complete.json"|".release-binaries-intent.next"|".release-binaries-complete.next");
        if binaries_record&&(!self.private||mode!=0o600||bytes.len()>4096){return Err(refused());}
        let launchd_private=matches!(name,"service-launchd.intent.json"|"service-launchd.prepared.json"|"service-launchd.receipt-ready.json"|".release-launchd-intent.next"|".release-launchd-prepared.next"|".release-launchd-ready.next");
        let launchd_record=launchd_private||release_global_job||name==crate::proxy::service_release_job::names().0||matches!(name,crate::proxy::service_launchd::RECEIPT_STAGE|".release-launchd-receipt.next");
        if launchd_record&&(self.private!=launchd_private||mode!=(if launchd_private{0o600}else{0o644})){return Err(refused());}
        if launchd_record&&bytes.len()>if release_global_job{crate::proxy::service_jobs::LIMIT}else{crate::proxy::service_launchd::LIMIT}{return Err(refused());}
        let start_record=matches!(name,"service-start-agent.intent.json"|"service-start-agent.accepted.json"|
            "service-start-maintenance.intent.json"|"service-start-maintenance.accepted.json");
        if start_record&&(!self.private||mode!=0o600){return Err(refused());}
        if jobs_record&&(!self.private||mode!=0o600){return Err(refused());}
        let generation_record=matches!(name,"generation.json"|".generation.writing.json");
        if generation_record&&(self.private||mode!=0o644){return Err(refused());}
        if name=="tls-profile.intent.json"&&(!self.private||mode!=0o600)||name=="publication.json"&&(self.private||mode!=0o644){return Err(refused());}
        if bytes.is_empty()||bytes.len()>limit||!package_record&&!release_mutation&&!release_origin&&!release_executable&&!release_handoff&&!release_admission&&!network_generation_record&&!quota_record&&!network_job_record&&!lifecycle_record&&!provider_request&&!unpublish_record&&!retirement_record&&!account_record&&!component_record&&!application_expected_record&&!application_bundle_record&&!review_bundle_record&&!binaries_record&&!launchd_record&&!start_record&&!jobs_record&&!layout_record&&!policy_record&&!maintenance_record&&!directory_record&&!upstream_record&&!profile_record&&!generation_record&&!matches!(name,PRIVATE|PENDING|INTENT|PREPARED|DELEGATING|COMPLETE|ENROLLMENT|"state.key"|"state.bin"|".provision.pending"|"runtime-bootstrap.json"|".runtime.pending"|"tls-import.intent.json"|"tls-import.complete.json"|"tls-issuance.intent.json"|"tls-issuance.complete.json")
            ||!matches!(mode,0o600|0o644)||directory_record&&mode!=0o600{return Err(refused());}
        #[cfg(test)]
        if name==PRIVATE{fault(Fault::PrivateBeforeCreate)?;}
        let name_c=std::ffi::CString::new(name)?;
        lease()?;
        let raw=unsafe{libc::openat(self.file.as_raw_fd(),name_c.as_ptr(),
            libc::O_WRONLY|libc::O_CREAT|libc::O_EXCL|libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC,0o600)};
        if raw<0{return Err(std::io::Error::last_os_error().into());}
        let mut file=unsafe{File::from_raw_fd(raw)};
        #[cfg(test)]
        if name==".generation.writing.json"{fault(Fault::RenewReceiptCreate)?;}
        #[cfg(test)]
        if name==".milvago-directories.intent.json"{fault(Fault::DirectoryIntentCreate)?;}
        #[cfg(test)]
        if name=="runtime-bootstrap.json"{fault(Fault::RuntimeIntentCreate)?;}
        #[cfg(test)]
        if name==".provision.pending"{fault(Fault::ProvisionCreate)?;}
        #[cfg(test)]
        if name==PRIVATE{fault(Fault::PrivateAfterCreate)?;}
        let metadata=file.metadata()?;
        if !metadata.is_file()||metadata.uid()!=0||metadata.nlink()!=1||metadata.mode()&0o7777!=0o600{return Err(refused());}
        if package_record||release_mutation||release_origin||release_executable||release_handoff||release_admission||network_generation_record||quota_record||network_job_record||lifecycle_record||provider_request||unpublish_record||retirement_record||account_record||component_record||directory_record||layout_record||launchd_record||start_record||jobs_record||binaries_record||review_bundle_record||application_bundle_record||application_expected_record{
            lease()?;
            directories::fresh_group_leased(&file,lease)?;
        }
        lease()?;
        file.write_all(bytes)?;
        #[cfg(test)]
        if name==".milvago-directories.intent.json"{fault(Fault::DirectoryIntentWrite)?;}
        #[cfg(test)]
        if name=="runtime-bootstrap.json"{fault(Fault::RuntimeIntentWrite)?;}
        #[cfg(test)]
        if name==".provision.pending"{fault(Fault::ProvisionWrite)?;}
        #[cfg(test)]
        if name==PRIVATE{fault(Fault::PrivateAfterWrite)?;}
        lease()?;
        if unsafe{libc::fchmod(file.as_raw_fd(),mode as libc::mode_t)}!=0{return Err(std::io::Error::last_os_error().into());}
        sync(&file)?;sync(&self.file)?;self.check()?;
        let record=self.record(name,limit,mode==0o600)?;
        if record.bytes()!=bytes||record.metadata.mode()&0o7777!=mode||identity(&record.metadata)!=identity(&file.metadata()?){return Err(refused());}
        record.durable(self)?;close(file)?;lease()?;Ok(record)
    }
    pub(super) fn private_binding(&self)->Result<Option<Record>>{
        if !self.private{return Err(refused());}
        let value=self.optional(PRIVATE)?;
        if let Some(value)=&value{if value.metadata.mode()&0o7777!=0o600{return Err(refused());}}
        Ok(value)
    }
    pub(super) fn public_binding(&self)->Result<Option<Record>>{
        if self.private{return Err(refused());}
        let value=self.optional(PUBLIC)?;
        if let Some(value)=&value{if value.metadata.mode()&0o7777!=0o644{return Err(refused());}}
        Ok(value)
    }
    pub(super) fn pending_binding(&self)->Result<Option<Record>>{
        if self.private{return Err(refused());}
        let value=self.optional(PENDING)?;
        if let Some(value)=&value{if value.metadata.mode()&0o7777!=0o644{return Err(refused());}}Ok(value)
    }
    pub(super) fn save_private_leased(&self,bytes:&[u8],lease:&impl Fn()->Result<()>)->Result<Record>{
        if !self.private{return Err(refused());}self.create_leased(PRIVATE,bytes,0o600,lease)
    }
    pub(super) fn publish(&self,bytes:&[u8],current:Option<Record>,pending:Option<Record>,fresh:bool,mut guard:impl FnMut()->Result<()>,lease:&impl Fn()->Result<()>)->Result<Record>{
        self.check()?;if self.private{return Err(refused());}guard()?;
        if fresh&&(self.has_entry(PUBLIC)?||self.has_entry(PENDING)?){return Err(refused());}
        if let Some(current)=current{
            if pending.is_some()||self.has_entry(PENDING)?||current.bytes()!=bytes{return Err(refused());}
            current.check_bytes(self)?;
            current.durable(self)?;guard()?;current.check_bytes(self)?;lease()?;return Ok(current);
        }
        if self.has_entry(PUBLIC)?{return Err(refused());}
        let mut pending=match pending{
            Some(value)=>{
                if value.bytes()!=bytes||value.metadata.mode()&0o7777!=0o644{return Err(refused());}
                value.check_bytes(self)?;
                value.durable(self)?;value
            },
            None=>self.create_leased(PENDING,bytes,0o644,lease)?,
        };
        #[cfg(test)]
        fault(Fault::PublicStaged)?;
        guard()?;pending.check(self)?;self.check()?;
        #[cfg(test)]
        fault(Fault::BeforeRename)?;
        lease()?;
        #[cfg(target_os="macos")]
        let result=unsafe{libc::renameatx_np(self.file.as_raw_fd(),c".anchor.pending".as_ptr(),self.file.as_raw_fd(),c"anchor.json".as_ptr(),libc::RENAME_EXCL)};
        #[cfg(all(test,target_os="linux"))]
        let result=unsafe{libc::renameat2(self.file.as_raw_fd(),c".anchor.pending".as_ptr(),self.file.as_raw_fd(),c"anchor.json".as_ptr(),libc::RENAME_NOREPLACE)};
        #[cfg(not(any(target_os="macos",all(test,target_os="linux"))))]
        let result=-1;
        if result!=0{return Err(std::io::Error::last_os_error().into());}
        // Rename may change ctime. Keep the original descriptor, inode and
        // bytes; only the fixed name and the rename's metadata are advanced.
        let renamed=pending.file.metadata()?;
        if (renamed.dev(),renamed.ino(),renamed.mode(),renamed.uid(),renamed.gid(),renamed.nlink(),renamed.len(),renamed.mtime(),renamed.mtime_nsec())
            !=(pending.metadata.dev(),pending.metadata.ino(),pending.metadata.mode(),pending.metadata.uid(),pending.metadata.gid(),pending.metadata.nlink(),pending.metadata.len(),pending.metadata.mtime(),pending.metadata.mtime_nsec()){return Err(refused());}
        pending.name=PUBLIC;pending.metadata=renamed;pending.check_bytes(self)?;
        #[cfg(test)]
        fault(Fault::AfterRename)?;
        sync(&self.file)?;sync(&pending.file)?;guard()?;
        #[cfg(test)]
        fault(Fault::AfterSync)?;
        pending.durable(self)?;guard()?;pending.check_bytes(self)?;lease()?;Ok(pending)
    }
}
