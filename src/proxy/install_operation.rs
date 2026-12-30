//! One-shot Root command supervision. The worker repeats every installation
//! check; neither its argument nor a successful exit is an activation receipt.
use std::{ffi::OsStr,time::{Duration,Instant}};

#[path="install_initial_refusal.rs"]
pub(super) mod initial;

#[cfg(target_os="macos")]
const INSPECT_UPDATED: &str = "inspect-installed-release";
#[cfg(target_os="macos")]
const RECONCILE_UPDATED: &str = "reconcile-installed-release";
#[cfg(target_os="macos")]
const FINALIZE_UPDATED: &str = "archive-completed-release";
pub(super) const WORKER:&str="--macos-root-worker";
pub const SUCCESSOR_WORKER:&str="--macos-release-successor-worker";
pub const MUTATION_WORKER:&str="--macos-release-mutation-worker";
#[cfg(any(target_os="macos",all(test,target_os="linux")))]
#[path="install_operation_successor.rs"]
mod successor;
#[cfg(any(target_os="macos",all(test,target_os="linux")))]
#[path="install_operation_mutation.rs"]
pub(super) mod mutation;
#[cfg(any(target_os="macos",all(test,target_os="linux")))]
#[path="install_operation_update.rs"]
mod update;
#[cfg(target_os="macos")]
pub(super) use successor::run as exchange_successor;
pub const COMPONENT_WORKER:&str="--macos-component-installation-worker";
pub const COMPONENT_START_WORKER:&str="--macos-component-start-worker";
#[cfg(target_os="macos")]
#[path="install_operation_discovery.rs"]
pub(super) mod discovery;
const BUDGET:Duration=Duration::from_secs(40);
pub(super) const COMPLETE_BUDGET:Duration=Duration::from_secs(120);
// One pass covers enrollment, preparation, publication and service startup.
// No other operation may request this longer window through its input.
pub(super) const FIRST_SETUP_WINDOW:Duration=Duration::from_secs(300);
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(super) enum Operation{UpdateRelease,ExchangeSuccessor,PrepareReleaseExecutable,PrepareReleaseHandoff,ImportRelease,StageRelease,PrepareRelease,PrepareCampaign,PrepareEnrolledPackage,RepairServiceStart,RepairSelector,MigrateCoordinator,ReconcileFrozenQuota,FreezeCoordinator,SealLifecycle,RetiredProcesses,ProbeCoordinator,AuthorizeProviderRetirement,UnpublishServiceJobs,RetireServiceJobs,Complete,Bootstrap,Directories,Account,Runtime,Provision,Enroll,Anchor,Handoff,ServiceLayout,ServiceJobs,PublishServiceJobs,StartServiceJobs,Binaries,ReviewBundle,ApplicationBundle,Components,ServicePreflight,Preparation,Finish,ReviewLayout,Tls,Issue,Renew,PrepareMaintenance,Maintain,Upstreams,Profile,Policy}
impl Operation{
    pub(super) fn parse(value:&OsStr)->Option<Self>{
        Some(match value.to_str()?{
            "update-macos-release"=>Self::UpdateRelease,
            "exchange-macos-release-successor"=>Self::ExchangeSuccessor,
            "prepare-macos-release-executable"=>Self::PrepareReleaseExecutable,
            "prepare-macos-release-handoff"=>Self::PrepareReleaseHandoff,
            "import-macos-release-artifacts"=>Self::ImportRelease,
            "stage-macos-release-transition"=>Self::StageRelease,
            "prepare-macos-campaign"=>Self::PrepareCampaign,
            "prepare-enrolled-release-executable"=>Self::PrepareEnrolledPackage,
            "repair-macos-service-start"=>Self::RepairServiceStart,
            "prepare-macos-release-transition"=>Self::PrepareRelease,
            "repair-macos-network-selection"=>Self::RepairSelector,
            "migrate-macos-network-coordinator"=>Self::MigrateCoordinator,
            "reconcile-macos-frozen-quota"=>Self::ReconcileFrozenQuota,
            "freeze-macos-network-coordinator"=>Self::FreezeCoordinator,
            "seal-macos-network-lifecycle"=>Self::SealLifecycle,
            "check-macos-retired-processes"=>Self::RetiredProcesses,
            "check-macos-network-coordinator"=>Self::ProbeCoordinator,
            "authorize-macos-provider-retirement"=>Self::AuthorizeProviderRetirement,
            "unpublish-macos-service-jobs"=>Self::UnpublishServiceJobs,
            "retire-macos-service-jobs"=>Self::RetireServiceJobs,
            "install-macos-agent"=>Self::Complete,
            "bootstrap-macos-installation"=>Self::Bootstrap,
            "prepare-macos-directories"=>Self::Directories,"prepare-macos-service-account"=>Self::Account,"prepare-macos-runtime"=>Self::Runtime,
            "prepare-macos-service-layout"=>Self::ServiceLayout,
            "prepare-macos-service-jobs"=>Self::ServiceJobs,
            "publish-macos-service-jobs"=>Self::PublishServiceJobs,
            "start-macos-services"=>Self::StartServiceJobs,
            "install-macos-service-binaries"=>Self::Binaries,
            "install-macos-review-bundle"=>Self::ReviewBundle,
            "install-macos-application-bundle"=>Self::ApplicationBundle,
            "install-macos-components"=>Self::Components,
            "verify-macos-service-installation"=>Self::ServicePreflight,
            "prepare-macos-installation"=>Self::Preparation,
            "finish-macos-installation"=>Self::Finish,
            "prepare-macos-review-layout"=>Self::ReviewLayout,
            "import-macos-provision"=>Self::Provision,"enroll-macos-root"=>Self::Enroll,
            "publish-macos-anchor"=>Self::Anchor,"handoff-macos-service-state"=>Self::Handoff,
            "import-macos-tls"=>Self::Tls,"issue-macos-tls"=>Self::Issue,
            "renew-macos-tls"=>Self::Renew,
            "prepare-macos-tls-maintenance"=>Self::PrepareMaintenance,"maintain-macos-tls"=>Self::Maintain,
            "import-macos-upstreams"=>Self::Upstreams,"export-macos-tls-profile"=>Self::Profile,"refresh-macos-tls-policy"=>Self::Policy,_=>return None,
        })
    }
    fn name(self)->&'static str{match self{
        Self::UpdateRelease=>"update-macos-release",
        Self::ExchangeSuccessor=>"exchange-macos-release-successor",
        Self::PrepareReleaseExecutable=>"prepare-macos-release-executable",
        Self::PrepareReleaseHandoff=>"prepare-macos-release-handoff",
        Self::ImportRelease=>"import-macos-release-artifacts",
        Self::StageRelease=>"stage-macos-release-transition",
        Self::PrepareCampaign=>"prepare-macos-campaign",
        Self::PrepareEnrolledPackage=>"prepare-enrolled-release-executable",
        Self::RepairServiceStart=>"repair-macos-service-start",
        Self::PrepareRelease=>"prepare-macos-release-transition",
        Self::RepairSelector=>"repair-macos-network-selection",
        Self::MigrateCoordinator=>"migrate-macos-network-coordinator",
        Self::ReconcileFrozenQuota=>"reconcile-macos-frozen-quota",
        Self::FreezeCoordinator=>"freeze-macos-network-coordinator",
        Self::SealLifecycle=>"seal-macos-network-lifecycle",
        Self::RetiredProcesses=>"check-macos-retired-processes",
        Self::ProbeCoordinator=>"check-macos-network-coordinator",
        Self::AuthorizeProviderRetirement=>"authorize-macos-provider-retirement",
        Self::UnpublishServiceJobs=>"unpublish-macos-service-jobs",
        Self::RetireServiceJobs=>"retire-macos-service-jobs",
        Self::Complete=>"install-macos-agent",
        Self::Bootstrap=>"bootstrap-macos-installation",
        Self::Directories=>"prepare-macos-directories",Self::Account=>"prepare-macos-service-account",Self::Runtime=>"prepare-macos-runtime",
        Self::ServiceLayout=>"prepare-macos-service-layout",
        Self::ServiceJobs=>"prepare-macos-service-jobs",
        Self::PublishServiceJobs=>"publish-macos-service-jobs",
        Self::StartServiceJobs=>"start-macos-services",
        Self::Binaries=>"install-macos-service-binaries",
        Self::ReviewBundle=>"install-macos-review-bundle",
        Self::ApplicationBundle=>"install-macos-application-bundle",
        Self::Components=>"install-macos-components",
        Self::ServicePreflight=>"verify-macos-service-installation",
        Self::Preparation=>"prepare-macos-installation",
        Self::Finish=>"finish-macos-installation",
        Self::ReviewLayout=>"prepare-macos-review-layout",
        Self::Provision=>"import-macos-provision",Self::Enroll=>"enroll-macos-root",
        Self::Anchor=>"publish-macos-anchor",Self::Handoff=>"handoff-macos-service-state",
        Self::Tls=>"import-macos-tls",Self::Issue=>"issue-macos-tls",
        Self::Renew=>"renew-macos-tls",
        Self::PrepareMaintenance=>"prepare-macos-tls-maintenance",Self::Maintain=>"maintain-macos-tls",
        Self::Upstreams=>"import-macos-upstreams",Self::Profile=>"export-macos-tls-profile",Self::Policy=>"refresh-macos-tls-policy",
    }}
    fn file_ceiling(self)->libc::rlim_t{if matches!(self,Self::PrepareEnrolledPackage|Self::PrepareCampaign|Self::UpdateRelease|Self::ExchangeSuccessor|Self::PrepareReleaseExecutable|Self::PrepareReleaseHandoff|Self::ImportRelease|Self::StageRelease|Self::Complete|Self::Binaries|Self::ReviewBundle|Self::ApplicationBundle|Self::Components|Self::Preparation|Self::Finish){128*1024*1024}else{64*1024*1024}}
    fn stdin(self)->bool{matches!(self,Self::RepairServiceStart|Self::ImportRelease|Self::PrepareRelease|Self::Complete|Self::Bootstrap|Self::Account|Self::Runtime|Self::Provision|Self::Upstreams|Self::Policy|Self::ReviewLayout|Self::Preparation|Self::Finish)}
    // The complete transaction performs all standalone operations. Its fixed
    // allowance is selected by the closed operation, never by request data.
    fn budget(self)->Duration{if self==Self::Complete{FIRST_SETUP_WINDOW}else if matches!(self,Self::UpdateRelease|Self::PrepareCampaign|Self::PrepareEnrolledPackage|Self::RepairServiceStart){COMPLETE_BUDGET}else{BUDGET}}
    fn deadline(self,started:Instant)->Result<Instant,Error>{started.checked_add(self.budget()).ok_or(Error::Preparation)}
    fn fallback_seconds(self)->u32{self.budget().as_secs()as u32+5}
    fn cpu_ceiling(self)->libc::rlim_t{if self==Self::Complete{180}else if matches!(self,Self::UpdateRelease|Self::PrepareCampaign|Self::PrepareEnrolledPackage|Self::RepairServiceStart){90}else{30}}
}
#[derive(Debug,PartialEq,Eq)]
pub(super) enum Error{Preparation,Expired,Operation,Cleanup}
fn identity(real:u32,effective:u32)->Result<(),Error>{if real==0&&effective==0{Ok(())}else{Err(Error::Preparation)}}
fn signal_policy()->Result<(),Error>{
    let mut action=unsafe{std::mem::zeroed::<libc::sigaction>()};
    if unsafe{libc::sigaction(libc::SIGCHLD,std::ptr::null(),&mut action)}!=0
        ||action.sa_sigaction!=libc::SIG_DFL||action.sa_flags&libc::SA_NOCLDWAIT!=0{return Err(Error::Preparation);}Ok(())
}
#[cfg(target_os="macos")]
fn observed(pid:libc::pid_t)->Result<bool,Error>{
    use super::child_status::{self,Event};
    Ok(child_status::observe(pid).ok_or(Error::Cleanup)?==Event::Exited)
}
#[cfg(not(target_os="macos"))]
fn observed(pid:libc::pid_t)->Result<bool,Error>{
    let mut info=unsafe{std::mem::zeroed::<libc::siginfo_t>()};
    loop{
        if unsafe{libc::waitid(libc::P_PID,pid as u32,&mut info,libc::WEXITED|libc::WNOHANG|libc::WNOWAIT)}==0{break;}
        if std::io::Error::last_os_error().kind()!=std::io::ErrorKind::Interrupted{return Err(Error::Cleanup);}
    }
    #[cfg(target_os="linux")]let actual=unsafe{info.si_pid()};
    #[cfg(not(target_os="linux"))]let actual=info.si_pid;
    observed_pid(pid,actual)
}
#[cfg(any(test,not(target_os="macos")))]
fn observed_pid(requested:libc::pid_t,actual:libc::pid_t)->Result<bool,Error>{
    if requested<=1{return Err(Error::Cleanup);}
    match actual{0=>Ok(false),pid if pid==requested=>Ok(true),_=>Err(Error::Cleanup)}
}
// An observation, not caller authentication. The update survey separately pins
// the same child's task/audit/signature and retains its unreaped Nested owner.
pub(in crate::proxy) fn require_running_child(pid:u32)->Result<(),Error>{
    identity(unsafe{libc::getuid()},unsafe{libc::geteuid()})?;
    if pid<=1||pid>i32::MAX as u32{return Err(Error::Preparation);}
    signal_policy()?;
    // A stopped child is not a running child, even though cleanup must still
    // retain it. Admission requires a quiet observation, not just "not exited".
    #[cfg(target_os="macos")]
    {
        use super::child_status::{self,Event};
        match child_status::observe(pid as i32).ok_or(Error::Cleanup)?{
            Event::Quiet=>Ok(()),
            Event::Nonterminal|Event::Exited=>Err(Error::Operation),
        }
    }
    #[cfg(not(target_os="macos"))]
    if observed(pid as i32)?{Err(Error::Operation)}else{Ok(())}
}
struct Owned{pid:Option<libc::pid_t>,lost:bool}
impl Owned{
    fn observe(&mut self)->Result<bool,Error>{
        let result=signal_policy().and_then(|_|observed(self.pid.ok_or(Error::Cleanup)?));
        if result.is_err(){self.lost=true;}result
    }
    fn stop(&mut self)->Result<std::process::ExitStatus,Error>{
        use std::os::unix::process::ExitStatusExt;
        if self.lost{return Err(Error::Cleanup);}let terminal=self.observe()?;
        #[cfg(not(target_os="macos"))]let _=terminal;
        let pid=self.pid.ok_or(Error::Cleanup)?;
        // WNOWAIT retains the leader's PID until after group cleanup. Never
        // signal a remembered PGID after its child has been reaped or lost.
        if unsafe{libc::kill(-pid,libc::SIGKILL)}!=0{
            let error=std::io::Error::last_os_error().raw_os_error();
            if error!=Some(libc::ESRCH){
                // Darwin skips zombies when signaling a group. EPERM alone
                // does not prove emptiness: retain the leader and inspect every
                // member before accepting this completed-command case.
                #[cfg(target_os="macos")]
                {if error!=Some(libc::EPERM)||!terminal||!native::group_has_only_exited(pid)?{return Err(Error::Cleanup);}}
                #[cfg(not(target_os="macos"))]
                return Err(Error::Cleanup);
            }
        }
        let mut status=0;
        loop{
            let result=unsafe{libc::waitpid(pid,&mut status,0)};
            if result==pid{self.pid=None;return Ok(std::process::ExitStatus::from_raw(status));}
            if std::io::Error::last_os_error().kind()!=std::io::ErrorKind::Interrupted{self.lost=true;return Err(Error::Cleanup);}
        }
    }
}
impl Drop for Owned{fn drop(&mut self){if self.pid.is_some()&&!self.lost{let _=self.stop();}}}
// A child inside the outer worker's group owns only its PID. Never pass this
// PID to the session-group cleanup path above: its PGID is the parent's PID.
struct Nested{pid:Option<libc::pid_t>,lost:bool}
impl Nested{
    fn observe(&mut self)->Result<bool,Error>{
        let result=signal_policy().and_then(|_|observed(self.pid.ok_or(Error::Cleanup)?));
        if result.is_err(){self.lost=true;}result
    }
    fn stop(&mut self)->Result<std::process::ExitStatus,Error>{
        use std::os::unix::process::ExitStatusExt;
        if self.lost{return Err(Error::Cleanup);}let terminal=self.observe()?;let pid=self.pid.ok_or(Error::Cleanup)?;
        if !terminal&&unsafe{libc::kill(pid,libc::SIGKILL)}!=0&&std::io::Error::last_os_error().raw_os_error()!=Some(libc::ESRCH){return Err(Error::Cleanup);}
        let mut status=0;loop{
            let result=unsafe{libc::waitpid(pid,&mut status,0)};
            if result==pid{self.pid=None;return Ok(std::process::ExitStatus::from_raw(status));}
            if std::io::Error::last_os_error().kind()!=std::io::ErrorKind::Interrupted{self.lost=true;return Err(Error::Cleanup);}
        }
    }
}
impl Drop for Nested{fn drop(&mut self){if self.pid.is_some()&&!self.lost{let _=self.stop();}}}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::proxy) enum ReleaseReader { Mutator, Recovery }

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(i32)]
pub(in crate::proxy) enum Inspection { Service = 70, Decision = 71, Published = 72, Running = 73 }
impl Inspection {
    fn decode(status: std::process::ExitStatus) -> Result<Self, Error> {
        match status.code() {
            Some(70) => Ok(Self::Service), Some(71) => Ok(Self::Decision),
            Some(72) => Ok(Self::Published), Some(73) => Ok(Self::Running), _ => Err(Error::Operation),
        }
    }
    #[cfg(target_os="macos")]
    fn message(self) -> &'static str {
        match self {
            Self::Service => "installed successor and service account configuration verified; no durable update decision observed",
            Self::Decision => "installed successor, service account configuration and durable update decision verified; coordinator publication pending",
            Self::Running => "installed successor services running",
            Self::Published => "installed successor, service account configuration, durable update decision and coordinator publication verified; activation pending",
        }
    }
}
#[cfg(target_os="macos")]
const RECOVERY_SERVICE_READ: &str = "read-installed-release-service";
enum ServiceObservation<'a>{Active(&'a super::service_check::Request,Option<&'a milvago_macos_artifact_identity::ExpectedInstalledBinary>),Release(&'a super::service_check::ReleaseRequest, ReleaseReader),Parent(&'a super::service_check::ParentReleaseRequest,&'a milvago_macos_artifact_identity::ExpectedInstalledBinary)}
impl ServiceObservation<'_>{
    fn bytes(&self)->crate::Result<Vec<u8>>{match self{Self::Active(value,_)=>value.bytes(),Self::Release(value,_)=>value.bytes(),Self::Parent(value,_)=>value.bytes()}}
    fn check_reply(&self,bytes:&[u8])->crate::Result<()>{match self{Self::Active(value,_)=>value.check_reply(bytes),Self::Release(value,_)=>value.check_reply(bytes),Self::Parent(value,_)=>value.check_reply(bytes)}}
}
fn exchange(child:Nested,channel:&mut super::service_check::Channel,request:&super::service_check::Request,guard:impl FnMut()->crate::Result<()>)->crate::Result<()>{
    exchange_service(child,channel,&ServiceObservation::Active(request,None),guard)
}
fn exchange_service(mut child:Nested,channel:&mut super::service_check::Channel,request:&ServiceObservation<'_>,mut guard:impl FnMut()->crate::Result<()>)->crate::Result<()>{
    let result=(||->crate::Result<()>{
        channel.send(&request.bytes()?,&mut guard)?;
        let reply=channel.receive(&mut guard)?;request.check_reply(&reply)?;
        loop{guard()?;if child.observe().map_err(|_|"macOS child ownership lost")?{break;}std::thread::sleep(Duration::from_millis(10));}
        if !child.stop().map_err(|_|"macOS child cleanup failed")?.success(){return Err("macOS service child refused".into());}guard()
    })();
    let cleanup:crate::Result<()>=if child.pid.is_some(){child.stop().map(|_|()).map_err(|_|"macOS child cleanup failed".into())}else{Ok(())};
    result.and(cleanup)?;guard()
}
#[cfg(all(test,target_os="linux"))]
pub(super) fn fixture_service_exchange(request:&super::service_check::Request,path:&std::path::Path,mode:&str,guard:&mut dyn FnMut()->crate::Result<()>)->crate::Result<()>{
    tests::fixture_service_exchange(request,path,mode,guard)
}
#[cfg(all(test,target_os="linux"))]
pub(super) fn fixture_release_service_exchange(request:&super::service_check::ReleaseRequest,path:&std::path::Path,mode:&str,guard:&mut dyn FnMut()->crate::Result<()>)->crate::Result<()>{
    tests::fixture_release_service_exchange(request,path,mode,guard)
}
#[cfg(all(test,target_os="linux"))]
pub(super) fn fixture_parent_service_exchange(request:&super::service_check::ParentReleaseRequest,expected:&milvago_macos_artifact_identity::ExpectedInstalledBinary,path:&std::path::Path,mode:&str,guard:&mut dyn FnMut()->crate::Result<()>)->crate::Result<()>{
    tests::fixture_parent_service_exchange(request,expected,path,mode,guard)
}
fn supervise(child:Owned,deadline:Instant,verify:impl FnOnce()->Result<(),Error>)->Result<(),Error>{
    supervise_clock(child,deadline,verify,Instant::now)
}

#[cfg(target_os="macos")]
pub(super) fn lifecycle_exchange(request:&super::lifecycle_service::Request)->Result<super::lifecycle_service::Delivery,Error>{
    lifecycle_exchange_capped(request,Instant::now()+BUDGET,&||Ok(()))
}
#[cfg(target_os="macos")]
pub(super) fn lifecycle_exchange_capped(request:&super::lifecycle_service::Request,outer:Instant,external:&impl Fn()->crate::Result<()>)->Result<super::lifecycle_service::Delivery,Error>{
    use std::os::fd::IntoRawFd;
    external().map_err(|_|Error::Expired)?;if Instant::now()>=outer{return Err(Error::Expired);}
    identity(unsafe{libc::getuid()},unsafe{libc::geteuid()})?;signal_policy()?;
    let mut continuous=super::clock::capture().map_err(|_|Error::Preparation)?;
    let wall=std::time::SystemTime::now();let started=Instant::now();let deadline=(started+BUDGET).min(outer);
    let executable=std::env::current_exe().map_err(|_|Error::Preparation)?;
    let retained=crate::protected_unix::verify(&executable,crate::protected_unix::Leaf::Executable).map_err(|_|Error::Preparation)?;
    let before=native::file_identity(&retained)?;
    let(mut channel,endpoint)=super::service_check::Channel::pair().map_err(|_|Error::Preparation)?;
    let spawned=native::spawn_protocol(&executable,&[OsStr::new(super::lifecycle_service::WORKER)],&endpoint);
    let(mut child,spawn_error)=match spawned{Ok(child)=>(Some(child),None),Err(error)=>(None,Some(error))};
    let endpoint_closed=unsafe{libc::close(endpoint.into_raw_fd())}==0;
    let guard=||->crate::Result<()>{external()?;
        if Instant::now()>=deadline{return Err("lifecycle supervisor expired".into());}
        if native::file_identity(&retained).map_err(|_|"lifecycle executable unavailable")?!=before{return Err("lifecycle executable changed".into());}
        Ok(())
    };
    let result=(||->Result<super::lifecycle_service::Delivery,Error>{
        if !endpoint_closed{return Err(Error::Cleanup);}guard().map_err(|_|Error::Expired)?;
        if let Some(error)=spawn_error{return Err(error);}
        if child.is_none(){return Err(Error::Preparation);}
        channel.send(&request.bytes().map_err(|_|Error::Preparation)?,&guard).map_err(|_|Error::Operation)?;
        let bytes=channel.receive(&guard).map_err(|_|Error::Operation)?;
        let reply=super::lifecycle_service::Reply::parse(&bytes,request).map_err(|_|Error::Operation)?;
        let reply=reply.delivery(started,wall,continuous.take()).map_err(|_|Error::Expired)?;
        loop{
            guard().map_err(|_|Error::Expired)?;
            if child.as_mut().ok_or(Error::Cleanup)?.observe()?{break;}
            std::thread::sleep(Duration::from_millis(10));
        }
        if !child.as_mut().ok_or(Error::Cleanup)?.stop()?.success(){return Err(Error::Operation);}
        guard().map_err(|_|Error::Expired)?;
        let named=crate::protected_unix::verify(&executable,crate::protected_unix::Leaf::Executable).map_err(|_|Error::Preparation)?;
        let same=native::file_identity(&named).is_ok_and(|value|value==before);
        let closed=unsafe{libc::close(named.into_raw_fd())}==0;
        if !closed{return Err(Error::Cleanup);}if !same{return Err(Error::Preparation);}Ok(reply)
    })();
    let cleanup=match &mut child{Some(child)if child.pid.is_some()=>child.stop().map(|_|()),_=>Ok(())};
    let channel_closed=channel.close().is_ok();let executable_closed=unsafe{libc::close(retained.into_raw_fd())}==0;
    cleanup?;
    if !channel_closed||!executable_closed{return Err(Error::Cleanup);}
    if Instant::now()>=deadline{return Err(Error::Expired);}
    external().map_err(|_|Error::Expired)?;result.and_then(|reply|{reply.check().map_err(|_|Error::Expired)?;Ok(reply)})
}

#[cfg(target_os="macos")]
pub(super) fn check_retired_processes()->crate::Result<()>{run(Operation::RetiredProcesses)}
#[cfg(target_os="macos")]
pub(super) fn probe_network_coordinator()->crate::Result<()>{
    run(Operation::ProbeCoordinator)
}
/// Old releases already implement this read-only challenge under their enrolled identity.
#[cfg(target_os = "macos")]
pub(super) fn probe_with_enrolled_agent(
    expected: &milvago_macos_artifact_identity::ExpectedInstalledBinary, policy: &super::peer::MacPeerPolicy,
    deadline: Instant,
) -> crate::Result<()> {
    use crate::protected_unix::{Leaf, verify};
    use milvago_macos_artifact_identity::{InstalledBinaryRole, inspect_installed_binary};
    identity(unsafe { libc::getuid() }, unsafe { libc::geteuid() }).map_err(|_| "enrolled probe requires root")?;
    signal_policy().map_err(|_| "enrolled probe child ownership unavailable")?;
    let path = expected.path();
    if expected.role() != InstalledBinaryRole::Agent || path != std::path::Path::new(super::service_release_job::program()) {
        return Err("unrecognized enrolled probe executable".into());
    }
    let file = verify(&path, Leaf::Executable)?;
    let original = native::file_identity(&file).map_err(|_| "enrolled probe file unavailable")?;
    let check = || -> Result<(), Error> {
        if Instant::now() >= deadline { return Err(Error::Expired); }
        let named = verify(&path, Leaf::Executable).map_err(|_| Error::Preparation)?;
        if native::file_identity(&named)? != original || native::file_identity(&file)? != original {
            return Err(Error::Preparation);
        }
        Ok(())
    };
    check().map_err(|_| "enrolled probe file changed")?;
    if !inspect_installed_binary(expected).is_ok_and(|observed| observed.matches(expected)) {
        return Err("enrolled probe signature refused".into());
    }
    check().map_err(|_| "enrolled probe file changed")?;
    let args = [OsStr::new(WORKER), OsStr::new(Operation::ProbeCoordinator.name())];
    let child = native::spawn(&path, &args, false).map_err(|_| "enrolled probe failed to start")?;
    let pid = child.pid.ok_or("enrolled probe child missing")?;
    supervise(child, deadline, || {
        check()?;
        let running = super::macos::processes::RootPeer::observe(pid as u32, policy, deadline)
            .map_err(|_| Error::Preparation)?;
        let checked = running.check_owned_child().and_then(|_| running.revalidate());
        let closed = running.close();
        checked.and(closed).map_err(|_| Error::Preparation)?;
        check()
    }).map_err(|error| match error {
        Error::Preparation => "enrolled probe child identity unavailable",
        Error::Expired => "enrolled probe child timed out",
        Error::Operation => "enrolled probe child refused the challenge",
        Error::Cleanup => "enrolled probe child cleanup failed",
    })?;
    check().map_err(|_| "enrolled probe file changed".into())
}

#[cfg(target_os="macos")]
pub(super) fn lifecycle_worker()->crate::Result<()>{
    identity(unsafe{libc::getuid()},unsafe{libc::geteuid()}).map_err(|_|"Root lifecycle child required")?;
    worker_limits_profile(128,1024*1024).map_err(|_|"lifecycle child limits unavailable")?;
    let mut limit=libc::rlimit{rlim_cur:0,rlim_max:0};
    if unsafe{libc::getrlimit(libc::RLIMIT_NOFILE,&mut limit)}!=0{return Err("lifecycle descriptors unavailable".into());}
    limit.rlim_max=limit.rlim_max.min(256);limit.rlim_cur=limit.rlim_cur.min(limit.rlim_max);
    if limit.rlim_cur<128||unsafe{libc::setrlimit(libc::RLIMIT_NOFILE,&limit)}!=0{return Err("lifecycle descriptor limit refused".into());}
    group_fallback().map_err(|_|"lifecycle child session unavailable")?;unsafe{libc::alarm(45);}
    super::policy::installation::network_lifecycle_worker()
}
fn supervise_clock(child:Owned,deadline:Instant,verify:impl FnOnce()->Result<(),Error>,now:impl FnMut()->Instant)->Result<(),Error>{
    if supervise_exit(child,deadline,verify,now)?.success(){Ok(())}else{Err(Error::Operation)}
}
fn supervise_exit(mut child:Owned,deadline:Instant,verify:impl FnOnce()->Result<(),Error>,mut now:impl FnMut()->Instant)->Result<std::process::ExitStatus,Error>{
    let result=(||{
        verify()?;
        loop{
            if now()>=deadline{return Err(Error::Expired);}
            if child.observe()?{return child.stop();}
            std::thread::sleep(Duration::from_millis(10));
        }
    })();
    if child.pid.is_some(){child.stop()?;}
    // Observation/kill/reap and descheduling can consume the remaining budget.
    // An already reaped success still cannot be accepted after the deadline.
    if result.is_ok()&&now()>=deadline{Err(Error::Expired)}else{result}
}

const UPDATE_DESCRIPTORS: libc::rlim_t = 1024;

fn descriptor_limits() -> crate::Result<libc::rlimit> {
    let mut limits = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limits) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(limits)
}

// Only the registered scheduler prepares its own soft limit before spawning a
// worker. Workers and direct administrative invocations keep their inherited limits.
fn prepare_job_descriptors(require_job: impl FnOnce() -> crate::Result<()>) -> crate::Result<()> {
    let mut limits = descriptor_limits()?;
    if limits.rlim_cur >= UPDATE_DESCRIPTORS { return Ok(()); }
    if limits.rlim_cur != 256 || limits.rlim_max < UPDATE_DESCRIPTORS {
        return Err("insufficient descriptor limit for scheduled macOS update".into());
    }
    require_job()?;
    limits.rlim_cur = UPDATE_DESCRIPTORS;
    if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limits) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let actual = descriptor_limits()?;
    if actual.rlim_cur != limits.rlim_cur || actual.rlim_max != limits.rlim_max {
        return Err("macOS update descriptor limits changed".into());
    }
    Ok(())
}

#[cfg(target_os = "macos")]
pub(super) fn prepare_maintenance_descriptors() -> crate::Result<()> {
    let deadline = Instant::now() + BUDGET;
    prepare_job_descriptors(|| super::macos::processes::UpdateJob::Maintenance.require_current(deadline))
}

pub(super) fn worker_limits()->Result<(),Error>{
    worker_limits_minimum(UPDATE_DESCRIPTORS)
}
fn worker_limits_for(operation:Operation)->Result<(),Error>{
    worker_limits_profile_capped(if matches!(operation,Operation::PrepareMaintenance|Operation::Maintain|Operation::Renew){256}else{UPDATE_DESCRIPTORS},operation.file_ceiling(),operation.cpu_ceiling())
}
fn worker_limits_minimum(minimum:libc::rlim_t)->Result<(),Error>{worker_limits_profile(minimum,64*1024*1024)}
fn worker_limits_profile(minimum:libc::rlim_t,file_ceiling:libc::rlim_t)->Result<(),Error>{
    worker_limits_profile_capped(minimum,file_ceiling,30)
}
fn worker_limits_profile_capped(minimum:libc::rlim_t,file_ceiling:libc::rlim_t,cpu:libc::rlim_t)->Result<(),Error>{
    // Root is exempt from NPROC on XNU; no process or hard memory bound is
    // claimed. The bound preflight intentionally execs one fresh copy of the
    // same authorized executable, under the outer worker's owned group.
    for (kind,ceiling) in [(libc::RLIMIT_CPU,cpu),(libc::RLIMIT_FSIZE,file_ceiling),(libc::RLIMIT_NOFILE,UPDATE_DESCRIPTORS),(libc::RLIMIT_CORE,0)]{
        let mut before=libc::rlimit{rlim_cur:0,rlim_max:0};
        if unsafe{libc::getrlimit(kind,&mut before)}!=0{return Err(Error::Preparation);}
        let hard=before.rlim_max.min(ceiling);let wanted=libc::rlimit{rlim_cur:before.rlim_cur.min(hard),rlim_max:hard};
        // Upstream publication retains 257 writers plus Source/record/reader
        // descriptors. Refuse a tighter caller budget before durable effects.
        if kind==libc::RLIMIT_NOFILE&&wanted.rlim_cur<minimum{return Err(Error::Preparation);}
        if unsafe{libc::setrlimit(kind,&wanted)}!=0{return Err(Error::Preparation);}
    }
    Ok(())
}

unsafe extern "C" fn expire_owned_group(_:i32){
    let pid=unsafe{libc::getpid()};
    if pid>0&&unsafe{libc::getpgrp()}==pid{unsafe{libc::kill(-pid,libc::SIGKILL);}}
    unsafe{libc::_exit(1);}
}
fn group_fallback()->Result<(),Error>{
    let pid=unsafe{libc::getpid()};
    if pid<=0||unsafe{libc::getpgrp()}!=pid||unsafe{libc::getsid(0)}!=pid{return Err(Error::Preparation);}
    if unsafe{libc::signal(libc::SIGALRM,expire_owned_group as *const ()as usize)}==libc::SIG_ERR{return Err(Error::Preparation);}Ok(())
}

#[cfg(target_os="macos")]
pub(super) fn service_worker()->crate::Result<()>{
    identity(unsafe{libc::getuid()},unsafe{libc::geteuid()}).map_err(|_|"macOS service check requires Root")?;
    let parent=unsafe{libc::getppid()};
    if parent<=1||unsafe{libc::getpgrp()}!=parent||unsafe{libc::getsid(0)}!=parent{return Err("macOS service check requires its supervised parent".into());}
    worker_limits_for(Operation::ServicePreflight).map_err(|_|"macOS service check limits unavailable")?;
    unsafe{libc::signal(libc::SIGALRM,libc::SIG_DFL);libc::alarm(45);}
    super::policy::installation::service_preflight_worker()
}
fn release_service_relation(pid:libc::pid_t,parent:libc::pid_t,group:libc::pid_t,session:libc::pid_t,parent_group:libc::pid_t,parent_session:libc::pid_t)->bool{
    pid>1&&parent>1&&group>1&&pid!=parent&&pid!=group&&parent!=group
        &&session==group&&parent_group==group&&parent_session==group
}
fn parent_release_service_relation(pid:libc::pid_t,parent:libc::pid_t,group:libc::pid_t,session:libc::pid_t,parent_group:libc::pid_t,parent_session:libc::pid_t)->bool{
    pid>1&&parent>1&&pid!=parent&&group==parent&&session==parent&&parent_group==parent&&parent_session==parent
}
#[cfg(target_os="macos")]
pub(super) fn check_parent_release_service_relation()->crate::Result<()>{
    let parent=unsafe{libc::getppid()};
    if !parent_release_service_relation(unsafe{libc::getpid()},parent,unsafe{libc::getpgrp()},unsafe{libc::getsid(0)},unsafe{libc::getpgid(parent)},unsafe{libc::getsid(parent)}){return Err("parent release service check lost its owned leader".into());}Ok(())
}
#[cfg(target_os="macos")]
pub(super) fn check_release_service_relation()->crate::Result<()>{
    let parent=unsafe{libc::getppid()};
    if !release_service_relation(unsafe{libc::getpid()},parent,unsafe{libc::getpgrp()},unsafe{libc::getsid(0)},
        unsafe{libc::getpgid(parent)},unsafe{libc::getsid(parent)}){return Err("release service check lost its supervised parent".into());}Ok(())
}
#[cfg(target_os="macos")]
impl ReleaseReader {
    pub(in crate::proxy) fn check_relation(self) -> crate::Result<()> {
        match self {
            Self::Mutator => check_release_service_relation(),
            Self::Recovery => check_parent_release_service_relation(),
        }
    }
}
#[cfg(target_os="macos")]
pub(super) fn release_service_worker(reader: ReleaseReader)->crate::Result<()>{
    identity(unsafe{libc::getuid()},unsafe{libc::geteuid()}).map_err(|_|"release service check requires Root")?;
    reader.check_relation()?;
    worker_limits_for(Operation::ServicePreflight).map_err(|_|"release service check limits unavailable")?;
    unsafe{libc::signal(libc::SIGALRM,libc::SIG_DFL);libc::alarm(45);}
    super::policy::installation::release_service_preflight_worker(reader)
}
#[cfg(target_os="macos")]
pub(super) fn parent_release_service_worker()->crate::Result<()>{
    identity(unsafe{libc::getuid()},unsafe{libc::geteuid()}).map_err(|_|"parent release service check requires Root")?;
    check_parent_release_service_relation()?;
    worker_limits_for(Operation::ServicePreflight).map_err(|_|"parent release service check limits unavailable")?;
    unsafe{libc::signal(libc::SIGALRM,libc::SIG_DFL);libc::alarm(45);}
    super::policy::installation::parent_release_service_preflight_worker()
}
#[cfg(target_os="macos")]
pub(super) fn successor_worker()->crate::Result<()>{
    identity(unsafe{libc::getuid()},unsafe{libc::geteuid()}).map_err(|_|"Root successor required")?;
    let parent=unsafe{libc::getppid()};
    if parent<=1||unsafe{libc::getpgrp()}!=parent||unsafe{libc::getsid(0)}!=parent{return Err("successor requires its owned Root parent".into());}
    worker_limits_for(Operation::ExchangeSuccessor).map_err(|_|"successor limits unavailable")?;
    unsafe{libc::signal(libc::SIGALRM,libc::SIG_DFL);libc::alarm(45);}
    super::policy::installation::release_successor_worker()
}
#[cfg(target_os="macos")]
pub(super) fn mutation_worker()->crate::Result<()>{
    identity(unsafe{libc::getuid()},unsafe{libc::geteuid()}).map_err(|_|"Root mutation child required")?;
    let parent=unsafe{libc::getppid()};
    if parent<=1||unsafe{libc::getpgrp()}!=parent||unsafe{libc::getsid(0)}!=parent{return Err("mutation child requires its owned Root parent".into());}
    worker_limits_for(Operation::UpdateRelease).map_err(|_|"mutation child limits unavailable")?;
    unsafe{libc::signal(libc::SIGALRM,libc::SIG_DFL);libc::alarm(COMPLETE_BUDGET.as_secs()as u32+5);}
    super::policy::installation::mutation_worker()
}
#[cfg(target_os="macos")]
pub(super) fn retirement_recovery_worker()->crate::Result<()>{
    identity(unsafe{libc::getuid()},unsafe{libc::geteuid()}).map_err(|_|"Root retirement recovery required")?;
    worker_limits_for(Operation::ExchangeSuccessor).map_err(|_|"retirement recovery limits unavailable")?;
    unsafe{libc::signal(libc::SIGALRM,libc::SIG_DFL);libc::alarm(45);}
    super::policy::installation::retirement_recovery_worker()
}

#[cfg(target_os="macos")]
pub(super) fn check_service(request:&super::service_check::Request,historical:Option<&milvago_macos_artifact_identity::ExpectedInstalledBinary>,verify:impl FnMut(&std::fs::File)->crate::Result<()>,guard:impl FnMut()->crate::Result<()>)->crate::Result<()>{
    check_service_observation(&ServiceObservation::Active(request,historical),verify,guard)
}
#[cfg(target_os="macos")]
pub(super) fn check_release_service(reader:ReleaseReader,request:&super::service_check::ReleaseRequest,verify:impl FnMut(&std::fs::File)->crate::Result<()>,guard:impl FnMut()->crate::Result<()>)->crate::Result<()>{
    check_service_observation(&ServiceObservation::Release(request,reader),verify,guard)
}
#[cfg(target_os="macos")]
pub(super) fn check_parent_service(request:&super::service_check::ParentReleaseRequest,expected:&milvago_macos_artifact_identity::ExpectedInstalledBinary,original:&super::clock::Cap,verify:impl FnMut(&std::fs::File)->crate::Result<()>,mut guard:impl FnMut()->crate::Result<()>)->crate::Result<()>{
    original.remaining()?;if request.original_end()!=original.end()?{return Err("parent service original clock changed".into());}
    // Additional local ceilings can only shorten the original parent's end.
    let continuous=super::clock::capture()?.ok_or("parent service clock unavailable")?.cap(Duration::from_secs(30))?;
    let started=Instant::now();let wall=std::time::SystemTime::now();
    check_service_observation(&ServiceObservation::Parent(request,expected),verify,||{
        guard()?;original.remaining()?;continuous.remaining()?;request.check_time(super::clock::now()?)?;
        if started.elapsed()>=Duration::from_secs(30)||wall.elapsed()?>=Duration::from_secs(30){return Err("parent service read expired".into());}Ok(())
    })
}
#[cfg(target_os="macos")]
fn check_service_observation(request:&ServiceObservation<'_>,mut verify:impl FnMut(&std::fs::File)->crate::Result<()>,mut guard:impl FnMut()->crate::Result<()>)->crate::Result<()>{
    use std::os::fd::IntoRawFd;
    identity(unsafe{libc::getuid()},unsafe{libc::geteuid()}).map_err(|_|"macOS bound service check requires Root")?;
    signal_policy().map_err(|_|"macOS child ownership unavailable")?;guard()?;
    // A retained historical release can select only the enrolled edition's
    // installed agent. The unprivileged child measures its own compiled release.
    let executable=match request{
        ServiceObservation::Parent(_,expected) | ServiceObservation::Active(_,Some(expected))=>{
            let name=if crate::extension_update::EDITION=="community"{"milvago-browser-agent"}else{"milvago-commercial-bridge"};
            if expected.role()!=milvago_macos_artifact_identity::InstalledBinaryRole::Agent||expected.name()!=name{return Err("parent service executable role changed".into());}
            expected.path()
        },_=>std::env::current_exe()?,
    };
    let retained=crate::protected_unix::verify(&executable,crate::protected_unix::Leaf::Executable)?;
    let before=native::file_identity(&retained).map_err(|_|"macOS self executable changed")?;
    let check_name=||->crate::Result<()> {
        let named=crate::protected_unix::verify(&executable,crate::protected_unix::Leaf::Executable)?;
        if native::file_identity(&named).map_err(|_|"macOS service executable changed")?!=before {
            return Err("macOS service executable changed".into());
        }
        Ok(())
    };
    verify(&retained)?;check_name()?;
    let(mut channel,endpoint)=super::service_check::Channel::pair()?;
    let child=match request{
        ServiceObservation::Active(_,_)=>native::spawn_child(&executable,&endpoint),
        ServiceObservation::Release(_,ReleaseReader::Mutator)=>native::spawn_release_service_read(&executable,&endpoint),
        ServiceObservation::Release(_,ReleaseReader::Recovery)=>native::spawn_nested(&executable,
            &[OsStr::new(WORKER),OsStr::new(RECOVERY_SERVICE_READ)],Some(std::os::fd::AsRawFd::as_raw_fd(&endpoint))),
        ServiceObservation::Parent(_,_)=>native::spawn_parent_service_read(&executable,&endpoint),
    }.map_err(|_|"macOS service child unavailable")?;
    let mut child=Some(child);
    // Custody exists before any exchange. Close the parent's copy of the
    // child's endpoint even if a later verification or exchange fails.
    let endpoint_closed:crate::Result<()>=if unsafe{libc::close(endpoint.into_raw_fd())}==0{Ok(())}else{Err("macOS child endpoint close failed".into())};
    let result=(||->crate::Result<()>{
        endpoint_closed?;guard()?;check_name()?;verify(&retained)?;
        if native::file_identity(&retained).map_err(|_|"macOS self executable changed")?!=before{return Err("macOS self executable changed".into());}
        exchange_service(child.take().ok_or("macOS child custody missing")?,&mut channel,request,&mut guard)?;
        guard()?;verify(&retained)?;
        let named=crate::protected_unix::verify(&executable,crate::protected_unix::Leaf::Executable)?;
        if native::file_identity(&retained).map_err(|_|"macOS self executable changed")?!=before||native::file_identity(&named).map_err(|_|"macOS self executable changed")?!=before{return Err("macOS self executable changed".into());}
        if unsafe{libc::close(named.into_raw_fd())}!=0{return Err("macOS named executable close failed".into());}Ok(())
    })();
    let cleanup:crate::Result<()>=if let Some(mut child)=child{child.stop().map(|_|()).map_err(|_|"macOS child cleanup failed".into())}else{Ok(())};
    let a=channel.close();let b:crate::Result<()>=if unsafe{libc::close(retained.into_raw_fd())}==0{Ok(())}else{Err("macOS self executable close failed".into())};
    result.and(cleanup).and(a).and(b)?;check_name()?;guard()
}

#[cfg(target_os="macos")]
mod native;
#[cfg(target_os="macos")]
pub(in crate::proxy) mod apple_package;
#[derive(Clone,Copy)]
enum ServiceJobAction{Bootstrap,Retire}
#[derive(Clone,Copy)]
enum ManagedServiceJob{Legacy(super::service_launchd::Job),Coordinator}
fn service_job_arguments(action:ServiceJobAction,job:super::service_launchd::Job)->Vec<std::ffi::OsString>{
    managed_service_job_arguments(action,ManagedServiceJob::Legacy(job))
}
fn managed_service_job_arguments(action:ServiceJobAction,job:ManagedServiceJob)->Vec<std::ffi::OsString>{
    let name=match job{ManagedServiceJob::Legacy(job)=>super::service_launchd::names()[job.index()].1,ManagedServiceJob::Coordinator=>super::service_jobs::CoordinatorJob::names().1};
    match action{
        ServiceJobAction::Bootstrap=>vec!["bootstrap".into(),"system".into(),std::path::Path::new(super::service_launchd::DIRECTORY).join(name).into_os_string()],
        ServiceJobAction::Retire=>vec!["bootout".into(),format!("system/{}",name.strip_suffix(".plist").expect("fixed job suffix")).into()],
    }
}
#[cfg(target_os="macos")]
pub(super) fn bootstrap_service_job(job:super::service_launchd::Job,lease:&dyn Fn()->crate::Result<()>)->crate::Result<()>{service_job(ServiceJobAction::Bootstrap,ManagedServiceJob::Legacy(job),lease)}
#[cfg(target_os="macos")]
pub(super) fn unregister_service_job(job:super::service_launchd::Job,lease:&dyn Fn()->crate::Result<()>)->crate::Result<()>{service_job(ServiceJobAction::Retire,ManagedServiceJob::Legacy(job),lease)}
#[cfg(target_os="macos")]
pub(super) fn bootstrap_network_coordinator(lease:&dyn Fn()->crate::Result<()>)->crate::Result<()>{service_job(ServiceJobAction::Bootstrap,ManagedServiceJob::Coordinator,lease)}
#[cfg(target_os="macos")]
pub(super) fn unregister_network_coordinator(lease:&dyn Fn()->crate::Result<()>)->crate::Result<()>{service_job(ServiceJobAction::Retire,ManagedServiceJob::Coordinator,lease)}
#[cfg(target_os="macos")]
fn service_job(action:ServiceJobAction,job:ManagedServiceJob,lease:&dyn Fn()->crate::Result<()>)->crate::Result<()>{
    launchctl(&managed_service_job_arguments(action,job),lease)
}
#[cfg(target_os="macos")]
pub(super) fn bootstrap_component_job(path:&std::path::Path,lease:&dyn Fn()->crate::Result<()>)->crate::Result<()>{
    launchctl(&["bootstrap".into(),"system".into(),path.as_os_str().into()],lease)
}
#[cfg(target_os="macos")]
fn launchctl(arguments:&[std::ffi::OsString],lease:&dyn Fn()->crate::Result<()>)->crate::Result<()>{
    use std::{os::fd::IntoRawFd,path::Path};
    identity(unsafe{libc::getuid()},unsafe{libc::geteuid()}).map_err(|_|"macOS service job request requires Root")?;
    signal_policy().map_err(|_|"macOS bootstrap child ownership unavailable")?;
    let executable=Path::new("/bin/launchctl");
    let retained=crate::protected_unix::verify(executable,crate::protected_unix::Leaf::Executable)?;
    let before=native::file_identity(&retained).map_err(|_|"macOS launchctl identity unavailable")?;
    let args:Vec<_>=arguments.iter().map(|value|value.as_os_str()).collect();
    lease()?;
    let mut child=native::spawn_nested(executable,&args,None).map_err(|_|"macOS launchctl unavailable")?;
    let result=(||->crate::Result<()>{
        loop{
            lease()?;
            if child.observe().map_err(|_|"macOS launchctl child ownership lost")?{break;}
            std::thread::sleep(Duration::from_millis(10));
        }
        if !child.stop().map_err(|_|"macOS launchctl child cleanup failed")?.success(){return Err("macOS service job request refused or uncertain".into());}
        lease()?;
        let named=crate::protected_unix::verify(executable,crate::protected_unix::Leaf::Executable)?;
        let same=native::file_identity(&retained).is_ok_and(|value|value==before)
            && native::file_identity(&named).is_ok_and(|value|value==before);
        if unsafe{libc::close(named.into_raw_fd())}!=0||!same{return Err("macOS launchctl identity changed".into());}
        lease()
    })();
    let cleanup:crate::Result<()>=if child.pid.is_some(){child.stop().map(|_|()).map_err(|_|"macOS launchctl child cleanup failed".into())}else{Ok(())};
    let closed:crate::Result<()>=if unsafe{libc::close(retained.into_raw_fd())}==0{Ok(())}else{Err("macOS launchctl close failed".into())};
    result.and(cleanup).and(closed)?;
    lease()
}
#[cfg(target_os="macos")]
pub(super) fn run(operation:Operation)->crate::Result<()>{
    // The path selects the worker. The worker checks its actual file and
    // running code against the signed successor before opening the payload.
    let operation = if operation == Operation::PrepareReleaseExecutable
        && super::policy::installation::running_from_installer_package()? {
        Operation::PrepareEnrolledPackage
    } else { operation };
    let refused = "macOS installation command refused or interrupted; reconcile durable installation records before retrying";
    let deadline = operation.deadline(Instant::now()).map_err(|_| refused)?;
    if operation == Operation::UpdateRelease {
        if std::env::args_os().next().as_deref() == Some(OsStr::new(super::service_release_job::ARG0)) {
            use super::policy::installation::{ReleaseSchedule, scheduled_release};
            let schedule = scheduled_release()?;
            if matches!(schedule, ReleaseSchedule::Idle) { return Ok(()); }
            prepare_job_descriptors(|| super::macos::processes::UpdateJob::Release.require_current(deadline))?;
            if matches!(schedule, ReleaseSchedule::Finalize) {
                return run_command(&[OsStr::new(WORKER), OsStr::new(FINALIZE_UPDATED)], false, deadline)
                    .map_err(|_| refused.into());
            }
        }
        if let Some(report) = run_update(deadline).map_err(|_| refused)? {
            if matches!(report, Inspection::Running) { return Ok(()); }
            return Err(report.message().into());
        }
        return Ok(());
    }
    if operation == Operation::Complete {
        let status = run_command_status(&[OsStr::new(WORKER), OsStr::new(operation.name())], operation.stdin(), deadline)
            .map_err(|_| refused)?;
        return initial::check(status, refused);
    }
    run_command(&[OsStr::new(WORKER),OsStr::new(operation.name())],operation.stdin(),deadline)
        .map_err(|_| refused.into())
}

#[cfg(target_os="macos")]
fn run_update(deadline:Instant)->Result<Option<Inspection>,Error>{
    identity(unsafe{libc::getuid()},unsafe{libc::geteuid()})?;signal_policy()?;
    let executable=std::env::current_exe().map_err(|_|Error::Preparation)?;
    let lease = super::policy::installation::ReleaseSupervisorLease::acquire(deadline).map_err(|_| Error::Preparation)?;
    let retained=update::Guard::capture(&executable)?;
    let inspection = retained.inspecting();
    let role = if inspection { RECONCILE_UPDATED } else { Operation::UpdateRelease.name() };
    let result=(||{
        retained.check_launch()?;
        if Instant::now()>=deadline{return Err(Error::Expired);}
        let child=native::spawn(&executable,&[OsStr::new(WORKER),OsStr::new(role)],false)?;
        let status = supervise_exit(child,deadline,|| {
            lease.check().map_err(|_| Error::Preparation)?; retained.check()
        },Instant::now)?;
        if inspection { Inspection::decode(status).map(Some) }
        else if status.success() { Ok(None) } else { Err(Error::Operation) }
    })();
    // The ordinary supervisor checks its executable once before waiting. An
    // update additionally checks the same retained file after owned group reap.
    // Only the exact bin/archive roles are allowed, never arbitrary relocation.
    let checked=retained.check();let closed=retained.close().and(lease.close().map_err(|_| Error::Cleanup));
    let report = result?;
    checked.and(closed)?;
    if Instant::now()<deadline{Ok(report)}else{Err(Error::Expired)}
}

#[cfg(target_os="macos")]
fn run_command(arguments:&[&OsStr],input:bool,deadline:Instant)->Result<(),Error>{
    if run_command_status(arguments,input,deadline)?.success(){Ok(())}else{Err(Error::Operation)}
}

#[cfg(target_os="macos")]
fn run_command_status(arguments:&[&OsStr],input:bool,deadline:Instant)->Result<std::process::ExitStatus,Error>{
        identity(unsafe{libc::getuid()},unsafe{libc::geteuid()})?;signal_policy()?;
        let executable=std::env::current_exe().map_err(|_|Error::Preparation)?;
        let retained=crate::protected_unix::verify(&executable,crate::protected_unix::Leaf::Executable).map_err(|_|Error::Preparation)?;
        let before=native::file_identity(&retained)?;
        if Instant::now()>=deadline{return Err(Error::Expired);}
        let child=native::spawn(&executable,arguments,input)?;
        supervise_exit(child,deadline,||{
            let current=crate::protected_unix::verify(&executable,crate::protected_unix::Leaf::Executable).map_err(|_|Error::Preparation)?;
            if native::file_identity(&current)?!=before||native::file_identity(&retained)?!=before{return Err(Error::Preparation);}Ok(())
        },Instant::now)
}

/// Re-exec only this protected executable, with one fixed worker verb and no
/// inherited stdin. The executable supplies its component-specific dispatcher.
#[cfg(target_os="macos")]
pub(super) fn run_component()->crate::Result<()>{
    run_component_named(COMPONENT_WORKER)
}
#[cfg(target_os="macos")]
pub(super) fn run_component_start()->crate::Result<()>{
    run_component_named(COMPONENT_START_WORKER)
}
#[cfg(target_os="macos")]
fn run_component_named(worker:&str)->crate::Result<()>{
    let deadline=Instant::now().checked_add(BUDGET).ok_or("macOS component deadline unavailable")?;
    run_command(&[OsStr::new(worker)],false,deadline)
        .map_err(|_|"macOS component installation refused or interrupted; reconcile its durable records before retrying".into())
}

fn component_worker_limits()->Result<(),Error>{worker_limits_profile(128,64*1024*1024)}
pub(super) fn prepare_component_worker()->crate::Result<()>{
    identity(unsafe{libc::getuid()},unsafe{libc::geteuid()}).map_err(|_|"macOS component requires real and effective Root")?;
    if unsafe{libc::getgid()}!=0||unsafe{libc::getegid()}!=0{return Err("macOS component requires the Root primary group".into());}
    signal_policy().map_err(|_|"macOS component signal custody unavailable")?;
    // Refuse a direct, unsupervised launch before changing process limits.
    group_fallback().map_err(|_|"macOS component requires an owned session")?;
    component_worker_limits().map_err(|_|"macOS component resource limits unavailable")?;
    unsafe{libc::alarm(BUDGET.as_secs()as u32+5);}
    Ok(())
}

fn fallback_for(operation:Operation)->Result<(),Error>{
    if matches!(operation,Operation::PrepareEnrolledPackage|Operation::RepairServiceStart|Operation::PrepareCampaign|Operation::UpdateRelease|Operation::RepairSelector|Operation::MigrateCoordinator|Operation::ReconcileFrozenQuota|Operation::FreezeCoordinator|Operation::RetiredProcesses|Operation::ProbeCoordinator|Operation::RetireServiceJobs|Operation::Complete|Operation::ServicePreflight|Operation::Preparation|Operation::Finish|Operation::PublishServiceJobs|Operation::StartServiceJobs){group_fallback()}
    else{if unsafe{libc::signal(libc::SIGALRM,libc::SIG_DFL)}==libc::SIG_ERR{return Err(Error::Preparation);}Ok(())}
}
fn arm_fallback(operation:Operation)->Result<(),Error>{
    fallback_for(operation)?;unsafe{libc::alarm(operation.fallback_seconds());}Ok(())
}
#[cfg(target_os="macos")]
pub(super) fn worker(name:&OsStr)->crate::Result<()>{
    if name == OsStr::new(RECOVERY_SERVICE_READ) { return release_service_worker(ReleaseReader::Recovery); }
    let reconcile = name == OsStr::new(RECONCILE_UPDATED);
    let inspection = reconcile || name == OsStr::new(INSPECT_UPDATED);
    let finalize = name == OsStr::new(FINALIZE_UPDATED);
    let operation = if inspection || finalize { Operation::UpdateRelease } else {
        Operation::parse(name).ok_or("unknown macOS installation operation")?
    };
    identity(unsafe{libc::getuid()},unsafe{libc::geteuid()}).map_err(|_|"macOS installation requires real and effective Root")?;
    worker_limits_for(operation).map_err(|_|"macOS installation worker limits unavailable")?;
    // Independent fallback if the supervisor is terminated. This does not prove
    // cancellation of an uninterruptible kernel operation or a rollback.
    arm_fallback(operation).map_err(|_|"macOS installation owned group unavailable")?;
    use super::policy::installation as install;
    if finalize { return install::finalize_updated_release(); }
    if inspection {
        let report = install::inspect_updated_release(reconcile)?;
        // All checked closes and lock releases precede this private status.
        std::process::exit(report as i32);
    }
    let result=match operation{
        Operation::UpdateRelease=>install::update_release(),
        Operation::ExchangeSuccessor=>install::exchange_release_successor(),
        Operation::PrepareReleaseExecutable=>install::prepare_release_executable(),
        Operation::PrepareReleaseHandoff=>install::prepare_release_handoff(),
        Operation::ImportRelease=>install::import_release_artifacts(),
        Operation::StageRelease=>install::stage_release_transition(),
        Operation::PrepareRelease=>install::prepare_release_transition(false),
        Operation::PrepareCampaign=>install::prepare_release_transition(true),
        Operation::PrepareEnrolledPackage=>install::prepare_enrolled_package(),
        Operation::RepairServiceStart=>install::repair_service_start(),
        Operation::RepairSelector=>install::repair_network_selection(),
        Operation::MigrateCoordinator=>install::migrate_network_coordinator(),
        Operation::ReconcileFrozenQuota=>install::reconcile_frozen_quota(),
        Operation::FreezeCoordinator=>install::freeze_network_coordinator(),
        Operation::SealLifecycle=>install::seal_network_lifecycle(),
        Operation::RetiredProcesses=>install::check_retired_processes(),
        Operation::ProbeCoordinator=>install::probe_network_coordinator(),
        Operation::AuthorizeProviderRetirement=>install::authorize_provider_retirement(),
        Operation::UnpublishServiceJobs=>install::unpublish_service_jobs(),
        Operation::RetireServiceJobs=>install::retire_service_jobs(),
        Operation::Complete=>install::complete_installation(),
        Operation::Bootstrap=>install::bootstrap_installation(),
        Operation::Directories=>install::prepare_directories(),Operation::Account=>install::prepare_service_account(),Operation::Runtime=>install::prepare_runtime(),
        Operation::ServiceLayout=>install::prepare_service_layout(),
        Operation::ServiceJobs=>install::prepare_service_jobs(),
        Operation::PublishServiceJobs=>install::publish_service_jobs(),
        Operation::StartServiceJobs=>install::start_services(),
        Operation::Binaries=>install::install_binaries(),
        Operation::ReviewBundle=>install::install_review_bundle(),
        Operation::ApplicationBundle=>install::install_application_bundle(),
        Operation::Components=>install::install_components(),
        Operation::ServicePreflight=>install::verify_service_installation(),
        Operation::Preparation=>install::prepare_installation(),
        Operation::Finish=>install::finish_installation(),
        Operation::ReviewLayout=>install::prepare_review_layout(),
        Operation::Provision=>install::import_provision(),Operation::Enroll=>install::enroll(),
        Operation::Anchor=>install::publish(),Operation::Handoff=>install::handoff(),
        Operation::Tls=>install::import_tls(),Operation::Issue=>install::issue_tls(),
        Operation::Renew=>install::renew_tls(),
        Operation::PrepareMaintenance=>install::prepare_tls_maintenance(),Operation::Maintain=>install::maintain_tls(),
        Operation::Upstreams=>install::import_upstreams(),Operation::Profile=>install::export_tls_profile(),Operation::Policy=>install::refresh_tls_policy(),
    };
    if operation == Operation::Complete {
        if let Some(code) = result.as_ref().err().and_then(initial::exit_code) {
            std::process::exit(code);
        }
    }
    result.map_err(|_|"macOS installation worker requires reconciliation".into())
}

#[cfg(test)]
#[path="install_operation_tests.rs"]
mod tests;
