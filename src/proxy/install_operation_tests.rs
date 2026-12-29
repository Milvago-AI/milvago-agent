use super::*;
#[cfg_attr(target_os = "macos", allow(unused_imports))]
use std::{fs,ffi::OsString,os::unix::{process::CommandExt,fs::DirBuilderExt},process::{Command,Stdio},path::{Path,PathBuf}};
struct Fixture{directory:PathBuf}
impl Fixture{
    fn new()->Self{let directory=std::env::temp_dir().join(format!("root-operation-{}",uuid::Uuid::new_v4()));fs::DirBuilder::new().mode(0o700).create(&directory).unwrap();Self{directory}}
    fn path(&self,name:&str)->PathBuf{self.directory.join(name)}
    fn spawn(&self,code:&str,args:&[OsString])->Owned{
        let mut all=vec![OsString::from("-I"),OsString::from("-B"),OsString::from("-c"),code.into()];all.extend_from_slice(args);
        self.program(Path::new("/usr/bin/python3"),&all)
    }
    fn program(&self,executable:&Path,args:&[OsString])->Owned{
        #[cfg(target_os="macos")]{let refs:Vec<_>=args.iter().map(|v|v.as_os_str()).collect();native::spawn(executable,&refs,false).unwrap()}
        #[cfg(not(target_os="macos"))]{
            let mut command=Command::new(executable);
            command.args(args).env_clear().env("PATH","/usr/bin:/bin").env("HOME",&self.directory).env("TMPDIR",&self.directory).env("LANG","C")
                .current_dir(&self.directory).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
            unsafe{command.pre_exec(||{
                if libc::setsid()<0{return Err(std::io::Error::last_os_error());}
                // Fixture transport only. Darwin production uses atomic spawn
                // CLOEXEC_DEFAULT; this Linux branch does not qualify that API.
                for fd in 3..1024{libc::fcntl(fd,libc::F_SETFD,libc::FD_CLOEXEC);}
                Ok(())
            });}
            let child=command.spawn().unwrap();let pid=child.id() as i32;drop(child);Owned{pid:Some(pid),lost:false}
        }
    }
    fn run(&self,code:&str,args:&[OsString],budget:Duration)->Result<(),Error>{supervise(self.spawn(code,args),Instant::now()+budget,||Ok(()))}
}
impl Drop for Fixture{fn drop(&mut self){fs::remove_dir_all(&self.directory).unwrap();}}
fn file_arg(path:&Path)->OsString{path.as_os_str().to_owned()}
fn gone(pid:libc::pid_t){let mut status=0;assert_eq!(unsafe{libc::waitpid(pid,&mut status,libc::WNOHANG)},-1);assert_eq!(std::io::Error::last_os_error().raw_os_error(),Some(libc::ECHILD));}

#[test]
fn service_parent_read_owner_relation_requires_the_original_leader_directly(){
    assert!(parent_release_service_relation(300,100,100,100,100,100));assert!(!release_service_relation(300,100,100,100,100,100));assert!(!parent_release_service_relation(300,200,100,100,100,100));
    for a in [(0,100,100,100,100,100),(300,1,1,1,1,1),(100,100,100,100,100,100),(300,100,101,100,100,100),(300,100,100,101,100,100),(300,100,100,100,101,100),(300,100,100,100,100,-1)]{assert!(!parent_release_service_relation(a.0,a.1,a.2,a.3,a.4,a.5));}
}
#[test]fn service_release_owner_relation_requires_the_mutator_between_leader_and_reader(){
    assert!(release_service_relation(300,200,100,100,100,100));
    for args in [(0,200,100,100,100,100),(300,1,100,100,100,100),(300,200,1,1,1,1),
        (300,300,100,100,100,100),(100,200,100,100,100,100),(300,100,100,100,100,100),
        (300,200,100,101,100,100),(300,200,100,100,101,100),(300,200,100,100,100,-1)]{
        assert!(!release_service_relation(args.0,args.1,args.2,args.3,args.4,args.5));
    }
}
#[cfg(target_os="linux")]
#[test]#[ignore="only the owned three-level process fixture invokes this worker"]
fn service_release_group_worker(){
    let root=PathBuf::from(std::env::var_os("HOME").unwrap());
    let level=std::env::var("MILVAGO_TEST_RELEASE_LEVEL").unwrap_or_else(|_|"leader".into());
    let pid=unsafe{libc::getpid()};let parent=unsafe{libc::getppid()};let group=unsafe{libc::getpgrp()};let session=unsafe{libc::getsid(0)};
    let relation=release_service_relation(pid,parent,group,session,unsafe{libc::getpgid(parent)},unsafe{libc::getsid(parent)});
    assert_eq!(parent_release_service_relation(pid,parent,group,session,unsafe{libc::getpgid(parent)},unsafe{libc::getsid(parent)}),level=="mutator");
    if level=="reader"{
        assert!(relation);fs::write(root.join("release-service-group.proof"),b"OWNED_READER_IN_ORIGINAL_GROUP").unwrap();return;
    }
    assert!(!relation);
    let next=match level.as_str(){"leader"=>{assert_eq!((group,session),(pid,pid));"mutator"},"mutator"=>{assert_eq!((group,session),(parent,parent));"reader"},_=>panic!("unknown fixture role")};
    let mut command=Command::new(std::env::current_exe().unwrap());
    command.args(["--exact","proxy::install_operation::tests::service_release_group_worker","--ignored","--test-threads=1"])
        .env_clear().env("PATH","/usr/bin:/bin").env("HOME",&root).env("TMPDIR",&root).env("LANG","C").env("MILVAGO_TEST_RELEASE_LEVEL",next)
        .current_dir(&root).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    unsafe{command.pre_exec(||{for fd in 3..1024{libc::fcntl(fd,libc::F_SETFD,libc::FD_CLOEXEC);}Ok(())});}
    let spawned=command.spawn().unwrap();let id=spawned.id()as i32;drop(spawned);drop(command);
    let mut child=Nested{pid:Some(id),lost:false};let deadline=Instant::now()+Duration::from_secs(3);
    while !child.observe().unwrap(){assert!(Instant::now()<deadline);std::thread::sleep(Duration::from_millis(5));}
    assert_eq!(unsafe{libc::getpgid(id)},group);assert!(child.stop().unwrap().success());gone(id);
}
#[cfg(target_os="linux")]
#[test]#[ignore="isolated actual owned leader/mutator/reader processes"]
fn service_release_owned_group_keeps_three_actual_process_levels(){
    let f=Fixture::new();let args=["--exact","proxy::install_operation::tests::service_release_group_worker","--ignored","--test-threads=1"].map(OsString::from);
    let child=f.program(&std::env::current_exe().unwrap(),&args);let pid=child.pid.unwrap();
    supervise(child,Instant::now()+Duration::from_secs(5),||Ok(())).unwrap();gone(pid);
    assert_eq!(fs::read(f.path("release-service-group.proof")).unwrap(),b"OWNED_READER_IN_ORIGINAL_GROUP");
}

#[test]fn root_operation_terminal_group_retains_custody_until_successful_reap(){
    let f=Fixture::new();let mut child=f.program(Path::new("/usr/bin/true"),&[]);let pid=child.pid.unwrap();
    let deadline=Instant::now()+Duration::from_secs(2);
    while !child.observe().unwrap(){assert!(Instant::now()<deadline);std::thread::sleep(Duration::from_millis(5));}
    assert_eq!(child.pid,Some(pid));assert!(child.stop().unwrap().success());assert!(child.pid.is_none());gone(pid);
}
#[cfg(target_os="macos")]
#[test]fn darwin_root_operation_zombie_leader_does_not_hide_a_live_group_member(){
    let f=Fixture::new();let mut child=f.program(Path::new("/bin/sh"),&["-c".into(),"/bin/sleep 30 & exit 0".into()]);let pid=child.pid.unwrap();
    let mut sibling=f.program(Path::new("/bin/sleep"),&["30".into()]);
    let deadline=Instant::now()+Duration::from_secs(2);
    while !child.observe().unwrap(){assert!(Instant::now()<deadline);std::thread::sleep(Duration::from_millis(5));}
    assert!(!native::group_has_only_exited(pid).unwrap());
    assert!(child.stop().unwrap().success());gone(pid);
    assert!(!sibling.observe().unwrap());assert!(!sibling.stop().unwrap().success());
}

fn nested(f:&Fixture,code:&str)->Nested{
    let child=Command::new("/usr/bin/python3").args(["-I","-B","-c",code]).env_clear().env("PATH","/usr/bin:/bin").env("HOME",&f.directory).env("TMPDIR",&f.directory).env("LANG","C")
        .current_dir(&f.directory).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
    let pid=child.id()as i32;drop(child);Nested{pid:Some(pid),lost:false}
}
#[test]fn root_update_child_status_refuses_ambiguous_kernel_pid(){
    assert_eq!(observed_pid(20,0),Ok(false));assert_eq!(observed_pid(20,20),Ok(true));
    for(requested,actual)in [(0,0),(1,0),(-1,0),(20,-1),(20,1),(20,21)]{assert_eq!(observed_pid(requested,actual),Err(Error::Cleanup));}
}
#[test]#[ignore="isolated Root child ownership fixture"]
fn root_update_child_running_observation_never_reaps_or_signals(){
    let f=Fixture::new();let mut child=nested(&f,"import time;time.sleep(30)");let pid=child.pid.unwrap();
    for _ in 0..3{require_running_child(pid as u32).unwrap();assert!(!child.observe().unwrap());assert_eq!(child.pid,Some(pid));}
    assert!(!child.stop().unwrap().success());gone(pid);assert!(require_running_child(pid as u32).is_err());
}
#[test]#[ignore="isolated Root exited/foreign child refusal fixture"]
fn root_update_child_terminal_and_foreign_pid_cannot_be_live_exceptions(){
    for pid in [0,1,i32::MAX as u32+1,u32::MAX,unsafe{libc::getpid()}as u32,unsafe{libc::getppid()}as u32]{assert!(require_running_child(pid).is_err());}
    let f=Fixture::new();let mut child=nested(&f,"pass");let pid=child.pid.unwrap();let end=Instant::now()+Duration::from_secs(2);
    while !child.observe().unwrap(){assert!(Instant::now()<end);std::thread::sleep(Duration::from_millis(5));}
    assert!(require_running_child(pid as u32).is_err());assert!(child.observe().unwrap());assert_eq!(child.pid,Some(pid));
    assert!(child.stop().unwrap().success());gone(pid);
}
#[test]fn service_check_nested_cleanup_targets_only_owned_pid_and_reaps(){
    let f=Fixture::new();let mut child=nested(&f,"import time;time.sleep(100)");let pid=child.pid.unwrap();
    assert_eq!(unsafe{libc::getpgid(pid)},unsafe{libc::getpgrp()});let mut sibling=nested(&f,"import time;time.sleep(100)");
    assert!(!child.stop().unwrap().success());gone(pid);assert!(child.pid.is_none());assert!(!sibling.observe().unwrap());sibling.stop().unwrap();
}
#[test]fn service_check_nested_terminal_success_is_retained_until_reap(){
    let f=Fixture::new();let mut child=nested(&f,"pass");let pid=child.pid.unwrap();let end=Instant::now()+Duration::from_secs(2);
    while !child.observe().unwrap(){assert!(Instant::now()<end);std::thread::sleep(Duration::from_millis(5));}
    assert!(child.observe().unwrap());assert!(child.stop().unwrap().success());gone(pid);assert_eq!(child.stop(),Err(Error::Cleanup));
}
#[test]fn service_check_nested_group_fallback_refuses_a_nonleader_without_installing_a_handler(){
    assert_ne!(unsafe{libc::getpgrp()},unsafe{libc::getpid()});assert_eq!(group_fallback(),Err(Error::Preparation));
}
#[cfg(target_os="linux")]
#[test]#[ignore="owned isolated process-group fallback fixture only"]
fn service_check_group_alarm_worker(){
    let f=Fixture::new();let child=nested(&f,"import time;time.sleep(100)");let pid=child.pid.unwrap();
    std::mem::forget(child);fs::write(std::env::var_os("MILVAGO_TEST_GROUP_RECEIPT").unwrap(),pid.to_string()).unwrap();
    let operation=std::env::var_os("MILVAGO_TEST_GROUP_OPERATION").and_then(|v|Operation::parse(&v)).unwrap();
    assert!(matches!(operation,Operation::UpdateRelease|Operation::RetiredProcesses|Operation::Complete|Operation::RetireServiceJobs|Operation::ProbeCoordinator));
    fallback_for(operation).unwrap();unsafe{libc::alarm(1);loop{libc::pause();}}
}
#[cfg(target_os="linux")]
#[test]fn service_check_nested_group_fallback_stops_child_before_outer_cleanup(){group_fallback_case(Operation::Complete)}
#[cfg(target_os="linux")]
fn group_fallback_case(operation:Operation){
    let f=Fixture::new();let path=f.path("group-child");let mut command=Command::new(std::env::current_exe().unwrap());
    command.args(["--exact","proxy::install_operation::tests::service_check_group_alarm_worker","--ignored","--test-threads=1"])
        .env_clear().env("PATH","/usr/bin:/bin").env("HOME",&f.directory).env("TMPDIR",&f.directory).env("LANG","C").env("MILVAGO_TEST_GROUP_RECEIPT",&path).env("MILVAGO_TEST_GROUP_OPERATION",operation.name())
        .current_dir(&f.directory).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    unsafe{command.pre_exec(||if libc::setsid()<0{Err(std::io::Error::last_os_error())}else{Ok(())});}
    let child=command.spawn().unwrap();let pid=child.id()as i32;drop(child);let mut owned=Owned{pid:Some(pid),lost:false};let end=Instant::now()+Duration::from_secs(4);
    while !owned.observe().unwrap(){assert!(Instant::now()<end);std::thread::sleep(Duration::from_millis(10));}
    let nested:i32=fs::read_to_string(path).unwrap().parse().unwrap();
    // Observe while the outer leader is still retained with WNOWAIT. Calling
    // Owned::stop first would mask a broken fallback by killing the group.
    loop{match fs::read_to_string(format!("/proc/{nested}/stat")){
        Ok(value)=>if value.rsplit_once(')').unwrap().1.trim_start().starts_with('Z'){break;},
        Err(error)if error.kind()==std::io::ErrorKind::NotFound=>break,
        Err(error)=>panic!("fallback child observation failed: {error}"),
    }assert!(Instant::now()<end);std::thread::sleep(Duration::from_millis(10));}
    assert!(!owned.stop().unwrap().success());gone(pid);
}

#[cfg(target_os="linux")]
pub(super) fn fixture_service_exchange(request:&crate::proxy::service_check::Request,path:&Path,mode:&str,guard:&mut dyn FnMut()->crate::Result<()>)->crate::Result<()>{
    fixture_observation_exchange(&ServiceObservation::Active(request,None),path,mode,guard)
}
pub(super) fn fixture_release_service_exchange(request:&crate::proxy::service_check::ReleaseRequest,path:&Path,mode:&str,guard:&mut dyn FnMut()->crate::Result<()>)->crate::Result<()>{
    fixture_observation_exchange(&ServiceObservation::Release(request,ReleaseReader::Mutator),path,mode,guard)
}
#[cfg(target_os="linux")]
pub(super) fn fixture_parent_service_exchange(request:&crate::proxy::service_check::ParentReleaseRequest,expected:&milvago_macos_artifact_identity::ExpectedInstalledBinary,path:&Path,mode:&str,guard:&mut dyn FnMut()->crate::Result<()>)->crate::Result<()>{
    fixture_observation_exchange(&ServiceObservation::Parent(request,expected),path,mode,guard)
}
fn fixture_observation_exchange(request:&ServiceObservation<'_>,path:&Path,mode:&str,guard:&mut dyn FnMut()->crate::Result<()>)->crate::Result<()>{
    use std::os::fd::{IntoRawFd,FromRawFd};
    let(mut channel,endpoint)=crate::proxy::service_check::Channel::pair()?;
    let mut command=Command::new(std::env::current_exe()?);
    command.args(["--exact","proxy::policy::installation::tests::macos_bound_preflight_worker","--ignored","--test-threads=1"])
        .env_clear().env("PATH","/usr/bin:/bin").env("HOME",path).env("TMPDIR",path).env("LANG","C")
        .env("MILVAGO_TEST_BOUND_BASE",path).env("MILVAGO_TEST_BOUND_MODE",mode).current_dir(path)
        .stdin(unsafe{Stdio::from_raw_fd(endpoint.into_raw_fd())}).stdout(Stdio::null()).stderr(Stdio::null());
    let child=command.spawn()?;drop(command);let pid=child.id()as i32;drop(child);
    let result=exchange_service(Nested{pid:Some(pid),lost:false},&mut channel,request,guard);let closed=channel.close();gone(pid);result.and(closed)
}

#[cfg(target_os="linux")]
#[test]fn root_operation_retirement_fallback_stops_nested_children_without_supervisor(){group_fallback_case(Operation::RetireServiceJobs)}
#[cfg(target_os="linux")]
#[test]fn root_operation_probe_fallback_stops_nested_children_without_supervisor(){group_fallback_case(Operation::ProbeCoordinator)}
#[cfg(target_os="linux")]
#[test]fn root_operation_retired_processes_fallback_stops_nested_children_without_supervisor(){group_fallback_case(Operation::RetiredProcesses)}
#[test]fn root_operation_closed_names_and_input_channels(){
    let operations=[Operation::UpdateRelease,Operation::ExchangeSuccessor,Operation::PrepareReleaseExecutable,Operation::PrepareReleaseHandoff,Operation::ImportRelease,Operation::StageRelease,Operation::PrepareRelease,Operation::PrepareCampaign,Operation::PrepareEnrolledPackage,Operation::RepairServiceStart,Operation::RepairSelector,Operation::MigrateCoordinator,Operation::ReconcileFrozenQuota,Operation::FreezeCoordinator,Operation::SealLifecycle,Operation::RetiredProcesses,Operation::ProbeCoordinator,Operation::AuthorizeProviderRetirement,Operation::UnpublishServiceJobs,Operation::RetireServiceJobs,Operation::Complete,Operation::Bootstrap,Operation::Directories,Operation::Account,Operation::Runtime,Operation::Provision,Operation::Enroll,Operation::Anchor,Operation::Handoff,Operation::ServiceLayout,Operation::ServiceJobs,Operation::PublishServiceJobs,Operation::StartServiceJobs,Operation::Binaries,Operation::ReviewBundle,Operation::ApplicationBundle,Operation::Components,Operation::ServicePreflight,Operation::Preparation,Operation::Finish,Operation::ReviewLayout,Operation::Tls,Operation::Issue,Operation::Renew,Operation::PrepareMaintenance,Operation::Maintain,Operation::Upstreams,Operation::Profile,Operation::Policy];
    let mut names=std::collections::BTreeSet::new();
    for operation in operations{assert!(names.insert(operation.name()));assert_eq!(Operation::parse(OsStr::new(operation.name())),Some(operation));assert_eq!(operation.file_ceiling(),if matches!(operation,Operation::PrepareEnrolledPackage|Operation::PrepareCampaign|Operation::UpdateRelease|Operation::ExchangeSuccessor|Operation::PrepareReleaseExecutable|Operation::PrepareReleaseHandoff|Operation::ImportRelease|Operation::StageRelease|Operation::Complete|Operation::Binaries|Operation::ReviewBundle|Operation::ApplicationBundle|Operation::Components|Operation::Preparation|Operation::Finish){128*1024*1024}else{64*1024*1024});assert_eq!(operation.stdin(),matches!(operation,Operation::RepairServiceStart|Operation::ImportRelease|Operation::PrepareRelease|Operation::Complete|Operation::Bootstrap|Operation::Account|Operation::Runtime|Operation::Provision|Operation::Upstreams|Operation::Policy|Operation::ReviewLayout|Operation::Preparation|Operation::Finish));}
    for job in super::super::service_launchd::Job::ALL{
        let retire=service_job_arguments(ServiceJobAction::Retire,job);
        let suffix=if job==super::super::service_launchd::Job::Agent{"agent"}else{"tls-maintenance"};
        let target=format!("system/ai.milvago.{}.{suffix}",crate::extension_update::EDITION);
        assert_eq!(retire,vec![OsString::from("bootout"),OsString::from(target)]);
        assert_eq!(retire.len(),2);assert_ne!(retire[1],OsStr::new("system"));
        let bootstrap=service_job_arguments(ServiceJobAction::Bootstrap,job);
        assert_eq!(bootstrap[0],OsStr::new("bootstrap"));assert_eq!(bootstrap[1],OsStr::new("system"));assert_eq!(bootstrap.len(),3);
        assert_eq!(Path::new(&bootstrap[2]).file_name().unwrap(),OsStr::new(super::super::service_launchd::names()[job.index()].1));
    }
    let coordinator=managed_service_job_arguments(ServiceJobAction::Bootstrap,ManagedServiceJob::Coordinator);
    assert_eq!(coordinator,vec![OsString::from("bootstrap"),OsString::from("system"),
        OsString::from(format!("/Library/LaunchDaemons/ai.milvago.{}.network-lifecycle.plist",crate::extension_update::EDITION))]);
    assert_eq!(managed_service_job_arguments(ServiceJobAction::Retire,ManagedServiceJob::Coordinator),
        vec![OsString::from("bootout"),OsString::from(format!("system/ai.milvago.{}.network-lifecycle",crate::extension_update::EDITION))]);
    for bad in ["",WORKER,"issue-macos-tls ","ISSUE-MACOS-TLS","issue-macos-tls\0", "issue-macos-tls;echo hi","../issue-macos-tls"]{assert_eq!(Operation::parse(OsStr::new(bad)),None);}
    assert_eq!(names.len(),49);assert_eq!(BUDGET,Duration::from_secs(40));
    for operation in operations{
        assert_eq!(operation.budget(),Duration::from_secs(if operation==Operation::Complete{300}else if matches!(operation,Operation::UpdateRelease|Operation::PrepareCampaign|Operation::PrepareEnrolledPackage|Operation::RepairServiceStart){120}else{40}));
        assert_eq!(operation.fallback_seconds(),if operation==Operation::Complete{305}else if matches!(operation,Operation::UpdateRelease|Operation::PrepareCampaign|Operation::PrepareEnrolledPackage|Operation::RepairServiceStart){125}else{45});
        assert_eq!(operation.cpu_ceiling(),if operation==Operation::Complete{180}else if matches!(operation,Operation::UpdateRelease|Operation::PrepareCampaign|Operation::PrepareEnrolledPackage|Operation::RepairServiceStart){90}else{30});
    }
    assert!(Operation::parse(OsStr::new("finish-macos-installation")).is_some());
}
#[test]fn root_operation_complete_supervision_keeps_its_original_fixed_deadline(){
    let f=Fixture::new();let started=Instant::now();
    let deadline=Operation::Complete.deadline(started).unwrap();
    assert_eq!(deadline,started+FIRST_SETUP_WINDOW);
    let mut child=f.program(Path::new("/usr/bin/true"),&[]);let pid=child.pid.unwrap();
    while !child.observe().unwrap(){assert!(started.elapsed()<Duration::from_secs(2));std::thread::sleep(Duration::from_millis(5));}
    let after_old_limit=started+Duration::from_secs(121);
    assert!(after_old_limit>=Operation::UpdateRelease.deadline(started).unwrap());
    assert!(after_old_limit>=Operation::Bootstrap.deadline(started).unwrap());
    assert_eq!(supervise_clock(child,deadline,||Ok(()),||after_old_limit),Ok(()));gone(pid);
}
#[test]fn root_operation_complete_supervision_refuses_success_after_its_original_ceiling(){
    let f=Fixture::new();let started=Instant::now();let deadline=Operation::Complete.deadline(started).unwrap();
    let mut child=f.program(Path::new("/usr/bin/true"),&[]);let pid=child.pid.unwrap();
    while !child.observe().unwrap(){assert!(started.elapsed()<Duration::from_secs(2));std::thread::sleep(Duration::from_millis(5));}
    let mut observations=0;
    assert_eq!(supervise_clock(child,deadline,||Ok(()),||{observations+=1;if observations==1{deadline-Duration::from_millis(1)}else{deadline}}),Err(Error::Expired));
    assert_eq!(observations,2);gone(pid);
}
#[test]fn root_operation_complete_actual_limits_and_fallback_preserve_tighter_callers(){
    let f=Fixture::new();let executable=std::env::current_exe().unwrap();
    let args:Vec<OsString>=["--exact","proxy::install_operation::tests::complete_limits_probe","--ignored","--test-threads=1"].into_iter().map(Into::into).collect();
    assert_eq!(supervise(f.program(&executable,&args),Instant::now()+Duration::from_secs(3),||Ok(())),Ok(()));
}
#[test]#[ignore="owned process changes only its resource limits and group fallback"]
fn complete_limits_probe(){
    let limit=|kind|{let mut value=libc::rlimit{rlim_cur:0,rlim_max:0};assert_eq!(unsafe{libc::getrlimit(kind,&mut value)},0);value};
    let before=limit(libc::RLIMIT_CPU);
    worker_limits_for(Operation::Complete).unwrap();
    let setup=limit(libc::RLIMIT_CPU);
    assert_eq!((setup.rlim_cur,setup.rlim_max),(before.rlim_cur.min(before.rlim_max).min(180),before.rlim_max.min(180)));
    worker_limits_for(Operation::UpdateRelease).unwrap();worker_limits_for(Operation::Complete).unwrap();let value=limit(libc::RLIMIT_CPU);
    assert_eq!((value.rlim_cur,value.rlim_max),(before.rlim_cur.min(before.rlim_max).min(90),before.rlim_max.min(90)));
    for(kind,maximum)in [(libc::RLIMIT_FSIZE,128*1024*1024),(libc::RLIMIT_NOFILE,1024),(libc::RLIMIT_CORE,0)]{
        let value=limit(kind);assert!(value.rlim_cur<=maximum&&value.rlim_max<=maximum);
    }
    arm_fallback(Operation::Complete).unwrap();let seconds=unsafe{libc::alarm(0)};assert!((304..=305).contains(&seconds));
    for operation in [Operation::UpdateRelease,Operation::PrepareCampaign,Operation::PrepareEnrolledPackage,Operation::RepairServiceStart]{arm_fallback(operation).unwrap();let seconds=unsafe{libc::alarm(0)};assert!((124..=125).contains(&seconds));}
    arm_fallback(Operation::Bootstrap).unwrap();let seconds=unsafe{libc::alarm(0)};assert!((44..=45).contains(&seconds));
    worker_limits_for(Operation::Binaries).unwrap();let ordinary=limit(libc::RLIMIT_CPU);assert!(ordinary.rlim_cur<=30&&ordinary.rlim_max<=30);
    let tight=libc::rlimit{rlim_cur:7,rlim_max:7};assert_eq!(unsafe{libc::setrlimit(libc::RLIMIT_CPU,&tight)},0);
    for operation in [Operation::UpdateRelease,Operation::Complete,Operation::PrepareCampaign,Operation::PrepareEnrolledPackage,Operation::RepairServiceStart]{worker_limits_for(operation).unwrap();let value=limit(libc::RLIMIT_CPU);assert_eq!((value.rlim_cur,value.rlim_max),(7,7));}
}
#[test]fn root_operation_requires_both_real_and_effective_root(){
    assert_eq!(identity(0,0),Ok(()));for ids in [(1,0),(0,1),(501,501),(u32::MAX,0),(0,u32::MAX)]{assert_eq!(identity(ids.0,ids.1),Err(Error::Preparation));}
}

#[test]fn root_operation_component_worker_has_a_fixed_separate_entry_and_refuses_ambient_session(){
    assert_eq!(COMPONENT_WORKER,"--macos-component-installation-worker");
    assert_eq!(Operation::parse(OsStr::new(COMPONENT_WORKER)),None);
    assert_eq!(COMPONENT_START_WORKER,"--macos-component-start-worker");
    assert_eq!(Operation::parse(OsStr::new(COMPONENT_START_WORKER)),None);
    assert_ne!(unsafe{libc::getsid(0)},unsafe{libc::getpid()});
    assert!(prepare_component_worker().is_err());
}
#[test]fn root_operation_component_limits_preserve_tighter_bounds_in_an_owned_worker(){
    let f=Fixture::new();let executable=std::env::current_exe().unwrap();
    let args:Vec<OsString>=["--exact","proxy::install_operation::tests::component_limits_probe","--ignored","--test-threads=1"].into_iter().map(Into::into).collect();
    assert_eq!(supervise(f.program(&executable,&args),Instant::now()+Duration::from_secs(3),||Ok(())),Ok(()));
}
#[test]#[ignore="separate owned process changes only its resource limits and group fallback"]
fn component_limits_probe(){
    prepare_component_worker().unwrap();
    let seconds=unsafe{libc::alarm(0)};assert!((44..=45).contains(&seconds));
    for(kind,maximum)in [(libc::RLIMIT_CPU,30),(libc::RLIMIT_FSIZE,64*1024*1024),(libc::RLIMIT_NOFILE,1024),(libc::RLIMIT_CORE,0)]{
        let mut value=libc::rlimit{rlim_cur:0,rlim_max:0};assert_eq!(unsafe{libc::getrlimit(kind,&mut value)},0);assert!(value.rlim_cur<=maximum&&value.rlim_max<=maximum);
    }
    let tight=libc::rlimit{rlim_cur:4096,rlim_max:4096};assert_eq!(unsafe{libc::setrlimit(libc::RLIMIT_FSIZE,&tight)},0);
    let descriptors=libc::rlimit{rlim_cur:128,rlim_max:128};assert_eq!(unsafe{libc::setrlimit(libc::RLIMIT_NOFILE,&descriptors)},0);
    component_worker_limits().unwrap();
    let mut after=libc::rlimit{rlim_cur:0,rlim_max:0};assert_eq!(unsafe{libc::getrlimit(libc::RLIMIT_FSIZE,&mut after)},0);assert_eq!((after.rlim_cur,after.rlim_max),(4096,4096));
    let tighter=libc::rlimit{rlim_cur:127,rlim_max:127};assert_eq!(unsafe{libc::setrlimit(libc::RLIMIT_NOFILE,&tighter)},0);
    assert_eq!(component_worker_limits(),Err(Error::Preparation));
}
#[test]fn root_operation_observes_success_only_after_reaping(){
    let f=Fixture::new();let marker=f.path("complete");let child=f.spawn("import pathlib,sys; pathlib.Path(sys.argv[1]).write_text('complete')",&[file_arg(&marker)]);let pid=child.pid.unwrap();
    assert_eq!(supervise(child,Instant::now()+Duration::from_secs(2),||Ok(())),Ok(()));assert_eq!(fs::read(marker).unwrap(),b"complete");gone(pid);
}
#[test]fn root_operation_failure_retains_the_childs_durable_intent(){
    let f=Fixture::new();let intent=f.path("intent");let child=f.spawn("import pathlib,sys; pathlib.Path(sys.argv[1]).write_text('pending'); sys.exit(1)",&[file_arg(&intent)]);let pid=child.pid.unwrap();
    assert_eq!(supervise(child,Instant::now()+Duration::from_secs(2),||Ok(())),Err(Error::Operation));assert_eq!(fs::read(intent).unwrap(),b"pending");gone(pid);
}
#[test]fn root_operation_deadline_kills_a_blocked_worker_without_retry_or_rollback(){
    let f=Fixture::new();let intent=f.path("intent");let child=f.spawn("import pathlib,sys,time; p=pathlib.Path(sys.argv[1]); p.write_text('pending'); time.sleep(30); p.write_text('wrong')",&[file_arg(&intent)]);let pid=child.pid.unwrap();
    let start=Instant::now();assert_eq!(supervise(child,start+Duration::from_millis(400),||Ok(())),Err(Error::Expired));assert!(start.elapsed()<Duration::from_secs(3));assert_eq!(fs::read(intent).unwrap(),b"pending");gone(pid);
}
#[test]fn root_operation_expired_budget_never_accepts_a_late_success(){
    let f=Fixture::new();let child=f.spawn("pass",&[]);let pid=child.pid.unwrap();
    assert_eq!(supervise(child,Instant::now(),||Ok(())),Err(Error::Expired));gone(pid);
}
#[test]fn root_operation_reaped_success_after_deadline_is_refused(){
    let f=Fixture::new();let mut child=f.spawn("pass",&[]);let pid=child.pid.unwrap();let start=Instant::now();
    while !child.observe().unwrap(){assert!(start.elapsed()<Duration::from_secs(2));std::thread::sleep(Duration::from_millis(10));}
    let deadline=Instant::now()+Duration::from_secs(1);let mut calls=0;
    assert_eq!(supervise_clock(child,deadline,||Ok(()),||{calls+=1;if calls==1{deadline-Duration::from_millis(1)}else{deadline}}),Err(Error::Expired));
    assert_eq!(calls,2);gone(pid);
}
#[test]fn root_operation_post_spawn_verification_failure_still_reaps_owned_worker(){
    let f=Fixture::new();let child=f.spawn("import time; time.sleep(30)",&[]);let pid=child.pid.unwrap();
    assert_eq!(supervise(child,Instant::now()+Duration::from_secs(2),||Err(Error::Preparation)),Err(Error::Preparation));gone(pid);
}
#[test]fn root_operation_stopped_worker_is_killed_and_reaped(){
    let f=Fixture::new();let child=f.spawn("import os,signal; os.kill(os.getpid(),signal.SIGSTOP)",&[]);let pid=child.pid.unwrap();
    assert_eq!(supervise(child,Instant::now()+Duration::from_millis(300),||Ok(())),Err(Error::Expired));gone(pid);
}
#[test]fn root_operation_reaps_signaled_exit_as_failure(){
    let f=Fixture::new();let child=f.spawn("import os,signal; os.kill(os.getpid(),signal.SIGTERM)",&[]);let pid=child.pid.unwrap();
    assert_eq!(supervise(child,Instant::now()+Duration::from_secs(2),||Ok(())),Err(Error::Operation));gone(pid);
}
#[test]fn root_operation_cleanup_never_signals_an_unrelated_sibling(){
    let f=Fixture::new();let mut sibling=f.spawn("import time; time.sleep(30)",&[]);let pid=sibling.pid.unwrap();
    assert_eq!(f.run("import time; time.sleep(30)",&[],Duration::from_millis(100)),Err(Error::Expired));assert_eq!(sibling.observe(),Ok(false));assert!(sibling.stop().unwrap().code().is_none());gone(pid);
}
#[cfg(target_os="macos")]
#[test]fn root_operation_worker_receives_only_the_explicit_environment_and_stdio(){
    // The Xcode python3 launcher injects SDK and toolchain variables before
    // the script starts. Inspect the native launch environment without it.
    let f=Fixture::new();let marker=f.path("environment");
    let script=r#"
        use strict;
        use Cwd qw(getcwd);
        use Fcntl qw(O_WRONLY O_CREAT O_EXCL);
        die unless join(" ", sort keys %ENV) eq "HOME LANG PATH TMPDIR";
        die unless $ENV{PATH} eq "/usr/bin:/bin" && $ENV{LANG} eq "C";
        die unless $ENV{HOME} eq "/var/empty" && $ENV{TMPDIR} eq "/var/empty";
        die unless getcwd() eq "/";
        my @null = stat("/dev/null");
        for my $handle (\*STDIN, \*STDOUT, \*STDERR) {
            my @fd = stat($handle);
            die unless @fd && @null && $fd[0] == $null[0] && $fd[1] == $null[1];
        }
        my $n = sysread(STDIN, my $byte, 1);
        die unless defined($n) && $n == 0;
        sysopen(my $out, $ARGV[0], O_WRONLY | O_CREAT | O_EXCL, 0600) or die;
        print $out "closed";
        close($out) or die;
    "#;
    let child=f.program(Path::new("/usr/bin/perl"),&["-e".into(),script.into(),file_arg(&marker)]);
    assert_eq!(supervise(child,Instant::now()+Duration::from_secs(2),||Ok(())),Ok(()));
    assert_eq!(fs::read(marker).unwrap(),b"closed");
}
#[cfg(not(target_os="macos"))]
#[test]fn root_operation_worker_receives_only_the_explicit_environment_and_stdio(){
    let f=Fixture::new();let marker=f.path("environment");
    let home=if cfg!(target_os="macos"){OsString::from("/var/empty")}else{file_arg(&f.directory)};let cwd=if cfg!(target_os="macos"){OsString::from("/")}else{file_arg(&f.directory)};
    assert_eq!(f.run("import os,pathlib,sys; assert os.environ.pop('LC_CTYPE','C') in ('C','C.UTF-8','UTF-8'); assert dict(os.environ)=={'PATH':'/usr/bin:/bin','HOME':sys.argv[2],'TMPDIR':sys.argv[2],'LANG':'C'}; assert os.getcwd()==sys.argv[3]; assert os.read(0,1)==b''; pathlib.Path(sys.argv[1]).write_text('closed')",&[file_arg(&marker),home,cwd],Duration::from_secs(2)),Ok(()));assert_eq!(fs::read(marker).unwrap(),b"closed");
}
#[test]fn root_operation_ambient_descriptor_does_not_reach_worker(){
    use std::os::fd::{AsRawFd,FromRawFd,OwnedFd};
    let f=Fixture::new();let file=fs::File::open("/dev/null").unwrap();let fd=unsafe{libc::fcntl(file.as_raw_fd(),libc::F_DUPFD,100)};assert!(fd>=100);let ambient=unsafe{OwnedFd::from_raw_fd(fd)};
    let marker=f.path("fd");assert_eq!(f.run("import errno,os,pathlib,sys; n=int(sys.argv[1]);\ntry: os.fstat(n)\nexcept OSError as e: assert e.errno==errno.EBADF\nelse: raise AssertionError('ambient descriptor inherited')\npathlib.Path(sys.argv[2]).write_text('closed')",&[ambient.as_raw_fd().to_string().into(),file_arg(&marker)],Duration::from_secs(2)),Ok(()));assert_eq!(fs::read(marker).unwrap(),b"closed");
}
#[cfg(target_os="linux")]
#[test]fn root_operation_kills_descendants_before_reaping_the_group_leader(){
    let f=Fixture::new();let marker=f.path("descendant");
    let code="import os,pathlib,sys,time; pid=os.fork();\nif pid==0: time.sleep(30); os._exit(0)\npathlib.Path(sys.argv[1]).write_text(str(pid))";
    assert_eq!(f.run(code,&[file_arg(&marker)],Duration::from_secs(2)),Ok(()));let pid:i32=fs::read_to_string(marker).unwrap().parse().unwrap();
    let deadline=Instant::now()+Duration::from_secs(2);
    loop{match fs::read_to_string(format!("/proc/{pid}/stat")){Ok(value) if value.split_once(") ").unwrap().1.starts_with('Z')=>break,Err(e) if e.kind()==std::io::ErrorKind::NotFound=>break,_=>{assert!(Instant::now()<deadline,"descendant still running");std::thread::sleep(Duration::from_millis(10));}}}
}

#[test]
fn root_operation_scheduler_prepares_only_the_default_soft_descriptor_limit() {
    let fixture = Fixture::new();
    let executable = std::env::current_exe().unwrap();
    let args = ["--exact", "proxy::install_operation::tests::scheduler_descriptor_probe", "--ignored", "--test-threads=1"].map(OsString::from);
    assert_eq!(supervise(fixture.program(&executable, &args), Instant::now() + Duration::from_secs(3), || Ok(())), Ok(()));
}

#[test]
#[ignore = "separate process changes only its own descriptor limits"]
fn scheduler_descriptor_probe() {
    let hard = descriptor_limits().unwrap().rlim_max;
    assert!(hard >= UPDATE_DESCRIPTORS);
    let set = |soft, hard| {
        let limits = libc::rlimit { rlim_cur: soft, rlim_max: hard };
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limits) }, 0);
    };
    let check = |soft, hard| {
        let limits = descriptor_limits().unwrap();
        assert_eq!((limits.rlim_cur, limits.rlim_max), (soft, hard));
    };

    set(256, hard);
    assert!(prepare_job_descriptors(|| Err("unregistered caller".into())).is_err());
    check(256, hard);
    prepare_job_descriptors(|| Ok(())).unwrap();
    check(UPDATE_DESCRIPTORS, hard);
    prepare_job_descriptors(|| panic!("already has capacity")).unwrap();
    for soft in [128, 255, 257, 1023] {
        set(soft, hard);
        assert!(prepare_job_descriptors(|| panic!("nondefault soft limit")).is_err());
        check(soft, hard);
    }
    set(256, 1023);
    assert!(prepare_job_descriptors(|| panic!("hard limit too low")).is_err());
    check(256, 1023);
}

#[test]fn root_operation_actual_worker_limits_preserve_tighter_caller_bounds(){
    let f=Fixture::new();let executable=std::env::current_exe().unwrap();
    let args:Vec<OsString>=["--exact","proxy::install_operation::tests::installation_limits_probe","--ignored","--test-threads=1"].into_iter().map(Into::into).collect();
    assert_eq!(supervise(f.program(&executable,&args),Instant::now()+Duration::from_secs(3),||Ok(())),Ok(()));
}
#[test]#[ignore="separate supervised process changes only its own resource limits"]
fn installation_limits_probe(){
    let mut inherited=libc::rlimit{rlim_cur:0,rlim_max:0};assert_eq!(unsafe{libc::getrlimit(libc::RLIMIT_FSIZE,&mut inherited)},0);
    worker_limits_for(Operation::Binaries).unwrap();let mut initial=libc::rlimit{rlim_cur:0,rlim_max:0};assert_eq!(unsafe{libc::getrlimit(libc::RLIMIT_FSIZE,&mut initial)},0);let hard=inherited.rlim_max.min(128*1024*1024);assert_eq!((initial.rlim_cur,initial.rlim_max),(inherited.rlim_cur.min(hard),hard));
    worker_limits_for(Operation::ReviewBundle).unwrap();let mut review=libc::rlimit{rlim_cur:0,rlim_max:0};assert_eq!(unsafe{libc::getrlimit(libc::RLIMIT_FSIZE,&mut review)},0);assert_eq!((review.rlim_cur,review.rlim_max),(initial.rlim_cur,initial.rlim_max));
    let before=libc::rlimit{rlim_cur:4096,rlim_max:4096};assert_eq!(unsafe{libc::setrlimit(libc::RLIMIT_FSIZE,&before)},0);
    worker_limits_for(Operation::Binaries).unwrap();let mut retained=libc::rlimit{rlim_cur:0,rlim_max:0};assert_eq!(unsafe{libc::getrlimit(libc::RLIMIT_FSIZE,&mut retained)},0);assert_eq!((retained.rlim_cur,retained.rlim_max),(4096,4096));
    worker_limits_for(Operation::ReviewBundle).unwrap();assert_eq!(unsafe{libc::getrlimit(libc::RLIMIT_FSIZE,&mut retained)},0);assert_eq!((retained.rlim_cur,retained.rlim_max),(4096,4096));
    worker_limits().unwrap();
    for(kind,maximum)in [(libc::RLIMIT_CPU,30),(libc::RLIMIT_FSIZE,4096),(libc::RLIMIT_NOFILE,1024),(libc::RLIMIT_CORE,0)]{
        let mut value=libc::rlimit{rlim_cur:0,rlim_max:0};assert_eq!(unsafe{libc::getrlimit(kind,&mut value)},0);assert!(value.rlim_cur<=maximum&&value.rlim_max<=maximum);
    }
    // A pre-existing insufficient FD ceiling fails before any installer runs;
    // no caller limit is raised to make publication appear possible.
    let tight=libc::rlimit{rlim_cur:256,rlim_max:256};assert_eq!(unsafe{libc::setrlimit(libc::RLIMIT_NOFILE,&tight)},0);assert_eq!(worker_limits(),Err(Error::Preparation));
    for operation in [Operation::Renew,Operation::PrepareMaintenance,Operation::Maintain]{worker_limits_for(operation).unwrap();}
    let mut after=libc::rlimit{rlim_cur:0,rlim_max:0};assert_eq!(unsafe{libc::getrlimit(libc::RLIMIT_NOFILE,&mut after)},0);assert_eq!((after.rlim_cur,after.rlim_max),(256,256));
    let tighter=libc::rlimit{rlim_cur:255,rlim_max:255};assert_eq!(unsafe{libc::setrlimit(libc::RLIMIT_NOFILE,&tighter)},0);
    assert_eq!(worker_limits_for(Operation::Maintain),Err(Error::Preparation));
}

#[cfg(target_os="linux")]
#[test]fn root_operation_complete_fallback_stops_nested_children_without_supervisor(){
    service_check_nested_group_fallback_stops_child_before_outer_cleanup();
}

#[cfg(target_os="linux")]
#[test]fn root_operation_update_fallback_stops_nested_children_without_supervisor(){group_fallback_case(Operation::UpdateRelease)}

#[test]
fn service_recovery_report_requires_an_explicit_owned_exit_status() {
    use std::os::unix::process::ExitStatusExt;
    use std::process::ExitStatus;
    for status in 0..=255 {
        let result = Inspection::decode(ExitStatus::from_raw(status << 8));
        let expected = match status {
            70 => Ok(Inspection::Service), 71 => Ok(Inspection::Decision),
            72 => Ok(Inspection::Published), 73 => Ok(Inspection::Running), _ => Err(Error::Operation),
        };
        assert_eq!(result, expected);
    }
    assert_eq!(Inspection::decode(ExitStatus::from_raw(libc::SIGKILL)), Err(Error::Operation));
}
