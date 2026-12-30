//! Root inventory uses retained task-name rights and kernel audit tokens.
//! It cannot turn a PID supplied by an IPC client into an authenticated caller.
use super::*;
use crate::proxy::{lifecycle_service::Pins,process_inventory::{Entry,Exclusion,Inspector}};
use core_foundation::string::{CFStringGetLength,CFStringGetTypeID};
use std::time::Instant;
unsafe extern "C"{
    static mach_task_self_:u32;
    fn task_name_for_pid(task:u32,pid:i32,port:*mut u32)->i32;
    fn task_info(task:u32,flavor:u32,info:*mut u32,count:*mut u32)->i32;
    fn mach_port_deallocate(task:u32,port:u32)->i32;
    fn mach_port_type(task:u32,port:u32,kind:*mut u32)->i32;
}
#[link(name="Security",kind="framework")]
unsafe extern "C"{static kSecCodeInfoIdentifier:CFStringRef;}
fn task()->u32{unsafe{mach_task_self_}}
fn denied()->Box<dyn std::error::Error+Send+Sync>{"native retirement process observation unavailable or busy".into()}
fn local<T>(value:std::result::Result<T,PeerError>)->crate::Result<T>{value.map_err(|_|denied())}
struct TaskName{port:Option<u32>,pid:u32,audit:[u32;8]}
impl TaskName{
    fn open(pid:u32,deadline:Instant)->crate::Result<Self>{
        local(fresh(deadline))?;if pid==0||pid>i32::MAX as u32{return Err(denied());}
        let mut port=0;let status=unsafe{task_name_for_pid(task(),pid as i32,&mut port)};
        // On an uncertain result do not reclaim a name whose ownership the
        // kernel did not confirm. The bounded worker exits on this error.
        if status!=0||matches!(port,0|u32::MAX){return Err(denied());}
        let mut value=Self{port:Some(port),pid,audit:[0;8]};
        let result=(||->crate::Result<()>{
            let mut kind=0;if unsafe{mach_port_type(task(),port,&mut kind)}!=0||kind&(1<<16)==0||kind&((1<<17)|(1<<18)|(1<<19)|(1<<20))!=0{return Err(denied());}
            value.audit=value.read(deadline)?;Ok(())
        })();
        if result.is_err(){let _=value.close();return Err(denied());}Ok(value)
    }
    fn read(&self,deadline:Instant)->crate::Result<[u32;8]>{
        local(fresh(deadline))?;let mut values=[u32::MAX;8];let mut count=8;
        if unsafe{task_info(self.port.ok_or_else(denied)?,15,values.as_mut_ptr(),&mut count)}!=0||count!=8{return Err(denied());}
        let(_,pid)=local(kernel_audit_identity(values))?;if pid!=self.pid||values==[0;8]||values==[u32::MAX;8]{return Err(denied());}
        local(fresh(deadline))?;Ok(values)
    }
    fn check(&self,deadline:Instant)->crate::Result<()>{if self.read(deadline)?!=self.audit{return Err(denied());}Ok(())}
    fn check_update_participant(&self, deadline: Instant) -> crate::Result<()> {
        self.check(deadline)?;
        let name = self.port.ok_or_else(denied)?;
        if !milvago_macos_flow_ipc::discovery::update_unsuspended(self.pid as i32, name) {
            return Err(denied());
        }
        self.check(deadline)
    }
    fn close(mut self)->crate::Result<()>{
        if let Some(port)=self.port.take(){if unsafe{mach_port_deallocate(task(),port)}!=0{return Err(denied());}}Ok(())
    }
}
#[cfg(test)]
#[test]
fn update_participant_checks_own_retained_task_and_deadline() {
    let deadline = Instant::now() + std::time::Duration::from_secs(5);
    let own = TaskName::open(std::process::id(), deadline).unwrap();
    own.check_update_participant(deadline).unwrap();
    assert!(own.check_update_participant(Instant::now()).is_err());
    own.close().unwrap();
}

impl Drop for TaskName{fn drop(&mut self){if let Some(port)=self.port.take(){unsafe{mach_port_deallocate(task(),port);}}}}
// Observation only. Callers supply their WNOWAIT-owned child, the exact
// parent/self, or an inspected socket peer, never a request PID.
pub(in crate::proxy) struct RootPeer{task:TaskName,policy:MacPeerPolicy,peer:ConnectedPeer,deadline:Instant}
impl RootPeer{
    pub(in crate::proxy) fn admit_successor(&self,policy:&MacPeerPolicy)->crate::Result<()>{
        if !self.peer.matches_policy(policy){return Err(denied());}self.check_owned_child()?;self.revalidate()?;self.check_owned_child()
    }
    pub(in crate::proxy) fn check_owned_child(&self)->crate::Result<()>{
        crate::proxy::install_operation::require_running_child(self.task.pid).map_err(|_|denied())?;
        self.check()?;crate::proxy::install_operation::require_running_child(self.task.pid).map_err(|_|denied())
    }
    // Start from a real inspected socket peer, then retain its task-name right.
    // The full audit token must match; a reused PID or changed credentials
    // cannot become the original peer after the connection has closed.
    pub(in crate::proxy) fn retirement_origin(peer:&ConnectedPeer,policy:&MacPeerPolicy,deadline:Instant)->crate::Result<Self>{
        if peer.uid()!=0||!peer.matches_policy(policy){return Err(denied());}
        let(_,pid)=local(kernel_audit_identity(peer.kernel_audit()))?;
        let origin=Self::observe(pid,policy,deadline)?;
        if origin.task.audit!=peer.kernel_audit()||origin.peer.process_digest()!=peer.process_digest(){origin.close()?;return Err(denied());}
        origin.check()?;Ok(origin)
    }
    pub(in crate::proxy) fn observe(pid:u32,policy:&MacPeerPolicy,deadline:Instant)->crate::Result<Self>{
        if unsafe{libc::getuid()}!=0||unsafe{libc::geteuid()}!=0{return Err(denied());}
        let task=TaskName::open(pid,deadline)?;
        if local(kernel_audit_real_uid(task.audit))?!=0{return Err(denied());}
        let peer=local(inspect_lifecycle_root(task.audit,policy,deadline))?;task.check(deadline)?;
        let(team,identifier,pins)=policy.worker_parts();let policy=local(MacPeerPolicy::new(team,identifier,pins.to_vec()))?;
        Ok(Self{task,policy,peer,deadline})
    }
    pub(in crate::proxy) fn check(&self)->crate::Result<()>{
        if unsafe{libc::getuid()}!=0||unsafe{libc::geteuid()}!=0{return Err(denied());}self.task.check(self.deadline)
    }
    pub(in crate::proxy) fn revalidate(&self)->crate::Result<()>{
        self.check()?;let peer=local(inspect_lifecycle_root(self.task.audit,&self.policy,self.deadline))?;
        if peer.process_digest()!=self.peer.process_digest(){return Err(denied());}self.check()
    }
    pub(in crate::proxy) fn close(self)->crate::Result<()>{let result=self.task.close();result.and(local(fresh(self.deadline)))}
}
fn identifier(info:CFDictionaryRef)->crate::Result<Option<String>>{
    if unsafe{CFDictionaryGetCount(info)}>64{return Err(denied());}
    let value=get(info,unsafe{kSecCodeInfoIdentifier});if value.is_null(){return Ok(None);}
    if unsafe{CFGetTypeID(value)}!=unsafe{CFStringGetTypeID()}{return Err(denied());}
    let length=unsafe{CFStringGetLength(value.cast())};if !(1..=255).contains(&length){return Err(denied());}
    Ok(Some(unsafe{CFString::wrap_under_get_rule(value.cast())}.to_string()))
}
fn classify(audit:[u32;8],base:&str,pid:u32,deadline:Instant)->crate::Result<(bool,bool)>{
    local(fresh(deadline))?;
    let key=unsafe{CFString::wrap_under_get_rule(kSecGuestAttributeAudit)};
    let bytes:Vec<_>=audit.iter().flat_map(|word|word.to_ne_bytes()).collect();let data=CFData::from_buffer(&bytes);
    let attributes=CFDictionary::from_CFType_pairs(&[(key,data.as_CFType())]);let mut code=std::ptr::null_mut();
    let status=unsafe{SecCodeCopyGuestWithAttributes(std::ptr::null_mut(),attributes.as_concrete_TypeRef(),0,&mut code)};
    let code=local(checked(status,code,PeerError::Signature))?;local(fresh(deadline))?;
    let validity=unsafe{SecCodeCheckValidity(code.0.cast_mut(),0,std::ptr::null_mut())};
    if validity == -67062 {return Ok((false,false));} // Public errSecCSUnsigned only.
    if validity!=0{return Err(denied());}
    let mut info=std::ptr::null();let status=unsafe{SecCodeCopySigningInformation(code.0,1<<1,&mut info)};
    let info=local(checked(status,info.cast(),PeerError::SigningInformation))?;
    if unsafe{CFGetTypeID(info.0)}!=unsafe{CFDictionaryGetTypeID()}{return Err(denied());}
    let identifier=identifier(info.0.cast())?.ok_or_else(denied)?;
    let namespace=identifier==base||identifier.strip_prefix(base).is_some_and(|tail|tail.starts_with('.'));
    let mut platform=false;
    if pid==1{
        let text=CFString::new("anchor apple");let mut requirement=std::ptr::null_mut();
        let status=unsafe{SecRequirementCreateWithString(text.as_concrete_TypeRef(),0,&mut requirement)};
        let requirement=local(checked(status,requirement,PeerError::Requirement))?;
        platform=unsafe{SecCodeCheckValidity(code.0.cast_mut(),0,requirement.0.cast_mut())}==0;
    }
    local(fresh(deadline))?;
    if unsafe{SecCodeCheckValidity(code.0.cast_mut(),0,std::ptr::null_mut())}!=0{return Err(denied());}
    local(fresh(deadline))?;Ok((namespace,platform))
}
struct Scope<const N:usize>{tasks:[TaskName;N],excluded:[Exclusion;N],policy:MacPeerPolicy,base:String,deadline:Instant}
impl Scope<3>{
    fn capture(pins:&Pins,coordinator:ConnectedPeer,deadline:Instant)->crate::Result<Self>{
        if unsafe{libc::getuid()}!=0||unsafe{libc::geteuid()}!=0{return Err(denied());}
        pins.validate()?;let policy=pins.agent_policy()?;
        if coordinator.uid()!=0||!coordinator.matches_policy(&policy){return Err(denied());}
        let(_,coordinator_pid)=local(kernel_audit_identity(coordinator.kernel_audit()))?;
        let me=unsafe{libc::getpid()};let parent=unsafe{libc::getppid()};
        if me<=1||parent<=1{return Err(denied());}
        let tasks=[TaskName::open(me as u32,deadline)?,TaskName::open(parent as u32,deadline)?,TaskName::open(coordinator_pid,deadline)?];
        if tasks[2].audit!=coordinator.kernel_audit(){return Err(denied());}
        Self::from_tasks(pins,tasks,policy,deadline)
    }
}
impl Scope<2>{
    fn stopped(pins:&Pins,deadline:Instant)->crate::Result<Self>{
        if unsafe{libc::getuid()}!=0||unsafe{libc::geteuid()}!=0{return Err(denied());}
        pins.validate()?;let policy=pins.agent_policy()?;
        let me=unsafe{libc::getpid()};let parent=unsafe{libc::getppid()};
        if me<=1||parent<=1{return Err(denied());}
        Self::from_tasks(pins,[TaskName::open(me as u32,deadline)?,TaskName::open(parent as u32,deadline)?],policy,deadline)
    }
}
impl<const N:usize> Scope<N>{
    fn from_tasks(pins:&Pins,tasks:[TaskName;N],policy:MacPeerPolicy,deadline:Instant)->crate::Result<Self>{
        let mut exclusions=Vec::new();
        for task in &tasks{
            let peer=local(inspect_lifecycle_root(task.audit,&policy,deadline))?;task.check(deadline)?;
            exclusions.push(Exclusion{pid:task.pid,audit:task.audit,agent:peer.process_digest()});
        }
        let excluded=exclusions.try_into().map_err(|_|denied())?;
        let scope=Self{tasks,excluded,policy,base:format!("ai.milvago.{}",pins.edition),deadline};scope.check()?;Ok(scope)
    }
    fn exclusions(&self)->&[Exclusion;N]{&self.excluded}
    fn check(&self)->crate::Result<()>{
        local(fresh(self.deadline))?;
        if unsafe{libc::getpid()}as u32!=self.tasks[0].pid||unsafe{libc::getppid()}as u32!=self.tasks[1].pid{return Err(denied());}
        for(task,excluded)in self.tasks.iter().zip(&self.excluded){
            task.check(self.deadline)?;let peer=local(inspect_lifecycle_root(task.audit,&self.policy,self.deadline))?;
            if peer.process_digest()!=excluded.agent{return Err(denied());}task.check(self.deadline)?;
        }local(fresh(self.deadline))?;Ok(())
    }
    fn close(self)->crate::Result<()>{let checked=self.check();let mut closed=Ok(());for task in self.tasks{closed=closed.and(task.close());}checked.and(closed)}
}
impl<const N:usize> Inspector for Scope<N>{
    fn list(&self)->crate::Result<Vec<i32>>{
        self.check()?;let pids=milvago_macos_flow_ipc::process_snapshot().map_err(|_|denied())?;self.check()?;Ok(pids)
    }
    fn inspect(&self,pid:u32)->crate::Result<Entry>{
        let task=TaskName::open(pid,self.deadline)?;
        let result=(||->crate::Result<Entry>{
            let(uid,actual)=local(kernel_audit_identity(task.audit))?;if actual!=pid{return Err(denied());}
            let ruid=local(kernel_audit_real_uid(task.audit))?;
            let(namespace,platform)=classify(task.audit,&self.base,pid,self.deadline)?;
            let agent=if self.excluded.iter().any(|e|e.pid==pid){Some(local(inspect_lifecycle_root(task.audit,&self.policy,self.deadline))?.process_digest())}else{None};
            task.check(self.deadline)?;Ok(Entry{pid,uid,ruid,audit:task.audit,namespace,agent,platform})
        })();let closed=task.close();let entry=result?;closed?;Ok(entry)
    }
}

// A PID and path only select candidates. Preserve the task right through the
// directory lookup and recheck the selected running code on the same audit
// token. Return only account incarnations, never an authenticated IPC caller.
pub(in crate::proxy) fn update_apps(
    pins: &Pins, executable: &std::path::Path, deadline: Instant,
    guard: &dyn Fn() -> crate::Result<()>,
    owner: &dyn Fn(u32) -> crate::Result<uuid::Uuid>,
) -> crate::Result<Vec<(u32, uuid::Uuid)>> {
    use milvago_macos_flow_ipc::discovery::process;
    use std::os::unix::ffi::OsStrExt;
    guard()?;
    pins.validate()?;
    let policy = pins.app_policy()?;
    let mut apps = Vec::new();
    let pids = milvago_macos_flow_ipc::process_snapshot().map_err(|_| denied())?;
    for pid in pids {
        local(fresh(deadline))?;
        let Ok(first) = process(pid) else { continue };
        if first.path != executable.as_os_str().as_bytes() { continue; }
        guard()?;
        let task = TaskName::open(pid.try_into().map_err(|_| denied())?, deadline)?;
        let result = (|| -> crate::Result<()> {
            task.check_update_participant(deadline)?;
            let peer = local(inspect_lifecycle_app(task.audit, &policy, deadline))?;
            let uid = peer.uid();
            if first.identity[..4] != [task.pid, uid, uid, uid]
                || local(kernel_audit_real_uid(task.audit))? != uid { return Err(denied()); }
            let guid = owner(uid)?;
            guard()?;
            let after = local(inspect_lifecycle_app(task.audit, &policy, deadline))?;
            let last = process(pid).map_err(|_| denied())?;
            if first.seconds != last.seconds || first.microseconds != last.microseconds
                || first.identity != last.identity || first.path != last.path
                || after.uid() != uid || after.process_digest() != peer.process_digest() {
                return Err(denied());
            }
            task.check_update_participant(deadline)?;
            apps.push((uid, guid));
            Ok(())
        })();
        result.and(task.close())?;
    }
    local(fresh(deadline))?;
    guard()?;
    Ok(apps)
}

pub(in crate::proxy) fn observe(pins:&Pins,peer:ConnectedPeer,uid:u32,deadline:Instant,check:&dyn Fn()->crate::Result<()>)->crate::Result<[u8;32]>{
    check()?;let scope=Scope::capture(pins,peer,deadline)?;
    let result=crate::proxy::process_inventory::observe(&scope,scope.exclusions(),uid,check);
    let checked=check();let closed=scope.close();let digest=result?;checked?;closed?;check()?;Ok(digest)
}

pub(in crate::proxy) fn stopped_coordinator(pins:&Pins,uid:u32,deadline:Instant,check:&dyn Fn()->crate::Result<()>)->crate::Result<[u8;32]>{
    check()?;let scope=Scope::stopped(pins,deadline)?;
    let result=crate::proxy::process_inventory::stopped_coordinator(&scope,scope.exclusions(),uid,check);
    let checked=check();let closed=scope.close();let digest=result?;checked?;closed?;check()?;Ok(digest)
}

// During cold recovery the read worker and its direct supervisor are both
// the installed successor. The service-account probe must already be reaped.
pub(in crate::proxy) fn retired_after_update(pins:&Pins,uid:u32,deadline:Instant,check:&dyn Fn()->crate::Result<()>)->crate::Result<()>{
    check()?;
    let scope = Scope::stopped(pins, deadline)?;
    let observed = crate::proxy::process_inventory::retired_after_update(&scope, scope.exclusions(), uid, check);
    observed.map(|_| ()).and(scope.close()).and(check())
}

// After coordinator withdrawal, the old worker and its supervisor remain on
// the old policy while their owned child is pinned to the successor policy.
// Borrow the owner's peer: this scope cannot close/reap it or adopt a wire PID.
struct UpdateScope<'a>{base:Scope<2>,successor:&'a RootPeer,excluded:[Exclusion;3]}
impl<'a> UpdateScope<'a>{
    fn capture(pins:&Pins,successor:&'a RootPeer,deadline:Instant)->crate::Result<Self>{
        let base=Scope::stopped(pins,deadline)?;
        let(old_team,old_id,_)=base.policy.worker_parts();let(new_team,new_id,_)=successor.policy.worker_parts();
        if old_team!=new_team||old_id!=new_id{return Err(denied());}
        let copy=|e:&Exclusion|Exclusion{pid:e.pid,audit:e.audit,agent:e.agent};
        let excluded=[copy(&base.excluded[0]),copy(&base.excluded[1]),Exclusion{pid:successor.task.pid,audit:successor.task.audit,agent:successor.peer.process_digest()}];
        let value=Self{base,successor,excluded};value.check()?;Ok(value)
    }
    fn check(&self)->crate::Result<()>{
        self.base.check()?;
        if self.base.excluded.iter().any(|e|e.pid==self.successor.task.pid){return Err(denied());}
        crate::proxy::install_operation::require_running_child(self.successor.task.pid).map_err(|_|denied())?;
        self.successor.revalidate()?;local(fresh(self.base.deadline))
    }
    fn close(self)->crate::Result<()>{let checked=self.check();let closed=self.base.close();checked.and(closed)}
}
impl Inspector for UpdateScope<'_>{
    fn list(&self)->crate::Result<Vec<i32>>{self.check()?;let pids=self.base.list()?;self.check()?;Ok(pids)}
    fn inspect(&self,pid:u32)->crate::Result<Entry>{
        if pid!=self.successor.task.pid{return self.base.inspect(pid);}
        self.check()?;let audit=self.successor.task.audit;
        let(uid,actual)=local(kernel_audit_identity(audit))?;if actual!=pid{return Err(denied());}
        let ruid=local(kernel_audit_real_uid(audit))?;
        let(namespace,platform)=classify(audit,&self.base.base,pid,self.base.deadline)?;
        self.check()?;
        Ok(Entry{pid,uid,ruid,audit,namespace,agent:Some(self.successor.peer.process_digest()),platform})
    }
}
fn update_observation(pins:&Pins,successor:&RootPeer,uid:u32,deadline:Instant,check:&dyn Fn()->crate::Result<()>,coordinator_only:bool)->crate::Result<[u8;32]>{
    check()?;let scope=UpdateScope::capture(pins,successor,deadline)?;
    let result=if coordinator_only{crate::proxy::process_inventory::stopped_coordinator_with_successor(&scope,&scope.excluded,uid,check)}
        else{crate::proxy::process_inventory::observe(&scope,&scope.excluded,uid,check)};
    let checked=check();let closed=scope.close();let digest=result?;checked?;closed?;check()?;Ok(digest)
}
pub(in crate::proxy) fn stopped_coordinator_with_successor(pins:&Pins,successor:&RootPeer,uid:u32,deadline:Instant,check:&dyn Fn()->crate::Result<()>)->crate::Result<[u8;32]>{
    update_observation(pins,successor,uid,deadline,check,true)
}
pub(in crate::proxy) fn retired_with_successor(pins:&Pins,successor:&RootPeer,uid:u32,deadline:Instant,check:&dyn Fn()->crate::Result<()>)->crate::Result<[u8;32]>{
    update_observation(pins,successor,uid,deadline,check,false)
}

// A null result from the public system-domain API is an error, not absence.
// launchctl's human-readable output and authorization status are not evidence.
fn loaded_system_labels(deadline:Instant, inspect_job:Option<(UpdateJob, Option<libc::pid_t>)>)->crate::Result<std::collections::BTreeSet<String>>{
    use core_foundation::array::{CFArrayGetTypeID, CFArrayGetCount, CFArrayGetValueAtIndex};
    scan_system_jobs(deadline, |label, dict| {
        if let Some((job, expected_pid)) = inspect_job.filter(|(job, _)| job.label() == label) {
            let argv = job.arguments();
            if let Some(pid) = expected_pid {
                let value = get(dict, CFString::new("PID").as_concrete_TypeRef());
                let mut actual = 0i64;
                if value.is_null() || unsafe { CFGetTypeID(value) != CFNumberGetTypeID() }
                    || !unsafe { CFNumberGetValue(value.cast(), kCFNumberSInt64Type, std::ptr::from_mut(&mut actual).cast()) }
                    || actual != i64::from(pid) {
                    return Err(denied());
                }
            }
            let matches = |value: core_foundation::base::CFTypeRef, expected: &str| {
                !value.is_null() && unsafe { CFGetTypeID(value) == CFStringGetTypeID()
                    && CFStringGetLength(value.cast()) == expected.len() as isize
                    && CFString::wrap_under_get_rule(value.cast()).to_string() == expected }
            };
            let program = get(dict, CFString::new("Program").as_concrete_TypeRef());
            let args = get(dict, CFString::new("ProgramArguments").as_concrete_TypeRef());
            if !matches(program, crate::proxy::service_release_job::program()) || args.is_null()
                || unsafe { CFGetTypeID(args) != CFArrayGetTypeID() || CFArrayGetCount(args.cast()) != 2 }
                || !matches(unsafe { CFArrayGetValueAtIndex(args.cast(), 0) }, argv[0])
                || !matches(unsafe { CFArrayGetValueAtIndex(args.cast(), 1) }, argv[1]) {
                return Err(denied());
            }
        }
        Ok(())
    })
}

fn scan_system_jobs(
    deadline: Instant,
    mut inspect: impl FnMut(&str, CFDictionaryRef) -> crate::Result<()>,
) -> crate::Result<std::collections::BTreeSet<String>> {
    use core_foundation::array::{CFArrayRef,CFArrayGetTypeID,CFArrayGetCount,CFArrayGetValueAtIndex};
    #[link(name="ServiceManagement",kind="framework")]
    unsafe extern "C"{static kSMDomainSystemLaunchd:CFStringRef;fn SMCopyAllJobDictionaries(domain:CFStringRef)->CFArrayRef;}
    local(fresh(deadline))?;
    let raw=unsafe{SMCopyAllJobDictionaries(kSMDomainSystemLaunchd)};
    let array=local(checked(0,raw.cast(),PeerError::SigningInformation))?;
    if unsafe{CFGetTypeID(array.0)}!=unsafe{CFArrayGetTypeID()}{return Err(denied());}
    let count=unsafe{CFArrayGetCount(raw)};if !(1..=16384).contains(&count){return Err(denied());}
    let key=CFString::new("Label");
    let mut labels=std::collections::BTreeSet::new();
    for index in 0..count{
        local(fresh(deadline))?;let item=unsafe{CFArrayGetValueAtIndex(raw,index)};
        if item.is_null()||unsafe{CFGetTypeID(item)}!=unsafe{CFDictionaryGetTypeID()}{return Err(denied());}
        let dict=item.cast();if !(1..=512).contains(&unsafe{CFDictionaryGetCount(dict)}){return Err(denied());}
        let label=get(dict,key.as_concrete_TypeRef());
        if label.is_null()||unsafe{CFGetTypeID(label)}!=unsafe{CFStringGetTypeID()}{return Err(denied());}
        if !(1..=1024).contains(&unsafe{CFStringGetLength(label.cast())}){return Err(denied());}
        let label=unsafe{CFString::wrap_under_get_rule(label.cast())}.to_string();
        inspect(&label, dict)?;
        if !labels.insert(label){return Err(denied());}
    }
    local(fresh(deadline))?;drop(array);local(fresh(deadline))?;Ok(labels)
}

#[derive(Clone, Copy)]
pub(in crate::proxy) enum UpdateJob { Release, Maintenance }

impl UpdateJob {
    fn label(self) -> &'static str {
        match self {
            Self::Release => crate::proxy::service_release_job::label(),
            Self::Maintenance => crate::proxy::service_launchd::Job::Maintenance.label(),
        }
    }

    fn arguments(self) -> [&'static str; 2] {
        match self {
            Self::Release => [crate::proxy::service_release_job::ARG0, "update-macos-release"],
            Self::Maintenance => [crate::proxy::service_release_job::program(), "maintain-macos-tls"],
        }
    }

    fn loaded(self, deadline: Instant, pid: Option<libc::pid_t>) -> crate::Result<bool> {
        Ok(loaded_system_labels(deadline, Some((self, pid)))?.contains(self.label()))
    }

    pub(in crate::proxy) fn require_current(self, deadline: Instant) -> crate::Result<()> {
        let program = std::path::Path::new(crate::proxy::service_release_job::program());
        if unsafe { libc::getuid() != 0 || libc::geteuid() != 0 || libc::getppid() != 1 }
            || std::env::current_exe()? != program
            || !std::env::args_os().eq(self.arguments().into_iter().map(std::ffi::OsString::from))
            || !self.loaded(deadline, Some(unsafe { libc::getpid() }))? {
            return Err(denied());
        }
        Ok(())
    }
}

pub(in crate::proxy) fn release_controller_loaded(deadline: Instant) -> crate::Result<bool> {
    UpdateJob::Release.loaded(deadline, None)
}

/// Return absence separately from an unreadable or conflicting launchd registration.
pub(in crate::proxy) fn maintenance_loaded(deadline: Instant) -> crate::Result<bool> {
    UpdateJob::Maintenance.loaded(deadline, None)
}

/// Launchd supplies the PID, the retained task supplies the audit token, and the
/// enrolled client authenticates a fresh response from the system Mach service.
pub(in crate::proxy) fn probe_enrolled_coordinator(
    pins: &Pins, deadline: Instant, probe: impl FnOnce() -> crate::Result<()>,
) -> crate::Result<[u8; 32]> {
    use crate::proxy::mach::native::lifecycle::system_readiness_endpoint;
    let endpoint = system_readiness_endpoint(pins, deadline)?;
    let pid = coordinator_pid(deadline)?;
    let peer = RootPeer::observe(pid, &pins.agent_policy()?, deadline)?;
    let result = (|| {
        peer.revalidate()?;
        probe()?;
        if coordinator_pid(deadline)? != pid || !endpoint.matches(pins, deadline)? {
            return Err(denied());
        }
        peer.revalidate()?;
        Ok(peer.peer.process_digest())
    })();
    let closed = peer.close();
    let digest = result?;
    closed?;
    local(fresh(deadline))?;
    Ok(digest)
}

// The per-label lookup can return null even when the complete launchd
// inventory contains the running job. Inspect the same validated snapshot
// as maintenance and reject an absent or duplicate entry.
fn registered_pid(label: &str, arguments: &[&str], deadline: Instant) -> crate::Result<u32> {
    let mut pid = None;
    scan_system_jobs(deadline, |name, raw| {
        if name == label {
            // The scanner checked the dictionary type and retains its array
            // for the entire callback. ServiceManagement supplies a property list.
            let job = unsafe { CFDictionary::wrap_under_get_rule(raw) };
            pid = Some(job_pid(&job, label, arguments)?);
        }
        Ok(())
    })?;
    local(fresh(deadline))?;
    pid.ok_or_else(denied)
}

fn job_pid(
    job: &CFDictionary<CFString, core_foundation::base::CFType>,
    label: &str,
    arguments: &[&str],
) -> crate::Result<u32> {
    use core_foundation::{array::CFArray, number::{CFNumber, CFNumberIsFloatType}};
    let program = arguments.first().ok_or_else(denied)?;
    let args = CFArray::from_CFTypes(&arguments.iter().map(|s| CFString::new(s)).collect::<Vec<_>>());
    for (key, expected) in [
        ("Label", CFString::new(label).as_CFType()),
        ("Program", CFString::new(program).as_CFType()),
        ("ProgramArguments", args.as_CFType()),
    ] {
        let value = job.find(CFString::new(key)).ok_or_else(denied)?;
        if *value != expected { return Err(denied()); }
    }
    let number = job.find(CFString::new("PID")).and_then(|v| v.downcast::<CFNumber>()).ok_or_else(denied)?;
    // A numeric conversion alone can accept a floating point PID.
    if unsafe { CFNumberIsFloatType(number.as_concrete_TypeRef()) } != 0 { return Err(denied()); }
    let pid = number.to_i64().filter(|n| (2..=i32::MAX as i64).contains(n)).ok_or_else(denied)?;
    Ok(pid as u32)
}

fn coordinator_pid(deadline: Instant) -> crate::Result<u32> {
    registered_pid(
        crate::proxy::service_jobs::CoordinatorJob::label(),
        &[crate::proxy::service_release_job::program(), "coordinate-macos-network"],
        deadline,
    )
}

#[test]
fn coordinator_requires_exact_running_job() {
    use core_foundation::{array::CFArray, number::CFNumber};
    let label = crate::proxy::service_jobs::CoordinatorJob::label();
    let program = crate::proxy::service_release_job::program();
    let args = [program, "coordinate-macos-network"];
    let job = |pid: i64, op: &str| CFDictionary::from_CFType_pairs(&[
        (CFString::new("Label"), CFString::new(label).as_CFType()),
        (CFString::new("Program"), CFString::new(program).as_CFType()),
        (CFString::new("ProgramArguments"), CFArray::from_CFTypes(&[
            CFString::new(program), CFString::new(op),
        ]).as_CFType()),
        (CFString::new("PID"), CFNumber::from(pid).as_CFType()),
    ]);
    assert_eq!(job_pid(&job(42, args[1]), label, &args).unwrap(), 42);
    assert!(job_pid(&job(1, args[1]), label, &args).is_err());
    assert!(job_pid(&job(42, "maintain-macos-tls"), label, &args).is_err());
    assert!(job_pid(&job(42, args[1]), "wrong", &args).is_err());
    assert!(coordinator_pid(Instant::now()).is_err());
}

pub(in crate::proxy) fn coordinator_loaded(pins:&Pins,deadline:Instant)->crate::Result<bool>{
    pins.validate()?;
    let labels = loaded_system_labels(deadline, None)?;
    Ok(labels.contains(crate::proxy::service_jobs::CoordinatorJob::label()))
}

pub(in crate::proxy) fn require_release_jobs_unloaded(pins: &Pins, deadline: Instant) -> crate::Result<()> {
    pins.validate()?;
    let labels = loaded_system_labels(deadline, None)?;
    if crate::proxy::service_launchd::release_job_loaded(&labels) {
        return Err(denied());
    }
    local(fresh(deadline))
}
