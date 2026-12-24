//! Darwin spawn closes ambient FDs atomically and creates the worker's private
//! session. No fork callback, shell, PATH lookup or supplied executable path.
use super::{Error,Owned,Nested};
use std::{ffi::{CString,OsStr},fs::File,os::{fd::AsRawFd,unix::{ffi::OsStrExt,fs::MetadataExt}},path::Path};
fn check(code:i32)->Result<(),Error>{if code==0{Ok(())}else{Err(Error::Preparation)}}
struct Actions(libc::posix_spawn_file_actions_t);
impl Drop for Actions{fn drop(&mut self){unsafe{libc::posix_spawn_file_actions_destroy(&mut self.0);}}}
struct Attributes(libc::posix_spawnattr_t);
impl Drop for Attributes{fn drop(&mut self){unsafe{libc::posix_spawnattr_destroy(&mut self.0);}}}
pub(super) fn file_identity(file:&File)->Result<(u64,u64,u32,u32,u32,u64,u64,i64,i64,i64,i64),Error>{
    let value=file.metadata().map_err(|_|Error::Preparation)?;
    Ok((value.dev(),value.ino(),value.mode(),value.uid(),value.gid(),value.nlink(),value.size(),value.mtime(),value.mtime_nsec(),value.ctime(),value.ctime_nsec()))
}
/// Called only while WNOWAIT retains this owned session leader. A missing,
/// truncated or denied observation must never turn EPERM into cleanup success.
pub(super) fn group_has_only_exited(leader:libc::pid_t)->Result<bool,Error>{
    if leader<=1{return Err(Error::Cleanup);}
    let mut members=[0 as libc::pid_t;128];
    let capacity=std::mem::size_of_val(&members);
    // proc_listpids returns bytes (the convenience proc_listpgrppids returns
    // elements). Both live processes and zombies are included by XNU.
    const PROC_PGRP_ONLY:u32=2; // sys/proc_info.h; not exported by pinned libc.
    let bytes=unsafe{libc::proc_listpids(PROC_PGRP_ONLY,leader as u32,members.as_mut_ptr().cast(),capacity as i32)};
    if bytes<=0||bytes as usize>=capacity||bytes as usize%std::mem::size_of::<libc::pid_t>()!=0{return Err(Error::Cleanup);}
    let count=bytes as usize/std::mem::size_of::<libc::pid_t>();let mut found=false;
    for (index,&pid) in members[..count].iter().enumerate(){
        if pid<=1||members[..index].contains(&pid){return Err(Error::Cleanup);}
        let mut info=std::mem::MaybeUninit::<libc::proc_bsdinfo>::zeroed();
        let size=std::mem::size_of::<libc::proc_bsdinfo>();
        // arg=1 explicitly includes a retained zombie in PROC_PIDTBSDINFO.
        let read=unsafe{libc::proc_pidinfo(pid,libc::PROC_PIDTBSDINFO,1,info.as_mut_ptr().cast(),size as i32)};
        if read!=size as i32{return Err(Error::Cleanup);}
        let info=unsafe{info.assume_init()};
        if info.pbi_pid!=pid as u32||info.pbi_pgid!=leader as u32{return Err(Error::Cleanup);}
        if info.pbi_status!=libc::SZOMB{return Ok(false);}
        if pid==leader{found=true;}
    }
    if !found{return Err(Error::Cleanup);}Ok(true)
}
enum Spawned{Session(Owned),Nested(Nested)}
pub(super) fn spawn(executable:&Path,args:&[&OsStr],input:bool)->Result<Owned,Error>{
    match spawn_inner(executable,args,if input{Some(0)}else{None},true)?{Spawned::Session(child)=>Ok(child),_=>Err(Error::Preparation)}
}
pub(super) fn spawn_protocol(executable:&Path,args:&[&OsStr],input:&std::os::unix::net::UnixStream)->Result<Owned,Error>{
    match spawn_inner(executable,args,Some(input.as_raw_fd()),true)?{Spawned::Session(child)=>Ok(child),_=>Err(Error::Preparation)}
}
pub(super) fn spawn_child(executable:&Path,input:&std::os::unix::net::UnixStream)->Result<Nested,Error>{
    spawn_nested(executable,&[OsStr::new(crate::proxy::service_check::WORKER)],Some(input.as_raw_fd()))
}
pub(super) fn spawn_parent_service_read(executable:&Path,input:&std::os::unix::net::UnixStream)->Result<Nested,Error>{
    spawn_nested(executable,&[OsStr::new(crate::proxy::service_check::PARENT_RELEASE_WORKER)],Some(input.as_raw_fd()))
}
pub(super) fn spawn_release_service_read(executable:&Path,input:&std::os::unix::net::UnixStream)->Result<Nested,Error>{
    // The mutator is the owned direct child of the original session leader.
    // Keep this closed read role in that group; ordinary spawn stays leader-only.
    let pid=unsafe{libc::getpid()};let parent=unsafe{libc::getppid()};
    if pid<=1||parent<=1||pid==parent||unsafe{libc::getpgrp()}!=parent||unsafe{libc::getsid(0)}!=parent
        ||unsafe{libc::getpgid(parent)}!=parent||unsafe{libc::getsid(parent)}!=parent{return Err(Error::Preparation);}
    match spawn_inner(executable,&[OsStr::new(crate::proxy::service_check::RELEASE_WORKER)],Some(input.as_raw_fd()),false)?{
        Spawned::Nested(child)=>Ok(child),_=>Err(Error::Preparation),
    }
}
pub(super) fn spawn_nested(executable:&Path,args:&[&OsStr],input:Option<i32>)->Result<Nested,Error>{
    let pid=unsafe{libc::getpid()};
    if pid<=0||unsafe{libc::getpgrp()}!=pid||unsafe{libc::getsid(0)}!=pid{return Err(Error::Preparation);}
    match spawn_inner(executable,args,input,false)?{
        Spawned::Nested(child)=>Ok(child),_=>Err(Error::Preparation),
    }
}
fn spawn_inner(executable:&Path,args:&[&OsStr],input:Option<i32>,session:bool)->Result<Spawned,Error>{
    spawn_with_locks(executable,args,input,session,None,None)
}
pub(super) fn spawn_successor(executable:&Path,input:&std::os::unix::net::UnixStream,locks:[&File;2])->Result<Nested,Error>{
    let pid=unsafe{libc::getpid()};
    if pid<=0||unsafe{libc::getpgrp()}!=pid||unsafe{libc::getsid(0)}!=pid{return Err(Error::Preparation);}
    match spawn_with_locks(executable,&[OsStr::new(super::SUCCESSOR_WORKER)],Some(input.as_raw_fd()),false,Some(locks),None)?{
        Spawned::Nested(child)=>Ok(child),_=>Err(Error::Preparation),
    }
}
pub(super) fn spawn_mutator(executable:&Path,input:&std::os::unix::net::UnixStream,locks:[&File;2])->Result<Nested,Error>{
    let pid=unsafe{libc::getpid()};
    if pid<=0||unsafe{libc::getpgrp()}!=pid||unsafe{libc::getsid(0)}!=pid{return Err(Error::Preparation);}
    match spawn_with_locks(executable,&[OsStr::new(super::MUTATION_WORKER)],Some(input.as_raw_fd()),false,Some(locks),None)?{
        Spawned::Nested(child)=>Ok(child),_=>Err(Error::Preparation),
    }
}
pub(super) fn spawn_package_tool(
    program: &Path, args: &[&OsStr], output: Option<(i32, &std::os::unix::net::UnixStream)>,
) -> Result<Nested, Error> {
    let pid = unsafe { libc::getpid() };
    if pid <= 1 || unsafe { libc::getpgrp() } != pid || unsafe { libc::getsid(0) } != pid {
        return Err(Error::Preparation);
    }
    match spawn_with_locks(program, args, None, false, None, output)? {
        Spawned::Nested(child) => Ok(child),
        _ => Err(Error::Preparation),
    }
}
fn spawn_with_locks(executable:&Path,args:&[&OsStr],input:Option<i32>,session:bool,locks:Option<[&File;2]>,output:Option<(i32,&std::os::unix::net::UnixStream)>)->Result<Spawned,Error>{
    let executable=CString::new(executable.as_os_str().as_bytes()).map_err(|_|Error::Preparation)?;
    let mut arguments=vec![executable.clone()];
    for value in args{arguments.push(CString::new(value.as_bytes()).map_err(|_|Error::Preparation)?);}
    let mut argv:Vec<_>=arguments.iter().map(|value|value.as_ptr().cast_mut()).collect();argv.push(std::ptr::null_mut());
    let environment=[c"PATH=/usr/bin:/bin",c"HOME=/var/empty",c"TMPDIR=/var/empty",c"LANG=C"];
    let mut envp:Vec<_>=environment.iter().map(|value|value.as_ptr().cast_mut()).collect();envp.push(std::ptr::null_mut());
    let mut raw=std::ptr::null_mut();check(unsafe{libc::posix_spawn_file_actions_init(&mut raw)})?;let mut actions=Actions(raw);
    let mut raw=std::ptr::null_mut();check(unsafe{libc::posix_spawnattr_init(&mut raw)})?;let mut attributes=Attributes(raw);
    // Duplicate first to avoid relying on dup2(fd,fd) semantics under Darwin's
    // CLOEXEC_DEFAULT. Ordinary stdin is allowed only for the five closed
    // imports; the internal child receives only its private duplex socket.
    let inherited=if let Some(input)=input{
        use std::os::fd::FromRawFd;
        let fd=unsafe{libc::fcntl(input,libc::F_DUPFD_CLOEXEC,if locks.is_some(){16}else{3})};
        if fd<0{return Err(Error::Preparation);}Some(unsafe{File::from_raw_fd(fd)})
    }else{None};
    if let Some(file)=&inherited{check(unsafe{libc::posix_spawn_file_actions_adddup2(&mut actions.0,file.as_raw_fd(),0)})?;}
    else{check(unsafe{libc::posix_spawn_file_actions_addopen(&mut actions.0,0,c"/dev/null".as_ptr(),libc::O_RDONLY,0)})?;}
    if output.is_some_and(|(target, socket)| !matches!(target, 1 | 2) || socket.as_raw_fd() <= 2) {
        return Err(Error::Preparation);
    }
    for fd in [1, 2] {
        if let Some((_, socket)) = output.filter(|(target, _)| *target == fd) {
            check(unsafe { libc::posix_spawn_file_actions_adddup2(&mut actions.0, socket.as_raw_fd(), fd) })?;
            check(unsafe { libc::posix_spawn_file_actions_addclose(&mut actions.0, socket.as_raw_fd()) })?;
        } else {
            check(unsafe { libc::posix_spawn_file_actions_addopen(&mut actions.0, fd, c"/dev/null".as_ptr(), libc::O_WRONLY, 0) })?;
        }
    }
    if let Some(file)=&inherited{check(unsafe{libc::posix_spawn_file_actions_addclose(&mut actions.0,file.as_raw_fd())})?;}
    let mut held=Vec::new();
    if let Some(locks)=locks{
        use std::os::fd::FromRawFd;
        for (target,file) in [3,4].into_iter().zip(locks){
            let fd=unsafe{libc::fcntl(file.as_raw_fd(),libc::F_DUPFD_CLOEXEC,16)};
            if fd<0{return Err(Error::Preparation);}let copy=unsafe{File::from_raw_fd(fd)};
            check(unsafe{libc::posix_spawn_file_actions_adddup2(&mut actions.0,copy.as_raw_fd(),target)})?;
            check(unsafe{libc::posix_spawn_file_actions_addclose(&mut actions.0,copy.as_raw_fd())})?;held.push(copy);
        }
    }
    unsafe extern "C"{fn posix_spawn_file_actions_addchdir_np(actions:*mut libc::posix_spawn_file_actions_t,path:*const libc::c_char)->i32;}
    check(unsafe{posix_spawn_file_actions_addchdir_np(&mut actions.0,c"/".as_ptr())})?;
    let mut mask=unsafe{std::mem::zeroed::<libc::sigset_t>()};check(unsafe{libc::sigemptyset(&mut mask)})?;
    check(unsafe{libc::posix_spawnattr_setsigmask(&mut attributes.0,&mask)})?;
    for signal in [libc::SIGALRM,libc::SIGXCPU,libc::SIGXFSZ,libc::SIGCHLD,libc::SIGTERM,libc::SIGINT,libc::SIGHUP]{check(unsafe{libc::sigaddset(&mut mask,signal)})?;}
    check(unsafe{libc::posix_spawnattr_setsigdefault(&mut attributes.0,&mask)})?;
    // Only the outer worker gets SETSID. The nested child stays inside that
    // owned group so the outer supervisor and group fallback cancel it too.
    check(unsafe{libc::posix_spawnattr_setflags(&mut attributes.0,if session{0x440c}else{0x400c})})?;
    let mut pid=0;
    check(unsafe{libc::posix_spawn(&mut pid,executable.as_ptr(),&actions.0,&attributes.0,argv.as_ptr(),envp.as_ptr())})?;
    if pid<=0{return Err(Error::Cleanup);}
    let child=if session{Spawned::Session(Owned{pid:Some(pid),lost:false})}else{Spawned::Nested(Nested{pid:Some(pid),lost:false})};
    if !held.is_empty(){
        use std::os::fd::IntoRawFd;
        let mut closed=true;
        for file in held.into_iter().chain(inherited){if unsafe{libc::close(file.into_raw_fd())}!=0{closed=false;}}
        // The child is already owned. Its destructor stops/reaps it if a
        // transferred-descriptor close is uncertain; never return success.
        if !closed{return Err(Error::Cleanup);}
    }
    Ok(child)
}
