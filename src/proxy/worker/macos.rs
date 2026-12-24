//! Darwin spawn with an explicit descriptor allowlist. No fork/pre_exec window.
//! The separately signed helper establishes resource limits before Security work.
use super::{Error,OwnedChild,Process};
use std::{ffi::{CString,OsString},fs::File,os::{fd::AsRawFd,unix::ffi::OsStrExt},path::Path};

fn check(code:i32)->Result<(),Error>{if code==0{Ok(())}else{Err(Error::Process)}}

struct Actions(libc::posix_spawn_file_actions_t);
impl Drop for Actions{fn drop(&mut self){unsafe{libc::posix_spawn_file_actions_destroy(&mut self.0);}}}
struct Attributes(libc::posix_spawnattr_t);
impl Drop for Attributes{fn drop(&mut self){unsafe{libc::posix_spawnattr_destroy(&mut self.0);}}}

fn job_directory(path:&Path,check_paths:bool)->Result<crate::protected_unix::Directory,Error>{
    use crate::protected_unix::Directory;
    let uid=unsafe{libc::geteuid()};let parent=path.parent().ok_or(Error::Process)?;
    let name=path.file_name().and_then(|value|value.to_str()).ok_or(Error::Process)?;
    #[cfg(test)]
    let base=if check_paths{Directory::open(parent,uid,true)}else{Directory::fixture(parent)}.map_err(|_|Error::Process)?;
    #[cfg(not(test))]
    let base={let _=check_paths;Directory::open(parent,uid,true).map_err(|_|Error::Process)?};
    base.directory(name,uid,true).map_err(|_|Error::Process)
}
fn blocking(file:&File)->Result<(),Error>{
    let flags=unsafe{libc::fcntl(file.as_raw_fd(),libc::F_GETFL)};
    if flags<0||unsafe{libc::fcntl(file.as_raw_fd(),libc::F_SETFL,flags&!libc::O_NONBLOCK)}<0{return Err(Error::Process);}Ok(())
}

pub(super) fn spawn(executable:&Path,args:&[OsString],directory:&Path,check_paths:bool,owned:&mut OwnedChild)->Result<(File,File),Error>{
    let executable=CString::new(executable.as_os_str().as_bytes()).map_err(|_|Error::Process)?;
    let cwd=CString::new(directory.as_os_str().as_bytes()).map_err(|_|Error::Process)?;
    let mut arguments=vec![executable.clone()];
    for argument in args{arguments.push(CString::new(argument.as_bytes()).map_err(|_|Error::Process)?);}
    let mut argv:Vec<_>=arguments.iter().map(|value|value.as_ptr().cast_mut()).collect();argv.push(std::ptr::null_mut());
    let environment=[
        CString::new("PATH=/usr/bin:/bin").map_err(|_|Error::Process)?,
        variable(b"HOME=",directory)?,variable(b"TMPDIR=",directory)?,variable(b"MILVAGO_VERIFY_SCRATCH=",directory)?,
    ];
    let mut envp:Vec<_>=environment.iter().map(|value|value.as_ptr().cast_mut()).collect();envp.push(std::ptr::null_mut());
    let channels=job_directory(directory,check_paths)?;
    let (input,send)=channels.unlinked_fifo_pair().map_err(|_|Error::Process)?;
    let (receive,output)=channels.unlinked_fifo_pair().map_err(|_|Error::Process)?;
    // Independent open descriptions: child stdio blocks, parent endpoints do not.
    // All four descriptors were CLOEXEC from open, before any concurrent spawn.
    blocking(&input)?;blocking(&output)?;
    let mut raw=std::ptr::null_mut();check(unsafe{libc::posix_spawn_file_actions_init(&mut raw)})?;let mut actions=Actions(raw);
    let mut raw=std::ptr::null_mut();check(unsafe{libc::posix_spawnattr_init(&mut raw)})?;let mut attributes=Attributes(raw);
    check(unsafe{libc::posix_spawn_file_actions_adddup2(&mut actions.0,input.as_raw_fd(),0)})?;
    check(unsafe{libc::posix_spawn_file_actions_adddup2(&mut actions.0,output.as_raw_fd(),1)})?;
    check(unsafe{libc::posix_spawn_file_actions_addopen(&mut actions.0,2,c"/dev/null".as_ptr(),libc::O_WRONLY,0)})?;
    for fd in [input.as_raw_fd(),send.as_raw_fd(),receive.as_raw_fd(),output.as_raw_fd()]{
        check(unsafe{libc::posix_spawn_file_actions_addclose(&mut actions.0,fd)})?;
    }
    // This documented compatibility entry point supports macOS15. Its POSIX
    // replacement is only available from macOS26; no private spawn API is used.
    unsafe extern "C"{fn posix_spawn_file_actions_addchdir_np(actions:*mut libc::posix_spawn_file_actions_t,path:*const libc::c_char)->i32;}
    check(unsafe{posix_spawn_file_actions_addchdir_np(&mut actions.0,cwd.as_ptr())})?;
    let mut mask=unsafe{std::mem::zeroed::<libc::sigset_t>()};check(unsafe{libc::sigemptyset(&mut mask)})?;
    check(unsafe{libc::posix_spawnattr_setsigmask(&mut attributes.0,&mask)})?;
    for signal in [libc::SIGALRM,libc::SIGXCPU,libc::SIGXFSZ,libc::SIGCHLD]{check(unsafe{libc::sigaddset(&mut mask,signal)})?;}
    check(unsafe{libc::posix_spawnattr_setsigdefault(&mut attributes.0,&mask)})?;
    // Public Darwin spawn.h: SETSID0x0400 | CLOEXEC_DEFAULT0x4000 |
    // SETSIGDEF0x0004 | SETSIGMASK0x0008. All must succeed; no weaker fallback.
    check(unsafe{libc::posix_spawnattr_setflags(&mut attributes.0,0x440c)})?;
    let mut pid=0;
    check(unsafe{libc::posix_spawn(&mut pid,executable.as_ptr(),&actions.0,&attributes.0,argv.as_ptr(),envp.as_ptr())})?;
    if pid<=0{owned.lost=true;return Err(Error::Cleanup);}
    // Register ownership before any fallible post-spawn operation. run_job owns
    // cleanup and the global permit through kill of the private session/reap.
    owned.child=Some(Process::Native(pid));
    Ok((receive,send))
}

fn variable(prefix:&[u8],directory:&Path)->Result<CString,Error>{
    let mut bytes=prefix.to_vec();bytes.extend_from_slice(directory.as_os_str().as_bytes());CString::new(bytes).map_err(|_|Error::Process)
}

// Darwin can report EPERM for a group containing only an unreaped zombie.
// Accept that case only after waitid(WEXITED | WNOWAIT) proved ownership
// and termination. A second member or an inconclusive query is a failure.
pub(super) fn only_exited_leader(pid:libc::pid_t,exited:bool)->bool{
    if !exited||pid<=1{return false;}
    const PROC_PGRP_ONLY:u32=2; // Darwin sys/proc_info.h
    let mut group=[0 as libc::pid_t;2];
    // SAFETY: the two-element buffer is writable for exactly this byte count.
    // The filter addresses only this worker's still-reserved process group.
    let bytes=unsafe{libc::proc_listpids(PROC_PGRP_ONLY,pid as u32,group.as_mut_ptr().cast(),
        std::mem::size_of_val(&group) as i32)};
    sole_member(pid,bytes,group)
}

fn sole_member(pid:libc::pid_t,bytes:i32,group:[libc::pid_t;2])->bool{
    bytes==std::mem::size_of::<libc::pid_t>() as i32&&group==[pid,0]
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn only_a_complete_single_leader_record_qualifies(){
        let size=std::mem::size_of::<libc::pid_t>() as i32;
        assert!(sole_member(41,size,[41,0]));
        for bytes in [-1,0,1,size-1,size+1,size*2]{
            assert!(!sole_member(41,bytes,[41,0]));
        }
        for group in [[0,0],[42,0],[41,42],[42,41]]{
            assert!(!sole_member(41,size,group));
        }
        assert!(!only_exited_leader(41,false));
        assert!(!only_exited_leader(0,true));
        assert!(!only_exited_leader(1,true));
    }
}
