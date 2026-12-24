//! A fresh process drops Root before service threads or private Root readers.
//! Failure terminates startup permanently; directory memberships are not used.
use crate::Result;
fn refused()->Box<dyn std::error::Error+Send+Sync>{"macOS service credential transition refused".into()}
fn ids(uid:u32,gid:u32)->Result<()>{
    if uid==0||gid==0||uid>i32::MAX as u32||gid>i32::MAX as u32{return Err(refused());}Ok(())
}

#[cfg(target_os="macos")]
fn isolated()->Result<()>{
    let pid=unsafe{libc::getpid()};let mut task=unsafe{std::mem::zeroed::<libc::proc_taskinfo>()};let size=std::mem::size_of_val(&task) as i32;
    if pid<=0||unsafe{libc::proc_pidinfo(pid,libc::PROC_PIDTASKINFO,0,(&mut task as *mut libc::proc_taskinfo).cast(),size)}!=size
        ||task.pti_threadnum!=1{return Err(refused());}
    // A spare entry distinguishes exactly three descriptors from truncation,
    // including descriptors above a caller's subsequently lowered NOFILE limit.
    let mut fds=unsafe{std::mem::zeroed::<[libc::proc_fdinfo;4]>()};let unit=std::mem::size_of::<libc::proc_fdinfo>();
    let got=unsafe{libc::proc_pidinfo(pid,libc::PROC_PIDLISTFDS,0,fds.as_mut_ptr().cast(),std::mem::size_of_val(&fds) as i32)};
    if got!=3*unit as i32{return Err(refused());}
    let mut seen=[false;3];for value in &fds[..3]{let index=value.proc_fd as usize;if index>=3||seen[index]{return Err(refused());}seen[index]=true;}
    Ok(())
}
fn null_descriptors(targets:&[i32])->Result<()>{
    use std::os::fd::{AsRawFd,FromRawFd,IntoRawFd};
    let fd=unsafe{libc::open(c"/dev/null".as_ptr(),libc::O_RDWR|libc::O_NOFOLLOW|libc::O_CLOEXEC)};
    if fd<0{return Err(refused());}let file=unsafe{std::fs::File::from_raw_fd(fd)};
    for target in targets{if unsafe{libc::dup2(file.as_raw_fd(),*target)}!=*target{return Err(refused());}}
    // Standard descriptors already exist in the supervised worker. Refuse a
    // direct invocation with missing stdio instead of closing a dup2(fd,fd).
    if fd<3{return Err(refused());}
    if unsafe{libc::close(file.into_raw_fd())}!=0{return Err(refused());}Ok(())
}
fn null_stdio()->Result<()>{null_descriptors(&[0,1,2])}
fn credentials(uid:u32,gid:u32)->Result<()>{
    ids(uid,gid)?;
    #[cfg(target_os="macos")]
    {
        let pid=unsafe{libc::getpid()};let mut info=unsafe{std::mem::zeroed::<libc::proc_bsdinfo>()};let size=std::mem::size_of_val(&info) as i32;
        if unsafe{libc::proc_pidinfo(pid,libc::PROC_PIDTBSDINFO,0,(&mut info as *mut libc::proc_bsdinfo).cast(),size)}!=size||info.pbi_pid!=pid as u32
            ||[info.pbi_uid,info.pbi_ruid,info.pbi_svuid]!=[uid;3]||[info.pbi_gid,info.pbi_rgid,info.pbi_svgid]!=[gid;3]{return Err(refused());}
    }
    #[cfg(all(test,target_os="linux"))]
    {
        let(mut a,mut b,mut c,mut d,mut e,mut f)=(0,0,0,0,0,0);
        if unsafe{libc::getresuid(&mut a,&mut b,&mut c)}!=0||unsafe{libc::getresgid(&mut d,&mut e,&mut f)}!=0
            ||[a,b,c]!=[uid;3]||[d,e,f]!=[gid;3]{return Err(refused());}
    }
    let mut groups=[0;2];let count=unsafe{libc::getgroups(2,groups.as_mut_ptr())};
    if count<0||count>1||groups[..count as usize].iter().any(|value|*value!=gid){return Err(refused());}Ok(())
}
#[cfg(any(target_os="macos",test))]
static TRANSITION:std::sync::OnceLock<(u32,u32)>=std::sync::OnceLock::new();

#[cfg(any(target_os="macos",all(test,target_os="linux")))]
pub(super) fn verify_transition(uid:u32,gid:u32)->Result<()>{
    if TRANSITION.get()!=Some(&(uid,gid)){return Err(refused());}
    credentials(uid,gid)
}
fn drop_ids(uid:u32,gid:u32)->Result<()>{
    ids(uid,gid)?;
    if unsafe{libc::getuid()}!=0||unsafe{libc::geteuid()}!=0{return Err(refused());}
    if unsafe{libc::setgroups(0,std::ptr::null())}!=0||unsafe{libc::setgid(gid)}!=0||unsafe{libc::setuid(uid)}!=0{return Err(refused());}
    credentials(uid,gid)?;
    // This process-local witness cannot be supplied by a file, environment
    // variable or an unprivileged direct invocation of the service command.
    #[cfg(any(target_os="macos",test))]
    TRANSITION.set((uid,gid)).map_err(|_|refused())?;
    Ok(())
}
#[cfg(target_os="macos")]
pub(super) fn drop_to(uid:u32,gid:u32)->Result<()>{
    ids(uid,gid)?;null_stdio()?;isolated()?;drop_ids(uid,gid)
}
#[cfg(target_os="macos")]
pub(super) fn drop_to_channel(uid:u32,gid:u32,channel:&crate::proxy::service_check::Channel)->Result<()>{
    ids(uid,gid)?;
    if !channel.is_input(){return Err(refused());}
    null_descriptors(&[1,2])?;isolated()?;drop_ids(uid,gid)
}

#[cfg(all(test,target_os="linux"))]
pub(super) fn fixture_drop_ids(uid:u32,gid:u32)->Result<()>{drop_ids(uid,gid)}
