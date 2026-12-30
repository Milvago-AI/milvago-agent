//! Bounded kernel metadata observations, without execution or flow authority.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum ReadError{Unavailable,Saturated}
pub struct Process{pub seconds:u64,pub microseconds:u64,pub identity:[u32;8],pub path:Vec<u8>}
#[repr(C)]
#[derive(Clone,Copy,Debug,Default,PartialEq,Eq)]
pub struct Socket{pub generation:u64,pub family:u32,pub port:u32,pub scope:u32,pub address:[u8;16],pub ambiguous:u32}
#[cfg(target_os="macos")]
mod native{
    use super::*;
    #[repr(C)]
    struct RawProcess{seconds:u64,microseconds:u64,identity:[u32;8],path:[u8;4096]}
    unsafe extern "C"{
        fn mlv_host_pids(output:*mut i32,capacity:u32,count:*mut u32)->i32;
        fn mlv_host_process(pid:i32,output:*mut RawProcess)->i32;
        fn mlv_host_update_unsuspended(pid: i32, task_name: u32) -> i32;
        fn mlv_host_fds(pid:i32,output:*mut i32,capacity:u32,count:*mut u32)->i32;
        fn mlv_host_socket(pid:i32,fd:i32,output:*mut Socket)->i32;
    }
    pub fn pids()->Result<Vec<i32>,ReadError>{
        let mut output=vec![0;16384];let mut count=0;
        let status=unsafe{mlv_host_pids(output.as_mut_ptr(),output.len()as u32,&mut count)};
        if status==2{return Err(ReadError::Saturated);}if status!=1||count==0||count as usize>=output.len(){return Err(ReadError::Unavailable);}
        output.truncate(count as usize);Ok(output)
    }
    pub fn process(pid:i32)->Result<Process,ReadError>{
        let mut output=RawProcess{seconds:0,microseconds:0,identity:[0;8],path:[0;4096]};
        if unsafe{mlv_host_process(pid,&mut output)}!=1{return Err(ReadError::Unavailable);}
        let size=output.path.iter().position(|b|*b==0).ok_or(ReadError::Unavailable)?;
        Ok(Process{seconds:output.seconds,microseconds:output.microseconds,identity:output.identity,path:output.path[..size].to_vec()})
    }
    /// Veto only. The caller must retain and authenticate the task name for this
    /// PID across the observation. Success does not establish UI responsiveness.
    pub fn update_unsuspended(pid: i32, task_name: u32) -> bool {
        unsafe { mlv_host_update_unsuspended(pid, task_name) == 1 }
    }
    pub fn fds(pid:i32)->Result<Vec<i32>,ReadError>{
        let mut output=vec![0;4097];let mut count=0;
        let status=unsafe{mlv_host_fds(pid,output.as_mut_ptr(),output.len()as u32,&mut count)};
        if status==2{return Err(ReadError::Saturated);}if status!=1||count as usize>=output.len(){return Err(ReadError::Unavailable);}
        output.truncate(count as usize);Ok(output)
    }
    pub fn socket(pid:i32,fd:i32)->Result<Option<Socket>,ReadError>{
        let mut output=Socket::default();match unsafe{mlv_host_socket(pid,fd,&mut output)}{1=>Ok(Some(output)),3=>Ok(None),_=>Err(ReadError::Unavailable)}
    }
}
#[cfg(target_os="macos")]
pub use native::{pids,process,fds,socket,update_unsuspended};
#[cfg(not(target_os="macos"))]
pub fn pids()->Result<Vec<i32>,ReadError>{Err(ReadError::Unavailable)}
#[cfg(not(target_os="macos"))]
pub fn process(_:i32)->Result<Process,ReadError>{Err(ReadError::Unavailable)}
#[cfg(not(target_os="macos"))]
pub fn fds(_:i32)->Result<Vec<i32>,ReadError>{Err(ReadError::Unavailable)}
#[cfg(not(target_os="macos"))]
pub fn socket(_:i32,_:i32)->Result<Option<Socket>,ReadError>{Err(ReadError::Unavailable)}
