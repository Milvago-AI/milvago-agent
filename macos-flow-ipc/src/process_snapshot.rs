//! A bounded native inventory input, never process or cleanup authority.
use crate::Error;
pub const PROCESS_SNAPSHOT_LIMIT:usize=16384;
pub fn process_snapshot()->Result<Vec<i32>,Error>{
    #[cfg(target_os="macos")]{
        unsafe extern "C"{fn mlv_flow_process_snapshot(output:*mut i32,capacity:u32,count:*mut u32)->i32;}
        let mut pids=vec![0;PROCESS_SNAPSHOT_LIMIT];let mut count=0;
        if unsafe{mlv_flow_process_snapshot(pids.as_mut_ptr(),PROCESS_SNAPSHOT_LIMIT as u32,&mut count)}!=1
            ||count<4||count as usize>=PROCESS_SNAPSHOT_LIMIT{return Err(Error::Unavailable);}
        pids.truncate(count as usize);Ok(pids)
    }
    #[cfg(not(target_os="macos"))]{Err(Error::Unavailable)}
}
