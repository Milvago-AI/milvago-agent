use super::{ProcessOwner, Result, denied, service_process_probes};

#[link(name="proc")]
unsafe extern "C" {
    fn proc_listpids(kind:u32,uid:u32,buffer:*mut libc::c_void,bytes:libc::c_int)->libc::c_int;
}

pub(super) fn service_processes_absent(uid:u32,lease:&dyn Fn()->Result<()>)->Result<()> {
    if unsafe{libc::getuid()}!=0 || unsafe{libc::geteuid()}!=0 { return Err(denied()); }
    service_process_probes(uid,lease,|owner:ProcessOwner,query_uid| {
        let mut pid:libc::pid_t=-1;
        // libproc maps some syscall failures to zero. Preserve errno before
        // any guard, formatting or other call can overwrite this thread's slot.
        unsafe{*libc::__error()=0;}
        let bytes=unsafe{proc_listpids(owner.flavor(),query_uid,(&mut pid as *mut libc::pid_t).cast(),std::mem::size_of_val(&pid)as libc::c_int)};
        let error=unsafe{*libc::__error()};
        (bytes,error,pid)
    })
}
