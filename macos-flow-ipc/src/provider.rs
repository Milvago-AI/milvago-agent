//! System-extension lifecycle bridge. Only static callback functions cross FFI.
//! A deny-only routing cache authorizes no TLS or plaintext inspection.
pub const QUALIFICATION_REQUIRED:u32=1;
pub const UNAVAILABLE:u32=2;
pub const STOPPED:u32=3;
pub const DENY_READY:u32=4;

#[derive(Clone,Copy)]
pub struct Callbacks{
    pub prepare:extern "C" fn()->u32,pub query:extern "C" fn()->u32,pub stop:extern "C" fn(),
    pub routing_count:extern "C" fn()->u32,
    pub routing_at:unsafe extern "C" fn(u32,*mut u8,*mut u8,usize)->usize,
    pub begin_flow:extern "C" fn()->u64,
    pub decide_flow:unsafe extern "C" fn(u64,*const u8,usize,u32)->u32,
    pub release_flow:extern "C" fn(u64),
    pub flow_alive:extern "C" fn(u64)->u32,pub cancel_flow:extern "C" fn(u64),
    pub read_flow:unsafe extern "C" fn(u64,*mut u8,usize)->isize,
    pub write_flow:unsafe extern "C" fn(u64,*const u8,usize)->u32,
    pub finish_input:extern "C" fn(u64)->u32,
    pub upstream_next:unsafe extern "C" fn(u64,*mut u8,usize,*mut usize)->u32,
    pub upstream_complete:unsafe extern "C" fn(u64,*const u8,usize)->u32,
    pub upstream_alive:extern "C" fn(u64,u32)->u32,
}
pub fn run(callbacks:Callbacks)->Result<(),super::Error>{
    #[cfg(target_os="macos")]{
        unsafe extern "C"{fn mlv_network_provider_run_v4(prepare:extern "C" fn()->u32,query:extern "C" fn()->u32,stop:extern "C" fn(),routing_count:extern "C" fn()->u32,routing_at:unsafe extern "C" fn(u32,*mut u8,*mut u8,usize)->usize,begin_flow:extern "C" fn()->u64,decide_flow:unsafe extern "C" fn(u64,*const u8,usize,u32)->u32,release_flow:extern "C" fn(u64),flow_alive:extern "C" fn(u64)->u32,cancel_flow:extern "C" fn(u64),read_flow:unsafe extern "C" fn(u64,*mut u8,usize)->isize,write_flow:unsafe extern "C" fn(u64,*const u8,usize)->u32,finish_input:extern "C" fn(u64)->u32,upstream_next:unsafe extern "C" fn(u64,*mut u8,usize,*mut usize)->u32,upstream_complete:unsafe extern "C" fn(u64,*const u8,usize)->u32,upstream_alive:extern "C" fn(u64,u32)->u32)->i32;}
        let _=unsafe{mlv_network_provider_run_v4(callbacks.prepare,callbacks.query,callbacks.stop,callbacks.routing_count,callbacks.routing_at,callbacks.begin_flow,callbacks.decide_flow,callbacks.release_flow,callbacks.flow_alive,callbacks.cancel_flow,callbacks.read_flow,callbacks.write_flow,callbacks.finish_input,callbacks.upstream_next,callbacks.upstream_complete,callbacks.upstream_alive)};Err(super::Error::Unavailable)
    }
    #[cfg(not(target_os="macos"))]{let _=callbacks;Err(super::Error::Unavailable)}
}
#[cfg(all(test,target_os="macos",feature="native-tests"))]
#[test]
fn provider_diagnostics_are_bounded_and_preserve_native_error_codes(){
    use std::ffi::{CString,c_char};
    unsafe extern "C" { fn mlv_test_provider_error(value:u32,expected:i32,description:*const c_char)->i32; }
    let check=|status,code,text:&str|{
        let text=CString::new(text).unwrap();
        // The native helper compares the borrowed string synchronously.
        assert_eq!(unsafe{mlv_test_provider_error(status,code,text.as_ptr())},1);
    };
    check(QUALIFICATION_REQUIRED,1,"Application qualification required");
    check(STOPPED,3,"Network provider unavailable");
    for status in 10..=23 {
        check(status,2,&format!("Network provider unavailable (MP{status})"));
    }
    for status in [0,UNAVAILABLE,DENY_READY,9,24,u32::MAX] {
        check(status,2,"Network provider unavailable");
    }
}
#[cfg(all(test,not(target_os="macos")))]
mod tests{
    use super::*;
    #[test]fn network_provider_admission_drain_waits_for_callbacks_and_refuses_reentry(){
        use std::process::Command;
        let directory=std::env::var_os("TMPDIR").unwrap();
        let path=std::path::PathBuf::from(directory).join(format!("provider-drain-{}",std::process::id()));
        std::fs::create_dir(&path).unwrap();
        let executable=path.join("provider-drain");
        let environment=|cmd:&mut Command|{cmd.env_clear().env("PATH","/usr/bin:/bin").env("HOME",&path).env("TMPDIR",&path);};
        let mut build=Command::new("/usr/bin/cc");environment(&mut build);
        let result=build.args(["-std=c11","-Wall","-Wextra","-Werror","-pthread",concat!(env!("CARGO_MANIFEST_DIR"),"/tests/provider-drain.c"),"-o"]).arg(&executable).output().unwrap();
        assert!(result.status.success(),"{}",String::from_utf8_lossy(&result.stderr));
        let mut run=Command::new(&executable);environment(&mut run);let result=run.output().unwrap();
        assert!(result.status.success(),"{}",String::from_utf8_lossy(&result.stderr));
        assert_eq!(result.stdout,b"PROVIDER_CALLBACK_DRAIN_OK:9\n");
        std::fs::remove_file(executable).unwrap();std::fs::remove_dir(path).unwrap();
    }
    #[test]fn network_provider_non_mac_never_invokes_callbacks(){
        extern "C" fn query()->u32{panic!("unsupported platform must not invoke callbacks")}
        extern "C" fn stop(){panic!("unsupported platform must not invoke callbacks")}
        extern "C" fn count()->u32{panic!("unsupported platform must not invoke callbacks")}
        unsafe extern "C" fn route(_:u32,_:*mut u8,_:*mut u8,_:usize)->usize{panic!("unsupported platform must not invoke callbacks")}
        extern "C" fn begin()->u64{panic!("unsupported platform must not invoke callbacks")}
        unsafe extern "C" fn decide(_:u64,_:*const u8,_:usize,_:u32)->u32{panic!("unsupported platform must not invoke callbacks")}
        extern "C" fn release(_:u64){panic!("unsupported platform must not invoke callbacks")}
        extern "C" fn alive(_:u64)->u32{panic!("unsupported platform must not invoke callbacks")}
        unsafe extern "C" fn read(_:u64,_:*mut u8,_:usize)->isize{panic!("unsupported platform must not invoke callbacks")}
        unsafe extern "C" fn write(_:u64,_:*const u8,_:usize)->u32{panic!("unsupported platform must not invoke callbacks")}
        unsafe extern "C" fn next(_:u64,_:*mut u8,_:usize,_:*mut usize)->u32{panic!("unsupported platform must not invoke callbacks")}
        extern "C" fn upstream_alive(_:u64,_:u32)->u32{panic!("unsupported platform must not invoke callbacks")}
        assert_eq!(run(Callbacks{prepare:query,query,stop,routing_count:count,routing_at:route,begin_flow:begin,decide_flow:decide,release_flow:release,flow_alive:alive,cancel_flow:release,read_flow:read,write_flow:write,finish_input:alive,upstream_next:next,upstream_complete:write,upstream_alive}),Err(super::super::Error::Unavailable));
    }
}
