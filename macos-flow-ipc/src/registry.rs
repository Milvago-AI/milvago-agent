//! Read-only installed-extension observation. Never configuration or cleanup authority.
use crate::{Deadline,Error};

fn identifier(value:&str)->bool{
    matches!(value,"ai.milvago.community.network-proxy"|"ai.milvago.commercial.network-proxy")
}
struct Context<'a>{deadline:&'a Deadline,check:&'a dyn Fn()->bool,closed:std::sync::atomic::AtomicBool}
impl<'a> Context<'a>{
    fn new(deadline:&'a Deadline,check:&'a dyn Fn()->bool)->Self{Self{deadline,check,closed:std::sync::atomic::AtomicBool::new(false)}}
    fn remaining(&self)->Result<u64,Error>{
        use std::sync::atomic::Ordering;
        if self.closed.load(Ordering::Acquire){return Err(Error::Expired);}
        let result=std::panic::catch_unwind(std::panic::AssertUnwindSafe(||{
            self.deadline.remaining()?;
            if !(self.check)(){return Err(Error::Refused);}
            Ok(self.deadline.remaining()?.as_nanos() as u64)
        })).unwrap_or(Err(Error::Refused));
        if result.is_err(){self.closed.store(true,Ordering::Release);}result
    }
}
extern "C" fn fresh(context:*const std::ffi::c_void)->u64{
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(||{
        if context.is_null(){return 0;}
        // Borrowed by the synchronous C stack only, never an async delegate.
        unsafe{&*context.cast::<Context<'_>>()}.remaining().unwrap_or(0)
    })).unwrap_or(0)
}

/// Requires real/effective Root natively. Nil, errors, unsupported platforms,
/// outstanding removal and an expired original lease never mean absence.
pub fn system_extension_absent(value:&str,deadline:&Deadline,check:&dyn Fn()->bool)->Result<(),Error>{
    if !identifier(value){return Err(Error::Configuration);}
    let context=Context::new(deadline,check);context.remaining()?;
    #[cfg(target_os="macos")]{
        let value=std::ffi::CString::new(value).map_err(|_|Error::Configuration)?;
        unsafe extern "C"{fn mlv_flow_registry_absent(identifier:*const std::ffi::c_char,context:*const std::ffi::c_void,fresh:extern "C" fn(*const std::ffi::c_void)->u64)->i32;}
        let result=unsafe{mlv_flow_registry_absent(value.as_ptr(),(&context as *const Context<'_>).cast(),fresh)};
        context.remaining()?;
        match result{0=>Ok(()),2=>Err(Error::Expired),_=>Err(Error::Refused)}
    }
    #[cfg(not(target_os="macos"))]{Err(Error::Unavailable)}
}

#[cfg(test)]
mod tests{
    use super::*;
    use std::{cell::Cell,time::{Duration,Instant,SystemTime}};
    fn deadline()->Deadline{Deadline::new(Instant::now()+Duration::from_secs(2),SystemTime::now()+Duration::from_secs(2)).unwrap()}
    #[test]fn registry_probe_rejects_foreign_injected_and_binary_identifiers_before_observer(){
        for value in ["","ai.milvago.community","ai.milvago.community.network-proxy;reset","ai.milvago.community.network-proxy\0","\u{feff}ai.milvago.community.network-proxy","\u{89}PNG\r\n"]{
            assert_eq!(system_extension_absent(value,&deadline(),&||panic!("invalid input reached observer")),Err(Error::Configuration));
        }
    }
    #[test]fn registry_probe_original_lease_failure_cannot_reopen(){
        let calls=Cell::new(0);let live=Cell::new(true);let d=deadline();let guard=||{calls.set(calls.get()+1);live.get()};let context=Context::new(&d,&guard);
        let ptr=(&context as *const Context<'_>).cast();assert!(fresh(ptr)>0);live.set(false);assert_eq!(fresh(ptr),0);assert_eq!(calls.get(),2);
        live.set(true);assert_eq!(fresh(ptr),0);assert_eq!(calls.get(),2);
    }
    #[test]fn registry_probe_null_and_panicking_observers_never_cross_ffi(){
        assert_eq!(fresh(std::ptr::null()),0);let d=deadline();let guard=||panic!("synthetic observer failure");let context=Context::new(&d,&guard);assert_eq!(fresh((&context as *const Context<'_>).cast()),0);assert!(context.closed.load(std::sync::atomic::Ordering::Acquire));
    }
    #[cfg(not(target_os="macos"))]
    #[test]fn registry_probe_unsupported_platform_never_reports_absence(){
        for value in ["ai.milvago.community.network-proxy","ai.milvago.commercial.network-proxy"]{assert_eq!(system_extension_absent(value,&deadline(),&||true),Err(Error::Unavailable));}
    }
    #[cfg(unix)]
    #[test]fn registry_probe_native_state_machine_refuses_late_and_incomplete_results(){
        use std::process::Command;
        let root=std::path::PathBuf::from(std::env::var_os("TMPDIR").unwrap()).join(format!("registry-state-{}",std::process::id()));std::fs::create_dir(&root).unwrap();let binary=root.join("state");
        let configure=|c:&mut Command|{c.env_clear().env("PATH","/usr/bin:/bin").env("HOME",&root).env("TMPDIR",&root);};
        let mut c=Command::new("/usr/bin/cc");configure(&mut c);let out=c.args(["-std=c11","-Wall","-Wextra","-Werror",concat!(env!("CARGO_MANIFEST_DIR"),"/tests/registry-state.c"),"-o"]).arg(&binary).output().unwrap();assert!(out.status.success(),"{}",String::from_utf8_lossy(&out.stderr));
        let mut c=Command::new(&binary);configure(&mut c);let out=c.output().unwrap();assert!(out.status.success());assert_eq!(out.stdout,b"REGISTRY_STATE_OK:12\n");std::fs::remove_file(binary).unwrap();std::fs::remove_dir(root).unwrap();
    }
}
