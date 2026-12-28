//! Shared stop dispositions; proxy-specific retirement and compatibility tests.
#[cfg_attr(target_os = "macos", allow(unused_imports))]
pub use crate::service_signals::{Error,ServiceSignals,stopping};
pub(super) use crate::service_signals::{request_stop,requested};
#[cfg(test)]
use crate::service_signals::{SIGNALS,disposition,terminate};
#[cfg(test)]
use std::sync::atomic::{AtomicBool,Ordering};

#[path="service_retirement.rs"]
mod retirement_monitor;
#[cfg(target_os="macos")]
pub(super) use retirement_monitor::Monitor as RetirementMonitor;

#[cfg(test)]
mod tests{
    use super::*;
    use std::process::{Command,Stdio};
    const FIXTURE:&str="MILVAGO_PROXY_SIGNAL_FIXTURE";
    fn child(case:&str)->std::process::Output{
        let mut command=Command::new(std::env::current_exe().unwrap());
        command.args(["--ignored","--exact","proxy::service::tests::proxy_service_fixture","--nocapture"])
            .env_clear().env(FIXTURE,case).env("PATH","/usr/bin:/bin").env("RUST_TEST_THREADS","1")
            .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
        for key in ["HOME","TMPDIR"]{if let Some(value)=std::env::var_os(key){command.env(key,value);}}
        let output=command.output().unwrap();
        assert!(output.stdout.len()<8192&&output.stderr.len()<8192);
        output
    }
    fn verify(case:&str){
        let output=child(case);
        assert!(output.status.success(),"fixture {case}: {}",String::from_utf8_lossy(&output.stderr));
        assert!(String::from_utf8_lossy(&output.stdout).contains("signal fixture verified"));
    }
    #[test] fn proxy_reply_service_sigterm_closes_without_waiting_for_a_free_worker(){verify("reply-term");}
    #[test] fn proxy_reply_service_sigint_closes_without_waiting_for_a_free_worker(){verify("reply-int");}
    #[test] fn proxy_service_sigterm_closes_and_propagates_worker_stop(){verify("term");}
    #[test] fn proxy_service_sigint_closes_and_propagates_worker_stop(){verify("int");}
    #[test] fn proxy_service_refuses_duplicate_scope_without_replacing_handlers(){verify("duplicate");}
    #[test] fn proxy_service_refuses_existing_and_ignored_dispositions(){verify("foreign");}
    #[test] fn proxy_service_refuses_blocked_signals_without_changing_mask(){verify("blocked");}
    #[test] fn proxy_service_drop_restores_dispositions_and_never_reopens(){verify("restore");}
    #[test] fn proxy_service_does_not_overwrite_a_foreign_late_handler(){verify("late");}
    #[test] fn proxy_service_signal_closes_real_owner_and_prevents_poll_reopen(){verify("owner-term");verify("owner-int");}
    #[test]
    fn proxy_service_control_without_guard_keeps_default_sigterm(){
        use std::os::unix::process::ExitStatusExt;
        assert_eq!(child("control").status.signal(),Some(libc::SIGTERM));
    }

    extern "C" fn foreign(_:i32){}
    fn replace(signal:i32,handler:usize)->libc::sigaction{
        let mut action:libc::sigaction=unsafe{std::mem::zeroed()};
        action.sa_sigaction=handler;
        assert_eq!(unsafe{libc::sigemptyset(&mut action.sa_mask)},0);
        let mut old=unsafe{std::mem::zeroed()};
        assert_eq!(unsafe{libc::sigaction(signal,&action,&mut old)},0);old
    }
    #[test]
    #[ignore="subprocess fixture; never installs process-wide handlers in the suite"]
    fn proxy_service_fixture(){
        let case=std::env::var(FIXTURE).unwrap();
        match case.as_str(){
            "term"|"int"=>{
                let guard=ServiceSignals::install().unwrap();let stop=AtomicBool::new(false);
                assert!(!stopping(&stop));
                assert_eq!(unsafe{libc::raise(if case=="term"{libc::SIGTERM}else{libc::SIGINT})},0);
                assert!(requested());assert!(stopping(&stop));assert!(stop.load(Ordering::Acquire));
                drop(guard);assert!(requested());
            },
            "duplicate"=>{
                let guard=ServiceSignals::install().unwrap();
                assert!(matches!(ServiceSignals::install(),Err(Error::Claimed)));
                for signal in SIGNALS{assert_eq!(disposition(signal).unwrap().sa_sigaction,terminate as *const () as usize);}
                assert!(!requested());drop(guard);
            },
            "foreign"=>{
                for signal in SIGNALS{for handler in [libc::SIG_IGN,foreign as *const () as usize]{
                    let old=replace(signal,handler);
                    assert!(matches!(ServiceSignals::install(),Err(Error::Disposition)));
                    assert_eq!(disposition(signal).unwrap().sa_sigaction,handler);assert!(!requested());
                    assert_eq!(unsafe{libc::sigaction(signal,&old,std::ptr::null_mut())},0);
                }}
            },
            "blocked"=>{
                for signal in SIGNALS{
                    let mut mask=unsafe{std::mem::zeroed()};let mut old=unsafe{std::mem::zeroed()};
                    assert_eq!(unsafe{libc::sigemptyset(&mut mask)},0);assert_eq!(unsafe{libc::sigaddset(&mut mask,signal)},0);
                    assert_eq!(unsafe{libc::pthread_sigmask(libc::SIG_BLOCK,&mask,&mut old)},0);
                    assert!(matches!(ServiceSignals::install(),Err(Error::Blocked)));
                    let mut current=unsafe{std::mem::zeroed()};
                    assert_eq!(unsafe{libc::pthread_sigmask(libc::SIG_SETMASK,std::ptr::null(),&mut current)},0);
                    assert_eq!(unsafe{libc::sigismember(&current,signal)},1);assert!(!requested());
                    assert_eq!(unsafe{libc::pthread_sigmask(libc::SIG_SETMASK,&old,std::ptr::null_mut())},0);
                }
            },
            "restore"=>{
                let guard=ServiceSignals::install().unwrap();drop(guard);
                for signal in SIGNALS{assert_eq!(disposition(signal).unwrap().sa_sigaction,libc::SIG_DFL);}
                assert!(requested());assert!(matches!(ServiceSignals::install(),Err(Error::Stopped)));
            },
            "late"=>{
                let guard=ServiceSignals::install().unwrap();replace(libc::SIGINT,foreign as *const () as usize);drop(guard);
                assert!(requested());assert_eq!(disposition(libc::SIGINT).unwrap().sa_sigaction,foreign as *const () as usize);
                assert_eq!(disposition(libc::SIGTERM).unwrap().sa_sigaction,libc::SIG_DFL);
            },
            "reply-term"|"reply-int"=>super::super::owner::reply_signal_fixture(if case=="reply-term"{libc::SIGTERM}else{libc::SIGINT}),
            "owner-term"|"owner-int"=>super::super::owner::service_signal_fixture(if case=="owner-term"{libc::SIGTERM}else{libc::SIGINT}),
            "control"=>{assert_eq!(disposition(libc::SIGTERM).unwrap().sa_sigaction,libc::SIG_DFL);unsafe{libc::raise(libc::SIGTERM);};panic!("default SIGTERM did not terminate");},
            _=>panic!("unknown fixture"),
        }
        println!("signal fixture verified");
    }
}
