//! Process-lifetime service stop. Install before workers and exclusively own
//! SIGTERM/SIGINT for this scope; sigaction has no compare-and-swap operation.
//! The handler cannot cancel an already admitted bounded send or blocked OS IO.
use std::sync::atomic::{AtomicBool,Ordering};

static REQUESTED:AtomicBool=AtomicBool::new(false);
static CLAIMED:AtomicBool=AtomicBool::new(false);
pub(crate) const SIGNALS:[i32;2]=[libc::SIGTERM,libc::SIGINT];

#[derive(Debug,PartialEq,Eq)]
pub enum Error{Stopped,Claimed,Disposition,Blocked,System}
impl std::fmt::Display for Error{fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{write!(f,"proxy service signals: {self:?}")}}
impl std::error::Error for Error{}

// AtomicBool is lock-free on the supported targets. No allocation, IO, lock,
// error formatting or access to a movable/droppable object occurs here.
pub(crate) extern "C" fn terminate(_:i32){request_stop();}

pub(crate) fn request_stop(){REQUESTED.store(true,Ordering::Release);}

pub(crate) fn requested()->bool{REQUESTED.load(Ordering::Acquire)}

/// Propagate into the shared worker stop flag before the service can join them.
pub fn stopping(stop:&AtomicBool)->bool{
    if requested(){stop.store(true,Ordering::Release);}
    stop.load(Ordering::Acquire)
}

pub(crate) fn disposition(signal:i32)->Result<libc::sigaction,Error>{
    let mut action=unsafe{std::mem::zeroed()};
    if unsafe{libc::sigaction(signal,std::ptr::null(),&mut action)}!=0{return Err(Error::System);}
    Ok(action)
}

pub struct ServiceSignals{actions:Vec<(i32,libc::sigaction)>}
impl ServiceSignals{
    /// Existing handlers, ignored or blocked stop signals are startup errors.
    /// This process cannot restart a stopped service without a fresh exec.
    pub fn install()->Result<Self,Error>{
        if requested(){return Err(Error::Stopped);}
        CLAIMED.compare_exchange(false,true,Ordering::AcqRel,Ordering::Acquire).map_err(|_|Error::Claimed)?;
        let mut guard=Self{actions:Vec::with_capacity(2)};
        let mut mask=unsafe{std::mem::zeroed()};
        if unsafe{libc::pthread_sigmask(libc::SIG_SETMASK,std::ptr::null(),&mut mask)}!=0{return Err(Error::System);}
        // Check both before changing either disposition.
        for signal in SIGNALS{
            if unsafe{libc::sigismember(&mask,signal)}!=0{return Err(Error::Blocked);}
            if disposition(signal)?.sa_sigaction!=libc::SIG_DFL{return Err(Error::Disposition);}
        }
        let mut action:libc::sigaction=unsafe{std::mem::zeroed()};
        action.sa_sigaction=terminate as *const () as usize;
        action.sa_flags=libc::SA_RESTART;
        if unsafe{libc::sigemptyset(&mut action.sa_mask)}!=0{return Err(Error::System);}
        for signal in SIGNALS{
            if unsafe{libc::sigaddset(&mut action.sa_mask,signal)}!=0{return Err(Error::System);}
        }
        for signal in SIGNALS{
            let mut old=unsafe{std::mem::zeroed()};
            if unsafe{libc::sigaction(signal,&action,&mut old)}!=0{return Err(Error::System);}
            let changed=old.sa_sigaction!=libc::SIG_DFL;
            guard.actions.push((signal,old));
            if changed{return Err(Error::Disposition);}
        }
        if requested(){return Err(Error::Stopped);}
        Ok(guard)
    }
}
impl Drop for ServiceSignals{
    fn drop(&mut self){
        if !self.actions.is_empty(){REQUESTED.store(true,Ordering::Release);}
        let mut restored=true;
        for (signal,old) in self.actions.iter().rev(){
            // Do not overwrite a foreign replacement. Concurrent registration is
            // outside the exclusive service contract, not solved by this query.
            match disposition(*signal){
                Ok(current) if current.sa_sigaction==terminate as *const () as usize=>{
                    if unsafe{libc::sigaction(*signal,old,std::ptr::null_mut())}!=0{restored=false;}
                },
                Ok(_)=>restored=false,
                Err(_)=>restored=false,
            }
        }
        if restored{CLAIMED.store(false,Ordering::Release);}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{os::unix::process::ExitStatusExt, process::{Command,Output,Stdio}};
    fn child(case: &str) -> Output {
        let mut command=Command::new(std::env::current_exe().unwrap());
        command.args(["--ignored","--exact","service_signals::tests::signal_fixture","--nocapture"])
            .env_clear().env("MILVAGO_SIGNAL_FIXTURE",case).env("RUST_TEST_THREADS","1")
            .env("PATH","/usr/bin:/bin").stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
        for name in ["HOME","TMPDIR"] {if let Some(value)=std::env::var_os(name){command.env(name,value);}}
        let output=command.output().unwrap();assert!(output.stdout.len()<8192 && output.stderr.len()<8192);output
    }
    fn verify(case: &str) {
        let output=child(case);
        assert!(output.status.success(),"fixture {case}: {}",String::from_utf8_lossy(&output.stderr));
        assert!(String::from_utf8_lossy(&output.stdout).contains("shared signal fixture verified"));
    }
    #[test]
    fn sigterm_and_sigint_propagate_stop_and_restore_dispositions() {verify("term");verify("int");}
    #[test]
    fn existing_ignored_and_blocked_signals_refuse_without_changing_them() {verify("foreign");verify("blocked");}
    #[test]
    fn duplicate_scope_and_teardown_cannot_reopen_admission() {verify("duplicate");verify("restore");}
    #[test]
    fn teardown_preserves_a_late_foreign_handler() {verify("late");}
    #[test]
    fn no_guard_keeps_the_default_sigterm_action() {
        assert_eq!(child("control").status.signal(),Some(libc::SIGTERM));
    }
    #[test]
    #[ignore = "fresh subprocess only"]
    fn signal_fixture() {
        extern "C" fn foreign(_:i32) {}
        let case=std::env::var("MILVAGO_SIGNAL_FIXTURE").unwrap();
        assert!(!requested());
        match case.as_str() {
            "term"|"int" => {
                let guard=ServiceSignals::install().unwrap();let stop=AtomicBool::new(false);
                assert!(!stopping(&stop));
                assert_eq!(unsafe{libc::raise(if case=="term"{libc::SIGTERM}else{libc::SIGINT})},0);
                assert!(stopping(&stop) && stop.load(Ordering::Acquire));drop(guard);
                for signal in SIGNALS {assert_eq!(disposition(signal).unwrap().sa_sigaction,libc::SIG_DFL);}
            }
            "foreign" => {
                for signal in SIGNALS {for handler in [libc::SIG_IGN,foreign as *const () as usize] {
                    let mut action:libc::sigaction=unsafe{std::mem::zeroed()};action.sa_sigaction=handler;
                    assert_eq!(unsafe{libc::sigemptyset(&mut action.sa_mask)},0);
                    let mut old=unsafe{std::mem::zeroed()};assert_eq!(unsafe{libc::sigaction(signal,&action,&mut old)},0);
                    assert!(matches!(ServiceSignals::install(),Err(Error::Disposition)));
                    assert_eq!(disposition(signal).unwrap().sa_sigaction,handler);assert!(!requested());
                    assert_eq!(unsafe{libc::sigaction(signal,&old,std::ptr::null_mut())},0);
                }}
            }
            "blocked" => {
                let mut mask=unsafe{std::mem::zeroed()};let mut old=unsafe{std::mem::zeroed()};
                assert_eq!(unsafe{libc::sigemptyset(&mut mask)},0);
                assert_eq!(unsafe{libc::sigaddset(&mut mask,libc::SIGTERM)},0);
                assert_eq!(unsafe{libc::pthread_sigmask(libc::SIG_BLOCK,&mask,&mut old)},0);
                assert!(matches!(ServiceSignals::install(),Err(Error::Blocked)));
                let mut after=unsafe{std::mem::zeroed()};
                assert_eq!(unsafe{libc::pthread_sigmask(libc::SIG_SETMASK,std::ptr::null(),&mut after)},0);
                assert_eq!(unsafe{libc::sigismember(&after,libc::SIGTERM)},1);
                assert_eq!(unsafe{libc::pthread_sigmask(libc::SIG_SETMASK,&old,std::ptr::null_mut())},0);
                assert!(!requested());
            }
            "duplicate" => {
                let _guard=ServiceSignals::install().unwrap();
                assert!(matches!(ServiceSignals::install(),Err(Error::Claimed)));
                for signal in SIGNALS {assert_eq!(disposition(signal).unwrap().sa_sigaction,terminate as *const () as usize);}
            }
            "restore" => {
                drop(ServiceSignals::install().unwrap());
                for signal in SIGNALS {assert_eq!(disposition(signal).unwrap().sa_sigaction,libc::SIG_DFL);}
                assert!(matches!(ServiceSignals::install(),Err(Error::Stopped)));
            }
            "late" => {
                let guard=ServiceSignals::install().unwrap();
                assert_ne!(unsafe{libc::signal(libc::SIGINT,foreign as *const () as usize)},libc::SIG_ERR);drop(guard);
                assert_eq!(disposition(libc::SIGINT).unwrap().sa_sigaction,foreign as *const () as usize);
                assert_eq!(disposition(libc::SIGTERM).unwrap().sa_sigaction,libc::SIG_DFL);assert!(requested());
            }
            "control" => {unsafe{libc::raise(libc::SIGTERM);}panic!("default SIGTERM did not terminate");}
            _ => panic!("unknown synthetic signal fixture"),
        }
        println!("shared signal fixture verified");
    }
}

