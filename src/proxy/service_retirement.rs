//! Process-owned stop observation. A pulse is not a bound on blocked OS IO.
use std::{sync::{Arc,atomic::{AtomicBool,Ordering}},thread::JoinHandle,time::Duration};

const PULSE:Duration=Duration::from_millis(250);
fn stop_service(){super::request_stop();crate::proxy::owner::stop_for_service();}
struct Signal{stopped:AtomicBool,close:Box<dyn Fn()+Send+Sync>}
impl Signal{
    fn stop(&self){if !self.stopped.swap(true,Ordering::AcqRel){(self.close)();}}
}
struct StopOnExit(Arc<Signal>);
impl Drop for StopOnExit{fn drop(&mut self){self.0.stop();}}

struct Source(Option<crate::proxy::runtime::ServiceMonitor>);
impl Source{
    #[cfg(target_os="macos")]
    fn check(&self)->Result<(),()>{self.0.as_ref().ok_or(())?.check().map_err(|_|())}
    #[cfg(test)]
    fn check_fixture(&self,current:crate::protected_unix::Directory)->Result<(),()>{self.0.as_ref().ok_or(())?.check_fixture(current).map_err(|_|())}
}
impl Drop for Source{
    fn drop(&mut self){
        if let Some(source)=self.0.take(){if source.close().is_err(){stop_service();}}
    }
}

pub(in crate::proxy) struct Monitor{cancel:Arc<AtomicBool>,signal:Arc<Signal>,worker:Option<JoinHandle<()>>}
impl Monitor{
    #[cfg(target_os="macos")]
    pub(in crate::proxy) fn start()->crate::Result<Self>{
        let stop=stop_service;
        let source=match crate::proxy::runtime::ServiceMonitor::installed(){Ok(source)=>source,Err(_)=>{stop();return Err("service retirement monitor unavailable".into());}};
        let source=Source(Some(source));
        Self::begin(move||source.check(),stop).map_err(|_|"service retirement monitor unavailable".into())
    }
    // Only the production constructor above supplies a source. This private
    // boundary lets portable tests exercise the actual loop and shutdown path.
    fn begin(mut check:impl FnMut()->Result<(),()>+Send+'static,stop:impl Fn()+Send+Sync+'static)->std::io::Result<Self>{
        let signal=Arc::new(Signal{stopped:AtomicBool::new(false),close:Box::new(stop)});
        let on_exit=StopOnExit(signal.clone());
        if check().is_err(){return Err(std::io::ErrorKind::PermissionDenied.into());}
        let cancel=Arc::new(AtomicBool::new(false));let cancelled=cancel.clone();
        let worker=std::thread::Builder::new().name("milvago-retirement".into()).stack_size(256*1024).spawn(move||{
            let _on_exit=on_exit;
            while !cancelled.load(Ordering::Acquire){
                if check().is_err(){break;}
                std::thread::park_timeout(PULSE);
            }
        })?;
        Ok(Self{cancel,signal,worker:Some(worker)})
    }
}
impl Drop for Monitor{
    fn drop(&mut self){
        // Close authority before joining: a filesystem check can still be
        // blocked in the kernel. Cancellation cannot interrupt that syscall.
        self.signal.stop();self.cancel.store(true,Ordering::Release);
        if let Some(worker)=self.worker.take(){worker.thread().unpark();let _=worker.join();}
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    use std::{process::{Command,Stdio},sync::{Mutex,mpsc,atomic::AtomicUsize}};
    const FIXTURE:&str="MILVAGO_RETIREMENT_MONITOR_FIXTURE";
    fn child(case:&str){
        let mut command=Command::new(std::env::current_exe().unwrap());
        command.args(["--ignored","--exact","proxy::service::retirement_monitor::tests::service_retirement_monitor_fixture","--nocapture"])
            .env_clear().env(FIXTURE,case).env("PATH","/usr/bin:/bin").env("RUST_TEST_THREADS","1")
            .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
        for key in ["HOME","TMPDIR"]{if let Some(value)=std::env::var_os(key){command.env(key,value);}}
        let result=command.output().unwrap();assert!(result.stdout.len()<8192&&result.stderr.len()<8192);
        assert!(result.status.success(),"monitor {case}: {}",String::from_utf8_lossy(&result.stderr));
        assert!(String::from_utf8_lossy(&result.stdout).contains("RETIREMENT_MONITOR_OK"));
    }
    #[test]fn macos_service_monitor_initial_failure_stops_before_any_worker(){child("initial");}
    #[test]fn macos_service_monitor_error_stops_bound_service_and_never_reopens(){child("error");}
    #[test]fn macos_service_monitor_panic_stops_bound_service(){child("panic");}
    #[test]fn macos_service_monitor_drop_closes_before_joining_a_blocked_check(){child("blocked-drop");}
    #[test]fn macos_service_monitor_healthy_checks_keep_service_live_until_owned_drop(){child("healthy");}
    #[test]fn macos_service_monitor_real_files_stop_the_bound_service_and_cannot_restore_it(){
        for case in ["file-legacy","file-provider","file-stage"]{child(case);}
    }

    fn file_fixture(case:&str,signal:impl Fn()+Send+Sync+'static,receipt:mpsc::Receiver<()>,stop:Arc<AtomicBool>){
        use crate::protected_unix::Directory;
        use std::{fs,os::unix::fs::PermissionsExt};
        let root=tempfile::tempdir().unwrap();fs::set_permissions(root.path(),fs::Permissions::from_mode(0o700)).unwrap();
        let document=serde_json::json!({"schema":2,"edition":crate::extension_update::EDITION,"release":env!("CARGO_PKG_VERSION"),
            "service_uid":501,"team_id":"AAAAAAAAAA","agent":{"cdhashes":["44".repeat(20)]},"helpers":{
                "verifier":{"cdhashes":["11".repeat(20)]},"review":{"cdhashes":["22".repeat(20)]},"flow":{"cdhashes":["33".repeat(20)]}}});
        let path=root.path().join("runtime.json");fs::write(&path,serde_json::to_vec(&document).unwrap()).unwrap();fs::set_permissions(path,fs::Permissions::from_mode(0o600)).unwrap();
        let directory=Directory::fixture(root.path()).unwrap();let pins=crate::proxy::runtime::read_client(&directory).unwrap();let expected=pins.digest();
        let source=Source(Some(crate::proxy::runtime::ServiceMonitor::fixture(directory,pins.service_uid(),expected).unwrap()));
        let(checking,checked)=mpsc::sync_channel(4);let path=root.path().to_path_buf();
        let monitor=Monitor::begin(move||{
            source.check_fixture(Directory::fixture(&path).map_err(|_|())?)?;
            let _=checking.try_send(());Ok(())
        },signal).unwrap();
        for _ in 0..2{checked.recv_timeout(Duration::from_secs(2)).unwrap();}
        assert!(!super::super::requested()&&!stop.load(Ordering::Acquire));
        let name=match case{"file-legacy"=>crate::proxy::service_launchd::RETIREMENT,"file-provider"=>crate::proxy::service_launchd::PROVIDER_RETIREMENT,"file-stage"=>crate::proxy::service_launchd::PROVIDER_RETIREMENT_STAGE,_=>panic!("unknown marker")};
        let marker=root.path().join(name);fs::write(&marker,b"\x89PNG\r\nretired").unwrap();assert_eq!(fs::read(&marker).unwrap(),b"\x89PNG\r\nretired");
        receipt.recv_timeout(Duration::from_secs(2)).unwrap();drop(monitor);assert!(super::super::requested()&&stop.load(Ordering::Acquire));
        fs::remove_file(marker).unwrap();let directory=Directory::fixture(root.path()).unwrap();
        assert_eq!(crate::proxy::runtime::read_client(&directory).unwrap().digest(),expected);directory.close().unwrap();
        assert!(crate::proxy::owner::initialize_for_service(stop).is_err());assert!(crate::proxy::owner::refresh_for_service().is_err());
    }

    #[test]#[ignore="process-owned stop state; isolated subprocess only"]
    fn service_retirement_monitor_fixture(){
        let case=std::env::var(FIXTURE).unwrap();let stop=Arc::new(AtomicBool::new(false));
        // The isolated child owns the real stop latch, never the installed account.
        #[cfg(target_os="macos")]
        crate::proxy::owner::bind_monitor_fixture(stop.clone()).unwrap();
        #[cfg(not(target_os="macos"))]
        crate::proxy::owner::initialize_for_service(stop.clone()).unwrap();
        assert!(!super::super::requested());assert!(!stop.load(Ordering::Acquire));
        let(stopped,receipt)=mpsc::sync_channel(1);
        let signal=move||{stop_service();let _=stopped.try_send(());};
        if case.starts_with("file-"){
            file_fixture(&case,signal,receipt,stop);println!("RETIREMENT_MONITOR_OK");return;
        }
        let calls=Arc::new(AtomicUsize::new(0));let observed=calls.clone();
        let(checking,checked)=mpsc::channel();
        let failure=Arc::new(AtomicBool::new(false));let failed=failure.clone();
        let(release,blocked)=mpsc::sync_channel(1);let blocked=Arc::new(Mutex::new(blocked));
        let case_copy=case.clone();
        let check=move||{
            let count=observed.fetch_add(1,Ordering::AcqRel)+1;
            let _=checking.send(count);
            if case_copy=="initial"{return Err(());}
            if count>1&&case_copy=="blocked-drop"{blocked.lock().unwrap().recv_timeout(Duration::from_secs(5)).unwrap();}
            if failed.load(Ordering::Acquire){if case_copy=="panic"{panic!("synthetic monitor failure");}return Err(());}
            Ok(())
        };
        if case=="initial"{
            assert!(Monitor::begin(check,signal).is_err());receipt.recv_timeout(Duration::from_secs(2)).unwrap();assert_eq!(calls.load(Ordering::Acquire),1);
        }else{
            let monitor=Monitor::begin(check,signal).unwrap();
            while checked.recv_timeout(Duration::from_secs(2)).unwrap()<2{}
            assert!(!super::super::requested()&&!stop.load(Ordering::Acquire));
            match case.as_str(){
                "error"|"panic"=>{
                    failure.store(true,Ordering::Release);receipt.recv_timeout(Duration::from_secs(2)).unwrap();drop(monitor);
                    let final_count=calls.load(Ordering::Acquire);failure.store(false,Ordering::Release);
                    assert_eq!(calls.load(Ordering::Acquire),final_count);
                    assert!(crate::proxy::owner::initialize_for_service(stop.clone()).is_err());
                    assert!(crate::proxy::owner::refresh_for_service().is_err());
                },
                "blocked-drop"=>{
                    let dropper=std::thread::spawn(move||drop(monitor));
                    receipt.recv_timeout(Duration::from_secs(2)).unwrap();assert!(stop.load(Ordering::Acquire));
                    release.send(()).unwrap();dropper.join().unwrap();
                },
                "healthy"=>{
                    while checked.recv_timeout(Duration::from_secs(2)).unwrap()<3{}
                    assert!(!super::super::requested()&&!stop.load(Ordering::Acquire));drop(monitor);receipt.recv_timeout(Duration::from_secs(2)).unwrap();
                },
                _=>panic!("unknown monitor fixture"),
            }
        }
        assert!(super::super::requested()&&stop.load(Ordering::Acquire));
        println!("RETIREMENT_MONITOR_OK");
    }
}
