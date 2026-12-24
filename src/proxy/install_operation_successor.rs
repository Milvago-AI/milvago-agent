//! Own the pinned successor throughout a four-message, read-only check.
use super::*;
use crate::proxy::policy::installation::release_exchange::Request;
use crate::proxy::service_check::Channel;
use std::{fs::File,path::Path};

#[cfg(target_os="macos")]
pub(in crate::proxy) fn run(executable:&Path,retained:&File,locks:[&File;2],policy:&super::super::peer::MacPeerPolicy,
    request:&Request,outer:Instant,guard:&impl Fn()->crate::Result<()>)->crate::Result<()>{
    use std::os::fd::IntoRawFd;
    identity(unsafe{libc::getuid()},unsafe{libc::geteuid()}).map_err(|_|"Root successor parent required")?;
    signal_policy().map_err(|_|"successor child ownership unavailable")?;guard()?;
    let deadline=outer.min(Instant::now()+BUDGET);if Instant::now()>=deadline{return Err("successor exchange expired".into());}
    let before=native::file_identity(retained).map_err(|_|"successor file unavailable")?;
    let(channel,endpoint)=Channel::pair()?;
    let child=native::spawn_successor(executable,&endpoint,locks).map_err(|_|"successor spawn refused")?;
    let closed=unsafe{libc::close(endpoint.into_raw_fd())}==0;
    let pulse=||->crate::Result<()>{
        guard()?;if Instant::now()>=deadline||native::file_identity(retained).map_err(|_|"successor file unavailable")?!=before{return Err("successor source changed or expired".into());}Ok(())
    };
    transact(child,channel,request,closed,&pulse,|pid|super::super::macos::processes::RootPeer::observe(pid,policy,deadline))
}

pub(in crate::proxy) trait Peer{
    fn check(&self)->crate::Result<()>;
    fn revalidate(&self)->crate::Result<()>;
    fn close(self)->crate::Result<()>;
}
#[cfg(target_os="macos")]
impl Peer for super::super::macos::processes::RootPeer{
    fn check(&self)->crate::Result<()>{super::super::macos::processes::RootPeer::check(self)}
    fn revalidate(&self)->crate::Result<()>{super::super::macos::processes::RootPeer::revalidate(self)}
    fn close(self)->crate::Result<()>{super::super::macos::processes::RootPeer::close(self)}
}
fn transact<P:Peer>(mut child:Nested,mut channel:Channel,request:&Request,closed:bool,pulse:&impl Fn()->crate::Result<()>,
    authenticate:impl FnOnce(u32)->crate::Result<P>)->crate::Result<()>{
    let mut peer=None;
    let result=(||->crate::Result<()>{
        if !closed{return Err("successor endpoint close failed".into());}
        pulse()?;if child.observe().map_err(|_|"successor ownership lost")?{return Err("successor exited before authentication".into());}
        let observed=authenticate(child.pid.ok_or("successor ownership missing")? as u32)?;
        peer=Some(observed);let observed=peer.as_ref().ok_or("successor peer missing")?;
        let live=||->crate::Result<()>{pulse()?;observed.check()};
        channel.send_frame(&request.bytes()?,&live)?;observed.revalidate()?;live()?;
        let bytes=channel.receive_frame(&live)?;let response=request.response(&bytes)?;
        observed.revalidate()?;live()?;
        // The child waits for Finish with its original Source/locks retained.
        channel.send(&request.finish(&response)?,&live)?;
        // Normal exit is allowed only after the live observation and Finish.
        // Never authenticate a recycled PID or require a zombie's task token.
        request.check_closed(&response,&channel.receive(&pulse)?)?;
        loop{pulse()?;if child.observe().map_err(|_|"successor ownership lost")?{break;}std::thread::sleep(Duration::from_millis(10));}
        if !child.stop().map_err(|_|"successor cleanup failed")?.success(){return Err("successor refused".into());}pulse()
    })();
    let cleanup:crate::Result<()>=if child.pid.is_some(){child.stop().map(|_|()).map_err(|_|"successor cleanup failed".into())}else{Ok(())};
    let peer_closed=peer.map(Peer::close).transpose().map(|_|());
    let channel_closed=channel.close();result.and(cleanup).and(peer_closed).and(channel_closed).and(pulse())
}

#[cfg(all(test,target_os="linux"))]
mod tests{
    use super::*;
    use crate::proxy::policy::installation::release_exchange::Facts;
    use std::{fs,os::fd::{FromRawFd,IntoRawFd},process::{Command,Stdio}};
    struct Observed{pid:libc::pid_t}
    impl Peer for Observed{
        fn check(&self)->crate::Result<()>{if observed(self.pid).map_err(|_|"fixture child ownership lost")?{Err("fixture child exited".into())}else{Ok(())}}
        fn revalidate(&self)->crate::Result<()>{self.check()}
        fn close(self)->crate::Result<()>{Ok(())}
    }
    fn request()->Request{Request::new(Facts{operation:uuid::Uuid::from_bytes([5;16]),predecessor:[1;32],successor:[2;32],admission:[3;32],staged:[4;32],handoff:[5;32],executable:[6;32],context:[7;32],ledger:[8;32]}).unwrap()}
    #[test]#[ignore="private child role for the owned successor fixture only"]
    fn fixture_child(){
        let deadline=Instant::now()+Duration::from_secs(5);let guard=||->crate::Result<()>{if Instant::now()>=deadline{Err("fixture expired".into())}else{Ok(())}};
        let mode=std::env::var("MILVAGO_TEST_SUCCESSOR_MODE").unwrap();let mut channel=Channel::inherited().unwrap();
        let request=Request::parse(&channel.receive_frame(&guard).unwrap()).unwrap();
        if mode=="timeout"{std::thread::sleep(Duration::from_secs(10));return;}
        let response=request.fixture_response().unwrap();let mut bytes=response.bytes().unwrap();
        if mode=="wrong_response"{let mut value:serde_json::Value=serde_json::from_slice(&bytes).unwrap();value["facts"]["ledger"]=serde_json::json!([9;32].to_vec());bytes=serde_json::to_vec(&value).unwrap();}
        if channel.send_frame(&bytes,&guard).is_err(){return;}
        if mode=="early_exit0"{channel.close().unwrap();return;}
        let finish=match channel.receive(&guard){Ok(value)=>value,Err(_)=>return};request.check_finish(&response,&finish).unwrap();
        let mut bytes=request.closed(&response,&finish).unwrap();
        if mode=="wrong_closed"{let mut value:serde_json::Value=serde_json::from_slice(&bytes).unwrap();value["finish"]=serde_json::json!([9;32].to_vec());bytes=serde_json::to_vec(&value).unwrap();}
        if mode=="trailing"{channel.send_frame(&bytes,&guard).unwrap();channel.send(b"extra",&guard).unwrap();}else{let _=channel.send(&bytes,&guard);}
        let _=channel.close();
    }
    fn run(mode:&str,allow:bool,budget:Duration)->crate::Result<()>{
        let root=tempfile::tempdir().unwrap();let(channel,endpoint)=Channel::pair().unwrap();
        let input=unsafe{File::from_raw_fd(endpoint.into_raw_fd())};let mut command=Command::new(std::env::current_exe().unwrap());
        command.args(["--exact","proxy::install_operation::successor::tests::fixture_child","--ignored","--test-threads=1"])
            .env_clear().env("PATH","/usr/bin:/bin").env("HOME",root.path()).env("TMPDIR",root.path()).env("LANG","C").env("MILVAGO_TEST_SUCCESSOR_MODE",mode)
            .current_dir(root.path()).stdin(Stdio::from(input)).stdout(Stdio::null()).stderr(Stdio::null());
        let child=command.spawn().unwrap();let pid=child.id()as i32;drop(child);drop(command);
        let deadline=Instant::now()+budget;let guard=||->crate::Result<()>{if Instant::now()>=deadline{Err("fixture original budget expired".into())}else{Ok(())}};
        let result=transact(Nested{pid:Some(pid),lost:false},channel,&request(),true,&guard,|actual|{
            assert_eq!(actual,pid as u32);if !allow{return Err("fixture authentication refused".into());}Ok(Observed{pid})
        });
        let mut status=0;assert_eq!(unsafe{libc::waitpid(pid,&mut status,libc::WNOHANG)},-1);assert_eq!(std::io::Error::last_os_error().raw_os_error(),Some(libc::ECHILD));
        assert!(!Path::new(&format!("/proc/{pid}")).exists());let _=fs::read_dir(root.path()).unwrap();result
    }
    #[test]fn macos_release_exchange_process_owned_round_trip_waits_for_closed_and_reaps(){run("success",true,Duration::from_secs(5)).unwrap();}
    #[test]fn macos_release_exchange_process_early_exit_zero_cannot_replace_closed(){assert!(run("early_exit0",true,Duration::from_secs(5)).is_err());}
    #[test]fn macos_release_exchange_process_wrong_response_closed_or_trailing_bytes_refuse(){for mode in ["wrong_response","wrong_closed","trailing"]{assert!(run(mode,true,Duration::from_secs(5)).is_err(),"{mode}");}}
    #[test]fn macos_release_exchange_process_failed_peer_authentication_stops_and_reaps(){assert!(run("success",false,Duration::from_secs(5)).is_err());}
    #[test]fn macos_release_exchange_process_original_deadline_stops_waiting_child(){assert!(run("timeout",true,Duration::from_millis(100)).is_err());}
}
