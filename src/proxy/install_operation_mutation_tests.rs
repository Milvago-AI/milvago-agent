use super::*;
use crate::proxy::policy::installation::release_exchange::Facts;
use std::{cell::Cell,fs,os::fd::{FromRawFd,IntoRawFd},process::{Command,Stdio}};
fn facts()->Facts{Facts{operation:uuid::Uuid::from_bytes([5;16]),predecessor:[1;32],successor:[2;32],admission:[3;32],staged:[4;32],handoff:[5;32],executable:[6;32],context:[7;32],ledger:[8;32]}}
struct Observed(libc::pid_t,bool);
impl Peer for Observed{
    fn check(&self)->crate::Result<()>{if super::super::observed(self.0).map_err(|_|denied())?{Err(denied())}else{Ok(())}}
    fn revalidate(&self)->crate::Result<()>{self.check()}
    fn close(self)->crate::Result<()>{if self.1{Err(denied())}else{Ok(())}}
}
#[test]#[ignore="private role for the bounded owned mutation fixture only"]
fn fixture_child(){
    let end=Instant::now()+Duration::from_secs(5);let guard=||->crate::Result<()>{if Instant::now()>=end{Err(denied())}else{Ok(())}};
    let mode=std::env::var("MILVAGO_TEST_MUTATION_MODE").unwrap();let directory=std::path::PathBuf::from(std::env::var_os("MILVAGO_TEST_MUTATION_DIR").unwrap());
    let mut channel=Channel::inherited().unwrap();let mut child=wire::Child::accept(&channel.receive_frame(&guard).unwrap(),&facts()).unwrap();
    assert!(!directory.join("retired").exists());channel.send_frame(&child.admin_ready().unwrap(),&guard).unwrap();
    if mode=="timeout"{std::thread::sleep(Duration::from_secs(10));return;}
    let raw=match channel.receive_frame(&guard){Ok(v)=>v,Err(_)=>return};child.go(&raw).unwrap();assert!(directory.join("retired").exists());
    for step in [wire::Step::Runtime,wire::Step::Code,wire::Step::Metadata,wire::Step::Commit]{
        let mut request=child.observe(step).unwrap();
        if mode=="bad_observe"{let mut value:serde_json::Value=serde_json::from_slice(&request).unwrap();value["body"]["sequence"]=serde_json::json!(99);request=serde_json::to_vec(&value).unwrap();}
        if channel.send_frame(&request,&guard).is_err(){return;}
        let ack=match channel.receive_frame(&guard){Ok(v)=>v,Err(_)=>return};child.observed(&ack).unwrap();
        fs::write(directory.join("effect"),b"fenced fixture phase").unwrap();
    }
    channel.send_frame(&child.done(wire::Outcome::Applied,[11;32]).unwrap(),&guard).unwrap();child.settle(&channel.receive(&guard).unwrap()).unwrap();
    if mode=="early_exit"{return;}
    let mut closed=child.closed().unwrap();
    if mode=="wrong_closed"{let mut value:serde_json::Value=serde_json::from_slice(&closed).unwrap();value["body"]["settle"]=serde_json::json!([99;32].to_vec());closed=serde_json::to_vec(&value).unwrap();}
    if mode=="trailing"{channel.send_frame(&closed,&guard).unwrap();channel.send(b"extra",&guard).unwrap();}else{channel.send(&closed,&guard).unwrap();}
    channel.close().unwrap();if mode=="failure_exit"{std::process::exit(1);}
}
fn spawn(mode:&str,directory:&std::path::Path)->(Nested,Channel){
    let(parent,endpoint)=Channel::pair().unwrap();let mut command=Command::new(std::env::current_exe().unwrap());
    command.args(["--exact","proxy::install_operation::mutation::tests::fixture_child","--ignored","--test-threads=1"])
        .env_clear().env("PATH","/usr/bin:/bin").env("HOME",directory).env("TMPDIR",directory).env("LANG","C")
        .env("MILVAGO_TEST_MUTATION_MODE",mode).env("MILVAGO_TEST_MUTATION_DIR",directory).current_dir(directory)
        .stdin(unsafe{Stdio::from_raw_fd(endpoint.into_raw_fd())}).stdout(Stdio::null()).stderr(Stdio::null());
    let child=command.spawn().unwrap();let pid=child.id()as i32;drop(child);drop(command);(Nested{pid:Some(pid),lost:false},parent)
}
fn gone(pid:libc::pid_t){let mut status=0;assert_eq!(unsafe{libc::waitpid(pid,&mut status,libc::WNOHANG)},-1);assert_eq!(std::io::Error::last_os_error().raw_os_error(),Some(libc::ECHILD));}
fn run(mode:&str,auth:bool,fail_observation:bool,budget:Duration)->crate::Result<()>{
    let directory=tempfile::tempdir_in(std::env::var_os("TMPDIR").unwrap()).unwrap();let(child,channel)=spawn(mode,directory.path());let pid=child.pid.unwrap();let end=Instant::now()+budget;
    let guard=||->crate::Result<()>{if Instant::now()>=end||mode=="guard_after_reap"&&super::super::observed(pid).is_err(){Err(denied())}else{Ok(())}};
    let result=(||->crate::Result<()>{
        let live=open(child,channel,wire::Parent::new(facts(),100)?,true,end,&guard,|actual|if auth&&actual==pid as u32{Ok(Observed(pid,mode=="close_error"))}else{Err(denied())})?;
        assert!(live.peer().is_ok());assert!(!directory.path().join("effect").exists());
        // Parent-only retirement precedes Go; the fixture child writes its
        // separate effect only after a checked observation response.
        let(mut live,stopped)=live.retiring(&guard,|peer,check|{check()?;peer.check()?;fs::write(directory.path().join("retired"),b"original parent phase")?;check()?;Ok([9;32])})?;live.go(stopped,&guard)?;
        let observations=Cell::new(0);let completed=Cell::new(false);
        let result=live.serve(&guard,|_,peer|{peer.check()?;observations.set(observations.get()+1);if fail_observation{Err(denied())}else{Ok([10;32])}},|outcome,evidence,peer|{
            peer.check()?;assert_eq!(outcome,wire::Outcome::Applied);assert_eq!(evidence,[11;32]);assert_eq!(observations.get(),4);assert!(directory.path().join("effect").exists());completed.set(true);if mode=="completion_error"{Err(denied())}else{Ok(())}
        });
        if mode=="success"&&!fail_observation{assert!(completed.get());assert_eq!(observations.get(),4);}result
    })();gone(pid);result
}
#[test]fn macos_release_mutation_process_retirement_precedes_child_work_and_success_requires_reap(){assert!(run("success",true,false,Duration::from_secs(5)).is_ok());}
#[test]fn macos_release_mutation_process_original_end_mismatch_cancels_before_go(){
    let directory=tempfile::tempdir_in(std::env::var_os("TMPDIR").unwrap()).unwrap();let(child,channel)=spawn("success",directory.path());let pid=child.pid.unwrap();let deadline=Instant::now()+Duration::from_secs(5);let guard=||Ok(());
    let live=open(child,channel,wire::Parent::new(facts(),100).unwrap(),true,deadline,&guard,|actual|{assert_eq!(actual,pid as u32);Ok(Observed(pid,false))}).unwrap();
    live.require_original_end(100,&guard).unwrap();assert!(live.require_original_end(101,&guard).is_err());assert!(live.cancel(&guard).is_err());gone(pid);assert!(!directory.path().join("retired").exists());assert!(!directory.path().join("effect").exists());
}
#[test]fn macos_release_mutation_process_authentication_failure_closes_and_reaps(){assert!(run("success",false,false,Duration::from_secs(5)).is_err());}
#[test]fn macos_release_mutation_process_early_exit_zero_cannot_replace_closed(){assert!(run("early_exit",true,false,Duration::from_secs(5)).is_err());}
#[test]fn macos_release_mutation_process_wrong_closed_trailing_bytes_or_failure_exit_refuse(){for mode in ["wrong_closed","trailing","failure_exit"]{assert!(run(mode,true,false,Duration::from_secs(5)).is_err(),"{mode}");}}
#[test]fn macos_release_mutation_process_invalid_observation_or_observer_failure_stops_child(){assert!(run("bad_observe",true,false,Duration::from_secs(5)).is_err());assert!(run("success",true,true,Duration::from_secs(5)).is_err());}
#[test]fn macos_release_mutation_process_original_deadline_stops_waiting_child(){assert!(run("timeout",true,false,Duration::from_millis(100)).is_err());}
#[test]fn macos_release_mutation_process_failed_go_is_not_retryable(){
    let directory=tempfile::tempdir_in(std::env::var_os("TMPDIR").unwrap()).unwrap();let(child,channel)=spawn("success",directory.path());let pid=child.pid.unwrap();let end=Instant::now()+Duration::from_secs(5);
    let live=open(child,channel,wire::Parent::new(facts(),100).unwrap(),true,end,&||Ok(()),|_|Ok(Observed(pid,false))).unwrap();
    let(mut live,())=live.retiring(&||Ok(()),|_,_|Ok(())).unwrap();
    assert!(live.go([9;32],&||Err(denied())).is_err());assert!(live.go([9;32],&||Ok(())).is_err());assert!(live.serve(&||Ok(()),|_,_|Ok([10;32]),|_,_,_|Ok(())).is_err());gone(pid);assert!(!directory.path().join("effect").exists());
}
#[test]fn macos_release_mutation_process_result_close_or_final_guard_failure_refuses_success(){for mode in ["completion_error","close_error","guard_after_reap"]{assert!(run(mode,true,false,Duration::from_secs(5)).is_err(),"{mode}");}}
#[test]fn macos_release_mutation_process_retirement_phase_failure_reaps_without_go(){
    for mode in ["phase_error","phase_child_exit","phase_guard_lost"]{
        let directory=tempfile::tempdir_in(std::env::var_os("TMPDIR").unwrap()).unwrap();let(child,channel)=spawn("success",directory.path());let pid=child.pid.unwrap();let end=Instant::now()+Duration::from_secs(5);let alive=Cell::new(true);let guard=||if alive.get(){Ok(())}else{Err(denied())};
        let live=open(child,channel,wire::Parent::new(facts(),100).unwrap(),true,end,&guard,|_|Ok(Observed(pid,false))).unwrap();
        assert!(live.retiring(&guard,|_,check|{
            check()?;match mode{
                "phase_error"=>return Err(denied()),
                "phase_child_exit"=>{assert_eq!(unsafe{libc::kill(pid,libc::SIGKILL)},0);while !super::super::observed(pid).map_err(|_|denied())?{if Instant::now()>=end{return Err(denied());}std::thread::sleep(Duration::from_millis(1));}},
                _=>alive.set(false),
            }Ok([9;32])
        }).is_err(),"{mode}");gone(pid);assert!(!directory.path().join("effect").exists());
    }
}
#[test]fn macos_release_mutation_process_go_requires_checked_parent_retirement(){
    let directory=tempfile::tempdir_in(std::env::var_os("TMPDIR").unwrap()).unwrap();let(child,channel)=spawn("success",directory.path());let pid=child.pid.unwrap();let end=Instant::now()+Duration::from_secs(5);
    let mut live=open(child,channel,wire::Parent::new(facts(),100).unwrap(),true,end,&||Ok(()),|_|Ok(Observed(pid,false))).unwrap();
    assert!(live.go([9;32],&||Ok(())).is_err());assert!(live.serve(&||Ok(()),|_,_|Ok([10;32]),|_,_,_|Ok(())).is_err());gone(pid);assert!(!directory.path().join("effect").exists());
}
#[test]fn macos_release_mutation_process_retirement_phase_cannot_reenter_after_go(){
    for after_go in [false,true]{
        let directory=tempfile::tempdir_in(std::env::var_os("TMPDIR").unwrap()).unwrap();let(child,channel)=spawn("success",directory.path());let pid=child.pid.unwrap();let end=Instant::now()+Duration::from_secs(5);
        let live=open(child,channel,wire::Parent::new(facts(),100).unwrap(),true,end,&||Ok(()),|_|Ok(Observed(pid,false))).unwrap();
        let(mut live,())=live.retiring(&||Ok(()),|_,_|Ok(())).unwrap();fs::write(directory.path().join("retired"),b"original phase").unwrap();if after_go{live.go([9;32],&||Ok(())).unwrap();}let called=Cell::new(false);
        assert!(live.retiring(&||Ok(()),|_,_|{called.set(true);Ok(())}).is_err());assert!(!called.get());gone(pid);assert!(!directory.path().join("effect").exists());
    }
}
#[test]fn macos_release_mutation_process_endpoint_close_failure_precedes_authentication(){
    let directory=tempfile::tempdir_in(std::env::var_os("TMPDIR").unwrap()).unwrap();let(child,channel)=spawn("success",directory.path());let pid=child.pid.unwrap();let called=Cell::new(false);
    assert!(open(child,channel,wire::Parent::new(facts(),100).unwrap(),false,Instant::now()+Duration::from_secs(5),&||Ok(()),|_|{called.set(true);Ok(Observed(pid,false))}).is_err());
    assert!(!called.get());gone(pid);
}
