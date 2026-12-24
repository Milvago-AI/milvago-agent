use super::*;
use crate::proxy::policy::installation::release_exchange::Facts;
use std::{cell::Cell,fs,fs::File,os::fd::{FromRawFd,IntoRawFd},path::{Path,PathBuf},process::{Command,Stdio}};

fn facts()->Facts{Facts{operation:uuid::Uuid::from_bytes([5;16]),predecessor:[1;32],successor:[2;32],admission:[3;32],staged:[4;32],handoff:[5;32],executable:[6;32],context:[7;32],ledger:[8;32]}}
struct ParentPeer{pid:libc::pid_t,root:PathBuf,mode:String}
impl Peer for ParentPeer{
    fn check(&self)->crate::Result<()>{
        if unsafe{libc::getppid()}!=self.pid||unsafe{libc::kill(self.pid,0)}!=0||self.root.join("lose-peer").exists(){return Err(denied());}Ok(())
    }
    fn revalidate(&self)->crate::Result<()>{self.check()?;if self.mode=="peer_auth"{Err(denied())}else{Ok(())}}
    fn close(self)->crate::Result<()>{
        assert!(!self.root.join("peer-closed").exists());fs::write(self.root.join("peer-closed"),b"closed")?;
        if self.mode=="guard_after_close"{fs::write(self.root.join("guard-lost"),b"lost")?;}
        if self.mode=="peer_close_error"{Err(denied())}else{Ok(())}
    }
}
struct Operation{root:PathBuf,mode:String,policy:Option<File>}
fn close_policy(file:Option<File>)->crate::Result<()>{
    if let Some(file)=file{if unsafe{libc::close(file.into_raw_fd())}!=0{return Err(std::io::Error::last_os_error().into());}}Ok(())
}
impl ChildOperation for Operation{
    fn administrative(&mut self,check:&dyn Fn()->crate::Result<()>)->crate::Result<()>{
        check()?;fs::write(self.root.join("admin-called"),b"called")?;
        if self.mode=="admin_error"{return Err(denied());}
        close_policy(self.policy.take())?;fs::remove_file(self.root.join("policy-view"))?;
        fs::write(self.root.join("admin-closed"),b"closed")?;check()
    }
    fn mutate(&mut self,check:&dyn Fn()->crate::Result<()>,observe:&mut dyn FnMut(wire::Step)->crate::Result<[u8;32]>)->crate::Result<(wire::Outcome,[u8;32])>{
        check()?;assert!(self.policy.is_none());assert!(!self.root.join("policy-view").exists());assert!(self.root.join("retired").exists());
        fs::write(self.root.join("mutate-called"),b"called")?;if self.mode=="operation_error"{return Err(denied());}
        let steps=if self.mode=="rollback"{vec![wire::Step::Runtime,wire::Step::Rollback]}else if self.mode=="bad_outcome"{vec![wire::Step::Runtime]}
            else{vec![wire::Step::Runtime,wire::Step::Code,wire::Step::Metadata,wire::Step::Commit]};
        for step in steps{check()?;assert_eq!(observe(step)?,[10;32]);check()?;fs::write(self.root.join("effect"),format!("{step:?}"))?;}
        if self.mode=="ignored_observe_error"{
            fs::write(self.root.join("guard-lost"),b"lost")?;assert!(observe(wire::Step::Commit).is_err());
            fs::remove_file(self.root.join("guard-lost"))?;
        }
        if self.mode=="peer_lost_after_work"{fs::write(self.root.join("lose-peer"),b"lost")?;}
        Ok((if self.mode=="rollback"{wire::Outcome::RolledBack}else{wire::Outcome::Applied},[11;32]))
    }
    fn close(mut self)->crate::Result<()>{
        close_policy(self.policy.take())?;assert!(!self.root.join("operation-closed").exists());fs::write(self.root.join("operation-closed"),b"closed")?;
        if self.mode=="operation_close_error"{Err(denied())}else{Ok(())}
    }
}
#[test]#[ignore="private child for the owned bounded child-adapter fixture only"]
fn fixture_child(){
    let root=PathBuf::from(std::env::var_os("MILVAGO_TEST_CHILD_ADAPTER_DIR").unwrap());let mode=std::env::var("MILVAGO_TEST_CHILD_ADAPTER_MODE").unwrap();
    let end=Instant::now()+if mode=="local_timeout"{Duration::from_millis(150)}else{Duration::from_secs(5)};
    let guard=||->crate::Result<()>{if Instant::now()>=end||root.join("guard-lost").exists(){Err(denied())}else{Ok(())}};
    let mut channel=Channel::inherited().unwrap();let mut raw=channel.receive_frame(&guard).unwrap();let mut expected=facts();
    match mode.as_str(){"wrong_facts"=>expected.ledger=[99;32],"png_prepare"=>raw=b"\x89PNG\r\n".to_vec(),"noncanonical_prepare"=>raw.push(b' '),_=>{}}
    let peer=ParentPeer{pid:unsafe{libc::getppid()},root:root.clone(),mode:mode.clone()};
    let operation=Operation{policy:Some(File::open(root.join("policy-view")).unwrap()),root:root.clone(),mode:mode.clone()};
    // Errors deliberately leave this fixture's process exit0: only the full
    // checked protocol can make the real owning parent report success.
    if mode.starts_with("finalizer_"){
        let resource=File::open(root.join("policy-view")).unwrap();
        let after=||{guard()?;if root.join("final-guard-lost").exists(){Err(denied())}else{Ok(())}};
        let _=serve_child_finalized(channel,peer,&raw,&expected,end,&guard,&after,operation,||{
            assert!(root.join("operation-closed").exists()&&root.join("peer-closed").exists());close_policy(Some(resource))?;
            fs::write(root.join("finalized"),b"closed")?;
            if mode=="finalizer_error"{return Err(denied());}if mode=="finalizer_guard"{fs::write(root.join("final-guard-lost"),b"lost")?;}Ok(())
        });
    }else{let _=serve_child(channel,peer,&raw,&expected,end,&guard,operation);}
}
fn spawn(mode:&str,root:&Path)->(Nested,Channel){
    let(channel,endpoint)=Channel::pair().unwrap();let mut command=Command::new(std::env::current_exe().unwrap());
    command.args(["--exact","proxy::install_operation::mutation::child_tests::fixture_child","--ignored","--test-threads=1"])
        .env_clear().env("PATH","/usr/bin:/bin").env("HOME",root).env("TMPDIR",root).env("LANG","C")
        .env("MILVAGO_TEST_CHILD_ADAPTER_MODE",mode).env("MILVAGO_TEST_CHILD_ADAPTER_DIR",root).current_dir(root)
        .stdin(unsafe{Stdio::from_raw_fd(endpoint.into_raw_fd())}).stdout(Stdio::null()).stderr(Stdio::null());
    let child=command.spawn().unwrap();let pid=child.id()as i32;drop(child);drop(command);(Nested{pid:Some(pid),lost:false},channel)
}
struct Observed(libc::pid_t);
impl Peer for Observed{
    fn check(&self)->crate::Result<()>{if super::super::observed(self.0).map_err(|_|denied())?{Err(denied())}else{Ok(())}}
    fn revalidate(&self)->crate::Result<()>{self.check()}
    fn close(self)->crate::Result<()>{Ok(())}
}
struct ResultState{ok:bool,admin_called:bool,admin_closed:bool,mutate_called:bool,effect:bool,operation_closed:bool,peer_closed:bool,finalized:bool,completed:bool,observations:usize,elapsed:Duration}
fn run(mode:&str,scenario:&str)->ResultState{
    let root=tempfile::tempdir_in(std::env::var_os("TMPDIR").unwrap()).unwrap();fs::write(root.path().join("policy-view"),b"fixture policy resource").unwrap();
    let(child,channel)=spawn(mode,root.path());let pid=child.pid.unwrap();let started=Instant::now();let end=started+Duration::from_secs(5);
    let guard=||->crate::Result<()>{if Instant::now()>=end{Err(denied())}else{Ok(())}};let completed=Cell::new(false);let observations=Cell::new(0);
    let result=(||->crate::Result<()>{
        let live=open(child,channel,wire::Parent::new(facts(),u64::MAX-1)?,true,end,&guard,|p|if p==pid as u32{Ok(Observed(pid))}else{Err(denied())})?;
        assert!(root.path().join("admin-closed").exists());assert!(!root.path().join("policy-view").exists());assert!(!root.path().join("effect").exists());
        let mut live=if scenario=="no_go"{live}else{live.retiring(&guard,|_,check|{check()?;fs::write(root.path().join("retired"),b"parent retired")?;check()?;Ok(())})?.0};
        if scenario=="no_go"||scenario=="png_go"||scenario=="wrong_go"{
            if scenario=="png_go"{live.channel.send_frame(b"\x89PNG\r\n",&guard)?;}
            if scenario=="wrong_go"{let mut raw:serde_json::Value=serde_json::from_slice(&live.state.go([9;32])?)?;raw["body"]["request"]=serde_json::json!([99;32].to_vec());live.channel.send_frame(&serde_json::to_vec(&raw)?,&guard)?;}
            while !live.child.observe().map_err(|_|denied())?{guard()?;std::thread::sleep(Duration::from_millis(1));}
        }else{live.go([9;32],&guard)?;}
        live.serve(&guard,|_,peer|{peer.check()?;observations.set(observations.get()+1);if scenario=="observer_error"{Err(denied())}else{Ok([10;32])}},|outcome,evidence,peer|{
            peer.check()?;assert_eq!(evidence,[11;32]);assert_eq!(outcome,if mode=="rollback"{wire::Outcome::RolledBack}else{wire::Outcome::Applied});
            assert!(!root.path().join("operation-closed").exists());assert!(!root.path().join("peer-closed").exists());completed.set(true);Ok(())
        })
    })();
    let mut status=0;assert_eq!(unsafe{libc::waitpid(pid,&mut status,libc::WNOHANG)},-1);assert_eq!(std::io::Error::last_os_error().raw_os_error(),Some(libc::ECHILD));
    ResultState{ok:result.is_ok(),admin_called:root.path().join("admin-called").exists(),admin_closed:root.path().join("admin-closed").exists(),mutate_called:root.path().join("mutate-called").exists(),effect:root.path().join("effect").exists(),operation_closed:root.path().join("operation-closed").exists(),peer_closed:root.path().join("peer-closed").exists(),finalized:root.path().join("finalized").exists(),completed:completed.get(),observations:observations.get(),elapsed:started.elapsed()}
}
#[test]fn macos_release_mutation_child_owned_round_trip_closes_resources_before_closed(){
    let r=run("success","normal");assert!(r.ok&&r.admin_closed&&r.effect&&r.operation_closed&&r.peer_closed&&r.completed);assert_eq!(r.observations,4);
}
#[test]fn macos_release_mutation_child_rollback_outcome_uses_checked_final_closes(){let r=run("rollback","normal");assert!(r.ok&&r.completed&&r.operation_closed&&r.peer_closed);assert_eq!(r.observations,2);}
#[test]fn macos_release_mutation_child_administrative_failure_prevents_ready_and_work(){let r=run("admin_error","normal");assert!(!r.ok&&r.admin_called&&!r.admin_closed&&!r.mutate_called&&!r.effect&&r.operation_closed&&r.peer_closed);}
#[test]fn macos_release_mutation_child_bad_facts_png_noncanonical_or_peer_reject_before_administration(){
    for mode in ["wrong_facts","png_prepare","noncanonical_prepare","peer_auth"]{let r=run(mode,"normal");assert!(!r.ok&&!r.admin_called&&!r.mutate_called&&!r.effect&&r.operation_closed&&r.peer_closed,"{mode}");}
}
#[test]fn macos_release_mutation_child_original_local_deadline_cannot_be_extended_by_packet_end(){let r=run("local_timeout","no_go");assert!(!r.ok&&r.admin_closed&&!r.mutate_called&&r.operation_closed&&r.peer_closed);assert!(r.elapsed<Duration::from_secs(3));}
#[test]fn macos_release_mutation_child_wrong_go_never_calls_mutation(){for scenario in ["png_go","wrong_go"]{let r=run("success",scenario);assert!(!r.ok&&r.admin_closed&&!r.mutate_called&&!r.effect&&r.operation_closed&&r.peer_closed,"{scenario}");}}
#[test]fn macos_release_mutation_child_parent_observer_refusal_prevents_phase_effect(){let r=run("success","observer_error");assert!(!r.ok&&r.admin_closed&&r.mutate_called&&!r.effect&&!r.completed);assert_eq!(r.observations,1);}
#[test]fn macos_release_mutation_child_operation_error_or_invalid_outcome_cannot_report_success(){for mode in ["operation_error","bad_outcome","peer_lost_after_work","ignored_observe_error"]{let r=run(mode,"normal");assert!(!r.ok&&r.admin_closed&&r.mutate_called&&!r.completed&&r.operation_closed&&r.peer_closed,"{mode}");}}
#[test]fn macos_release_mutation_child_operation_peer_or_final_guard_close_error_cannot_replace_closed(){for mode in ["operation_close_error","peer_close_error","guard_after_close"]{let r=run(mode,"normal");assert!(!r.ok&&r.completed&&r.operation_closed&&r.peer_closed,"{mode}");}}
#[test]fn macos_release_mutation_child_finalizer_closes_real_resource_before_closed(){let r=run("finalizer_success","normal");assert!(r.ok&&r.completed&&r.operation_closed&&r.peer_closed&&r.finalized);assert_eq!(r.observations,4);}
#[test]fn macos_release_mutation_child_finalizer_error_cannot_be_hidden_by_exit_zero(){let r=run("finalizer_error","normal");assert!(!r.ok&&r.completed&&r.operation_closed&&r.peer_closed&&r.finalized);}
#[test]fn macos_release_mutation_child_finalizer_uses_original_guard_after_owned_closes(){let r=run("finalizer_guard","normal");assert!(!r.ok&&r.completed&&r.operation_closed&&r.peer_closed&&r.finalized);}
