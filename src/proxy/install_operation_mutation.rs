//! Own the current child while the old caller retires, then observes its work.
//! This transport has no filesystem executor or activation entry. The caller
//! supplies the real phase checks and keeps original data/time ownership.
use super::*;
use super::successor::Peer;
use crate::proxy::{policy::installation::release_mutation as wire,service_check::Channel};
fn denied()->Box<dyn std::error::Error+Send+Sync>{"owned release mutation transport refused".into()}
pub(in crate::proxy) struct Live<P:Peer>{child:Nested,channel:Channel,peer:Option<P>,state:wire::Parent,deadline:Instant,failed:bool,retirement_done:bool}
#[cfg(target_os="macos")]
pub(in crate::proxy) fn begin_native(executable:&std::path::Path,retained:&std::fs::File,locks:[&std::fs::File;2],policy:&crate::proxy::peer::MacPeerPolicy,
    facts:crate::proxy::policy::installation::release_exchange::Facts,original_end:u64,outer:Instant,guard:&impl Fn()->crate::Result<()>)
    ->crate::Result<Live<crate::proxy::macos::processes::RootPeer>>{
    use std::os::fd::IntoRawFd;
    identity(unsafe{libc::getuid()},unsafe{libc::geteuid()}).map_err(|_|denied())?;signal_policy().map_err(|_|denied())?;guard()?;
    let deadline=outer.min(Instant::now()+COMPLETE_BUDGET);if Instant::now()>=deadline{return Err(denied());}
    let left=deadline.saturating_duration_since(Instant::now());
    let continuous=crate::proxy::clock::capture()?.ok_or_else(denied)?.cap(left)?;let wall=std::time::SystemTime::now();
    if crate::proxy::clock::now()?>=original_end{return Err(denied());}
    let state=wire::Parent::new(facts,original_end)?;
    let before=native::file_identity(retained).map_err(|_|denied())?;
    let(channel,endpoint)=Channel::pair()?;
    let child=native::spawn_mutator(executable,&endpoint,locks).map_err(|_|denied())?;
    let closed=unsafe{libc::close(endpoint.into_raw_fd())}==0;
    let pulse=||{
        guard()?;continuous.remaining()?;
        if wall.elapsed().map_err(|_|denied())?>=left||Instant::now()>=deadline||crate::proxy::clock::now()?>=original_end
            ||native::file_identity(retained).map_err(|_|denied())?!=before{return Err(denied());}Ok(())
    };
    open(child,channel,state,closed,deadline,&pulse,|pid|crate::proxy::macos::processes::RootPeer::observe(pid,policy,deadline))
}
impl<P:Peer> Live<P>{
    pub(in crate::proxy) fn require_original_end(&self,end:u64,guard:&impl Fn()->crate::Result<()>)->crate::Result<()>{
        self.pulse(guard)?;if self.failed||self.state.original_end()?!=end{return Err(denied());}self.peer()?.check()?;self.pulse(guard)
    }
    pub(in crate::proxy) fn cancel(self,guard:&impl Fn()->crate::Result<()>)->crate::Result<()>{self.finish(Err(denied()),guard)}
    // Only an authenticated AdminReady child can enter this parent phase.
    // Keep its unreaped owner live throughout every retirement callback.
    pub(in crate::proxy) fn retiring<T>(mut self,guard:&impl Fn()->crate::Result<()>,
        phase:impl FnOnce(&P,&dyn Fn()->crate::Result<()>)->crate::Result<T>)->crate::Result<(Self,T)>{
        let result=(||{
            if self.failed||self.retirement_done||!self.state.retiring(){return Err(denied());}
            self.running(guard)?;let peer=self.peer.as_ref().ok_or_else(denied)?;
            let pid=self.child.pid.ok_or_else(denied)?as u32;let deadline=self.deadline;
            let live=||->crate::Result<()>{
                guard()?;if Instant::now()>=deadline{return Err(denied());}
                super::require_running_child(pid).map_err(|_|denied())?;peer.check()?;guard()
            };
            live()?;peer.revalidate()?;let value=phase(peer,&live)?;live()?;peer.revalidate()?;live()?;Ok(value)
        })();
        match result{Ok(value)=>{self.retirement_done=true;Ok((self,value))},Err(error)=>self.finish(Err(error),guard).and_then(|_|Err(denied()))}
    }
    pub(super) fn peer(&self)->crate::Result<&P>{self.peer.as_ref().ok_or_else(denied)}
    fn pulse(&self,guard:&impl Fn()->crate::Result<()>)->crate::Result<()>{guard()?;if Instant::now()>=self.deadline{return Err(denied());}Ok(())}
    fn running(&mut self,guard:&impl Fn()->crate::Result<()>)->crate::Result<()>{
        self.pulse(guard)?;if self.child.observe().map_err(|_|denied())?{return Err(denied());}self.peer()?.check()?;self.pulse(guard)
    }
    pub(in crate::proxy) fn go(&mut self,stopped:[u8;32],guard:&impl Fn()->crate::Result<()>)->crate::Result<()>{
        let result=(||{if self.failed||!self.retirement_done{return Err(denied());}
            self.running(guard)?;let deadline=self.deadline;let peer=self.peer.as_ref().ok_or_else(denied)?;
            let live=||->crate::Result<()>{guard()?;if Instant::now()>=deadline{return Err(denied());}peer.check()};
            peer.revalidate()?;let bytes=self.state.go(stopped)?;self.channel.send_frame(&bytes,&live)?;live()
        })();if result.is_err(){self.failed=true;}result
    }
    // Only called after the old caller has completed retirement/freeze/survey
    // and sent Go. Observation/results remain data until its actual checks pass.
    pub(in crate::proxy) fn serve(mut self,guard:&impl Fn()->crate::Result<()>,mut observe:impl FnMut(wire::Step,&P)->crate::Result<[u8;32]>,
        mut completed:impl FnMut(wire::Outcome,[u8;32],&P)->crate::Result<()>)->crate::Result<()>{
        let deadline=self.deadline;
        let pulse=||->crate::Result<()>{guard()?;if Instant::now()>=deadline{return Err(denied());}Ok(())};
        let result=(||->crate::Result<()>{
            if self.failed{return Err(denied());}
            for _ in 0..=wire::MAX_ROUNDS{
                self.running(&pulse)?;
                let peer=self.peer.as_ref().ok_or_else(denied)?;
                let live=||->crate::Result<()>{pulse()?;peer.check()};
                let raw=self.channel.receive_frame(&live)?;
                match self.state.incoming(&raw)?{
                    wire::Incoming::Observe(step)=>{
                        peer.revalidate()?;live()?;let witness=observe(step,peer)?;live()?;peer.revalidate()?;live()?;
                        self.channel.send_frame(&self.state.observed(witness)?,&live)?;
                    },
                    wire::Incoming::Done(outcome,evidence)=>{
                        peer.revalidate()?;live()?;completed(outcome,evidence,peer)?;live()?;peer.revalidate()?;live()?;
                        self.channel.send(&self.state.settle()?,&live)?;
                        // After Settle the child closes its retained state and
                        // can exit normally. Never authenticate a zombie token.
                        self.state.closed(&self.channel.receive(&pulse)?)?;
                        loop{pulse()?;if self.child.observe().map_err(|_|denied())?{break;}std::thread::sleep(Duration::from_millis(10));}
                        if !self.child.stop().map_err(|_|denied())?.success(){return Err(denied());}return pulse();
                    },
                }
            }Err(denied())
        })();
        self.finish(result,&pulse)
    }
    fn finish(mut self,result:crate::Result<()>,guard:&impl Fn()->crate::Result<()>)->crate::Result<()>{
        let cleanup=if self.child.pid.is_some(){self.child.stop().map(|_|()).map_err(|_|denied())}else{Ok(())};
        let peer=self.peer.take().map(Peer::close).transpose().map(|_|());let channel=self.channel.close();
        result.and(cleanup).and(peer).and(channel).and(guard())
    }
}
pub(super) fn open<P:Peer>(child:Nested,channel:Channel,state:wire::Parent,endpoint_closed:bool,deadline:Instant,guard:&impl Fn()->crate::Result<()>,
    authenticate:impl FnOnce(u32)->crate::Result<P>)->crate::Result<Live<P>>{
    let mut value=Live{child,channel,peer:None,state,deadline,failed:false,retirement_done:false};
    let result=(||->crate::Result<()>{
        if !endpoint_closed{return Err(denied());}value.pulse(guard)?;
        if value.child.observe().map_err(|_|denied())?{return Err(denied());}
        value.peer=Some(authenticate(value.child.pid.ok_or_else(denied)?as u32)?);
        value.running(guard)?;let peer=value.peer.as_ref().ok_or_else(denied)?;
        let live=||->crate::Result<()>{guard()?;if Instant::now()>=deadline{return Err(denied());}peer.check()};
        peer.revalidate()?;value.channel.send_frame(&value.state.prepare()?,&live)?;
        value.state.admin_ready(&value.channel.receive_frame(&live)?)?;peer.revalidate()?;live()
    })();
    match result{Ok(())=>Ok(value),Err(error)=>value.finish(Err(error),guard).and_then(|_|Err(denied()))}
}

// The native operation must withdraw its retained Source policy in
// administrative(), retain the original Identity/locks and close every
// observation in close(). This adapter supplies no filesystem authority.
pub(in crate::proxy) trait ChildOperation{
    fn administrative(&mut self,check:&dyn Fn()->crate::Result<()>)->crate::Result<()>;
    fn mutate(&mut self,check:&dyn Fn()->crate::Result<()>,observe:&mut dyn FnMut(wire::Step)->crate::Result<[u8;32]>)->crate::Result<(wire::Outcome,[u8;32])>;
    fn close(self)->crate::Result<()>;
}
pub(in crate::proxy) fn serve_child<P:Peer,O:ChildOperation>(channel:Channel,peer:P,prepare:&[u8],facts:&crate::proxy::policy::installation::release_exchange::Facts,
    deadline:Instant,guard:&impl Fn()->crate::Result<()>,operation:O)->crate::Result<()>{
    serve_child_finalized(channel,peer,prepare,facts,deadline,guard,guard,operation,||Ok(()))
}
pub(in crate::proxy) fn serve_child_finalized<P:Peer,O:ChildOperation>(mut channel:Channel,peer:P,prepare:&[u8],facts:&crate::proxy::policy::installation::release_exchange::Facts,
    deadline:Instant,guard:&impl Fn()->crate::Result<()>,closed_guard:&impl Fn()->crate::Result<()>,mut operation:O,finalize:impl FnOnce()->crate::Result<()>)->crate::Result<()>{
    // The deadline is locally captured. The packet's original_end is data and
    // cannot extend it, even while waiting for retirement or an observation.
    let pulse=||->crate::Result<()>{guard()?;if Instant::now()>=deadline{return Err(denied());}Ok(())};
    let mut state=None;
    let result=(||->crate::Result<()>{
        let live=||->crate::Result<()>{pulse()?;peer.check()?;pulse()};
        live()?;peer.revalidate()?;live()?;
        state=Some(wire::Child::accept(prepare,facts)?);
        let state=state.as_mut().ok_or_else(denied)?;
        operation.administrative(&live)?;live()?;peer.revalidate()?;live()?;
        channel.send_frame(&state.admin_ready()?,&live)?;
        let go=channel.receive_frame(&live)?;state.go(&go)?;
        live()?;peer.revalidate()?;live()?;
        let mut observation_failed=false;
        let mut observe=|step|->crate::Result<[u8;32]>{
            if observation_failed{return Err(denied());}
            let result=(||{
                live()?;peer.revalidate()?;live()?;
                channel.send_frame(&state.observe(step)?,&live)?;
                let reply=channel.receive_frame(&live)?;let witness=state.observed(&reply)?;
                live()?;peer.revalidate()?;live()?;Ok(witness)
            })();
            if result.is_err(){observation_failed=true;}result
        };
        let(outcome,evidence)=operation.mutate(&live,&mut observe)?;
        // A caller cannot swallow an observation error, restore a transient
        // local guard and use an earlier successful Commit acknowledgement.
        if observation_failed{return Err(denied());}
        live()?;peer.revalidate()?;live()?;
        channel.send_frame(&state.done(outcome,evidence)?,&live)?;
        // Settle includes the parent's final write EOF. Source/lock/artifact
        // closes follow it; none can be replaced by a claimed Done digest.
        state.settle(&channel.receive(&live)?)?;live()?;peer.revalidate()?;live()
    })();
    let operation_closed=operation.close();let peer_closed=peer.close();
    let checked=pulse();let finalized=finalize();
    let after=||->crate::Result<()>{closed_guard()?;if Instant::now()>=deadline{return Err(denied());}Ok(())};
    let closed=result.and(operation_closed).and(peer_closed).and(checked).and(finalized).and(after());
    let replied=closed.and_then(|_|channel.send(&state.as_mut().ok_or_else(denied)?.closed()?,&after));
    let channel_closed=channel.close();replied.and(channel_closed).and(after())
}

#[cfg(all(test,target_os="linux"))]
#[path="install_operation_mutation_tests.rs"]
mod tests;
#[cfg(all(test,target_os="linux"))]
#[path="install_operation_mutation_child_tests.rs"]
mod child_tests;
