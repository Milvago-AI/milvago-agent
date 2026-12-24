//! Coalesce untrusted wakeups without ever reusing or overlapping UI instances.
use std::time::{Duration,Instant};
const COOLDOWN:Duration=Duration::from_secs(2);
#[derive(Clone,Copy,PartialEq,Eq)]
enum Phase{Idle,Opening,Running,Stopped}
pub(super) struct Gate{phase:Phase,wanted:bool,next:Instant}
impl Gate{
    pub(super) fn new(now:Instant)->Self{Self{phase:Phase::Idle,wanted:false,next:now}}
    pub(super) fn wake(&mut self){if self.phase!=Phase::Stopped{self.wanted=true;}}
    pub(super) fn poll(&mut self,now:Instant)->bool{
        if self.phase!=Phase::Idle||!self.wanted||now<self.next{return false;}
        self.wanted=false;self.phase=Phase::Opening;self.next=now+COOLDOWN;true
    }
    pub(super) fn opened(&mut self,success:bool){
        if self.phase!=Phase::Opening{self.stop();return;}
        self.phase=if success{Phase::Running}else{Phase::Idle};
    }
    pub(super) fn exited(&mut self){if self.phase==Phase::Running{self.phase=Phase::Idle;}else{self.stop();}}
    pub(super) fn stop(&mut self){self.phase=Phase::Stopped;self.wanted=false;}
    pub(super) fn stopped(&self)->bool{self.phase==Phase::Stopped}
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn review_launcher_wake_is_coalesced_and_never_opens_two_instances(){
        let now=Instant::now();let mut gate=Gate::new(now);assert!(!gate.poll(now));
        for _ in 0..100{gate.wake();}assert!(gate.poll(now));
        gate.wake();assert!(!gate.poll(now+COOLDOWN));gate.opened(true);assert!(!gate.poll(now+COOLDOWN));
        gate.exited();assert!(gate.poll(now+COOLDOWN));assert!(!gate.poll(now+COOLDOWN));
    }
    #[test]
    fn review_launcher_failed_open_needs_a_new_wake_and_preserves_cooldown(){
        let now=Instant::now();let mut gate=Gate::new(now);gate.wake();assert!(gate.poll(now));gate.opened(false);
        assert!(!gate.poll(now+COOLDOWN));gate.wake();assert!(!gate.poll(now+COOLDOWN/2));assert!(gate.poll(now+COOLDOWN));
    }
    #[test]
    fn review_launcher_late_open_never_times_out_into_a_duplicate_process(){
        let now=Instant::now();let mut gate=Gate::new(now);gate.wake();assert!(gate.poll(now));gate.wake();
        assert!(!gate.poll(now+Duration::from_secs(3600)));gate.opened(true);assert!(!gate.poll(now+Duration::from_secs(3600)));
        gate.exited();assert!(gate.poll(now+Duration::from_secs(3600)));
    }
    #[test]
    fn review_launcher_stop_and_invalid_completion_are_terminal(){
        let now=Instant::now();let mut gate=Gate::new(now);gate.opened(true);gate.wake();assert!(!gate.poll(now));
        let mut gate=Gate::new(now);gate.wake();assert!(gate.poll(now));gate.stop();gate.opened(true);gate.wake();
        assert!(!gate.poll(now+COOLDOWN));gate.exited();assert!(!gate.poll(now+COOLDOWN));
    }
}
