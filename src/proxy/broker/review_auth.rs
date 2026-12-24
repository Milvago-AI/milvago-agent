//! Admission before expensive platform authentication. Failed peers cannot
//! occupy both workers for the same account or grow retained state unboundedly.
use super::{Error,LIMIT};
use std::{collections::BTreeMap,sync::{Arc,Mutex},time::{Duration,Instant}};

const RETRY:Duration=Duration::from_millis(500);
struct Entry{token:Arc<()>,busy:bool,retry:Instant}
struct State{entries:BTreeMap<u32,Entry>,closed:bool}
#[derive(Clone)]
pub(super) struct Admission{state:Arc<Mutex<State>>}
pub(super) struct Permit{state:Arc<Mutex<State>>,uid:u32,token:Arc<()>,finished:bool}
impl Admission{
    pub(super) fn new()->Self{Self{state:Arc::new(Mutex::new(State{entries:BTreeMap::new(),closed:false}))}}
    pub(super) fn acquire(&self,uid:u32,now:Instant)->Result<Permit,Error>{
        if matches!(uid,0|u32::MAX){return Err(Error::Packet);}
        let mut state=self.state.lock().map_err(|_|Error::Closed)?;
        state.entries.retain(|_,entry|entry.busy||entry.retry>now);
        if state.closed{return Err(Error::Closed);}
        if state.entries.contains_key(&uid)||state.entries.len()>=LIMIT{return Err(Error::Capacity);}
        let token=Arc::new(());
        state.entries.insert(uid,Entry{token:token.clone(),busy:true,retry:now});
        Ok(Permit{state:self.state.clone(),uid,token,finished:false})
    }
    pub(super) fn stop(&self){
        let mut state=self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        state.closed=true;
        // Running verifications retain their permits until actual return.
        state.entries.retain(|_,entry|entry.busy);
    }
}
impl Permit{
    pub(super) fn authenticated(mut self){self.finish(true,Instant::now());}
    fn finish(&mut self,success:bool,now:Instant){
        if self.finished{return;}
        let mut state=self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.entries.get(&self.uid).is_some_and(|entry|Arc::ptr_eq(&entry.token,&self.token)){
            if success||state.closed{state.entries.remove(&self.uid);}
            else if let Some(entry)=state.entries.get_mut(&self.uid){entry.busy=false;entry.retry=now+RETRY;}
        }
        self.finished=true;
    }
}
impl Drop for Permit{fn drop(&mut self){self.finish(false,Instant::now());}}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn proxy_review_auth_one_busy_user_leaves_a_worker_for_another(){
        let admission=Admission::new();let now=Instant::now();let first=admission.acquire(1000,now).unwrap();
        assert!(admission.acquire(1000,now+Duration::from_secs(30)).is_err());
        let other=admission.acquire(1001,now).unwrap();
        drop(first);other.authenticated();assert!(admission.acquire(1001,now).is_ok());
    }
    #[test]
    fn proxy_review_auth_failure_cools_down_only_its_account(){
        let admission=Admission::new();let now=Instant::now();let mut first=admission.acquire(1000,now).unwrap();
        first.finish(false,now);assert!(admission.acquire(1000,now+RETRY/2).is_err());
        assert!(admission.acquire(1001,now).is_ok());assert!(admission.acquire(1000,now+RETRY).is_ok());
    }
    #[test]
    fn proxy_review_auth_success_releases_without_weakening_another_reservation(){
        let admission=Admission::new();let now=Instant::now();let first=admission.acquire(1000,now).unwrap();
        let second=admission.acquire(1001,now).unwrap();first.authenticated();
        assert!(admission.acquire(1000,now).is_ok());assert!(admission.acquire(1001,now).is_err());drop(second);
    }
    #[test]
    fn proxy_review_auth_state_is_bounded_and_stop_never_reopens(){
        let admission=Admission::new();let now=Instant::now();let mut held=Vec::new();
        for uid in 1000..1000+LIMIT as u32{held.push(admission.acquire(uid,now).unwrap());}
        assert!(admission.acquire(2000,now).is_err());admission.stop();drop(held);
        assert!(admission.acquire(2000,now+Duration::from_secs(30)).is_err());
        assert!(admission.acquire(0,now).is_err());assert!(admission.acquire(u32::MAX,now).is_err());
    }
}
