//! Repeatable process observations. No wire constructor or cleanup permission.
use crate::Result;
use sha2::{Digest,Sha256};
use std::collections::{BTreeMap,BTreeSet};
pub(super) const LIMIT:usize=16384;
fn refused()->Box<dyn std::error::Error+Send+Sync>{"retirement process observation unavailable or busy".into()}
#[derive(Clone,PartialEq,Eq)]
pub(super) struct Entry{
    pub pid:u32,pub uid:u32,pub ruid:u32,pub audit:[u32;8],pub namespace:bool,
    pub agent:Option<[u8;32]>,pub platform:bool,
}
pub(super) struct Exclusion{pub pid:u32,pub audit:[u32;8],pub agent:[u8;32]}
pub(super) trait Inspector{
    fn list(&self)->Result<Vec<i32>>;
    fn inspect(&self,pid:u32)->Result<Entry>;
}
fn digest(value:[u8;32])->bool{value!=[0;32]&&value!=[u8::MAX;32]}
fn audit(value:[u32;8])->bool{value!=[0;8]&&value!=[u32::MAX;8]}
fn scan<const N:usize>(inspector:&impl Inspector,excluded:&[Exclusion;N],uid:u32,coordinator_only:bool,check:&mut impl FnMut()->Result<()>)->Result<BTreeMap<u32,Entry>>{
    check()?;let listed=inspector.list()?;check()?;
    if !((N+1)..LIMIT).contains(&listed.len()){return Err(refused());}
    let mut pids=BTreeSet::new();
    for pid in listed{if pid<0||!pids.insert(pid as u32){return Err(refused());}}
    // PID0 is the kernel, not an executable Milvago role. All user processes,
    // including PID1 and every exact exclusion, still require observation.
    pids.remove(&0);
    if !pids.contains(&1)||excluded.iter().any(|e|!pids.contains(&e.pid)){return Err(refused());}
    let mut values=BTreeMap::new();
    for pid in pids{
        check()?;let entry=inspector.inspect(pid)?;check()?;
        if entry.pid!=pid||entry.uid==u32::MAX||entry.ruid==u32::MAX||!audit(entry.audit){return Err(refused());}
        if pid==1&&(!entry.platform||entry.uid!=0||entry.ruid!=0||entry.namespace){return Err(refused());}
        if let Some(allowed)=excluded.iter().find(|e|e.pid==pid){
            if entry.uid!=0||entry.ruid!=0||!entry.namespace||entry.audit!=allowed.audit||entry.agent!=Some(allowed.agent){return Err(refused());}
        }else if if coordinator_only{entry.namespace&&(entry.uid==0||entry.ruid==0)}else{entry.uid==uid||entry.ruid==uid||entry.namespace}{return Err(refused());}
        values.insert(pid,entry);
    }
    check()?;Ok(values)
}
pub(super) fn observe(inspector:&impl Inspector,excluded:&[Exclusion;3],uid:u32,mut check:impl FnMut()->Result<()>)->Result<[u8;32]>{
    observe_inner(inspector,excluded,uid,false,&mut check)
}
pub(super) fn retired_after_update(inspector:&impl Inspector,excluded:&[Exclusion;2],uid:u32,mut check:impl FnMut()->Result<()>)->Result<[u8;32]>{
    observe_inner(inspector,excluded,uid,false,&mut check)
}
// The service and its user applications may still run. Only the two exact
// Root administrative processes are excluded from the Root-namespace survey.
pub(super) fn stopped_coordinator(inspector:&impl Inspector,excluded:&[Exclusion;2],uid:u32,mut check:impl FnMut()->Result<()>)->Result<[u8;32]>{
    observe_inner(inspector,excluded,uid,true,&mut check)
}
// The third exception is the live, owned successor observed by the native
// adapter, not an extra PID supplied by an IPC request. User roles may still
// run during coordinator freeze; the later full observation must refuse them.
pub(super) fn stopped_coordinator_with_successor(inspector:&impl Inspector,excluded:&[Exclusion;3],uid:u32,mut check:impl FnMut()->Result<()>)->Result<[u8;32]>{
    observe_inner(inspector,excluded,uid,true,&mut check)
}
fn observe_inner<const N:usize>(inspector:&impl Inspector,excluded:&[Exclusion;N],uid:u32,coordinator_only:bool,check:&mut impl FnMut()->Result<()>)->Result<[u8;32]>{
    check()?;
    if uid==0||uid>i32::MAX as u32{return Err(refused());}
    let mut pids=BTreeSet::new();let mut audits=BTreeSet::new();
    for e in excluded{if e.pid<=1||!pids.insert(e.pid)||!audits.insert(e.audit)||!audit(e.audit)||!digest(e.agent){return Err(refused());}}
    let first=scan(inspector,excluded,uid,coordinator_only,check)?;
    let second=scan(inspector,excluded,uid,coordinator_only,check)?;
    if first!=second{return Err(refused());}
    let mut hash=Sha256::new();hash.update(if coordinator_only{b"milvago.macos.stopped-coordinator-observation.v1\0".as_slice()}else{b"milvago.macos.retired-process-observation.v1\0".as_slice()});
    for(pid,entry)in first{
        hash.update(pid.to_be_bytes());hash.update(entry.uid.to_be_bytes());hash.update(entry.ruid.to_be_bytes());
        for word in entry.audit{hash.update(word.to_ne_bytes());}
        hash.update([u8::from(entry.namespace),u8::from(entry.platform)]);
        hash.update(entry.agent.unwrap_or([0;32]));
    }
    check()?;Ok(hash.finalize().into())
}
#[cfg(test)]
#[path="process_inventory_tests.rs"]
mod tests;
