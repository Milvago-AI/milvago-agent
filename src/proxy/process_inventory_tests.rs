use super::*;
use std::cell::{Cell,RefCell};
struct Fixture{entries:BTreeMap<u32,Entry>,calls:Cell<usize>,lists:RefCell<Vec<Vec<i32>>>,change:Cell<bool>,fail:Cell<bool>}
fn fixture()->(Fixture,[Exclusion;3]){
    let mut entries=BTreeMap::new();
    entries.insert(1,Entry{pid:1,uid:0,ruid:0,audit:[1;8],namespace:false,agent:None,platform:true});
    let excluded=std::array::from_fn(|i|{let pid=i as u32+10;
        let entry=Entry{pid,uid:0,ruid:0,audit:[pid;8],namespace:true,agent:Some([pid as u8;32]),platform:false};
        let value=Exclusion{pid,audit:entry.audit,agent:entry.agent.unwrap()};entries.insert(pid,entry);value
    });
    (Fixture{entries,calls:Cell::new(0),lists:RefCell::new(vec![vec![1,10,11,12],vec![1,10,11,12]]),change:Cell::new(false),fail:Cell::new(false)},excluded)
}
impl Inspector for Fixture{
    fn list(&self)->Result<Vec<i32>>{let n=self.calls.get();self.calls.set(n+1);Ok(self.lists.borrow()[n.min(1)].clone())}
    fn inspect(&self,pid:u32)->Result<Entry>{
        if self.fail.get(){return Err(refused());}
        let mut entry=self.entries.get(&pid).ok_or_else(refused)?.clone();
        if self.change.get()&&self.calls.get()==2&&pid==10{entry.audit[7]+=1;}Ok(entry)
    }
}
fn run(f:&Fixture,e:&[Exclusion;3])->Result<[u8;32]>{observe(f,e,1000,||Ok(()))}
#[test]fn proxy_process_inventory_accepts_only_exact_three_root_instances(){let(f,e)=fixture();assert!(digest(run(&f,&e).unwrap()));assert_eq!(f.calls.get(),2);}
#[test]fn proxy_process_inventory_update_freeze_keeps_three_distinct_instances(){
    let(f,e)=fixture();let frozen=stopped_coordinator_with_successor(&f,&e,1000,||Ok(())).unwrap();assert!(digest(frozen));assert_eq!(f.calls.get(),2);
    let(f,e)=fixture();assert_ne!(observe(&f,&e,1000,||Ok(())).unwrap(),frozen);
}
#[test]fn proxy_process_inventory_update_freeze_is_not_full_quiescence(){
    for uid in [501,1000]{
        let(mut f,e)=fixture();f.entries.insert(20,Entry{pid:20,uid,ruid:uid,audit:[20;8],namespace:true,agent:None,platform:false});
        for list in f.lists.borrow_mut().iter_mut(){list.push(20);}
        assert!(stopped_coordinator_with_successor(&f,&e,1000,||Ok(())).is_ok());assert!(observe(&f,&e,1000,||Ok(())).is_err());
    }
    let(mut f,e)=fixture();f.entries.insert(20,Entry{pid:20,uid:0,ruid:0,audit:[20;8],namespace:true,agent:None,platform:false});
    for list in f.lists.borrow_mut().iter_mut(){list.push(20);}assert!(stopped_coordinator_with_successor(&f,&e,1000,||Ok(())).is_err());
}
#[test]fn proxy_process_inventory_update_freeze_rechecks_child_identity_and_original_lease(){
    for mode in 0..4{
        let(mut f,e)=fixture();let entry=f.entries.get_mut(&12).unwrap();match mode{0=>entry.agent=Some([99;32]),1=>entry.audit=[99;8],2=>entry.uid=1000,_=>entry.ruid=1000};
        assert!(stopped_coordinator_with_successor(&f,&e,1000,||Ok(())).is_err());
    }
    let(f,e)=fixture();let calls=Cell::new(0);assert!(stopped_coordinator_with_successor(&f,&e,1000,||{calls.set(calls.get()+1);if calls.get()==9{Err(refused())}else{Ok(())}}).is_err());assert_eq!(calls.get(),9);
}
#[test]fn proxy_process_inventory_other_root_namespace_process_is_busy(){let(mut f,e)=fixture();f.entries.insert(20,Entry{pid:20,uid:0,ruid:0,audit:[20;8],namespace:true,agent:Some(e[0].agent),platform:false});for p in f.lists.borrow_mut().iter_mut(){p.push(20);}assert!(run(&f,&e).is_err());}
#[test]fn proxy_process_inventory_namespace_is_busy_in_every_user_session(){for uid in [501,502,1000,90000]{let(mut f,e)=fixture();f.entries.insert(20,Entry{pid:20,uid,ruid:uid,audit:[20;8],namespace:true,agent:None,platform:false});for p in f.lists.borrow_mut().iter_mut(){p.push(20);}assert!(run(&f,&e).is_err());}}
#[test]fn proxy_process_inventory_service_uid_is_busy_even_for_other_unsigned_code(){let(mut f,e)=fixture();f.entries.insert(20,Entry{pid:20,uid:1000,ruid:1000,audit:[20;8],namespace:false,agent:None,platform:false});for p in f.lists.borrow_mut().iter_mut(){p.push(20);}assert!(run(&f,&e).is_err());}
#[test]fn proxy_process_inventory_real_service_uid_cannot_hide_behind_other_effective_uid(){
    for effective in [0,501,90000]{let(mut f,e)=fixture();f.entries.insert(20,Entry{pid:20,uid:effective,ruid:1000,audit:[20;8],namespace:false,agent:None,platform:false});for p in f.lists.borrow_mut().iter_mut(){p.push(20);}assert!(run(&f,&e).is_err());}
    let(mut f,e)=fixture();f.entries.get_mut(&10).unwrap().ruid=1000;assert!(run(&f,&e).is_err());
}
#[test]fn proxy_process_inventory_duplicate_negative_and_missing_pids_are_refused(){for list in [vec![1,10,10,12],vec![1,10,-1,12],vec![0,10,11,12],vec![1,10,11,99]]{let(f,e)=fixture();f.lists.borrow_mut()[0]=list;assert!(run(&f,&e).is_err());}}
#[test]fn proxy_process_inventory_kernel_pid_zero_is_not_a_user_process(){let(f,e)=fixture();for p in f.lists.borrow_mut().iter_mut(){p.push(0);}assert!(run(&f,&e).is_ok());}
#[test]fn proxy_process_inventory_exact_capacity_and_empty_results_are_refused(){for list in [Vec::new(),vec![0;LIMIT],vec![1,10,11]]{let(f,e)=fixture();f.lists.borrow_mut()[0]=list;assert!(run(&f,&e).is_err());}}
#[test]fn proxy_process_inventory_requires_platform_positive_control(){for mode in 0..3{let(mut f,e)=fixture();let entry=f.entries.get_mut(&1).unwrap();match mode{0=>entry.platform=false,1=>entry.uid=501,_=>entry.namespace=true};assert!(run(&f,&e).is_err());}}
#[test]fn proxy_process_inventory_same_pid_new_kernel_audit_is_not_adopted(){let(f,e)=fixture();f.change.set(true);assert!(run(&f,&e).is_err());}
#[test]fn proxy_process_inventory_stable_pid_list_cannot_hide_an_exclusion_identity_change(){for mode in 0..3{let(mut f,e)=fixture();let entry=f.entries.get_mut(&10).unwrap();match mode{0=>entry.agent=Some([99;32]),1=>entry.uid=501,_=>entry.audit=[99;8]};assert!(run(&f,&e).is_err());}}
#[test]fn proxy_process_inventory_unknown_observation_errors_never_mean_absence(){let(f,e)=fixture();f.fail.set(true);assert!(run(&f,&e).is_err());}
#[test]fn proxy_process_inventory_process_set_drift_is_refused(){let(mut f,e)=fixture();f.entries.insert(20,Entry{pid:20,uid:501,ruid:501,audit:[20;8],namespace:false,agent:None,platform:false});f.lists.borrow_mut()[1].push(20);assert!(run(&f,&e).is_err());}
#[test]fn proxy_process_inventory_original_lease_cannot_be_renewed_by_success(){let(f,e)=fixture();let calls=Cell::new(0);assert!(observe(&f,&e,1000,||{calls.set(calls.get()+1);if calls.get()>=10{Err(refused())}else{Ok(())}}).is_err());assert_eq!(calls.get(),10);}
#[test]fn proxy_process_inventory_no_uid_or_duplicate_exclusion_shortcut(){for mode in 0..4{let(f,mut e)=fixture();match mode{0=>e[0].pid=1,1=>e[1].pid=e[0].pid,2=>e[1].audit=e[0].audit,_=>e[0].agent=[0;32]};assert!(run(&f,&e).is_err());}for uid in [0,u32::MAX]{let(f,e)=fixture();assert!(observe(&f,&e,uid,||Ok(())).is_err());}}
#[test]fn proxy_process_inventory_native_snapshot_shim_discards_all_partial_sysctl_data(){
    use std::process::Command;
    let work=tempfile::tempdir_in(std::env::var_os("TMPDIR").unwrap()).unwrap();let executable=work.path().join("snapshot-test");
    let env=|cmd:&mut Command|{cmd.env_clear().env("PATH","/usr/bin:/bin").env("HOME",std::env::var_os("HOME").unwrap()).env("TMPDIR",work.path());};
    let mut build=Command::new("/usr/bin/cc");env(&mut build);
    let result=build.args(["-std=c11","-Wall","-Wextra","-Werror",concat!(env!("CARGO_MANIFEST_DIR"),"/macos-flow-ipc/tests/process-snapshot.c"),"-o"]).arg(&executable).output().unwrap();
    assert!(result.status.success(),"{}",String::from_utf8_lossy(&result.stderr));
    let mut test=Command::new(&executable);env(&mut test);let result=test.output().unwrap();assert!(result.status.success(),"{}",String::from_utf8_lossy(&result.stderr));assert_eq!(result.stdout,b"PROCESS_SNAPSHOT_PARTIAL_REFUSAL_OK:12\n");
}

#[test]
fn proxy_process_inventory_cold_update_excludes_only_its_two_root_owners() {
    for mode in 0..5 {
        let (mut f, [worker, parent, _]) = fixture();
        let other = f.entries.get_mut(&12).unwrap();
        other.agent = None;
        other.namespace = mode == 1;
        other.uid = if mode == 2 { 502 } else { 501 };
        other.ruid = if mode == 3 { 502 } else { 501 };
        if mode == 4 { f.change.set(true); }
        assert_eq!(retired_after_update(&f, &[worker, parent], 502, || Ok(())).is_ok(), mode == 0);
    }
}
