use super::*;
use std::{cell::{Cell,RefCell},sync::atomic::{AtomicBool,Ordering},time::Duration};
const BOOT:&str="11111111-2222-4333-8444-555555555555";
struct Fixture{cancel:Option<std::sync::Arc<AtomicBool>>,ids:Vec<i32>,mode:u8,ambiguous:bool,address:SocketAddr,process_calls:RefCell<BTreeMap<i32,usize>>,socket_calls:RefCell<BTreeMap<(i32,i32),usize>>,boot_calls:Cell<usize>}
impl Fixture{
    fn new()->Self{Self{cancel:None,ids:vec![42],mode:0,ambiguous:false,address:"127.0.0.1:34567".parse().unwrap(),process_calls:RefCell::new(BTreeMap::new()),socket_calls:RefCell::new(BTreeMap::new()),boot_calls:Cell::new(0)}}
}
impl Reader for Fixture{
    fn boot(&self)->Result<String>{let calls=self.boot_calls.get()+1;self.boot_calls.set(calls);Ok(if self.mode==4&&calls>1{"21111111-2222-4333-8444-555555555555"}else{BOOT}.into())}
    fn pids(&self)->Result<Vec<i32>>{if self.mode==10{return Err("host_unavailable");}Ok(self.ids.clone())}
    fn process(&self,pid:i32)->Result<Process>{
        if self.mode==7{return Err("host_unavailable");}
        let mut map=self.process_calls.borrow_mut();let calls=map.entry(pid).or_default();*calls+=1;
        let mut value=Process{seconds:100,microseconds:pid as u64,identity:[pid as u32,501,501,501,20,20,20,0],path:b"/Applications/Fixture.app/Contents/MacOS/ollama".to_vec()};
        if *calls>1{match self.mode{1=>value.microseconds+=1,2=>value.identity[1]+=1,3=>value.path=b"/usr/bin/other".to_vec(),_=>{}}}Ok(value)
    }
    fn fds(&self,_:i32)->Result<Vec<i32>>{match self.mode{6=>Err("host_unavailable"),8=>Err("saturated"),9=>Ok(vec![-1]),_=>Ok(vec![8,8])}}
    fn socket(&self,pid:i32,fd:i32)->Result<Option<Socket>>{
        let mut calls=self.socket_calls.borrow_mut();let count=calls.entry((pid,fd)).or_default();*count+=1;
        if *count>1{if let Some(stop)=&self.cancel{stop.store(true,Ordering::Release);}}
        let generation=if self.mode==5&&*count>1{2}else if self.mode==11{pid as u64}else{1};
        let address=if self.mode==12&&pid==42{SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(),self.address.port())}else{self.address};
        Ok(Some(Socket{generation,address,ambiguous:self.ambiguous}))
    }
}
fn snapshot()->Snapshot{collector::empty("fixture",1,1_700_000_000)}
fn observe(reader:&impl Reader)->(Snapshot,Vec<Listener>){
    let stop=AtomicBool::new(false);let budget=Budget::new(Duration::from_secs(3),&stop);let mut value=snapshot();let rows=collect_with(&mut value,&mut 0,&budget,reader);(value,rows)
}
fn status(value:&Snapshot)->CoverageStatus{let row=value.coverage.last().unwrap();assert_eq!(row.adapter,"host");assert!(!row.complete);row.status}
#[test]
fn macos_host_discovery_actual_catalogue_recognizes_observed_process_and_custom_listener(){
    let (value,rows)=observe(&Fixture::new());assert_eq!(status(&value),CoverageStatus::Partial);assert_eq!(rows.len(),1);assert_eq!(rows[0].address.port(),34567);
    let owner=rows[0].owner.as_ref().unwrap();assert!(value.entities.iter().any(|e|&e.id==owner&&e.kind==EntityKind::Process));
    assert_eq!(value.facts[0].source,Source::HostProcess);assert_eq!(value.facts[0].fields.len(),1);assert_eq!(value.facts[0].fields[&Field::Executable],["ollama"]);
    assert!(value.relations.iter().any(|r|&r.to==owner&&r.source=="macos-process-table"));
    let catalog=serde_json::from_slice(include_bytes!("../discovery-engine/catalog/factory.json")).unwrap();let result=milvago_discovery_engine::Engine::compile(&catalog).unwrap().evaluate(&value).unwrap();
    assert!(result.identifications.iter().any(|i|i.application_id=="ollama"&&i.state==milvago_discovery_engine::State::Executed));
}
#[test]
fn macos_host_discovery_pid_reuse_exec_and_credential_changes_drop_associations(){
    for mode in [1,2,3]{let mut fixture=Fixture::new();fixture.mode=mode;let (value,rows)=observe(&fixture);assert!(value.facts.is_empty(),"{mode}");assert!(rows.is_empty());}
}
#[test]
fn macos_host_discovery_reused_descriptor_is_not_a_listener_owner(){
    let mut fixture=Fixture::new();fixture.mode=5;let (value,rows)=observe(&fixture);assert_eq!(value.facts.len(),1);assert!(rows.is_empty());
}
#[test]
fn macos_host_discovery_boot_drift_rolls_back_only_new_source_facts(){
    let mut fixture=Fixture::new();fixture.mode=4;let mut value=snapshot();value.entities.push(Entity{id:"existing".into(),display:None,kind:EntityKind::Host});
    let stop=AtomicBool::new(false);let rows=collect_with(&mut value,&mut 0,&Budget::new(Duration::from_secs(2),&stop),&fixture);assert!(rows.is_empty());assert!(value.facts.is_empty());assert_eq!(value.entities.len(),1);assert_eq!(status(&value),CoverageStatus::Unavailable);
}
#[test]
fn macos_host_discovery_shared_socket_never_selects_an_exclusive_process(){
    let mut fixture=Fixture::new();fixture.ids=vec![42,43];let (value,rows)=observe(&fixture);assert_eq!(value.facts.len(),2);assert_eq!(rows.len(),1);assert!(rows[0].owner.is_none());
    let mut one=Fixture::new();one.ambiguous=true;let (_,rows)=observe(&one);assert_eq!(rows.len(),1);assert!(rows[0].owner.is_none());
}
#[test]
fn macos_host_discovery_reuseport_generations_merge_by_effective_probe_destination(){
    for mode in [11,12]{let mut fixture=Fixture::new();fixture.ids=vec![42,43];fixture.mode=mode;let (_,rows)=observe(&fixture);assert_eq!(rows.len(),1);assert_eq!(rows[0].address,"127.0.0.1:34567".parse().unwrap());assert!(rows[0].owner.is_none());}
}
#[test]
fn macos_host_discovery_descriptor_denial_retains_only_observed_process(){
    let mut fixture=Fixture::new();fixture.mode=6;let (value,rows)=observe(&fixture);assert_eq!(value.facts.len(),1);assert!(rows.is_empty());assert_eq!(status(&value),CoverageStatus::Partial);
    fixture.mode=8;let (value,rows)=observe(&fixture);assert_eq!(value.facts.len(),1);assert!(rows.is_empty());assert_eq!(status(&value),CoverageStatus::Saturated);
}
#[test]
fn macos_host_discovery_unavailable_and_invalid_tables_do_not_claim_absence(){
    for mode in [9,10]{let mut fixture=Fixture::new();fixture.mode=mode;let (value,rows)=observe(&fixture);assert!(rows.is_empty());assert!(value.facts.is_empty());assert_eq!(status(&value),CoverageStatus::Unavailable);}
    let mut fixture=Fixture::new();fixture.ids=vec![-1];let(value,rows)=observe(&fixture);assert!(rows.is_empty());assert!(value.facts.is_empty());assert_eq!(status(&value),CoverageStatus::Unavailable);
    fixture.ids=vec![1;PID_LIMIT];let(value,_) =observe(&fixture);assert_eq!(status(&value),CoverageStatus::Saturated);
}
#[test]
fn macos_host_discovery_cancelled_and_expired_parent_publish_no_late_result(){
    let stop=AtomicBool::new(true);let budget=Budget::new(Duration::from_secs(1),&stop);let mut value=snapshot();assert!(collect_with(&mut value,&mut 0,&budget,&Fixture::new()).is_empty());assert_eq!(status(&value),CoverageStatus::Timeout);
    stop.store(false,Ordering::Release);let mut value=snapshot();let budget=Budget::new(Duration::ZERO,&stop);assert!(collect_with(&mut value,&mut 0,&budget,&Fixture::new()).is_empty());assert_eq!(status(&value),CoverageStatus::Timeout);
}
#[test]
fn macos_host_discovery_cursor_persists_through_real_cache_merge_and_encrypted_store(){
    let root=tempfile::tempdir().unwrap();let stop=AtomicBool::new(false);let budget=Budget::new(Duration::from_secs(4),&stop);let mut fixture=Fixture::new();fixture.ids=(1..=270).collect();
    let mut cache=crate::discovery::Cache::default();let mut first=snapshot();collect_with(&mut first,&mut cache.macos_host_cursor,&budget,&fixture);assert_eq!(first.facts.len(),PAGE);assert_eq!(cache.macos_host_cursor,PAGE);
    {let store=crate::Store::open(root.path()).unwrap();let mut state=crate::State::default();state.discovery.settings_revision=7;state.discovery.retain_acquired_cursors(&cache);store.save(&state).unwrap();}
    let mut state=crate::Store::open(root.path()).unwrap().load().unwrap();assert_eq!(state.discovery.settings_revision,7);let mut second=snapshot();collect_with(&mut second,&mut state.discovery.macos_host_cursor,&budget,&fixture);assert_eq!(second.facts.len(),PAGE);
    let first:BTreeSet<_>=first.facts.iter().map(|f|&f.entity_id).collect();assert!(second.facts.iter().all(|f|!first.contains(&f.entity_id)));assert_eq!(state.discovery.macos_host_cursor,2*PAGE);
}
#[test]
fn macos_host_discovery_projection_limits_are_enforced(){
    let mut value=snapshot();value.entities=(0..MAX_ENTITIES).map(|i|Entity{id:format!("existing/{i}"),display:None,kind:EntityKind::Host}).collect();
    let stop=AtomicBool::new(false);assert!(collect_with(&mut value,&mut 0,&Budget::new(Duration::from_secs(2),&stop),&Fixture::new()).is_empty());assert_eq!(status(&value),CoverageStatus::Saturated);assert_eq!(value.entities.len(),MAX_ENTITIES);
}
#[test]
fn macos_host_discovery_malformed_process_metadata_is_not_projected(){
    let base=Fixture::new().process(42).unwrap();
    for path in [b"relative".as_slice(),b"/tmp/\x89PNG",b"/tmp/image\0text",b"/tmp/",b"/tmp/.."]{let mut value=base.clone();value.path=path.to_vec();assert!(executable(42,&value).is_err());}
    let mut value=base.clone();value.microseconds=1_000_000;assert!(executable(42,&value).is_err());value=base.clone();value.identity[0]=43;assert!(executable(42,&value).is_err());
}
#[test]
fn macos_host_discovery_socket_addresses_preserve_network_order_and_scoped_ipv6(){
    let mut v4=[0;16];v4[..4].copy_from_slice(&[127,0,0,1]);assert_eq!(socket_address(4,34567,0,v4).unwrap(),"127.0.0.1:34567".parse().unwrap());assert!(socket_address(4,65536,0,v4).is_err());assert!(socket_address(4,1,7,v4).is_err());
    let v6:Ipv6Addr="fe80::1".parse().unwrap();let address=socket_address(6,12345,7,v6.octets()).unwrap();assert_eq!(address,"[fe80::1%7]:12345".parse().unwrap());assert!(socket_address(6,12345,0,v6.octets()).is_err());assert!(socket_address(6,1,7,Ipv6Addr::LOCALHOST.octets()).is_err());
}
#[test]
#[cfg(target_os="linux")]
fn macos_host_discovery_native_c_rejects_partial_tables_and_reused_kernel_samples(){
    let root=tempfile::tempdir().unwrap();let binary=root.path().join("native-fixture");let sources=std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("macos-flow-ipc/native");
    let compiler=std::process::Command::new("/usr/bin/cc").args(["-std=c11","-D_DEFAULT_SOURCE","-Wall","-Wextra","-Werror","-fsanitize=undefined"])
        .arg(sources.join("discovery-tests.c")).arg("-o").arg(&binary).env_clear().env("PATH","/usr/bin:/bin").current_dir(root.path()).output().unwrap();
    assert!(compiler.status.success(),"{}",String::from_utf8_lossy(&compiler.stderr));
    let output=std::process::Command::new(binary).env_clear().env("PATH","/usr/bin:/bin").current_dir(root.path()).output().unwrap();assert!(output.status.success(),"{}",String::from_utf8_lossy(&output.stderr));assert_eq!(output.stdout,b"MACOS_HOST_NATIVE_FIXTURE_OK\n");
}

#[test]
fn macos_host_discovery_real_listener_target_handoff_preserves_ipv6_scope(){
    let address:SocketAddr="[fe80::1%7]:34567".parse().unwrap();
    let target=crate::discovery::host_target(Listener{address,owner:Some("fixture-owner".into())});
    assert_eq!(target.address,address);assert_eq!(target.origin.as_deref(),Some("fixture-owner"));assert!(!target.published);
    let wildcard:SocketAddr="[::]:34567".parse().unwrap();let target=crate::discovery::host_target(Listener{address:wildcard,owner:None});assert_eq!(target.address,"[::1]:34567".parse().unwrap());
}

#[test]
fn macos_host_discovery_cancel_during_socket_recheck_never_publishes_late_listener(){
    let stop=std::sync::Arc::new(AtomicBool::new(false));let mut fixture=Fixture::new();fixture.cancel=Some(stop.clone());let mut value=snapshot();
    let rows=collect_with(&mut value,&mut 0,&Budget::new(Duration::from_secs(2),&stop),&fixture);assert!(rows.is_empty());assert_eq!(status(&value),CoverageStatus::Timeout);
}
