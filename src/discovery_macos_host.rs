//! Process/socket observations under signed host discovery consent.
//! Basenames and sampled listener associations never establish vendor/code identity.
use milvago_discovery_collector::{self as collector,Budget,host::Listener};
use milvago_discovery_engine::{CoverageStatus,Entity,EntityKind,Field,Relation,RelationKind,Snapshot,Source,MAX_ENTITIES,MAX_FACTS};
use std::{collections::{BTreeMap,BTreeSet},net::{IpAddr,Ipv4Addr,Ipv6Addr,SocketAddr,SocketAddrV6}};
const PID_LIMIT:usize=16384;
const FD_LIMIT:usize=4097;
const PAGE:usize=128;
const LISTENER_LIMIT:usize=2048;
type Result<T>=std::result::Result<T,&'static str>;

#[derive(Clone,Debug,PartialEq,Eq)]
struct Process{seconds:u64,microseconds:u64,identity:[u32;8],path:Vec<u8>}
impl Drop for Process{fn drop(&mut self){zeroize::Zeroize::zeroize(&mut self.path);}}
#[derive(Clone,Debug,PartialEq,Eq)]
struct Socket{generation:u64,address:SocketAddr,ambiguous:bool}
trait Reader{
    fn boot(&self)->Result<String>;
    fn pids(&self)->Result<Vec<i32>>;
    fn process(&self,pid:i32)->Result<Process>;
    fn fds(&self,pid:i32)->Result<Vec<i32>>;
    fn socket(&self,pid:i32,fd:i32)->Result<Option<Socket>>;
}
fn executable(pid:i32,value:&Process)->Result<String>{
    if pid<=0||value.identity[0]!=pid as u32||value.identity[7]!=0||value.seconds==0||value.microseconds>=1_000_000
        ||value.identity[1..7].contains(&u32::MAX)||value.path.len()>4095||value.path.first()!=Some(&b'/'){return Err("invalid_process");}
    let path=std::str::from_utf8(&value.path).map_err(|_|"invalid_process")?;
    if path.chars().any(char::is_control){return Err("invalid_process");}
    let name=collector::host::executable_name(path);
    if name.is_empty()||name.len()>160||matches!(name.as_str(),"."|".."){return Err("invalid_process");}Ok(name)
}
fn boot(value:String)->Result<String>{
    let parsed=uuid::Uuid::parse_str(&value).map_err(|_|"boot_unavailable")?;
    if parsed.is_nil()||parsed.to_string()!=value{return Err("boot_unavailable");}Ok(value)
}
fn still_current(reader:&impl Reader,pid:i32,original:&Process,budget:&Budget<'_>)->bool{
    budget.check().is_ok()&&reader.process(pid).is_ok_and(|now|now==*original)&&budget.check().is_ok()
}
fn scan(snapshot:&mut Snapshot,cursor:&mut usize,budget:&Budget<'_>,reader:&impl Reader,listeners:&mut BTreeMap<(u64,SocketAddr),Option<String>>)->Result<()>{
    budget.check()?;let initial_boot=boot(reader.boot()?)?;
    let mut pids=reader.pids()?;budget.check()?;
    if pids.len()>=PID_LIMIT{return Err("saturated");}if pids.iter().any(|pid|*pid<0){return Err("invalid_process_table");}
    pids.retain(|pid|*pid>0);pids.sort_unstable();pids.dedup();if pids.is_empty(){return Err("host_unavailable");}
    let host=collector::identity("host",&[&snapshot.scope]);
    if !snapshot.entities.iter().any(|entity|entity.id==host){
        if snapshot.entities.len()>=MAX_ENTITIES{return Err("saturated");}
        snapshot.entities.push(Entity{id:host.clone(),display:None,kind:EntityKind::Host});
    }
    let mut fields=collector::FieldBudget::new(snapshot);let start=*cursor%pids.len();
    for step in 0..PAGE.min(pids.len()){
        budget.check()?;let index=(start+step)%pids.len();*cursor=(index+1)%pids.len();let pid=pids[index];
        let Ok(first)=reader.process(pid)else{continue;};let Ok(name)=executable(pid,&first)else{continue;};budget.check()?;
        let fds=reader.fds(pid);let saturated_fds=matches!(&fds,Err("saturated"));
        let mut found=Vec::new();
        if let Ok(fds)=fds{
            if fds.len()>=FD_LIMIT{return Err("saturated");}
            let mut seen=BTreeSet::new();
            for fd in fds{
                budget.check()?;if fd<0{return Err("invalid_descriptor_table");}if !seen.insert(fd){continue;}
                if let Ok(Some(socket))=reader.socket(pid,fd){
                    if socket.generation!=0&&socket.address.port()!=0{found.push((fd,socket));}
                    if found.len()>LISTENER_LIMIT{return Err("saturated");}
                }
            }
        }
        if !still_current(reader,pid,&first,budget){continue;}
        if reader.boot().ok().as_deref()!=Some(initial_boot.as_str()){return Err("boot_changed");}budget.check()?;
        if snapshot.entities.len()>=MAX_ENTITIES||snapshot.relations.len()>=MAX_FACTS{return Err("saturated");}
        let entity=collector::identity("process",&[&initial_boot,&pid.to_string(),&first.seconds.to_string(),&first.microseconds.to_string()]);
        // A process can already be present from another authorized source.
        if !snapshot.entities.iter().any(|row|row.id==entity){snapshot.entities.push(Entity{id:entity.clone(),display:None,kind:EntityKind::Process});}
        if !fields.insert(snapshot,&entity,Source::HostProcess,BTreeMap::from([(Field::Executable,vec![name])])){return Err("saturated");}
        snapshot.relations.push(Relation{from:host.clone(),to:entity.clone(),kind:RelationKind::Contains,source:"macos-process-table".into()});
        for (fd,socket) in found{
            budget.check()?;
            if reader.socket(pid,fd).ok().flatten().as_ref()!=Some(&socket)||!still_current(reader,pid,&first,budget){continue;}
            budget.check()?;
            let key=(socket.generation,socket.address);
            if listeners.len()>=LISTENER_LIMIT&&!listeners.contains_key(&key){return Err("saturated");}
            let association=if socket.ambiguous{None}else{Some(entity.clone())};
            listeners.entry(key).and_modify(|owner|{if owner!=&association{*owner=None;}}).or_insert(association);
        }
        if saturated_fds{return Err("saturated");}
    }
    if reader.boot().ok().as_deref()!=Some(initial_boot.as_str()){return Err("boot_changed");}budget.check()
}
fn collect_with(snapshot:&mut Snapshot,cursor:&mut usize,budget:&Budget<'_>,reader:&impl Reader)->Vec<Listener>{
    let original=(snapshot.entities.len(),snapshot.facts.len(),snapshot.relations.len());let mut listeners=BTreeMap::new();
    let status=match scan(snapshot,cursor,budget,reader,&mut listeners){
        Ok(())=>CoverageStatus::Partial,Err("timeout"|"cancelled")=>CoverageStatus::Timeout,Err("saturated")=>CoverageStatus::Saturated,
        Err("boot_changed")=>{snapshot.entities.truncate(original.0);for fact in &mut snapshot.facts[original.1..]{for value in fact.fields.values_mut().flatten(){zeroize::Zeroize::zeroize(value);}}snapshot.facts.truncate(original.1);snapshot.relations.truncate(original.2);listeners.clear();CoverageStatus::Unavailable},
        Err(_)=>CoverageStatus::Unavailable,
    };
    collector::coverage(snapshot,"host",status,false);
    // Even a shared socket generation never becomes exclusive process custody.
    let mut destinations:BTreeMap<SocketAddr,Option<String>>=BTreeMap::new();
    for ((_,address),owner) in listeners{
        let target=crate::discovery::host_target(Listener{address,owner});
        destinations.entry(target.address).and_modify(|existing|{if existing!=&target.origin{*existing=None;}}).or_insert(target.origin);
    }
    destinations.into_iter().map(|(address,owner)|Listener{address,owner}).collect()
}

#[cfg(all(target_os="macos",feature="portable-proxy"))]
struct Native;
#[cfg(all(target_os="macos",feature="portable-proxy"))]
impl Reader for Native{
    fn boot(&self)->Result<String>{
        let mut bytes=[0u8;37];let mut count=bytes.len();
        if unsafe{libc::sysctlbyname(c"kern.bootsessionuuid".as_ptr(),bytes.as_mut_ptr().cast(),&mut count,std::ptr::null_mut(),0)}!=0||count!=37||bytes[36]!=0{return Err("boot_unavailable");}
        let value=std::str::from_utf8(&bytes[..36]).map_err(|_|"boot_unavailable")?;Ok(value.to_ascii_lowercase())
    }
    fn pids(&self)->Result<Vec<i32>>{milvago_macos_flow_ipc::discovery::pids().map_err(native_error)}
    fn process(&self,pid:i32)->Result<Process>{
        let value=milvago_macos_flow_ipc::discovery::process(pid).map_err(native_error)?;
        Ok(Process{seconds:value.seconds,microseconds:value.microseconds,identity:value.identity,path:value.path})
    }
    fn fds(&self,pid:i32)->Result<Vec<i32>>{milvago_macos_flow_ipc::discovery::fds(pid).map_err(native_error)}
    fn socket(&self,pid:i32,fd:i32)->Result<Option<Socket>>{
        let Some(value)=milvago_macos_flow_ipc::discovery::socket(pid,fd).map_err(native_error)?else{return Ok(None);};
        if value.generation==0||value.ambiguous>1{return Err("invalid_socket");}
        let address=socket_address(value.family,value.port,value.scope,value.address)?;
        Ok(Some(Socket{generation:value.generation,address,ambiguous:value.ambiguous!=0}))
    }
}
fn socket_address(family:u32,port:u32,scope:u32,address:[u8;16])->Result<SocketAddr>{
    let port=u16::try_from(port).map_err(|_|"invalid_socket")?;if port==0{return Err("invalid_socket");}
    match family{
        4 if scope==0&&address[4..].iter().all(|b|*b==0)=>Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(<[u8;4]>::try_from(&address[..4]).unwrap())),port)),
        6=>{let ip=Ipv6Addr::from(address);if ip.is_unicast_link_local()!=(scope!=0){return Err("invalid_socket_scope");}Ok(SocketAddr::V6(SocketAddrV6::new(ip,port,0,scope)))},
        _=>Err("invalid_socket"),
    }
}
#[cfg(all(target_os="macos",feature="portable-proxy"))]
fn native_error(error:milvago_macos_flow_ipc::discovery::ReadError)->&'static str{
    match error{milvago_macos_flow_ipc::discovery::ReadError::Saturated=>"saturated",_=>"host_unavailable"}
}
#[cfg(target_os="macos")]
pub(crate) fn collect(snapshot:&mut Snapshot,cursor:&mut usize,budget:&Budget<'_>)->Vec<Listener>{
    #[cfg(feature="portable-proxy")] {collect_with(snapshot,cursor,budget,&Native)}
    #[cfg(not(feature="portable-proxy"))] {let _=(cursor,budget);collector::coverage(snapshot,"host",CoverageStatus::Unavailable,false);vec![]}
}
#[cfg(test)]
#[path="discovery_macos_host_tests.rs"]
mod tests;
