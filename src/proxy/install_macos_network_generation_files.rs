//! Immutable publication generations and a transactionally selected Root head.
//! These filesystem records are observations, never an installation permit.
use super::*;
use crate::proxy::{lifecycle_service::Pins,service_launchd::Node};
use serde::{Deserialize,Serialize};
#[path="install_macos_generation_selection.rs"]
mod selection;
use selection::HeadSelection;
#[path="install_macos_network_generation_history.rs"]
mod history;
pub(in crate::proxy::policy::installation) use history::{VerifiedSelection,RetiringSelection};
#[path="install_macos_generation_publisher.rs"]
mod publisher;
pub(in crate::proxy::policy::installation) use publisher::{publish_successor,publish_release_successor,resume_selected,PreparedGeneration,PendingPublication,PendingHead};
pub(in crate::proxy::policy::installation) const STORE:&str="network-generations";
const STORE_RECORD:&str="network-generations.store.json";
pub(in crate::proxy::policy::installation) const CURRENT:&str="network-generation.current.json";
pub(in crate::proxy::policy::installation) const CURRENT_STAGE:&str=".network-generation.current.pending";
pub(in crate::proxy::policy::installation) const REQUEST:&str="network-generation.pending.json";
pub(in crate::proxy::policy::installation) const INTENT:&str="generation.intent.json";
pub(in crate::proxy::policy::installation) const PREPARED:&str="generation.prepared.json";
pub(in crate::proxy::policy::installation) const PUBLISHED:&str="generation.published.json";
const LIMIT:usize=16384;
pub(in crate::proxy::policy::installation) fn namespace_present(root:&RootDirectory)->Result<bool>{
    root.check()?;
    for name in [STORE,STORE_RECORD,CURRENT,CURRENT_STAGE,REQUEST]{if root.has_entry(name)?{return Ok(true);}}
    Ok(false)
}

#[derive(Clone,Copy,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub(in crate::proxy::policy::installation) struct Reference{pub id:uuid::Uuid,pub sequence:u64,pub directory:Node,pub published:[u8;32]}
impl Reference{
    fn validate(&self)->Result<()>{
        if !valid_uuid(self.id)||!(1..=256).contains(&self.sequence)||!self.directory.is_valid()||!digest(self.published){return Err(refused());}Ok(())
    }
}
#[derive(Clone,Serialize,Deserialize)]
#[serde(tag="kind",rename_all="snake_case",deny_unknown_fields)]
pub(in crate::proxy::policy::installation) enum Predecessor{
    Legacy{origin:[u8;32],freeze:[u8;32],observed:[u8;32]},
    Generation{reference:Reference,head:[u8;32],freeze:[u8;32],observed:[u8;32]},
}
#[derive(Clone,Serialize,Deserialize)]
#[serde(tag="kind",rename_all="snake_case",deny_unknown_fields)]
pub(in crate::proxy::policy::installation) enum QuotaPlan{
    Existing{source:network_quota::Descriptor},
    Initialize{initialization:discovery_quota::Initialization,legacy:[u8;32],freeze:[u8;32]},
}
// History data only. Publishing this edge additionally requires a retained
// signed predecessor/current binding and the current service observation.
#[derive(Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::proxy::policy::installation) struct ReleaseEdge{
    pub operation:uuid::Uuid,pub previous:network_job::Context,pub pins:Pins,pub lineage:[u8;32],
}
#[derive(Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::proxy::policy::installation) struct Plan{
    pub id:uuid::Uuid,pub sequence:u64,pub context:network_job::Context,pub pins:Pins,
    pub predecessor:Predecessor,pub quota:QuotaPlan,
    #[serde(default,skip_serializing_if="Option::is_none")]
    pub release:Option<ReleaseEdge>,
}
impl Plan{
    pub(in crate::proxy::policy::installation) fn validate(&self)->Result<()>{
        self.pins.validate()?;
        if !valid_uuid(self.id)||!(1..=256).contains(&self.sequence)||self.pins.edition!=crate::extension_update::EDITION||self.context.installation!=self.pins.context
            ||self.context.job!=crate::proxy::service_jobs::CoordinatorJob::new(&self.pins)?.commitment(){return Err(refused());}
        if [&self.context.installation,&self.context.release,&self.context.preparation,&self.context.job,&self.context.publication[0],&self.context.publication[1]].iter().any(|v|!digest(**v))
            ||!self.context.directory.is_valid(){return Err(refused());}
        if let Some(edge)=&self.release{
            edge.pins.validate()?;
            if !valid_uuid(edge.operation)||!digest(edge.lineage)||edge.pins.edition!=self.pins.edition
                ||edge.previous.installation!=edge.pins.context||edge.previous.directory!=self.context.directory
                ||edge.previous.release==self.context.release
                ||[&edge.previous.installation,&edge.previous.release,&edge.previous.preparation,&edge.previous.job,&edge.previous.publication[0],&edge.previous.publication[1]].iter().any(|v|!digest(**v))
                ||!edge.previous.directory.is_valid()
                ||![crate::proxy::service_jobs::CoordinatorJob::new(&edge.pins)?.commitment(),crate::proxy::service_jobs::CoordinatorJob::legacy(&edge.pins)?.commitment()].contains(&edge.previous.job){return Err(refused());}
        }
        match &self.quota{
            QuotaPlan::Existing{source}=>source.validate()?,
            QuotaPlan::Initialize{initialization,legacy,freeze}=>{
                if initialization.id()!=self.id||!digest(*legacy)||!digest(*freeze){return Err(refused());}
                match &self.predecessor{Predecessor::Legacy{origin,freeze:original,..}if origin==legacy&&original==freeze=>{},_=>return Err(refused())}
            },
        }
        match &self.predecessor{
            Predecessor::Legacy{origin,freeze,observed}=>if self.sequence!=1||![origin,freeze,observed].into_iter().all(|v|digest(*v)){return Err(refused());},
            Predecessor::Generation{reference,head,freeze,observed}=>{
                reference.validate()?;
                if reference.id==self.id||reference.sequence.checked_add(1)!=Some(self.sequence)||![head,freeze,observed].into_iter().all(|v|digest(*v)){return Err(refused());}
            },
        }Ok(())
    }
    pub(in crate::proxy::policy::installation) fn predecessor_scope(&self)->(&network_job::Context,&Pins){
        match &self.release{Some(edge)=>(&edge.previous,&edge.pins),None=>(&self.context,&self.pins)}
    }
    fn matches_quota(&self,quota:&network_quota::QuotaOrigin)->Result<bool>{
        match &self.quota{
            QuotaPlan::Existing{source}=>Ok(serde_json::to_vec(source)?==serde_json::to_vec(&quota.descriptor())?),
            QuotaPlan::Initialize{initialization,legacy,freeze}=>quota.matches_initialization(initialization,*legacy,*freeze,self.context.installation),
        }
    }
    pub(in crate::proxy::policy::installation) fn open_quota(&self,root:&RootDirectory)->Result<network_quota::QuotaOrigin>{
        match &self.quota{
            QuotaPlan::Existing{source}=>network_quota::QuotaOrigin::open(root,source.clone()),
            QuotaPlan::Initialize{initialization,legacy,freeze}=>network_quota::QuotaOrigin::initialized(root,initialization.clone(),*legacy,*freeze,self.context.installation),
        }
    }
}
#[derive(Serialize,Deserialize)]#[serde(deny_unknown_fields)]
struct StoreRecord{schema:u32,parent:Node,directory:Node}
#[derive(Serialize,Deserialize)]#[serde(deny_unknown_fields)]
struct Request{schema:u32,store:Node,plan:Plan}
#[derive(Serialize,Deserialize)]#[serde(deny_unknown_fields)]
struct Intent{schema:u32,request:[u8;32],directory:Node,plan:Plan}
#[derive(Clone,Copy,Serialize,Deserialize,PartialEq,Eq)]#[serde(deny_unknown_fields)]
pub(in crate::proxy::policy::installation) struct FileWitness{pub node:Node,pub modified:[i64;2],pub bytes:[u8;32]}
impl FileWitness{
    pub(in crate::proxy::policy::installation) fn of(record:&Record)->Self{Self{node:record.persistent,modified:[record.metadata.mtime(),record.metadata.mtime_nsec()],bytes:crate::proxy::policy::digest(b"milvago.macos.coordinator-generation.file.v1",&[record.bytes()])}}
}
#[derive(Serialize,Deserialize)]#[serde(deny_unknown_fields)]
struct Prepared{schema:u32,intent:[u8;32],file:FileWitness,quota:[u8;32]}
#[derive(Serialize,Deserialize)]#[serde(deny_unknown_fields)]
struct Published{schema:u32,intent:[u8;32],prepared:[u8;32],quota:[u8;32]}
#[derive(Serialize,Deserialize)]#[serde(deny_unknown_fields)]
struct Head{schema:u32,store:Node,generation:Reference,request:[u8;32]}
fn valid_uuid(id:uuid::Uuid)->bool{!id.is_nil()&&id!=uuid::Uuid::max()}
fn digest(value:[u8;32])->bool{value!=[0;32]&&value!=[u8::MAX;32]}
pub(in crate::proxy::policy::installation) fn record_snapshot(record:&Record)->Result<[u8;32]>{
    let m=&record.metadata;
    Ok(crate::proxy::policy::digest(b"milvago.macos.generation-record-snapshot.v1",&[&serde_json::to_vec(&(
        record.witness(),m.mode(),m.uid(),m.gid(),m.nlink(),m.len(),m.mtime(),m.mtime_nsec(),m.ctime(),m.ctime_nsec()))?]))
}
pub(in crate::proxy::policy::installation) fn directory_snapshot(directory:&RootDirectory)->Result<[u8;32]>{
    directory.check()?;let m=directory.file.metadata()?;
    Ok(crate::proxy::policy::digest(b"milvago.macos.generation-directory-snapshot.v1",&[&serde_json::to_vec(&(
        Node::of_file(&directory.file)?,m.mode(),m.uid(),m.gid(),m.nlink(),m.mtime(),m.mtime_nsec(),m.ctime(),m.ctime_nsec()))?]))
}
fn canonical<T:serde::de::DeserializeOwned+Serialize>(record:&Record)->Result<T>{
    let value:T=serde_json::from_slice(record.bytes())?;if serde_json::to_vec(&value)?!=record.bytes(){return Err(refused());}Ok(value)
}
fn child_name(name: &str) -> Result<()> {
    if matches!(name, STORE | super::release_retirement_archive::HISTORY | super::release_retirement_archive::TRANSACTIONS
        | super::release_metadata_history::STORE | super::release_code_history::STORE | super::release_layout_history::STORE) { return Ok(()); }
    if let Some(key) = name.strip_prefix("start-repair-") {
        if key.len() == 48 && key.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) { return Ok(()); }
        return Err(refused());
    }
    let id = uuid::Uuid::parse_str(name)?;
    if !valid_uuid(id) || id.to_string() != name { return Err(refused()); }
    Ok(())
}
pub(super) fn child(parent:&RootDirectory,name:&str)->Result<RootDirectory>{
    parent.check()?;if !parent.private{return Err(refused());}
    child_name(name)?;
    let c=std::ffi::CString::new(name)?;
    let fd=unsafe{libc::openat(parent.file.as_raw_fd(),c.as_ptr(),libc::O_RDONLY|libc::O_DIRECTORY|libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC)};
    if fd<0{return Err(std::io::Error::last_os_error().into());}
    let file=unsafe{File::from_raw_fd(fd)};tls::named(parent,name,&file,0,0,0o700)?;
    let path=parent.path.join(name);
    #[cfg(all(test,not(target_os="macos")))]
    let value=parent.fixture_child(&path,true)?;
    #[cfg(target_os="macos")]
    let value=RootDirectory::open(&path,true)?;
    #[cfg(not(any(target_os="macos",all(test,not(target_os="macos")))))]
    return Err(refused());
    #[cfg(any(target_os="macos",test))]
    {let same={let a=file.metadata()?;let b=value.file.metadata()?;(a.dev(),a.ino())==(b.dev(),b.ino())};close(file)?;if !same{return Err(refused());}Ok(value)}
}
pub(super) fn create_child(parent:&RootDirectory,name:&str,lease:&impl Fn()->Result<()>,pure:&impl Fn()->Result<()>)->Result<RootDirectory>{
    child_name(name)?;
    parent.check()?;if !parent.private{return Err(refused());}let c=std::ffi::CString::new(name)?;lease()?;pure()?;
    if unsafe{libc::mkdirat(parent.file.as_raw_fd(),c.as_ptr(),0o700)}!=0{return Err(std::io::Error::last_os_error().into());}
    let raw=unsafe{libc::openat(parent.file.as_raw_fd(),c.as_ptr(),libc::O_RDONLY|libc::O_DIRECTORY|libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC)};
    if raw<0{return Err(std::io::Error::last_os_error().into());}
    let fresh=unsafe{File::from_raw_fd(raw)};let before=protected_unix::acl_metadata(&fresh)?;
    if !before.is_dir()||before.uid()!=0||before.mode()&0o7777!=0o700{return Err(refused());}
    directories::fresh_group_leased(&fresh,&||{lease()?;pure()})?;
    let value=child(parent,name)?;
    if {let m=value.file.metadata()?;(m.dev(),m.ino())}!=(before.dev(),before.ino()){return Err(refused());}close(fresh)?;
    value.check()?;sync(&value.file)?;sync(&parent.file)?;lease()?;value.check()?;pure()?;Ok(value)
}
pub(in crate::proxy::policy::installation) struct Store{directory:RootDirectory,record:Record}
impl Store{
    pub(in crate::proxy::policy::installation) fn open(root:&RootDirectory)->Result<Self>{
        let directory=child(root,STORE)?;let record=root.record_exact(STORE_RECORD,4096,0o600)?;
        let value=Self{directory,record};value.check(root)?;Ok(value)
    }
    pub(in crate::proxy::policy::installation) fn create(root:&RootDirectory,lease:&impl Fn()->Result<()>,pure:&impl Fn()->Result<()>)->Result<Self>{
        root.check()?;lease()?;
        if root.has_entry(STORE)?||root.has_entry(STORE_RECORD)?{return Err(refused());}
        let directory=create_child(root,STORE,lease,pure)?;
        let data=StoreRecord{schema:1,parent:Node::of_file(&root.file)?,directory:Node::of_file(&directory.file)?};
        let record=root.create_leased(STORE_RECORD,&serde_json::to_vec(&data)?,0o600,&||{lease()?;pure()})?;
        let value=Self{directory,record};value.check(root)?;lease()?;value.check(root)?;pure()?;Ok(value)
    }
    pub(in crate::proxy::policy::installation) fn check(&self,root:&RootDirectory)->Result<()>{
        root.check()?;self.directory.check()?;self.record.check_bytes(root)?;
        let data:StoreRecord=canonical(&self.record)?;
        if data.schema!=1||data.parent!=Node::of_file(&root.file)?||data.directory!=Node::of_file(&self.directory.file)?{return Err(refused());}
        tls::named(root,STORE,&self.directory.file,0,0,0o700)
    }
    pub(in crate::proxy::policy::installation) fn node(&self)->Result<Node>{Ok(Node::of_file(&self.directory.file)?)}
    pub(in crate::proxy::policy::installation) fn close(self)->Result<()>{self.record.close().and(self.directory.close())}
}
/// A durable request can precede the directory or survive the mkdir of its
/// empty private directory. Retain that exact inode across the decision check.
pub(in crate::proxy::policy::installation) struct GenerationRequest {
    store: Store,
    request: Record,
    empty: Option<(RootDirectory, [u8; 32])>,
}
impl GenerationRequest {
    pub(in crate::proxy::policy::installation) fn before_intent(root: &RootDirectory, plan: &Plan) -> Result<Option<Self>> {
        if !root.has_entry(REQUEST)? || root.has_entry(CURRENT_STAGE)? { return Ok(None); }
        let store = Store::open(root)?;
        let name = plan.id.to_string();
        let empty = if store.directory.has_entry(&name)? {
            let dir = child(&store.directory, &name)?;
            if dir.has_entry(INTENT)? {
                dir.close()?;
                store.close()?;
                return Ok(None);
            }
            let snapshot = directory_snapshot(&dir)?;
            Some((dir, snapshot))
        } else {
            None
        };
        let value = Self { store, request: root.record_exact(REQUEST, LIMIT, 0o600)?, empty };
        value.check(root, plan)?;
        Ok(Some(value))
    }
    pub(in crate::proxy::policy::installation) fn check(&self, root: &RootDirectory, plan: &Plan) -> Result<()> {
        self.store.check(root)?;
        self.request.check_bytes(root)?;
        let expected = Request { schema: 1, store: self.store.node()?, plan: plan.clone() };
        if self.request.bytes() != serde_json::to_vec(&expected)? || root.has_entry(CURRENT_STAGE)? {
            return Err(refused());
        }
        let name = plan.id.to_string();
        if let Some((dir, snapshot)) = &self.empty {
            tls::named(&self.store.directory, &name, &dir.file, 0, 0, 0o700)?;
            if dir.file.metadata()?.dev() != self.store.directory.file.metadata()?.dev()
                || directory_snapshot(dir)? != *snapshot { return Err(refused()); }
            return service_layout::inventory(&dir.file, &[]);
        }
        if self.store.directory.has_entry(&name)? { return Err(refused()); }
        Ok(())
    }
    pub(in crate::proxy::policy::installation) fn close(self) -> Result<()> {
        self.empty.map(|(dir, _)| dir.close()).transpose().map(|_| ())
            .and(self.request.close()).and(self.store.close())
    }
}

pub(in crate::proxy::policy::installation) struct Staging{store:Store,directory:RootDirectory,request:Record,intent:Record,plan:Plan,request_archived:bool}
impl Staging{
    pub(in crate::proxy::policy::installation) fn begin(root:&RootDirectory,store:Store,plan:Plan,lease:&impl Fn()->Result<()>,pure:&impl Fn()->Result<()>)->Result<Self>{
        plan.validate()?;store.check(root)?;lease()?;
        if root.has_entry(REQUEST)?||root.has_entry(CURRENT_STAGE)?{return Err(refused());}
        let request=root.create_leased(REQUEST,&serde_json::to_vec(&Request{schema:1,store:store.node()?,plan:plan.clone()})?,0o600,&||{lease()?;pure()})?;
        #[cfg(test)] fault(Fault::GenerationRequested)?;
        Self::begin_requested(root,GenerationRequest { store, request, empty: None },plan,lease,pure)
    }
    fn begin_requested(root:&RootDirectory, held:GenerationRequest, plan:Plan, lease:&impl Fn()->Result<()>,pure:&impl Fn()->Result<()>)->Result<Self>{
        held.check(root,&plan)?;
        held.request.durable(root)?;
        lease()?;
        held.check(root,&plan)?;
        let GenerationRequest { store, request, empty } = held;
        let name = plan.id.to_string();
        let original = || { lease()?; store.check(root)?; request.check_bytes(root)?; pure() };
        let directory = match empty {
            Some((dir, _)) => {
                sync(&dir.file)?;
                sync(&store.directory.file)?;
                dir
            }
            None => create_child(&store.directory, &name, &original, pure)?,
        };
        #[cfg(test)] fault(Fault::GenerationDirectoryCreated)?;
        let check = || {
            original()?;
            directory.check()?;
            tls::named(&store.directory, &name, &directory.file, 0, 0, 0o700)?;
            if directory.has_entry(INTENT)? {
                service_layout::inventory(&directory.file, &[INTENT])?;
            } else {
                service_layout::inventory(&directory.file, &[])?;
            }
            pure()
        };
        check()?;
        let data=Intent{schema:1,request:request.witness(),directory:Node::of_file(&directory.file)?,plan:plan.clone()};
        let intent=directory.create_leased(INTENT,&serde_json::to_vec(&data)?,0o600,&check)?;
        let value=Self{store,directory,request,intent,plan,request_archived:false};value.check(root)?;pure()?;Ok(value)
    }
    pub(in crate::proxy::policy::installation) fn reopen(root:&RootDirectory)->Result<Self>{
        let store=Store::open(root)?;
        let staged=if root.has_entry(CURRENT_STAGE)?{Some(root.record_exact(CURRENT_STAGE,LIMIT,0o600)?)}else{None};
        let header=staged.as_ref().map(canonical::<Head>).transpose()?;
        let request_archived=!root.has_entry(REQUEST)?;
        let request=if request_archived{
            let head=header.as_ref().ok_or_else(refused)?;head.generation.validate()?;
            let directory=child(&store.directory,&head.generation.id.to_string())?;
            let record=directory.record_exact(REQUEST,LIMIT,0o600)?;directory.close()?;record
        }else{root.record_exact(REQUEST,LIMIT,0o600)?};
        let data:Request=canonical(&request)?;
        if data.schema!=1||data.store!=store.node()?{return Err(refused());}data.plan.validate()?;
        let directory=child(&store.directory,&data.plan.id.to_string())?;let intent=directory.record_exact(INTENT,LIMIT,0o600)?;
        if let Some(head)=header{
            if head.schema!=1||head.store!=store.node()?||head.generation.id!=data.plan.id||head.generation.sequence!=data.plan.sequence
                ||head.generation.directory!=Node::of_file(&directory.file)?||head.request!=request.witness(){return Err(refused());}
        }
        let value=Self{store,directory,request,intent,plan:data.plan,request_archived};value.check(root)?;
        if let Some(record)=staged{record.check_bytes(root)?;record.close()?;}Ok(value)
    }
    pub(in crate::proxy::policy::installation) fn check(&self,root:&RootDirectory)->Result<()>{
        self.store.check(root)?;self.directory.check()?;
        self.request.check_bytes(if self.request_archived{&self.directory}else{root})?;
        self.intent.check_bytes(&self.directory)?;self.plan.validate()?;
        let request:Request=canonical(&self.request)?;let intent:Intent=canonical(&self.intent)?;
        if request.schema!=1||intent.schema!=1||request.store!=self.store.node()?||intent.request!=self.request.witness()
            ||intent.directory!=Node::of_file(&self.directory.file)?||serde_json::to_vec(&request.plan)?!=serde_json::to_vec(&self.plan)?
            ||serde_json::to_vec(&intent.plan)?!=serde_json::to_vec(&self.plan)?{return Err(refused());}
        if root.has_entry(REQUEST)?==self.request_archived||self.directory.has_entry(REQUEST)?!=self.request_archived{return Err(refused());}
        tls::named(&self.store.directory,&self.plan.id.to_string(),&self.directory.file,0,0,0o700)
    }
    pub(in crate::proxy::policy::installation) fn plan(&self)->&Plan{&self.plan}
    pub(in crate::proxy::policy::installation) fn prepare(self,root:&RootDirectory,global:&RootDirectory,file:&Record,
        quota:&network_quota::QuotaOrigin,lease:&impl Fn()->Result<()>,pure:&impl Fn()->Result<()>)->Result<Candidate>{
        self.check(root)?;quota.check(root)?;lease()?;
        if !self.plan.matches_quota(quota)?{return Err(refused());}
        file.check_bytes(global)?;
        let job=crate::proxy::service_jobs::CoordinatorJob::new(&self.plan.pins)?;
        if global.private||Node::of_file(&global.file)?!=self.plan.context.directory||file.bytes()!=job.bytes(){return Err(refused());}
        let expected=Prepared{schema:1,intent:self.intent.witness(),file:FileWitness::of(file),quota:quota.marker_witness()};
        let bytes=serde_json::to_vec(&expected)?;
        if self.directory.has_entry(PREPARED)?{return Err(refused());}
        let prepared=self.directory.create_leased(PREPARED,&bytes,0o600,&||{lease()?;self.check(root)?;quota.check(root)?;file.check_bytes(global)?;pure()})?;
        if prepared.bytes()!=bytes{return Err(refused());}prepared.durable(&self.directory)?;
        let value=Candidate{stage:self,prepared,published:None};value.check(root,global,file,quota)?;pure()?;Ok(value)
    }
    pub(in crate::proxy::policy::installation) fn close(self)->Result<()>{self.intent.close().and(self.request.close()).and(self.directory.close()).and(self.store.close())}
}

pub(in crate::proxy::policy::installation) struct Candidate{stage:Staging,prepared:Record,published:Option<Record>}
pub(in crate::proxy::policy::installation) struct HeadTransition<'a>{identity:&'a super::super::Identity,candidate:&'a Candidate,global:&'a RootDirectory,file:&'a Record,quota:&'a network_quota::QuotaOrigin,selection:&'a HeadSelection}
impl HeadTransition<'_>{
    pub(in crate::proxy::policy::installation) fn check(&self,root:&RootDirectory)->Result<()>{
        self.identity.check()?;let value=self.candidate;value.check(root,self.global,self.file,self.quota)?;
        self.selection.check(root,&value.stage.directory,value.published.as_ref().ok_or_else(refused)?)?;let head=self.selection.head();
        let reference=Reference{id:value.stage.plan.id,sequence:value.stage.plan.sequence,directory:Node::of_file(&value.stage.directory.file)?,published:value.published.as_ref().ok_or_else(refused)?.witness()};
        if self.global.private||Node::of_file(&self.global.file)?!=value.stage.plan.context.directory
            ||self.identity.installation.directory().object_identity()?!=root.directory().object_identity()?
            ||!value.stage.request_archived||head.name!=CURRENT_STAGE||head.bytes()!=serde_json::to_vec(&Head{schema:1,store:value.stage.store.node()?,generation:reference,request:value.stage.request.witness()})?
            ||self.file.name!=crate::proxy::service_jobs::CoordinatorJob::names().1||self.file.bytes()!=crate::proxy::service_jobs::CoordinatorJob::new(&value.stage.plan.pins)?.bytes()
            ||self.global.has_entry(crate::proxy::service_jobs::CoordinatorJob::names().0)?{return Err(refused());}Ok(())
    }
}
impl Candidate{
    pub(in crate::proxy::policy::installation) fn reopen(root:&RootDirectory,global:&RootDirectory,file:&Record,quota:&network_quota::QuotaOrigin)->Result<Self>{
        let stage=Staging::reopen(root)?;let prepared=stage.directory.record_exact(PREPARED,LIMIT,0o600)?;
        let published=if stage.directory.has_entry(PUBLISHED)?{Some(stage.directory.record_exact(PUBLISHED,LIMIT,0o600)?)}else{None};
        let value=Self{stage,prepared,published};value.check(root,global,file,quota)?;Ok(value)
    }
    pub(in crate::proxy::policy::installation) fn check(&self,root:&RootDirectory,global:&RootDirectory,file:&Record,quota:&network_quota::QuotaOrigin)->Result<()>{
        self.check_records(root,quota)?;file.check_bytes(global)?;
        let value:Prepared=canonical(&self.prepared)?;
        if value.file!=FileWitness::of(file)||global.private||Node::of_file(&global.file)?!=self.stage.plan.context.directory
            ||file.bytes()!=crate::proxy::service_jobs::CoordinatorJob::new(&self.stage.plan.pins)?.bytes(){return Err(refused());}Ok(())
    }
    pub(in crate::proxy::policy::installation) fn check_records(&self,root:&RootDirectory,quota:&network_quota::QuotaOrigin)->Result<()>{
        self.stage.check(root)?;quota.check(root)?;self.prepared.check_bytes(&self.stage.directory)?;
        if self.stage.directory.has_entry(PUBLISHED)?!=self.published.is_some(){return Err(refused());}
        if !self.stage.plan.matches_quota(quota)?{return Err(refused());}
        let value:Prepared=canonical(&self.prepared)?;
        if value.schema!=1||value.intent!=self.stage.intent.witness()||value.quota!=quota.marker_witness(){return Err(refused());}
        if let Some(record)=&self.published{record.check_bytes(&self.stage.directory)?;let value:Published=canonical(record)?;
            if !matches!(value.schema,1|2)||value.intent!=self.stage.intent.witness()||value.prepared!=self.prepared.witness()||value.quota!=quota.marker_witness(){return Err(refused());}}
        Ok(())
    }
    pub(in crate::proxy::policy::installation) fn published(&mut self,root:&RootDirectory,global:&RootDirectory,file:&Record,
        quota:&network_quota::QuotaOrigin,lease:&impl Fn()->Result<()>,pure:&impl Fn()->Result<()>)->Result<()>{
        self.check(root,global,file,quota)?;lease()?;
        if file.name!=crate::proxy::service_jobs::CoordinatorJob::names().1||global.has_entry(crate::proxy::service_jobs::CoordinatorJob::names().0)?{return Err(refused());}
        let bytes=serde_json::to_vec(&Published{schema:2,intent:self.stage.intent.witness(),prepared:self.prepared.witness(),quota:quota.marker_witness()})?;
        if let Some(record)=&self.published{
            if record.bytes()!=bytes{return Err(refused());}record.durable(&self.stage.directory)?;
            lease()?;self.check(root,global,file,quota)?;return pure();
        }
        if self.stage.directory.has_entry(PUBLISHED)?{return Err(refused());}
        let record=self.stage.directory.create_leased(PUBLISHED,&bytes,0o600,&||{lease()?;self.stage.check(root)?;self.prepared.check_bytes(&self.stage.directory)?;file.check_bytes(global)?;quota.check(root)?;pure()})?;
        if record.bytes()!=bytes{return Err(refused());}record.durable(&self.stage.directory)?;self.published=Some(record);
        self.check(root,global,file,quota)?;lease()?;pure()
    }
    pub(in crate::proxy::policy::installation) fn select(mut self,root:&RootDirectory,global:&RootDirectory,file:&Record,
        quota:&network_quota::QuotaOrigin,mut previous:Option<Selection>,lease:&impl Fn()->Result<()>,pure:&impl Fn()->Result<()>)->Result<Selection>{
        self.check(root,global,file,quota)?;lease()?;
        match (&self.stage.plan.predecessor,&previous){
            (Predecessor::Legacy{..},None)=>if root.has_entry(CURRENT)?{return Err(refused());},
            (Predecessor::Generation{reference,head,..},Some(old))=>{
                old.check_data(root)?;if &old.reference!=reference||old.head.witness()!=*head{return Err(refused());}
                let mut context=old.plan.context.clone();context.job=self.stage.plan.context.job;
                if context!=self.stage.plan.context{return Err(refused());}
                let old_quota=old.plan.open_quota(root)?;let same=self.stage.plan.matches_quota(&old_quota)?;old_quota.close()?;
                if !same{return Err(refused());}
            },_=>return Err(refused()),
        }
        let reference=Reference{id:self.stage.plan.id,sequence:self.stage.plan.sequence,directory:Node::of_file(&self.stage.directory.file)?,published:self.published.as_ref().ok_or_else(refused)?.witness()};
        let bytes=serde_json::to_vec(&Head{schema:1,store:self.stage.store.node()?,generation:reference,request:self.stage.request.witness()})?;
        let published=self.published.as_ref().ok_or_else(refused)?;
        let mut selection=HeadSelection::prepare(root,&self.stage.directory,published,&bytes,&||{lease()?;self.check(root,global,file,quota)?;pure()},pure)?;
        if !self.stage.request_archived{move_same_name(root,&self.stage.directory,&mut self.stage.request,lease,pure)?;self.stage.request_archived=true;}
        #[cfg(test)]fault(Fault::GenerationRequestArchived)?;
        self.check(root,global,file,quota)?;
        if let Some(old)=previous.as_mut(){
            if !old.head_archived{move_same_name(root,&old.directory,&mut old.head,lease,pure)?;old.head_archived=true;}
            old.check_data(root)?;
        }
        #[cfg(test)]fault(Fault::GenerationHeadArchived)?;
        self.check(root,global,file,quota)?;selection.check(root,&self.stage.directory,published)?;lease()?;
        self.check(root,global,file,quota)?;selection.check(root,&self.stage.directory,published)?;
        if let Some(old)=&previous{old.check_data(root)?;}
        if root.has_entry(CURRENT)?||root.has_entry(REQUEST)?{return Err(refused());}pure()?;
        #[cfg(test)]fault(Fault::GenerationBeforeHead)?;
        selection.promote(root,&self.stage.directory,published,&||{
            lease()?;self.check(root,global,file,quota)?;if let Some(old)=&previous{old.check_data(root)?;}pure()
        },pure)?;
        let selected=Selection::open(root)?;
        if selected.head_witness()!=selection.head().witness()||selected.selection_witness()!=Some(selection.receipt_witness()){return Err(refused());}
        if let Some(old)=&previous{old.check_data(root)?;}
        let closed=self.close().and(selection.close()).and(previous.map(Selection::close).transpose().map(|_|()));
        selected.check(root)?;closed?;pure()?;Ok(selected)
    }
    pub(in crate::proxy::policy::installation) fn select_retired(self,identity:&super::super::Identity,global:&RootDirectory,file:&Record,
        quota:&network_quota::QuotaOrigin,journal:&mut super::coordinator_freeze::Journal,lease:&impl Fn()->Result<()>,pure:&impl Fn()->Result<()>)->Result<VerifiedSelection>{
        self.select_retired_owned(identity,global,file,quota,journal,None,lease,pure)
    }
    fn select_retired_owned(self,identity:&super::super::Identity,global:&RootDirectory,file:&Record,
        quota:&network_quota::QuotaOrigin,journal:&mut super::coordinator_freeze::Journal,original:Option<HeadSelection>,lease:&impl Fn()->Result<()>,pure:&impl Fn()->Result<()>)->Result<VerifiedSelection>{
        self.select_retired_target(super::coordinator_freeze::Target::Same(identity),global,file,quota,journal,original,lease,pure)
    }
    fn select_retired_target(mut self,target:super::coordinator_freeze::Target<'_>,global:&RootDirectory,file:&Record,
        quota:&network_quota::QuotaOrigin,journal:&mut super::coordinator_freeze::Journal,original:Option<HeadSelection>,lease:&impl Fn()->Result<()>,pure:&impl Fn()->Result<()>)->Result<VerifiedSelection>{
        let identity=target.identity();let root=&identity.installation;
        self.check(root,global,file,quota)?;target.validate(journal,&self.stage.plan)?;lease()?;
        self.check(root,global,file,quota)?;journal.check_frozen_data(root)?;
        let reference=Reference{id:self.stage.plan.id,sequence:self.stage.plan.sequence,directory:Node::of_file(&self.stage.directory.file)?,published:self.published.as_ref().ok_or_else(refused)?.witness()};
        let bytes=serde_json::to_vec(&Head{schema:1,store:self.stage.store.node()?,generation:reference,request:self.stage.request.witness()})?;
        let published=self.published.as_ref().ok_or_else(refused)?;
        let mut selection=match original{
            Some(value)=>{value.check(root,&self.stage.directory,published)?;if value.head().bytes()!=bytes{return Err(refused());}value},
            None=>HeadSelection::create(root,&self.stage.directory,published,&bytes,&||{lease()?;identity.check()?;self.check(root,global,file,quota)?;journal.check_frozen_data(root)?;pure()},pure)?,
        };
        #[cfg(test)]fault(Fault::GenerationHeadReceipted)?;
        if !self.stage.request_archived{
            move_same_name(root,&self.stage.directory,&mut self.stage.request,&||{lease()?;journal.check_frozen_data(root)?;pure()},pure)?;self.stage.request_archived=true;
        }
        #[cfg(test)]fault(Fault::GenerationRequestArchived)?;
        let transition=HeadTransition{identity,candidate:&self,global,file,quota,selection:&selection};
        transition.check(root)?;journal.archive_selected_head(root,&transition,lease,pure)?;
        #[cfg(test)]fault(Fault::GenerationHeadArchived)?;
        lease()?;transition.check(root)?;journal.check_frozen_data(root)?;
        if root.has_entry(CURRENT)?||root.has_entry(REQUEST)?{return Err(refused());}pure()?;
        #[cfg(test)]fault(Fault::GenerationBeforeHead)?;
        selection.promote(root,&self.stage.directory,published,&||{lease()?;identity.check()?;self.check(root,global,file,quota)?;journal.check_frozen_data(root)?;pure()},pure)?;
        lease()?;identity.check()?;self.check(root,global,file,quota)?;journal.check_frozen_data(root)?;selection.check(root,&self.stage.directory,published)?;
        let selected=VerifiedSelection::open(root)?;if selected.head_witness()!=selection.head().witness()||selected.selection_witness()!=Some(selection.receipt_witness()){return Err(refused());}
        let closed=self.close().and(selection.close());selected.check(root)?;journal.check_frozen_data(root)?;closed?;pure()?;Ok(selected)
    }
    pub(in crate::proxy::policy::installation) fn close(self)->Result<()>{self.prepared.close().and(self.published.map(Record::close).transpose().map(|_|())).and(self.stage.close())}
}

pub(super) fn move_same_name(from:&RootDirectory,to:&RootDirectory,record:&mut Record,lease:&impl Fn()->Result<()>,pure:&impl Fn()->Result<()>)->Result<()>{
    from.check()?;to.check()?;record.check_bytes(from)?;lease()?;
    if from.file.metadata()?.dev()!=to.file.metadata()?.dev()||to.has_entry(record.name)?{return Err(refused());}
    record.check_bytes(from)?;
    // A rename may update ctime. Ownership, permissions, link count and file
    // contents must remain those of the exact record admitted before the move.
    let stable = |m: &Metadata| (m.dev(), m.ino(), m.uid(), m.gid(), m.mode(), m.nlink(), m.len(), m.mtime(), m.mtime_nsec());
    let before = stable(&record.metadata);
    let name=std::ffi::CString::new(record.name)?;pure()?;
    #[cfg(target_os="macos")]
    let status=unsafe{libc::renameatx_np(from.file.as_raw_fd(),name.as_ptr(),to.file.as_raw_fd(),name.as_ptr(),libc::RENAME_EXCL)};
    #[cfg(all(test,target_os="linux"))]
    let status=unsafe{libc::renameat2(from.file.as_raw_fd(),name.as_ptr(),to.file.as_raw_fd(),name.as_ptr(),libc::RENAME_NOREPLACE)};
    #[cfg(not(any(target_os="macos",all(test,target_os="linux"))))]let status=-1;
    if status!=0{return Err(std::io::Error::last_os_error().into());}
    record.metadata=protected_unix::acl_metadata(&record.file)?;
    if stable(&record.metadata)!=before||from.has_entry(record.name)?{return Err(refused());}
    record.check_bytes(to)?;sync(&from.file)?;record.durable(to)?;pure()
}

pub(in crate::proxy::policy::installation) struct Selection{
    store:Store,directory:RootDirectory,head:Record,request:Record,intent:Record,prepared:Record,published:Record,
    receipt:Option<selection::ReceiptProof>,plan:Plan,reference:Reference,head_archived:bool,
}
impl Selection{
    pub(in crate::proxy::policy::installation) fn open(root:&RootDirectory)->Result<Self>{
        if root.has_entry(REQUEST)?||root.has_entry(CURRENT_STAGE)?{return Err(refused());}
        let store=Store::open(root)?;let head=root.record_exact(CURRENT,LIMIT,0o600)?;let value:Head=canonical(&head)?;
        value.generation.validate()?;
        if value.schema!=1||value.store!=store.node()?{return Err(refused());}
        let directory=child(&store.directory,&value.generation.id.to_string())?;
        let request=directory.record_exact(REQUEST,LIMIT,0o600)?;let intent=directory.record_exact(INTENT,LIMIT,0o600)?;
        let data:Intent=canonical(&intent)?;let prepared=directory.record_exact(PREPARED,LIMIT,0o600)?;let published=directory.record_exact(PUBLISHED,LIMIT,0o600)?;
        let receipt=selection::read_receipt(&directory,&published,&head)?;
        let result=Self{store,directory,head,request,intent,prepared,published,receipt,plan:data.plan,reference:value.generation,head_archived:false};result.check(root)?;Ok(result)
    }
    pub(in crate::proxy::policy::installation) fn history(root:&RootDirectory,reference:Reference,expected:[u8;32])->Result<Self>{
        reference.validate()?;let store=Store::open(root)?;let directory=child(&store.directory,&reference.id.to_string())?;
        let head_archived=directory.has_entry(CURRENT)?;
        let head=if head_archived{directory.record_exact(CURRENT,LIMIT,0o600)?}else{root.record_exact(CURRENT,LIMIT,0o600)?};
        if head.witness()!=expected{return Err(refused());}
        let request=directory.record_exact(REQUEST,LIMIT,0o600)?;let intent=directory.record_exact(INTENT,LIMIT,0o600)?;
        let data:Intent=canonical(&intent)?;let prepared=directory.record_exact(PREPARED,LIMIT,0o600)?;let published=directory.record_exact(PUBLISHED,LIMIT,0o600)?;
        let receipt=selection::read_receipt(&directory,&published,&head)?;
        let value=Self{store,directory,head,request,intent,prepared,published,receipt,plan:data.plan,reference,head_archived};value.check_data(root)?;Ok(value)
    }
    fn history_from(root:&RootDirectory,store:&Store,reference:Reference,expected:[u8;32])->Result<Self>{
        store.check(root)?;let value=Self::history(root,reference,expected)?;
        if value.store.node()?!=store.node()?||value.store.record.witness()!=store.record.witness(){return Err(refused());}
        store.check(root)?;Ok(value)
    }
    fn snapshot(&self,root:&RootDirectory)->Result<[u8;32]>{
        self.check_data(root)?;
        let directory=directory_snapshot(&self.directory)?;
        let records=[&self.head,&self.request,&self.intent,&self.prepared,&self.published].into_iter().chain(self.receipt.iter().flat_map(|r|r.records())).map(record_snapshot).collect::<Result<Vec<_>>>()?;
        let result=crate::proxy::policy::digest(b"milvago.macos.generation-selection-snapshot.v1",&[&directory,&serde_json::to_vec(&records)?]);
        self.check_data(root)?;if directory_snapshot(&self.directory)?!=directory{return Err(refused());}Ok(result)
    }
    fn check_data(&self,root:&RootDirectory)->Result<()>{
        self.store.check(root)?;self.directory.check()?;self.plan.validate()?;self.reference.validate()?;
        self.head.check_bytes(if self.head_archived{&self.directory}else{root})?;
        for record in [&self.request,&self.intent,&self.prepared,&self.published]{record.check_bytes(&self.directory)?;}
        let head:Head=canonical(&self.head)?;let request:Request=canonical(&self.request)?;let intent:Intent=canonical(&self.intent)?;
        let prepared:Prepared=canonical(&self.prepared)?;let published:Published=canonical(&self.published)?;
        if head.schema!=1||request.schema!=1||intent.schema!=1||prepared.schema!=1||!matches!(published.schema,1|2)||head.store!=self.store.node()?
            ||head.generation!=self.reference||head.request!=self.request.witness()||intent.request!=self.request.witness()
            ||intent.directory!=Node::of_file(&self.directory.file)?||intent.directory!=self.reference.directory
            ||self.plan.id!=self.reference.id||self.plan.sequence!=self.reference.sequence||self.published.witness()!=self.reference.published
            ||request.store!=self.store.node()?||serde_json::to_vec(&request.plan)?!=serde_json::to_vec(&self.plan)?||serde_json::to_vec(&intent.plan)?!=serde_json::to_vec(&self.plan)?
            ||prepared.intent!=self.intent.witness()||published.intent!=self.intent.witness()||published.prepared!=self.prepared.witness()
            ||published.quota!=prepared.quota||!digest(published.quota)||!digest(prepared.file.bytes){return Err(refused());}
        match (published.schema,&self.receipt){
            (1,None)=>if self.directory.has_entry(selection::RECEIPT)?||self.directory.has_entry(selection::REPAIR)?{return Err(refused());},
            (2,Some(receipt))=>selection::check_receipt(&self.directory,&self.published,&self.head,receipt)?,
            _=>return Err(refused()),
        }
        let quota=self.plan.open_quota(root)?;
        let matches=quota.marker_witness()==published.quota&&self.plan.matches_quota(&quota)?;
        quota.close()?;if !matches{return Err(refused());}
        tls::named(&self.store.directory,&self.plan.id.to_string(),&self.directory.file,0,0,0o700)
    }
    pub(in crate::proxy::policy::installation) fn check(&self,root:&RootDirectory)->Result<()>{
        if self.head_archived||root.has_entry(REQUEST)?||root.has_entry(CURRENT_STAGE)?{return Err(refused());}self.check_data(root)
    }
    pub(in crate::proxy::policy::installation) fn check_file(&self,root:&RootDirectory,global:&RootDirectory,file:&Record)->Result<()>{
        self.check(root)?;file.check_bytes(global)?;let prepared:Prepared=canonical(&self.prepared)?;
        let job=crate::proxy::service_jobs::CoordinatorJob::new(&self.plan.pins)?;
        if file.name!=crate::proxy::service_jobs::CoordinatorJob::names().1||file.bytes()!=job.bytes()||prepared.file!=FileWitness::of(file)
            ||Node::of_file(&global.file)?!=self.plan.context.directory||global.has_entry(crate::proxy::service_jobs::CoordinatorJob::names().0)?{return Err(refused());}Ok(())
    }
    pub(in crate::proxy::policy::installation) fn check_archive(&self,file:&Record)->Result<()>{
        let prepared:Prepared=canonical(&self.prepared)?;
        let job=crate::proxy::service_jobs::CoordinatorJob::new(&self.plan.pins)?;
        if file.name!=super::coordinator_freeze::ARCHIVE||file.bytes()!=job.bytes()||prepared.file!=FileWitness::of(file){return Err(refused());}Ok(())
    }
    pub(in crate::proxy::policy::installation) fn plan(&self)->&Plan{&self.plan}
    pub(in crate::proxy::policy::installation) fn directory(&self)->&RootDirectory{&self.directory}
    pub(in crate::proxy::policy::installation) fn witness(&self)->[u8;32]{self.published.witness()}
    pub(in crate::proxy::policy::installation) fn reference(&self)->Reference{self.reference}
    pub(in crate::proxy::policy::installation) fn head_witness(&self)->[u8;32]{self.head.witness()}
    pub(in crate::proxy::policy::installation) fn selection_witness(&self)->Option<[u8;32]>{self.receipt.as_ref().map(selection::ReceiptProof::witness)}
    pub(in crate::proxy::policy::installation) fn repaired(&self)->bool{self.receipt.as_ref().is_some_and(selection::ReceiptProof::repaired)}
    fn make_durable(&self,root:&RootDirectory,lease:&impl Fn()->Result<()>,pure:&impl Fn()->Result<()>)->Result<()>{
        lease()?;self.check_data(root)?;
        self.store.record.durable(root)?;sync(&self.store.directory.file)?;sync(&self.directory.file)?;
        self.check_data(root)?;pure()?;
        let records=[&self.request,&self.intent,&self.prepared,&self.published].into_iter()
            .chain(self.receipt.iter().flat_map(|r|r.records())).map(|r|(r,&self.directory))
            .chain(std::iter::once((&self.head,if self.head_archived{&self.directory}else{root})));
        for(record,parent)in records{
            lease()?;self.check_data(root)?;record.durable(parent)?;self.check_data(root)?;pure()?;
        }Ok(())
    }
    pub(in crate::proxy::policy::installation) fn close(self)->Result<()>{
        self.head.close().and(self.request.close()).and(self.intent.close()).and(self.prepared.close()).and(self.published.close()).and(self.receipt.map(selection::ReceiptProof::close).transpose().map(|_|())).and(self.directory.close()).and(self.store.close())
    }
}
