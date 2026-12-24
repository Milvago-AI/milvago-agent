//! Root-owned reservation journal. A recovery never invokes the scanner.
use super::*;
use crate::{Envelope,discovery::{Cache,Policy}};
use milvago_browser_agent::Timestamp;
use std::time::{Duration,Instant};
const REQUEST_AAD:&[u8]=b"milvago.macos.host-discovery-quota.request.aead.v1";

#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::proxy::policy::installation) struct Stamp{pub boot:uuid::Uuid,pub continuous_ns:u64,pub utc:Timestamp}
impl Stamp{
    fn check(&self)->Result<()>{
        if !valid_uuid(self.boot)||self.continuous_ns==0||self.continuous_ns.checked_add(30_000_000_000).is_none()
            ||self.utc.checked_add(time::Duration::hours(2)).is_none()||self.utc.checked_sub(time::Duration::hours(2)).is_none(){return Err(refused());}Ok(())
    }
}
pub(in crate::proxy::policy::installation) trait Clock{
    fn observe(&self)->Result<Stamp>;
    // No filesystem, peer observer or user callback: this final clock sample
    // remains safe after original records have closed.
    fn clock_only(&self)->Result<Stamp>;
}
#[cfg(target_os="macos")]
pub(in crate::proxy::policy::installation) struct NativeClock;
#[cfg(target_os="macos")]
impl Clock for NativeClock{fn observe(&self)->Result<Stamp>{
    let boot=super::super::super::service_start::native_boot_session()?;
    let continuous_ns=crate::proxy::clock::now().map_err(|_|refused())?;
    let stamp=Stamp{boot,continuous_ns,utc:Timestamp::now()};stamp.check()?;Ok(stamp)
}
fn clock_only(&self)->Result<Stamp>{self.observe()}
}
pub(in crate::proxy::policy::installation) enum Outcome<T>{Collected(T),Disabled,Waiting{retry_after:Duration},Recovered}
struct Window<'a>{clock:&'a dyn Clock,started:Instant,stamp:Stamp,limit:Duration,expires:Option<Timestamp>,scan:std::cell::RefCell<Option<(Instant,Stamp)>>}
impl Window<'_>{
    fn sample(&self,now:&Stamp)->Result<()>{
        now.check()?;
        let end=self.stamp.continuous_ns.checked_add(self.limit.as_nanos().try_into().map_err(|_|refused())?).ok_or_else(refused)?;
        if now.boot!=self.stamp.boot||now.continuous_ns<self.stamp.continuous_ns||now.continuous_ns>=end
            ||self.started.elapsed()>=self.limit||self.expires.is_some_and(|end|now.utc>=end){return Err(refused());}
        if let Some((started,stamp))=self.scan.borrow().as_ref(){
            let end=stamp.continuous_ns.checked_add(3_000_000_000).ok_or_else(refused)?;
            if now.continuous_ns<stamp.continuous_ns||now.continuous_ns>=end||started.elapsed()>=Duration::from_secs(3){return Err(refused());}
        }Ok(())
    }
    fn check(&self)->Result<()>{self.sample(&self.clock.clock_only()?)}
    fn observe(&self)->Result<()>{self.sample(&self.clock.observe()?)?;self.check()}
    fn begin_scan(&self)->Result<()>{let started=Instant::now();let stamp=self.clock.observe()?;self.sample(&stamp)?;
        *self.scan.borrow_mut()=Some((started,stamp));self.check()}
}
// Keep the exact method/scan windows alive across the caller's remaining
// journal and publication closes. Only finish can expose the outcome.
pub(in crate::proxy::policy::installation) struct PendingOutcome<'a,T>{value:Outcome<T>,window:Window<'a>,original:&'a dyn Fn()->Result<()>}
impl<T> PendingOutcome<'_,T>{
    pub(in crate::proxy::policy::installation) fn check(&self)->Result<()>{(self.original)()?;self.window.check()}
    pub(in crate::proxy::policy::installation) fn with<R>(&self,action:impl FnOnce(&Outcome<T>,&dyn Fn()->Result<()>)->Result<R>)->Result<R>{
        self.check()?;let result=action(&self.value,&||self.check());self.check()?;result
    }
    pub(in crate::proxy::policy::installation) fn raw_end(&self)->Result<u64>{
        self.check()?;
        let mut end=self.window.stamp.continuous_ns.checked_add(self.window.limit.as_nanos().try_into().map_err(|_|refused())?).ok_or_else(refused)?;
        if let Some((_,stamp))=self.window.scan.borrow().as_ref(){end=end.min(stamp.continuous_ns.checked_add(3_000_000_000).ok_or_else(refused)?);}Ok(end)
    }
    pub(in crate::proxy::policy::installation) fn utc_end(&self)->Result<Timestamp>{
        self.check()?;let end=self.window.stamp.utc.checked_add(time::Duration::try_from(self.window.limit)?).ok_or_else(refused)?;
        Ok(self.window.expires.map_or(end,|expiry|expiry.min(end)))
    }
    pub(in crate::proxy::policy::installation) fn finish(self)->Result<Outcome<T>>{self.check()?;Ok(self.value)}
}


#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Request{schema:u32,binding:[u8;32],initialization:uuid::Uuid,previous:[u8;32],old:State,stamp:Stamp,authorization:Envelope,acquire:bool}
impl Request{
    fn check(&self,seed:&Seed<'_>,initial:&Initialization)->Result<()>{
        self.stamp.check()?;self.old.check(seed,initial)?;
        if self.schema!=1||self.binding!=seed.binding||self.initialization!=initial.initialization||self.previous==[0;32]
            ||self.authorization.payload.len()>256*1024||self.authorization.signature.len()>128{return Err(refused());}
        if self.old.last_boot==Some(self.stamp.boot)&&self.old.last_continuous_ns.is_some_and(|n|n>self.stamp.continuous_ns){return Err(refused());}Ok(())
    }
}
struct Proposal{next:State,policy:Policy,collect:bool,retry_after:Duration}
fn same(a:&State,b:&State)->Result<bool>{Ok(*encoded(a,65536)?==*encoded(b,65536)?)}
fn project(seed:&Seed<'_>,initial:&Initialization,root_state:&crate::State,request:&Request,attempt:[u8;32])->Result<Option<Proposal>>{
    request.check(seed,initial)?;
    let authority=crate::State{device_id:root_state.device_id.clone(),server_url:root_state.server_url.clone(),public_key:root_state.public_key.clone(),
        discovery:Cache{settings_revision:request.old.ledger.settings_revision,catalog_revision:request.old.ledger.catalog_revision,..Cache::default()},..crate::State::default()};
    // Only pure authorization rejection is consumable. IO/MAC/canonical/state
    // failures happen outside this branch and keep the original journal intact.
    let policy=match crate::discovery::verify(&request.authorization,&authority,request.stamp.utc){Ok(value)=>value,Err(_)=>return Ok(None)};
    // A logical UUID is one quota identity even when its signed text has a
    // different case/spelling. The original signed policy stays untouched.
    let mut quota_policy=policy.clone();for id in &mut quota_policy.runs{*id=uuid::Uuid::parse_str(id)?.to_string();}
    let mut effective=request.old.ledger.clone();
    if request.old.last_boot==Some(request.stamp.boot){
        let elapsed=request.stamp.continuous_ns.checked_sub(request.old.last_continuous_ns.ok_or_else(refused)?).ok_or_else(refused)?;
        let left=Duration::from_secs(policy.configuration.interval_seconds).saturating_sub(Duration::from_nanos(elapsed));
        if !left.is_zero(){let until=request.stamp.utc.checked_add(time::Duration::try_from(left)?).ok_or_else(refused)?;
            effective.not_before=Some(effective.not_before.map_or(until,|old|old.max(until)));}
    }
    let acquire=request.acquire&&policy.configuration.host;
    let reserved=match crate::discovery_reservation::reserve(&effective,None,&quota_policy,request.stamp.utc,Instant::now(),acquire){
        Ok(value)=>value,
        // A valid policy still advances floors when acquisition cannot reserve
        // a run (e.g. full run ledger). It cannot become a scan permission.
        Err(_)=>crate::discovery_reservation::reserve(&effective,None,&quota_policy,request.stamp.utc,Instant::now(),false)?,
    };
    let collect=acquire&&reserved.collect;
    let next=State{schema:1,kind:request.old.kind.clone(),binding:seed.binding,initialization:initial.initialization,
        revision:request.old.revision.checked_add(1).ok_or_else(refused)?,previous:request.previous,last_attempt:attempt,ledger:reserved.next,
        last_boot:if collect{Some(request.stamp.boot)}else{request.old.last_boot},
        last_continuous_ns:if collect{Some(request.stamp.continuous_ns)}else{request.old.last_continuous_ns}};
    next.check(seed,initial)?;
    // Return the verified original, never the normalized quota-only clone.
    let retry_after=reserved.remaining.max(Duration::from_secs(1));
    Ok(Some(Proposal{next,policy,collect,retry_after}))
}
fn observe_records(root:&RootDirectory,intent:&Record,marker:&Record,current:&Record,request:Option<&Record>,stage:Option<&Record>,
    guard:&impl Fn()->Result<()>,witness:&impl Fn()->Result<()>,pure:&impl Fn()->Result<()>)->Result<()>{
    guard()?;witness()?;root.check()?;intent.check_bytes(root)?;marker.check_bytes(root)?;current.check_bytes(root)?;
    match request{Some(record)=>record.check_bytes(root)?,None=>if root.has_entry(REQUEST)?{return Err(refused());}}
    match stage{Some(record)=>record.check_bytes(root)?,None=>if root.has_entry(STAGE)?{return Err(refused());}}
    pure()
}
enum Creating{Request,Stage}
fn observe_creation(root:&RootDirectory,intent:&Record,marker:&Record,current:&Record,request:Option<&Record>,creating:Creating,
    guard:&impl Fn()->Result<()>,witness:&impl Fn()->Result<()>,pure:&impl Fn()->Result<()>)->Result<()>{
    guard()?;witness()?;root.check()?;intent.check_bytes(root)?;marker.check_bytes(root)?;current.check_bytes(root)?;
    match creating{
        Creating::Request=>{if request.is_some()||root.has_entry(STAGE)?{return Err(refused());}},
        Creating::Stage=>{request.ok_or_else(refused)?.check_bytes(root)?;},
    }pure()
}
fn remove_request(root:&RootDirectory,intent:&Record,marker:&Record,current:&Record,request:Record,
    guard:&impl Fn()->Result<()>,witness:&impl Fn()->Result<()>,pure:&impl Fn()->Result<()>)->Result<()>{
    let result=(||->Result<()>{
        observe_records(root,intent,marker,current,Some(&request),None,guard,witness,pure)?;
        let name=std::ffi::CString::new(REQUEST)?;
        if unsafe{libc::unlinkat(root.file.as_raw_fd(),name.as_ptr(),0)}!=0{return Err(std::io::Error::last_os_error().into());}
        sync(&root.file)?;observe_records(root,intent,marker,current,None,None,guard,witness,pure)
    })();result.and(request.close())
}
fn commit(root:&RootDirectory,seed:&Seed<'_>,initial:&Initialization,intent:&Record,marker:&Record,current:Record,
    request:&Record,next:&State,guard:&impl Fn()->Result<()>,witness:&impl Fn()->Result<()>,pure:&impl Fn()->Result<()>)->Result<Record>{
    let pending=if root.has_entry(STAGE)?{root.record_exact(STAGE,LIMIT,0o600)?}else{
        let bytes=seal(seed,next)?;
        root.create_leased(STAGE,&bytes,0o600,&||observe_creation(root,intent,marker,&current,Some(request),Creating::Stage,guard,witness,pure))?
    };
    let result=(||->Result<Record>{
        let candidate=open(seed,initial,pending.bytes())?;if !same(&candidate,next)?||candidate.previous!=current.witness(){return Err(refused());}
        pending.durable(root)?;
        observe_records(root,intent,marker,&current,Some(request),Some(&pending),guard,witness,pure)?;
        let old=std::ffi::CString::new(STAGE)?;let new=std::ffi::CString::new(CURRENT)?;
        if unsafe{libc::renameat(root.file.as_raw_fd(),old.as_ptr(),root.file.as_raw_fd(),new.as_ptr())}!=0{return Err(std::io::Error::last_os_error().into());}
        sync(&root.file)?;
        let promoted=root.record_exact(CURRENT,LIMIT,0o600)?;
        let a=protected_unix::acl_metadata(&pending.file)?;let b=&promoted.metadata;
        if a.dev()!=b.dev()||a.ino()!=b.ino()||a.uid()!=0||a.gid()!=0||a.mode()&0o7777!=0o600||a.nlink()!=1
            ||pending.bytes()!=promoted.bytes(){return Err(refused());}
        promoted.durable(root)?;observe_records(root,intent,marker,&promoted,Some(request),None,guard,witness,pure)?;Ok(promoted)
    })();let closed=pending.close().and(current.close());match result{Ok(record)=>{closed?;Ok(record)},Err(error)=>{closed?;Err(error)}}
}
fn read_request(seed:&Seed<'_>,initial:&Initialization,record:&Record)->Result<Request>{
    let bytes=open_bytes(seed,record.bytes(),REQUEST_AAD,REQUEST_LIMIT)?;
    let request:Request=serde_json::from_slice(&bytes)?;request.check(seed,initial)?;
    if *encoded(&request,REQUEST_LIMIT-29)?!=*bytes{return Err(refused());}Ok(request)
}
fn durable_recovery_origin(root:&RootDirectory,intent:&Record,marker:&Record,current:&Record,
    guard:&impl Fn()->Result<()>,witness:&impl Fn()->Result<()>,pure:&impl Fn()->Result<()>)->Result<()>{
    let check=||{guard()?;witness()?;root.check()?;intent.check_bytes(root)?;marker.check_bytes(root)?;current.check_bytes(root)?;pure()};
    for record in [intent,marker,current]{check()?;record.durable(root)?;check()?;}Ok(())
}
fn recover_retained(root:&RootDirectory,seed:&Seed<'_>,initial:&Initialization,intent:&Record,marker:&Record,current:Record,
    state:&State,root_state:&crate::State,guard:&impl Fn()->Result<()>,witness:&impl Fn()->Result<()>,pure:&impl Fn()->Result<()>)->Result<Record>{
    let request=root.record_exact(REQUEST,REQUEST_LIMIT,0o600)?;let parsed=read_request(seed,initial,&request)?;
    let before=current.witness()==parsed.previous&&same(state,&parsed.old)?;
    let proposal=project(seed,initial,root_state,&parsed,request.witness())?;
    match &proposal{
        None=>if !before||root.has_entry(STAGE)?{return Err(refused());},
        Some(value)=>if !before&&(!same(state,&value.next)?||root.has_entry(STAGE)?){return Err(refused());},
    }
    durable_recovery_origin(root,intent,marker,&current,guard,witness,pure)?;
    guard()?;witness()?;request.check_bytes(root)?;current.check_bytes(root)?;pure()?;
    request.durable(root)?;
    guard()?;witness()?;request.check_bytes(root)?;current.check_bytes(root)?;pure()?;
    let next=match proposal{
        None=>{if !before||root.has_entry(STAGE)?{return Err(refused());}remove_request(root,intent,marker,&current,request,guard,witness,pure)?;return Ok(current);},
        Some(proposal)=>proposal.next,
    };
    let current=if before{commit(root,seed,initial,intent,marker,current,&request,&next,guard,witness,pure)?}else{
        if !same(state,&next)?||root.has_entry(STAGE)?{return Err(refused());}
        current.durable(root)?;observe_records(root,intent,marker,&current,Some(&request),None,guard,witness,pure)?;current
    };
    remove_request(root,intent,marker,&current,request,guard,witness,pure)?;Ok(current)
}
fn recover(root:&RootDirectory,seed:&Seed<'_>,initial:&Initialization,intent:&Record,marker:&Record,current:Record,
    state:&State,root_state:&crate::State,guard:&impl Fn()->Result<()>,witness:&impl Fn()->Result<()>,pure:&impl Fn()->Result<()>)->Result<()>{
    recover_retained(root,seed,initial,intent,marker,current,state,root_state,guard,witness,pure)?.close()
}

// Administrative recovery has no envelope argument and no scanner. It can
// finish only an already journaled attempt, using its original signed input.
pub(in crate::proxy::policy::installation) struct Recovery<'a>{current:Record,recovered:bool,window:Window<'a>}
impl Recovery<'_>{
    pub(in crate::proxy::policy::installation) fn recovered(&self)->bool{self.recovered}
    pub(in crate::proxy::policy::installation) fn check(&self,root:&RootDirectory)->Result<()>{
        self.window.check()?;clear_stage(root)?;self.current.check_bytes(root)?;self.window.check()
    }
    pub(in crate::proxy::policy::installation) fn finish(self,root:&RootDirectory)->Result<bool>{
        let checked=self.check(root);let closed=self.current.close();checked?;closed?;self.window.check()?;Ok(self.recovered)
    }
}
pub(in crate::proxy::policy::installation) fn recover_only<'a>(root:&RootDirectory,seed:&Seed<'_>,initial:&Initialization,
    intent:&Record,marker:&Record,root_state:&crate::State,clock:&'a impl Clock,
    guard:&impl Fn()->Result<()>,witness:&impl Fn()->Result<()>,pure:&impl Fn()->Result<()>)->Result<Recovery<'a>>{
    let started=Instant::now();guard()?;witness()?;pure()?;initial.check(seed,initial.initialization)?;
    let stamp=clock.observe()?;stamp.check()?;
    let window=Window{clock,started,stamp,limit:Duration::from_secs(30),expires:None,scan:std::cell::RefCell::new(None)};
    let checked=||{guard()?;window.observe()};let final_check=||{pure()?;window.check()};
    checked()?;witness()?;final_check()?;
    let current=root.record_exact(CURRENT,LIMIT,0o600)?;let state=open(seed,initial,current.bytes())?;
    let pending=root.has_entry(REQUEST)?;
    let current=if pending{
        recover_retained(root,seed,initial,intent,marker,current,&state,root_state,&checked,witness,&final_check)?
    }else{
        durable_recovery_origin(root,intent,marker,&current,&checked,witness,&final_check)?;
        current
    };
    observe_records(root,intent,marker,&current,None,None,&checked,witness,&final_check)?;
    final_check()?;let value=Recovery{current,recovered:pending,window};value.check(root)?;Ok(value)
}

// The caller owns the original peer/installation deadline and must provide a
// pure final check after the last observer. No successful policy escapes as a
// token: the callback is immediate, guarded, and its result is discarded late.
pub(in crate::proxy::policy::installation) fn consume<'a,T>(root:&RootDirectory,seed:&Seed<'_>,initial:&Initialization,
    intent:&Record,marker:&Record,root_state:&crate::State,envelope:&Envelope,clock:&'a impl Clock,acquire:bool,
    guard:&impl Fn()->Result<()>,witness:&impl Fn()->Result<()>,pure:&'a impl Fn()->Result<()>,scan:impl FnOnce(&Policy,&dyn Fn()->Result<()>)->Result<T>)->Result<PendingOutcome<'a,T>>{
    let started=Instant::now();guard()?;witness()?;pure()?;initial.check(seed,initial.initialization)?;
    let current=root.record_exact(CURRENT,LIMIT,0o600)?;let state=open(seed,initial,current.bytes())?;
    if root.has_entry(REQUEST)?{
        let stamp=clock.observe()?;stamp.check()?;
        let window=Window{clock,started,stamp,limit:Duration::from_secs(30),expires:None,scan:std::cell::RefCell::new(None)};
        let checked=||{guard()?;window.observe()};let final_check=||{pure()?;window.check()};
        recover(root,seed,initial,intent,marker,current,&state,root_state,&checked,witness,&final_check)?;
        final_check()?;return Ok(PendingOutcome{value:Outcome::Recovered,window,original:pure});
    }
    observe_records(root,intent,marker,&current,None,None,guard,witness,pure)?;
    if envelope.payload.len()>256*1024||envelope.signature.len()>128{return Err(refused());}
    let stamp=clock.observe()?;stamp.check()?;guard()?;pure()?;
    let draft=Request{schema:1,binding:seed.binding,initialization:initial.initialization,previous:current.witness(),old:state,
        stamp,authorization:envelope.clone(),acquire};draft.check(seed,initial)?;
    let bytes=seal_bytes(seed,&encoded(&draft,REQUEST_LIMIT-29)?,REQUEST_AAD,REQUEST_LIMIT)?;
    let request=root.create_leased(REQUEST,&bytes,0o600,&||observe_creation(root,intent,marker,&current,None,Creating::Request,guard,witness,pure))?;
    request.durable(root)?;observe_records(root,intent,marker,&current,Some(&request),None,guard,witness,pure)?;
    let proposal=match project(seed,initial,root_state,&draft,request.witness())?{
        Some(value)=>value,
        None=>{let result=remove_request(root,intent,marker,&current,request,guard,witness,pure);return result.and(current.close()).and(Err(refused()));},
    };
    let left=std::time::Duration::try_from(proposal.policy.expires_at-draft.stamp.utc).map_err(|_|refused())?.min(Duration::from_secs(30));
    let window=Window{clock,started,stamp:draft.stamp.clone(),limit:left,expires:Some(proposal.policy.expires_at),scan:std::cell::RefCell::new(None)};
    let check_window=||->Result<()>{guard()?;window.observe()};
    let final_check=||->Result<()>{pure()?;window.check()};
    let current=commit(root,seed,initial,intent,marker,current,&request,&proposal.next,&check_window,witness,&final_check)?;
    remove_request(root,intent,marker,&current,request,&check_window,witness,&final_check)?;
    let result=(||->Result<Outcome<T>>{
        let checked=||observe_records(root,intent,marker,&current,None,None,&check_window,witness,&final_check);
        checked()?;
        if !proposal.policy.configuration.host{return Ok(Outcome::Disabled);}
        if !proposal.collect{return Ok(Outcome::Waiting{retry_after:proposal.retry_after});}
        window.begin_scan()?;
        let scan_check=||observe_records(root,intent,marker,&current,None,None,&check_window,witness,&final_check);
        scan_check()?;let value=scan(&proposal.policy,&scan_check)?;scan_check()?;Ok(Outcome::Collected(value))
    })();let closed=current.close();let value=result?;closed?;final_check()?;
    Ok(PendingOutcome{value,window,original:pure})
}
