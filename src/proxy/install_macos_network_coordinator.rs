//! Owned lifecycle requests close their installation locks before replying.
//! Retained retirement uses its caller's existing locked descriptions.
use super::*;
use crate::proxy::lifecycle_service::{Kind,NetworkOperation,Outcome,Pins,Reply,Request,ActiveWindow};
use network_lifecycle::{Caller,Context,Operation};

pub(super) trait Inspector {
    fn inspect(&self,identity:&Identity,peers:&runtime::LifecyclePeers,request:&Request,deadline:Instant)->Result<Option<Caller>>;
    fn inspect_service(&self,_identity:&Identity,_peers:&runtime::LifecyclePeers,_request:&Request,_deadline:Instant)->Result<ServicePeer>{Err(refused())}
    fn observe(&self,uid:u32)->Result<(Account,String)>;
}
// Deliberately not a lifecycle Caller, wire identity or future collection grant.
// The native implementation derives all fields from one inspected kernel peer.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(super) struct ServicePeer{uid:u32,audit:[u32;8],process:[u8;32]}
impl ServicePeer{
    pub(super) fn valid(self,expected_uid:u32,expected_audit:[u32;8])->bool{
        expected_uid>0&&expected_uid<=i32::MAX as u32&&self.uid==expected_uid
            &&self.audit==expected_audit&&self.audit!=[0;8]&&self.audit!=[u32::MAX;8]
            &&self.process!=[0;32]&&self.process!=[u8::MAX;32]
    }
    #[cfg(test)]
    pub(super) fn fixture(uid:u32,audit:[u32;8],process:[u8;32])->Self{Self{uid,audit,process}}
}
enum Installation<'a>{Active(Source),Historical(Identity),Retained(&'a Identity)}
impl Installation<'_>{
    fn identity(&self)->&Identity{match self{Self::Active(value)=>&value.identity,Self::Historical(value)=>value,Self::Retained(value)=>value}}
    fn check(&self)->Result<()>{match self{Self::Active(value)=>value.check(),Self::Historical(value)=>value.check(),Self::Retained(value)=>value.check()}}
    fn close(self)->Result<()>{match self{Self::Active(value)=>value.finish(),Self::Historical(value)=>value.finish(),Self::Retained(value)=>value.check()}}
}
fn wire(operation:Operation)->NetworkOperation{match operation{Operation::Activation=>NetworkOperation::Activation,Operation::Retirement=>NetworkOperation::Retirement}}
pub(super) fn pins(peers:&runtime::LifecyclePeers,context:Context)->Result<Pins>{
    runtime::lifecycle_pins(peers,context.digest()).map_err(|_|refused())
}
pub(super) fn completed<T>(result:Result<T>,closed:Result<()>,budget:BootstrapBudget,active:Option<tls_policy::Budget>)->Result<T>{
    closed?;budget.check()?;if let Some(active)=active{active.check()?;}result
}

// Administrative Root owner only: no Mach App action can mint this transition. Keep
// both installation locks until the terminal barrier is durably published.
pub(super) fn seal_retirement_retained(identity:&Identity,global:&RootDirectory,budget:BootstrapBudget,
    observe:&dyn Fn()->Result<(Account,String)>,manager:&impl retirement::Manager)->Result<()>{
    let result=(||->Result<()>{
        budget.check()?;identity.check()?;
        let current=provider_retirement::CurrentRequest::capture(&identity,&global,budget,manager)?;
        let phase=(||->Result<()>{
            let boot=manager.boot_session()?;let context=Context::capture(&identity)?;
            let lease=||->Result<()>{
                budget.check()?;identity.check()?;current.check(&identity,&global)?;
                if observe()? !=(identity.account,identity.machine.clone())||manager.boot_session()?!=boot{return Err(refused());}
                current.check(&identity,&global)?;identity.check()?;budget.check()
            };
            lease()?;
            let before=files::network_lifecycle::capture(&identity.installation,&identity._enrollment_lock,context,&lease)?;
            let next=before.state().seal(context,boot)?;
            // The existing transaction resumes only an exact staged successor;
            // a foreign or prior-boot stage cannot be discarded or adopted.
            let journal=files::network_lifecycle::commit_with_final_check(&identity.installation,&identity._enrollment_lock,context,before,next,&lease,&||budget.check())?;
            let checked=journal.check(&identity.installation,&identity._enrollment_lock,context).and_then(|_|lease())
                .and_then(|_|journal.check(&identity.installation,&identity._enrollment_lock,context)).and_then(|_|budget.check());
            checked.and(journal.close())
        })();
        phase.and(current.close())
    })();
    result.and(identity.check()).and(identity.operation().check()).and(budget.check())
}
pub(super) fn seal_retirement(identity:Identity,global:RootDirectory,budget:BootstrapBudget,
    observe:impl Fn()->Result<(Account,String)>,manager:&impl retirement::Manager)->Result<()>{
    let result=seal_retirement_retained(&identity,&global,budget,&observe,manager);
    result.and(global.close()).and(identity.finish()).and(budget.check())
}

#[cfg(target_os="macos")]
pub(super) fn installed_seal()->Result<()>{
    let budget=BootstrapBudget::capture(std::time::Duration::from_secs(30))?;
    if unsafe{libc::getuid()}!=0||unsafe{libc::geteuid()}!=0{return Err(refused());}
    let path=std::path::Path::new("/Library/Application Support/Milvago").join(crate::extension_update::EDITION);
    let public=RootDirectory::open(&path,false)?;let uid=crate::proxy::runtime::read_client(public.directory())?.service_uid();
    let observe=||->Result<(Account,String)>{budget.check()?;let account=Account::installed(uid)?;
        let machine=format!("macos|{}",crate::macos::platform_uuid().ok_or_else(refused)?);budget.check()?;Ok((account,machine))};
    let(account,machine)=observe()?;
    let identity=Identity::load_inner(public,RootDirectory::open(&path.join("installation"),true)?,
        RootDirectory::open(&path.join("installation/registration"),true)?,account,machine,None,Some(budget))?;
    seal_retirement(identity,RootDirectory::open(std::path::Path::new(crate::proxy::service_launchd::DIRECTORY),false)?,budget,observe,&retirement::Native)
}

// Read-only original witnesses survive the explicit lock-release boundary.
// This type has no Store/Source constructor and cannot authorize a mutation.
pub(super) struct ProbeWitness {
    pub(super) public:RootDirectory,pub(super) installation:RootDirectory,registration:RootDirectory,
    records:[Record;4],pub(super) binding:runtime::Binding,pub(super) account:Account,pub(super) machine:String,
    pub(super) pins:Pins,budget:BootstrapBudget,
}
impl ProbeWitness {
    pub(super) fn capture(identity:&Identity,budget:BootstrapBudget)->Result<Self>{
        budget.check()?;identity.check()?;
        let peers=identity.runtime_binding.lifecycle_peers()?;
        let pins=pins(&peers,Context::capture(identity)?)?;
        let public=identity.public.reopen()?;let installation=identity.installation.reopen()?;let registration=identity.registration.reopen()?;
        let records=[public.record_exact("runtime.json",16384,0o644)?,installation.record_exact("provision.json",16384,0o600)?,
            registration.record_exact("state.key",32,0o600)?,registration.record_exact("state.bin",crate::STATE_LIMIT,0o600)?];
        let binding=identity.runtime_binding.reopen(&installation,records[0].bytes())?;
        if binding.release_commitment()!=identity.runtime_binding.release_commitment(){return Err(refused());}
        let value=Self{public,installation,registration,records,binding,account:identity.account,machine:identity.machine.clone(),pins,budget};
        value.check()?;identity.check()?;Ok(value)
    }
    pub(super) fn check(&self)->Result<()>{
        self.budget.check()?;self.public.check()?;self.installation.check()?;self.registration.check()?;
        for(record,parent)in self.records.iter().zip([&self.public,&self.installation,&self.registration,&self.registration]){record.check_bytes(parent)?;}
        self.binding.check(&self.installation,self.records[0].bytes(),self.account,&self.machine)?;
        self.budget.check()
    }
    pub(super) fn close(self)->Result<()>{
        let checked=self.check();let mut closed=self.binding.close();
        for record in self.records{closed=closed.and(record.close());}
        checked.and(closed).and(self.public.close()).and(self.installation.close()).and(self.registration.close()).and(self.budget.check())
    }
}
pub(super) fn probe_retained(identity:Identity,budget:BootstrapBudget,
    mut observe:impl FnMut()->Result<(Account,String)>,mut current_boot:impl FnMut()->Result<uuid::Uuid>,
    probe:impl FnOnce(&Pins,uuid::Uuid,Instant)->Result<[u8;32]>)->Result<[u8;32]>{
    let captured=(||->Result<(ProbeWitness,uuid::Uuid)>{
        let witness=ProbeWitness::capture(&identity,budget)?;
        let boot=current_boot()?;crate::proxy::lifecycle_service::readiness_facts(&witness.pins,boot)?;
        if observe()? !=(witness.account,witness.machine.clone()){return Err(refused());}
        witness.check()?;identity.check()?;Ok((witness,boot))
    })();
    // The daemon's readiness worker must be able to acquire both locks. Keep
    // original FD witnesses and the original budget, never reopen a fresh Source.
    let closed=identity.finish();let(witness,boot)=captured?;closed?;
    let result=(||->Result<[u8;32]>{
        let mut check=||->Result<()>{
            witness.check()?;
            if observe()? !=(witness.account,witness.machine.clone())||current_boot()?!=boot{return Err(refused());}
            witness.check()
        };
        check()?;
        let process=probe(&witness.pins,boot,budget.deadline)?;
        if process==[0;32]||process==[u8::MAX;32]{return Err(refused());}
        check()?;Ok(process)
    })();
    let closed=witness.close();let process=result?;closed?;Ok(process)
}

#[cfg(target_os="macos")]
pub(super) fn installed_probe()->Result<()>{
    let budget=BootstrapBudget::capture(std::time::Duration::from_secs(30))?;
    if unsafe{libc::getuid()}!=0||unsafe{libc::geteuid()}!=0{return Err(refused());}
    let path=std::path::Path::new("/Library/Application Support/Milvago").join(crate::extension_update::EDITION);
    let public=RootDirectory::open(&path,false)?;
    let uid=crate::proxy::runtime::read_client(public.directory())?.service_uid();
    let observe=||->Result<(Account,String)>{budget.check()?;let account=Account::installed(uid)?;
        let machine=format!("macos|{}",crate::macos::platform_uuid().ok_or_else(refused)?);budget.check()?;Ok((account,machine))};
    let(account,machine)=observe()?;
    let identity=Identity::load_inner(public,RootDirectory::open(&path.join("installation"),true)?,
        RootDirectory::open(&path.join("installation/registration"),true)?,account,machine,None,Some(budget))?;
    probe_retained(identity,budget,observe,service_start::native_boot_session,crate::proxy::mach::native::lifecycle::probe).map(|_|())
}

fn select_request(identity:&Identity,budget:BootstrapBudget,request:&Request,
    inspector:&impl Inspector,manager:&impl retirement::Manager)->Result<(Option<files::network_lifecycle::Snapshot>,Option<Operation>)>{
    // A live permit check must select Active/Retirement guards from the retained
    // journal, never from an operation or boot claimed by the application.
    if request.kind()==Kind::Validate{
        budget.check()?;identity.check()?;
        let peers=identity.runtime_binding.lifecycle_peers()?;let context=Context::capture(&identity)?;
        let caller=inspector.inspect(&identity,&peers,request,budget.deadline)?.ok_or_else(refused)?;
        let boot=manager.boot_session()?;
        let before=files::network_lifecycle::capture(&identity.installation,&identity._enrollment_lock,context,&||budget.check())?;
        let phase=(||->Result<Operation>{
            before.check(&identity.installation,&identity._enrollment_lock,context)?;
            let(operation,ticket,pending)=before.state().own_request(caller,boot).ok_or_else(refused)?;
            if !pending||ticket!=request.ticket()?||operation==Operation::Activation&&before.state().retiring(){return Err(refused());}Ok(operation)
        })();match phase{Ok(operation)=>Ok((Some(before),Some(operation))),Err(error)=>{before.close()?;Err(error)}}
    }else{Ok((None,None))}
}
pub(super) fn perform(identity:Identity,global:Option<RootDirectory>,budget:BootstrapBudget,
    request:&Request,inspector:&impl Inspector,manager:&impl retirement::Manager)->Result<Reply>{
    budget.check()?;request.bytes()?;
    let mutating=!matches!(request.kind(),Kind::Describe|Kind::Authenticate|Kind::RootAuthenticate|Kind::RootReadiness|Kind::ServiceAuthenticate);
    let gate=if mutating{Some(files::coordinator_freeze::Unfrozen::capture(&identity.installation)?)}else{None};
    if request.kind()==Kind::ServiceAuthenticate{
        if let Some(global)=global{return completed(Err(refused()),global.close().and(identity.finish()),budget,None);}
        return authenticate_service(identity,budget,request,inspector,manager);
    }
    let(selected,validating)=select_request(&identity,budget,request,inspector,manager)?;
    let active=request.kind()==Kind::Activate||validating==Some(Operation::Activation);
    let installation=if active{Installation::Active(Source::from_identity(identity)?)}else{Installation::Historical(identity)};
    perform_installation(installation,global,budget,request,inspector,manager,selected,validating,gate)
}
// The release owner already holds both lock descriptions. Retirement can use
// them without opening a Source or authorizing a new activation/readiness role.
pub(super) fn retained_kind(kind:Kind)->bool{matches!(kind,Kind::Describe|Kind::Authenticate|Kind::Status|Kind::Retire|Kind::Validate|Kind::Settle|Kind::ObserveRetirement)}
pub(super) fn perform_retirement_retained(identity:&Identity,global:&RootDirectory,budget:BootstrapBudget,
    request:&Request,inspector:&impl Inspector,manager:&impl retirement::Manager)->Result<Reply>{
    budget.check()?;identity.check()?;request.bytes()?;
    if !retained_kind(request.kind()){return Err(refused());}
    let gate=if matches!(request.kind(),Kind::Describe|Kind::Authenticate){None}else{Some(files::coordinator_freeze::Unfrozen::capture(&identity.installation)?)};
    let(selected,validating)=select_request(identity,budget,request,inspector,manager)?;
    let global=if matches!(request.kind(),Kind::Retire|Kind::Validate|Kind::ObserveRetirement){Some(global.reopen()?)}else{None};
    perform_installation(Installation::Retained(identity),global,budget,request,inspector,manager,selected,validating,gate)
}
fn perform_installation(installation:Installation<'_>,global:Option<RootDirectory>,budget:BootstrapBudget,
    request:&Request,inspector:&impl Inspector,manager:&impl retirement::Manager,mut selected:Option<files::network_lifecycle::Snapshot>,
    validating:Option<Operation>,gate:Option<files::coordinator_freeze::Unfrozen>)->Result<Reply>{
    let active=request.kind()==Kind::Activate||validating==Some(Operation::Activation);
    if active&&!matches!(&installation,Installation::Active(_))
        ||matches!(&installation,Installation::Retained(_))&&!retained_kind(request.kind()){
        let closed=selected.map(files::network_lifecycle::Snapshot::close).transpose().map(|_|())
            .and(global.map(RootDirectory::close).transpose().map(|_|())).and(installation.close())
            .and(gate.map(|value|{let checked=value.check();checked.and(value.close())}).transpose().map(|_|()));
        closed?;return Err(refused());
    }
    let active_budget=match &installation{Installation::Active(source)=>Some(tls_policy::current_budget_at(source.current_state(),source.operation())?),Installation::Historical(_)|Installation::Retained(_)=>None};
    let identity=installation.identity();let mut current=None;
    let result=(||->Result<Reply>{
        budget.check()?;installation.check()?;request.bytes()?;
        let peers=identity.runtime_binding.lifecycle_peers()?;
        let context=Context::capture(identity)?;let pins=pins(&peers,context)?;
        let boot=manager.boot_session()?;if boot.is_nil()||boot==uuid::Uuid::max(){return Err(refused());}
        let caller=inspector.inspect(identity,&peers,request,budget.deadline)?;
        if (request.kind()==Kind::Describe)!=caller.is_none(){return Err(refused());}
        if matches!(request.kind(),Kind::Retire|Kind::ObserveRetirement)||validating==Some(Operation::Retirement){
            current=Some(provider_retirement::CurrentRequest::capture(identity,global.as_ref().ok_or_else(refused)?,budget,manager)?);
        }
        let lease=||->Result<()>{
            budget.check()?;if let Some(active)=active_budget{active.check()?;}installation.check()?;
            if let Some(gate)=&gate{gate.check()?;}
            if let Some(current)=&current{current.check(identity,global.as_ref().ok_or_else(refused)?)?;}
            if inspector.observe(identity.account.uid)?!=(identity.account,identity.machine.clone())||manager.boot_session()?!=boot{return Err(refused());}
            if inspector.inspect(identity,&peers,request,budget.deadline)?!=caller{return Err(refused());}
            installation.check()?;
            if let Some(current)=&current{current.check(identity,global.as_ref().ok_or_else(refused)?)?;}
            if let Some(gate)=&gate{gate.check()?;}
            if let Some(active)=active_budget{active.check()?;}budget.check()
        };
        lease()?;
        let outcome=match request.kind(){
            Kind::Describe=>Outcome::Described,Kind::Authenticate=>Outcome::Authenticated,
            Kind::RootAuthenticate=>Outcome::RootAuthenticated,
            Kind::RootReadiness=>{
                if request.readiness()?!=crate::proxy::lifecycle_service::readiness_facts(&pins,boot)?{return Err(refused());}
                Outcome::RootReady{boot}
            },
            kind=>{
                let caller=caller.ok_or_else(refused)?;
                // Validate retains the original used to select Active/Retirement.
                // A second capture must not adopt a replacement after callbacks.
                let before=if let Some(original)=selected.take(){original}else{
                    files::network_lifecycle::capture(&identity.installation,&identity._enrollment_lock,context,&lease)?
                };
                if matches!(kind,Kind::Status|Kind::Validate){
                    let phase=(||->Result<Outcome>{
                        before.check(&identity.installation,&identity._enrollment_lock,context)?;lease()?;
                        let state=before.state();let retiring=state.retiring();
                        let owned=state.own_request(caller,boot);
                        if kind==Kind::Validate{
                            let(operation,ticket,pending)=owned.ok_or_else(refused)?;
                            if !pending||ticket!=request.ticket()?||Some(operation)!=validating||operation==Operation::Activation&&retiring{return Err(refused());}
                            before.check(&identity.installation,&identity._enrollment_lock,context)?;lease()?;
                            before.check(&identity.installation,&identity._enrollment_lock,context)?;
                            return Ok(Outcome::Validated{operation:wire(operation),ticket,boot,retiring});
                        }
                        let outcome=match owned{
                            Some((operation,ticket,true))=>Outcome::Pending{operation:wire(operation),ticket,boot,retiring},
                            Some((operation,ticket,false))=>Outcome::Settled{operation:wire(operation),ticket,boot,retiring},
                            None if state.pending()=>Outcome::Busy{retiring},None=>Outcome::Idle{retiring},
                        };before.check(&identity.installation,&identity._enrollment_lock,context)?;lease()?;
                        before.check(&identity.installation,&identity._enrollment_lock,context)?;Ok(outcome)
                    })();
                    let closed=before.close();let value=phase?;closed?;value
                }else{
                    let ticket=request.ticket()?;
                    let(next,outcome)=match kind{
                        Kind::Activate|Kind::Retire=>{
                            let operation=if kind==Kind::Activate{Operation::Activation}else{Operation::Retirement};
                            let next=before.state().grant(context,operation,caller,ticket,boot)?;
                            let outcome=Outcome::Granted{operation:wire(operation),ticket,boot,retiring:next.retiring()};(next,outcome)
                        },
                        Kind::Settle|Kind::ObserveRetirement=>{
                            let(operation,owned,_)=before.state().own_request(caller,boot).ok_or_else(refused)?;
                            if owned!=ticket{return Err(refused());}
                            let next=if kind==Kind::ObserveRetirement{
                                before.state().observe_retirement(context,caller,ticket,boot)?
                            }else{before.state().settle(context,caller,ticket,boot)?};
                            let outcome=Outcome::Settled{operation:wire(operation),ticket,boot,retiring:next.retiring()};(next,outcome)
                        },_=>return Err(refused()),
                    };
                    let journal=files::network_lifecycle::commit(&identity.installation,&identity._enrollment_lock,context,before,next,&lease)?;
                    let phase=journal.check(&identity.installation,&identity._enrollment_lock,context).and_then(|_|lease())
                        .and_then(|_|journal.check(&identity.installation,&identity._enrollment_lock,context));
                    phase.and(journal.close())?;
                    // Permission cannot escape until the committed file and parent
                    // have been synced and every post-write guard has succeeded.
                    outcome
                }
            },
        };
        // No host/caller callback may follow the final original-file check.
        let window=active_budget.map(|active|{let(expires,left)=active.remaining()?;ActiveWindow::new(expires,left)}).transpose()?;
        request.reply_with_window(pins,outcome,window)
    })();
    let a=current.map(provider_retirement::CurrentRequest::close).transpose().map(|_|());
    let b=global.map(RootDirectory::close).transpose().map(|_|());let c=installation.close();
    let d=selected.map(files::network_lifecycle::Snapshot::close).transpose().map(|_|());
    let e=gate.map(|value|{let checked=value.check();checked.and(value.close())}).transpose().map(|_|());
    completed(result,a.and(b).and(c).and(d).and(e),budget,active_budget)
}

// No mutation or scan occurs here. The eventual metadata operation must repeat
// peer and installation checks, verify signed host consent and reserve its quota.
fn authenticate_service(identity:Identity,budget:BootstrapBudget,request:&Request,
    inspector:&impl Inspector,manager:&impl retirement::Manager)->Result<Reply>{
    let mut before=None;
    let result=(||->Result<Reply>{
        budget.check()?;identity.check()?;retirement::require_active(&identity.public,&identity.installation)?;
        let peers=identity.runtime_binding.lifecycle_peers()?;let context=Context::capture(&identity)?;
        let pins=pins(&peers,context)?;
        let boot=manager.boot_session()?;if boot.is_nil()||boot==uuid::Uuid::max(){return Err(refused());}
        let original=inspector.inspect_service(&identity,&peers,request,budget.deadline)?;
        if !original.valid(identity.account.uid,request.audit()?){return Err(refused());}
        before=Some(files::network_lifecycle::capture(&identity.installation,&identity._enrollment_lock,context,&||budget.check())?);
        let journal=before.as_ref().ok_or_else(refused)?;
        if journal.state().retiring(){return Err(refused());}
        let check=||->Result<()>{
            budget.check()?;identity.check()?;retirement::require_active(&identity.public,&identity.installation)?;
            journal.check(&identity.installation,&identity._enrollment_lock,context)?;
            if inspector.observe(identity.account.uid)?!=(identity.account,identity.machine.clone())||manager.boot_session()?!=boot{return Err(refused());}
            let current=inspector.inspect_service(&identity,&peers,request,budget.deadline)?;
            if !current.valid(identity.account.uid,request.audit()?)||current!=original{return Err(refused());}
            if inspector.observe(identity.account.uid)?!=(identity.account,identity.machine.clone())||manager.boot_session()?!=boot{return Err(refused());}
            retirement::require_active(&identity.public,&identity.installation)?;
            journal.check(&identity.installation,&identity._enrollment_lock,context)?;identity.check()?;budget.check()
        };
        check()?;
        request.reply(pins,Outcome::ServiceAuthenticated{uid:original.uid})
    })();
    let closed=before.map(files::network_lifecycle::Snapshot::close).transpose().map(|_|()).and(identity.finish());
    completed(result,closed,budget,None)
}

#[cfg(target_os="macos")]
struct Native<'a>{channel:&'a crate::proxy::service_check::Channel}
#[cfg(target_os="macos")]
impl Inspector for Native<'_>{
    fn inspect(&self,_:&Identity,peers:&runtime::LifecyclePeers,request:&Request,deadline:Instant)->Result<Option<Caller>>{
        self.channel.inspect_root_parent(peers.agent(),deadline)?;
        inspect_native_caller(peers,request,deadline)
    }
    fn inspect_service(&self,identity:&Identity,peers:&runtime::LifecyclePeers,request:&Request,deadline:Instant)->Result<ServicePeer>{
        inspect_service_peer(identity,peers,request,deadline,||self.channel.inspect_root_parent(peers.agent(),deadline))
    }
    fn observe(&self,uid:u32)->Result<(Account,String)>{native_observe(uid)}
}
#[cfg(target_os="macos")]
fn inspect_native_caller(peers:&runtime::LifecyclePeers,request:&Request,deadline:Instant)->Result<Option<Caller>>{
        let role=match request.caller_role(){None=>return Ok(None),Some(role)=>role};
        if role==crate::proxy::lifecycle_service::CallerRole::ServiceAgent{return Err(refused());}
        if role==crate::proxy::lifecycle_service::CallerRole::RootAgent{
            let peer=crate::proxy::macos::inspect_lifecycle_root(request.audit()?,peers.agent(),deadline).map_err(|_|refused())?;
            return Ok(Some(Caller::authenticated(&peer,peers.agent())?));
        }
        let peer=crate::proxy::macos::inspect_lifecycle_app(request.audit()?,peers.app(),deadline).map_err(|_|refused())?;
        let guid=local_account::lifecycle_owner(peer.uid(),deadline)?;
        // The directory call may block. Recheck the exact original process and
        // selected App code after it, within the original worker deadline.
        let after=crate::proxy::macos::inspect_lifecycle_app(request.audit()?,peers.app(),deadline).map_err(|_|refused())?;
        if peer.uid()!=after.uid()||peer.kernel_audit()!=after.kernel_audit()||peer.process_digest()!=after.process_digest(){return Err(refused());}
        Ok(Some(Caller::authenticated_app(&after,peers.app(),guid)?))
}
#[cfg(target_os="macos")]
fn native_observe(uid:u32)->Result<(Account,String)>{Ok((Account::installed(uid)?,format!("macos|{}",crate::macos::platform_uuid().ok_or_else(refused)?)))}

#[cfg(target_os="macos")]
pub(super) struct RetainedNative<'a>{channel:&'a crate::proxy::service_check::Channel,delegate:crate::proxy::macos::ConnectedPeer}
#[cfg(target_os="macos")]
impl<'a> RetainedNative<'a>{
    pub(super) fn new(channel:&'a crate::proxy::service_check::Channel,peers:&runtime::LifecyclePeers,deadline:Instant)->Result<Self>{
        Ok(Self{channel,delegate:channel.inspect_retirement_root(peers.agent(),deadline)?})
    }
    fn check(&self,peers:&runtime::LifecyclePeers,deadline:Instant)->Result<()>{
        let now=self.channel.inspect_retirement_root(peers.agent(),deadline)?;
        if now.kernel_audit()!=self.delegate.kernel_audit()||now.process_digest()!=self.delegate.process_digest(){return Err(refused());}Ok(())
    }
}
#[cfg(target_os="macos")]
impl Inspector for RetainedNative<'_>{
    fn inspect(&self,_:&Identity,peers:&runtime::LifecyclePeers,request:&Request,deadline:Instant)->Result<Option<Caller>>{
        if !retained_kind(request.kind()){return Err(refused());}
        self.check(peers,deadline)?;let caller=inspect_native_caller(peers,request,deadline)?;self.check(peers,deadline)?;Ok(caller)
    }
    fn observe(&self,uid:u32)->Result<(Account,String)>{native_observe(uid)}
}
#[cfg(target_os="macos")]
pub(super) fn inspect_service_peer(identity:&Identity,peers:&runtime::LifecyclePeers,request:&Request,deadline:Instant,
    observe_parent:impl Fn()->Result<crate::proxy::macos::ConnectedPeer>)->Result<ServicePeer>{
        if request.kind()!=Kind::ServiceAuthenticate{return Err(refused());}
        let parent=observe_parent()?;
        let audit=request.audit()?;
        if crate::proxy::macos::kernel_audit_real_uid(audit).map_err(|_|refused())?!=identity.account.uid{return Err(refused());}
        let peer=crate::proxy::macos::inspect_installer_audit(audit,peers.agent(),identity.account.uid,deadline).map_err(|_|refused())?;
        let after=observe_parent()?;
        if parent.kernel_audit()!=after.kernel_audit()||parent.process_digest()!=after.process_digest(){return Err(refused());}
        let value=ServicePeer{uid:peer.uid(),audit:peer.kernel_audit(),process:peer.process_digest()};
        if !value.valid(identity.account.uid,audit)||!peer.matches_policy(peers.agent()){return Err(refused());}
        Ok(value)
}

#[cfg(target_os="macos")]
pub(super) fn worker()->Result<()>{
    let continuous=crate::proxy::clock::capture()?;let wall=std::time::SystemTime::now();let started=Instant::now();
    let budget=BootstrapBudget::capture(std::time::Duration::from_secs(30))?;
    if unsafe{libc::getuid()}!=0||unsafe{libc::geteuid()}!=0{return Err(refused());}
    let mut channel=crate::proxy::service_check::Channel::inherited()?;
    let result=(||->Result<(Reply,Request)>{
        let bytes=channel.receive(||budget.check())?;let request=Request::parse(&bytes)?;
        let path=std::path::Path::new("/Library/Application Support/Milvago").join(crate::extension_update::EDITION);
        let public=RootDirectory::open(&path,false)?;budget.check()?;
        let uid=crate::proxy::runtime::read_client(public.directory())?.service_uid();
        let native=Native{channel:&channel};let(account,machine)=native.observe(uid)?;budget.check()?;
        let identity=Identity::load_inner(public,RootDirectory::open(&path.join("installation"),true)?,
            RootDirectory::open(&path.join("installation/registration"),true)?,account,machine,None,Some(budget))?;
        let global=if matches!(request.kind(),Kind::Retire|Kind::Validate|Kind::ObserveRetirement){Some(RootDirectory::open(std::path::Path::new(crate::proxy::service_launchd::DIRECTORY),false)?)}else{None};
        let reply=perform(identity,global,budget,&request,&native,&retirement::Native)?;Ok((reply,request))
    })();
    // All private installation handles/locks have closed before the single reply.
    let mut delivered=None;
    let sent=match result{Ok((reply,request))=>{
        // The response already binds the exact request nonce and digest.
        let delivery=reply.delivery(started,wall,continuous)?;let bytes=delivery.bytes(&request)?;
        let sent=channel.send(&bytes,||{budget.check()?;delivery.check()});delivered=Some(delivery);sent
    },Err(error)=>Err(error)};
    sent.and(channel.close()).and(budget.check()).and(delivered.as_ref().map_or(Ok(()),|reply|reply.check()))
}
