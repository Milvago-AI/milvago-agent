//! Durable lifecycle state, separate from OS observations and cleanup authority.
//! A native adapter must authenticate the caller before using any transition.
use super::*;
use serde::{Deserialize, Serialize};

pub(super) const LIMIT: usize = 4096;
// Historical context bytes only; no caller, request or active installation.
pub(super) fn historical_context_digest(identity:&Identity,release:[u8;32],runtime:&[u8])->Result<[u8;32]>{
    identity.check()?;if release==[0;32]||release==identity.runtime_binding.release_commitment()||runtime.is_empty()||runtime.len()>16384{return Err(denied());}
    let value=Context::data(service_launchd::stamp_data(identity,release,runtime),release,runtime)?.digest();identity.check()?;Ok(value)
}
pub(super) fn verify_release_history_bytes(original:&[u8],current:&[u8],previous:[u8;32],context:Context,operation:uuid::Uuid)->Result<()>{
    if previous==[0;32]||previous==context.digest(){return Err(denied());}let previous=Context(previous);let state=State::parse(original,previous)?;
    let boot=state.request.as_ref().ok_or_else(denied)?.boot;
    if state.release_successor(previous,context,operation,boot)?.encode(context)?!=current{return Err(denied());}Ok(())
}
fn denied() -> Box<dyn std::error::Error + Send + Sync> {
    "macOS network lifecycle requires reconciliation".into()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Context([u8; 32]);
impl Context {
    pub(super) fn digest(self)->[u8;32]{self.0}
    fn data(stamp:[u8;32],release:[u8;32],runtime:&[u8])->Result<Self>{
        let value=Self(crate::proxy::policy::digest(b"milvago.macos.network-lifecycle-context.v1",&[
            crate::extension_update::EDITION.as_bytes(),&stamp,&release,runtime,
        ]));if value.0==[0;32]{return Err(denied());}Ok(value)
    }
    pub(super) fn capture(identity: &Identity) -> Result<Self> {
        identity.check()?;
        let value=Self::data(service_launchd::stamp(identity),identity.runtime_binding.release_commitment(),identity.runtime_record.bytes())?;
        identity.check()?;
        if value.0 == [0; 32] { return Err(denied()); }
        Ok(value)
    }
    pub(super) fn prospective(identity:&Identity,future:&runtime::ProspectiveRuntime<'_>)->Result<Self>{
        let(previous,current)=future.release_pair()?;
        if previous!=identity.runtime_binding.release_commitment(){return Err(denied());}
        Self::data(service_launchd::prospective_stamp(identity,future)?,current,future.bytes())
    }
    #[cfg(test)]
    pub(super) fn fixture(value: [u8; 32]) -> Self { Self(value) }
    pub(super) fn capture_origin(identity:&Identity)->Result<Self>{
        identity.check()?;
        let value=Self(crate::proxy::policy::digest(b"milvago.macos.network-lifecycle-context.v1",&[
            crate::extension_update::EDITION.as_bytes(),&service_launchd::origin_stamp(identity),
            &identity.origin_release(),identity.origin_runtime(),
        ]));
        identity.check()?;if value.0==[0;32]{return Err(denied());}Ok(value)
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(super) enum Operation { Activation, Retirement }
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Mode { Active, Retiring, Sealed }
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Phase { Pending, Settled, Observed, Interrupted }

// Local account incarnation, not a caller-supplied UID or configuration ID.
#[derive(Clone,Copy,Debug,Serialize,Deserialize,PartialEq,Eq,PartialOrd,Ord)]
#[serde(deny_unknown_fields)]
struct Owner{uid:u32,guid:uuid::Uuid}
impl Owner{fn valid(self)->bool{self.uid!=u32::MAX&&nonce(self.guid)}}
const OWNERS_LIMIT:usize=32;
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
struct Owners{untracked_history:bool,known:Vec<Owner>}
impl Owners{
    fn add(&mut self,owner:Owner)->Result<()>{
        if !owner.valid(){return Err(denied());}
        match self.known.binary_search(&owner){Ok(_)=>Ok(()),Err(at)=>{
            if self.known.len()>=OWNERS_LIMIT{return Err(denied());}
            self.known.insert(at,owner);Ok(())
        }}
    }
    fn remove(&mut self,owner:Owner){if let Ok(at)=self.known.binary_search(&owner){self.known.remove(at);}}
}

// Not a wire type. The production constructor will belong to the authenticated
// native adapter; a PID, UID or token decoded from a request cannot create it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Caller { audit: [u32; 8], process: [u8; 32], owner:Option<Owner> }
impl Caller {
    #[cfg(target_os="macos")]
    pub(super) fn authenticated(peer:&crate::proxy::macos::ConnectedPeer,app:&crate::proxy::peer::MacPeerPolicy)->Result<Self>{
        if peer.uid()!=0||!peer.matches_policy(app){return Err(denied());}
        let value=Self{audit:peer.kernel_audit(),process:peer.process_digest(),owner:None};
        if !value.valid(){return Err(denied());}Ok(value)
    }
    #[cfg(target_os="macos")]
    pub(super) fn authenticated_app(peer:&crate::proxy::macos::ConnectedPeer,app:&crate::proxy::peer::MacPeerPolicy,guid:uuid::Uuid)->Result<Self>{
        if !peer.matches_policy(app){return Err(denied());}
        let value=Self{audit:peer.kernel_audit(),process:peer.process_digest(),owner:Some(Owner{uid:peer.uid(),guid})};
        if !value.valid(){return Err(denied());}value.owner()?;Ok(value)
    }
    #[cfg(test)]
    pub(super) fn fixture(audit:[u32;8],process:[u8;32])->Self{Self::fixture_owner(audit,process,501,uuid::Uuid::from_bytes([5;16]))}
    #[cfg(test)]
    pub(super) fn fixture_owner(audit:[u32;8],process:[u8;32],uid:u32,guid:uuid::Uuid)->Self{Self{audit,process,owner:Some(Owner{uid,guid})}}
    fn owner(self)->Result<Owner>{self.owner.filter(|value|value.valid()).ok_or_else(denied)}
    fn valid(self) -> bool {
        self.audit != [0; 8] && self.audit != [u32::MAX; 8]
            && self.process != [0; 32] && self.process != [u8::MAX; 32] && self.owner.is_none_or(Owner::valid)
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Request {
    operation: Operation, ticket: uuid::Uuid, boot: uuid::Uuid,
    audit: [u32; 8], process: [u8; 32], phase: Phase,
    #[serde(default,skip_serializing_if="Option::is_none")]
    owner:Option<Owner>,
    #[serde(default,skip_serializing_if="Option::is_none")]
    interrupted_boot:Option<uuid::Uuid>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct ReleaseHistory {
    operation: uuid::Uuid, previous_context: [u8;32], previous_revision: u64,
    previous_state: [u8;32], retired_ticket: uuid::Uuid, retired_boot: uuid::Uuid,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct State {
    schema: u32, kind: String, edition: String, context: [u8; 32],
    revision: u64, mode: Mode, request: Option<Request>,
    #[serde(default,skip_serializing_if="Option::is_none")]
    owners:Option<Owners>,
    #[serde(default,skip_serializing_if="Option::is_none")]
    release:Option<ReleaseHistory>,
}
fn nonce(value: uuid::Uuid) -> bool { !value.is_nil() && value != uuid::Uuid::max() }
impl State {
    pub(super) fn initial(context: Context) -> Result<Self> {
        let value = Self { schema: 2, kind: "macos-network-lifecycle".into(),
            edition: crate::extension_update::EDITION.into(), context: context.0,
            revision: 0, mode: Mode::Active, request: None,owners:Some(Owners{untracked_history:false,known:Vec::new()}),release:None };
        value.validate(context)?;
        Ok(value)
    }
    fn validate(&self, context: Context) -> Result<()> {
        if context.0 == [0; 32] || self.context != context.0 || !matches!(self.schema,1|2|3|4)
            || self.schema<4 && (self.schema==3)!=self.sealed()
            || (self.schema==4)!=self.release.is_some()
            || self.kind != "macos-network-lifecycle" || self.edition != crate::extension_update::EDITION
            || !matches!(self.edition.as_str(), "community" | "commercial")
            || self.revision == 0 && (self.mode != Mode::Active || self.request.is_some())
            || self.revision > 0 && self.mode == Mode::Active && self.request.is_none() && self.release.is_none() {
            return Err(denied());
        }
        match (self.schema,&self.owners){
            (1,None)=>{},
            (2|3|4,Some(owners))if owners.known.len()<=OWNERS_LIMIT&&owners.known.iter().all(|v|v.valid())
                &&owners.known.windows(2).all(|v|v[0]<v[1])=>{},
            _=>return Err(denied()),
        }
        if self.revision==0&&self.owners.as_ref().is_some_and(|v|v.untracked_history||!v.known.is_empty()){return Err(denied());}
        if let Some(history)=&self.release {
            let base=history.previous_revision.checked_add(1).ok_or_else(denied)?;
            if !nonce(history.operation)||!nonce(history.retired_ticket)||!nonce(history.retired_boot)
                ||history.operation==history.retired_ticket||history.previous_revision==0
                ||history.previous_context==[0;32]||history.previous_context==[u8::MAX;32]||history.previous_context==context.0
                ||history.previous_state==[0;32]||history.previous_state==[u8::MAX;32]||self.revision<base
                ||self.request.is_none()&&(!self.owners.as_ref().is_some_and(|v|!v.untracked_history&&v.known.is_empty())
                    ||match self.mode{Mode::Active=>self.revision!=base,Mode::Retiring=>Some(self.revision)!=base.checked_add(1),Mode::Sealed=>true}) {
                return Err(denied());
            }
        }
        if let Some(request) = &self.request {
            if !nonce(request.ticket) || !nonce(request.boot)
                || !(Caller { audit: request.audit, process: request.process,owner:request.owner }).valid()
                || request.operation == Operation::Retirement && !self.retiring()
                || request.phase == Phase::Observed && request.operation != Operation::Retirement
                || match (request.phase,request.interrupted_boot){
                    (Phase::Interrupted,Some(boot))=>!matches!(self.schema,2|4)||!self.retiring()||!nonce(boot)||boot==request.boot,
                    (Phase::Interrupted,None)=>true,
                    (_,value)=>value.is_some(),
                }
                || self.schema==1&&request.owner.is_some()
                || self.schema>=2&&request.owner.is_none()&&!self.owners.as_ref().is_some_and(|v|v.untracked_history) {
                return Err(denied());
            }
            if let(Some(owner),Some(owners))=(request.owner,&self.owners){
                if request.operation==Operation::Activation&&!owners.known.contains(&owner)
                    ||request.phase==Phase::Observed&&owners.known.contains(&owner){return Err(denied());}
            }
        }
        if self.sealed()&&(!self.request.as_ref().is_some_and(|r|r.operation==Operation::Retirement&&r.phase==Phase::Observed)
            ||!self.owners.as_ref().is_some_and(|v|!v.untracked_history&&v.known.is_empty())){return Err(denied());}
        Ok(())
    }
    fn promote_history(&mut self){
        if self.schema==1{
            // A single legacy request cannot reconstruct earlier owners.
            self.schema=2;self.owners=Some(Owners{untracked_history:true,known:Vec::new()});
        }
    }
    fn owners_mut(&mut self)->Result<&mut Owners>{self.promote_history();self.owners.as_mut().ok_or_else(denied)}
    pub(super) fn parse(bytes: &[u8], context: Context) -> Result<Self> {
        if bytes.is_empty() || bytes.len() > LIMIT { return Err(denied()); }
        let value: Self = serde_json::from_slice(bytes)?;
        value.validate(context)?;
        if value.encode(context)? != bytes { return Err(denied()); }
        Ok(value)
    }
    pub(super) fn encode(&self, context: Context) -> Result<Vec<u8>> {
        self.validate(context)?;
        let bytes = serde_json::to_vec(self)?;
        if bytes.len() > LIMIT { return Err(denied()); }
        Ok(bytes)
    }
    pub(super) fn retiring(&self) -> bool { matches!(self.mode,Mode::Retiring|Mode::Sealed) }
    pub(super) fn sealed(&self) -> bool { self.mode==Mode::Sealed }
    pub(super) fn pending(&self) -> bool { self.request.as_ref().is_some_and(|r| r.phase == Phase::Pending) }
    // A preflight veto only. Even an installation with no known activations
    // still needs one App to report the actual local network configuration.
    pub(super) fn require_update_apps(&self, context: Context, apps: &[(u32, uuid::Uuid)]) -> Result<()> {
        self.validate(context)?;
        let owners = self.owners.as_ref().ok_or_else(denied)?;
        if self.retiring() || self.pending() || owners.untracked_history
            || apps.is_empty() || apps.len() > OWNERS_LIMIT
            || owners.known.len() > retirement_relay::MAX_UPDATE_OWNERS
            || apps.iter().any(|&(uid, guid)| !(Owner { uid, guid }).valid())
            || owners.known.iter().any(|owner| !apps.contains(&(owner.uid, owner.guid)))
        {
            return Err(denied());
        }
        Ok(())
    }
    pub(super) fn require_retirement_settled(&self,context:Context,boot:uuid::Uuid)->Result<()>{
        self.validate(context)?;
        if !nonce(boot)||!self.retiring()||!self.request.as_ref().is_some_and(|r|r.operation==Operation::Retirement&&matches!(r.phase,Phase::Settled|Phase::Observed)&&r.boot==boot){return Err(denied());}
        Ok(())
    }
    // This records only the selected App's authenticated local observation.
    // It grants no independent OS, multi-user or cleanup authority.
    pub(super) fn require_retirement_observed(&self,context:Context,boot:uuid::Uuid)->Result<()>{
        self.require_retirement_settled(context,boot)?;
        if !self.request.as_ref().is_some_and(|r|r.phase==Phase::Observed)
            ||!self.owners.as_ref().is_some_and(|v|!v.untracked_history&&v.known.is_empty()){return Err(denied());}Ok(())
    }
    pub(super) fn own_request(&self,caller:Caller,boot:uuid::Uuid)->Option<(Operation,uuid::Uuid,bool)>{
        if self.sealed(){return None;}
        let request=self.request.as_ref()?;
        (request.phase!=Phase::Interrupted&&request.audit==caller.audit&&request.process==caller.process&&request.boot==boot&&caller.valid()
            &&request.owner.is_none_or(|value|Some(value)==caller.owner))
            .then_some((request.operation,request.ticket,request.phase==Phase::Pending))
    }
    pub(super) fn succeeds(&self,next:&Self,context:Context)->Result<()>{
        self.validate(context)?;next.validate(context)?;
        if self==next||self.fence(context).is_ok_and(|value|value==*next){return Ok(());}
        if next.sealed()&&next.request.as_ref().is_some_and(|r|self.seal(context,r.boot).is_ok_and(|value|value==*next)){return Ok(());}
        if let Some(request)=&next.request{
            let caller=Caller{audit:request.audit,process:request.process,owner:request.owner};
            let expected=match request.phase{
                Phase::Pending=>self.grant(context,request.operation,caller,request.ticket,request.boot),
                Phase::Settled=>self.settle(context,caller,request.ticket,request.boot),
                Phase::Observed=>self.observe_retirement(context,caller,request.ticket,request.boot),
                Phase::Interrupted=>request.interrupted_boot.ok_or_else(denied).and_then(|boot|self.recover_after_boot(context,boot)),
            };
            if expected.is_ok_and(|value|value==*next){return Ok(());}
        }
        Err(denied())
    }
    pub(super) fn fence(&self, context: Context) -> Result<Self> {
        self.validate(context)?;
        if self.retiring() { return Ok(self.clone()); }
        let mut next = self.clone();
        next.revision = next.revision.checked_add(1).ok_or_else(denied)?;
        next.mode = Mode::Retiring;
        next.promote_history();
        // A prior grant can already have reached the OS. Retirement preserves it.
        next.validate(context)?;
        Ok(next)
    }
    // Only the administrative Root path commits this terminal barrier. It
    // preserves the App observation as history, not OS or cleanup authority.
    pub(super) fn seal(&self,context:Context,boot:uuid::Uuid)->Result<Self>{
        self.require_retirement_observed(context,boot)?;
        if self.sealed(){return Ok(self.clone());}
        let mut next=self.clone();next.schema=if self.release.is_some(){4}else{3};next.mode=Mode::Sealed;
        next.revision=next.revision.checked_add(1).ok_or_else(denied)?;
        next.encode(context)?;Ok(next)
    }
    // Administrative release data only. The filesystem adapter must retain
    // the exact sealed predecessor and bind both contexts to signed runtimes.
    // Ordinary same-context journal transitions cannot construct this edge.
    pub(super) fn release_successor(&self,previous:Context,current:Context,operation:uuid::Uuid,boot:uuid::Uuid)->Result<Self>{
        self.require_retirement_observed(previous,boot)?;
        if !self.sealed()||previous==current||current.0==[0;32]||current.0==[u8::MAX;32]||!nonce(operation)
            ||self.release.as_ref().is_some_and(|h|h.operation==operation){return Err(denied());}
        let request=self.request.as_ref().ok_or_else(denied)?;
        if operation==request.ticket{return Err(denied());}
        let history=ReleaseHistory{operation,previous_context:previous.0,previous_revision:self.revision,
            previous_state:crate::proxy::policy::digest(b"milvago.macos.lifecycle-release-history.v1",&[&self.encode(previous)?]),
            retired_ticket:request.ticket,retired_boot:request.boot};
        let value=Self{schema:4,kind:self.kind.clone(),edition:self.edition.clone(),context:current.0,
            revision:self.revision.checked_add(1).ok_or_else(denied)?,mode:Mode::Active,request:None,
            owners:self.owners.clone(),release:Some(history)};
        value.encode(current)?;Ok(value)
    }
    // Only the current-boot administrative Root path supplies this boot value.
    // An old process cannot survive a kernel boot; its OS configuration may.
    pub(super) fn recover_after_boot(&self,context:Context,boot:uuid::Uuid)->Result<Self>{
        self.validate(context)?;
        if !nonce(boot)||!self.retiring(){return Err(denied());}
        if !self.request.as_ref().is_some_and(|r|r.phase==Phase::Pending&&r.boot!=boot){return Ok(self.clone());}
        let mut next=self.clone();next.promote_history();
        next.revision=next.revision.checked_add(1).ok_or_else(denied)?;
        let request=next.request.as_mut().ok_or_else(denied)?;
        request.phase=Phase::Interrupted;request.interrupted_boot=Some(boot);
        next.encode(context)?;Ok(next)
    }
    pub(super) fn recover_staged_interruption(&self,context:Context,staged:&Self,current_boot:uuid::Uuid)->Result<Self>{
        self.validate(context)?;staged.validate(context)?;
        if !nonce(current_boot)||!self.retiring()
            ||!self.request.as_ref().is_some_and(|r|r.phase==Phase::Pending&&r.boot!=current_boot){return Err(denied());}
        let historical=staged.request.as_ref().filter(|r|r.phase==Phase::Interrupted)
            .and_then(|r|r.interrupted_boot).filter(|boot|*boot!=current_boot).ok_or_else(denied)?;
        let expected=self.recover_after_boot(context,historical)?;
        if expected!=*staged{return Err(denied());}
        expected.encode(context)?;Ok(expected)
    }
    pub(super) fn grant(&self, context: Context, operation: Operation, caller: Caller,
        ticket: uuid::Uuid, boot: uuid::Uuid) -> Result<Self> {
        self.validate(context)?;
        if self.sealed() || self.pending() || !caller.valid() || !nonce(ticket) || !nonce(boot)
            || self.request.as_ref().is_some_and(|r| r.ticket == ticket)
            || self.release.as_ref().is_some_and(|h|h.retired_ticket==ticket||h.operation==ticket)
            || self.retiring() != (operation == Operation::Retirement) { return Err(denied()); }
        let owner=caller.owner()?;
        let mut next = self.clone();
        next.promote_history();
        if operation==Operation::Activation{next.owners_mut()?.add(owner)?;}
        next.revision = next.revision.checked_add(1).ok_or_else(denied)?;
        next.request = Some(Request { operation, ticket, boot, audit: caller.audit,
            process: caller.process, phase: Phase::Pending,owner:Some(owner),interrupted_boot:None });
        next.encode(context)?;
        Ok(next)
    }
    pub(super) fn observe_retirement(&self,context:Context,caller:Caller,ticket:uuid::Uuid,boot:uuid::Uuid)->Result<Self>{
        self.validate(context)?;
        let request=self.request.as_ref().ok_or_else(denied)?;
        if request.operation!=Operation::Retirement||matches!(request.phase,Phase::Settled|Phase::Interrupted){return Err(denied());}
        // settle verifies the exact original caller/ticket/boot even for the
        // idempotent Observed case. Failed settlement can never be upgraded.
        let mut next=self.settle(context,caller,ticket,boot)?;
        if request.phase==Phase::Observed{return Ok(next);}
        next.owners_mut()?.remove(caller.owner()?);
        next.request.as_mut().ok_or_else(denied)?.phase=Phase::Observed;
        next.validate(context)?;Ok(next)
    }
    // Settled means this authenticated caller has no outstanding operation. It
    // does not mean Provider/configurations/processes are globally absent.
    pub(super) fn settle(&self, context: Context, caller: Caller, ticket: uuid::Uuid,
        boot: uuid::Uuid) -> Result<Self> {
        self.validate(context)?;
        let request = self.request.as_ref().ok_or_else(denied)?;
        if self.sealed()||request.phase==Phase::Interrupted||!caller.valid() || request.ticket != ticket || request.boot != boot
            || request.audit != caller.audit || request.process != caller.process
            || request.owner.is_some_and(|value|Some(value)!=caller.owner) { return Err(denied()); }
        let owner=caller.owner()?;
        if request.phase != Phase::Pending { return Ok(self.clone()); }
        let mut next = self.clone();
        next.promote_history();
        if request.operation==Operation::Activation{next.owners_mut()?.add(owner)?;}
        next.revision = next.revision.checked_add(1).ok_or_else(denied)?;
        let request=next.request.as_mut().ok_or_else(denied)?;request.phase=Phase::Settled;request.owner=Some(owner);
        next.validate(context)?;
        Ok(next)
    }
}

#[cfg(test)]
#[path="install_macos_network_owners_tests.rs"]
mod owner_tests;
#[cfg(test)]
#[path="install_macos_network_release_tests.rs"]
mod release_tests;
